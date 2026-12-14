// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::HashSet;

use p2panda_auth::Access;
use p2panda_core::traits::Digest;

use crate::test_utils::{TestOperation, TestPeer};
use crate::tests::spaces::{split_messages, split_space_output};
use crate::{Config, Event, SpaceId};

#[tokio::test]
async fn receive_space_history_after_add() {
    let alice = TestPeer::new(0).await;
    let bob = TestPeer::new(1).await;

    let bob_id = bob.manager.id();

    let alice_manager = alice.manager.clone();
    let bob_manager = bob.manager.clone();

    let alice_bundle = alice_manager.rotate_key_bundle().await.unwrap().unwrap();
    let bob_bundle = bob_manager.rotate_key_bundle().await.unwrap().unwrap();

    for bundle in [alice_bundle, bob_bundle] {
        alice_manager.process(&bundle).await.unwrap();
        bob_manager.process(&bundle).await.unwrap();
    }

    let mut alice_messages = vec![];

    // Alice creates a space.
    let space_id = SpaceId::digest(b"test");
    let (space, output) = alice_manager.create_space(space_id, &[]).await.unwrap();
    let (messages, _) = split_messages(output.messages);
    alice_messages.extend(messages);

    // Alice publishes two messages before Dave is added to the space.
    let (message, _) = space.publish("Hello".as_bytes()).await.unwrap();
    let message_1_id = message.hash();
    alice_messages.push(message);

    let (message, _) = space.publish("Anyone there?".as_bytes()).await.unwrap();
    let message_2_id = message.hash();
    alice_messages.push(message);

    // Alice adds Dave to space.
    let (auth_message, space_message, _) =
        split_space_output(space.add(bob_id, Access::read()).await.unwrap());
    alice_messages.extend([auth_message, space_message]);

    // Alice publishes a message after Dave was added.
    let (message, _) = space
        .publish("Feeling less lonely :-)".as_bytes())
        .await
        .unwrap();
    let message_3_id = message.hash();
    alice_messages.push(message);

    // Dave processes all Alice's control & application messages.
    let mut bob_events = vec![];
    for message in alice_messages.iter() {
        bob.persist_operation(&message).await.unwrap();
        let events = bob_manager.process(message).await.unwrap();
        bob_events.extend(events);

        // Replaying buffered messages before being welcomed must not release them twice.
        if [message_1_id, message_2_id].contains(&message.hash()) {
            assert!(bob_manager.process(message).await.unwrap().is_empty());
        }
    }

    // We expect Dave to receive messages both from before and after he was added to the space, each
    // with the id of the operation it was published in.
    let application_events = bob_events
        .iter()
        .filter_map(|event| match event {
            Event::Application {
                operation_id, data, ..
            } => Some((*operation_id, data.as_slice())),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        application_events,
        vec![
            (message_1_id, "Hello".as_bytes()),
            (message_2_id, "Anyone there?".as_bytes()),
            (message_3_id, "Feeling less lonely :-)".as_bytes()),
        ]
    );
}

// Spaces configured to keep application messages in their causal graph, or out of it.
fn configs() -> [(&'static str, Config); 2] {
    [
        ("causal", Config::default()),
        (
            "independent",
            Config {
                independent_application_messages: true,
                ..Config::default()
            },
        ),
    ]
}

// Two peers under one configuration, each holding the other's key bundle.
async fn introduced(config: &Config) -> (TestPeer, TestPeer) {
    let alice = TestPeer::configured(0, config.clone()).await;
    let bob = TestPeer::configured(1, config.clone()).await;
    let alice_bundle = alice.manager.rotate_key_bundle().await.unwrap().unwrap();
    let bob_bundle = bob.manager.rotate_key_bundle().await.unwrap().unwrap();
    for bundle in [alice_bundle, bob_bundle] {
        alice.manager.process(&bundle).await.unwrap();
        bob.manager.process(&bundle).await.unwrap();
    }
    (alice, bob)
}

// The data of the application events a peer forwards while processing messages.
async fn processed(peer: &TestPeer, messages: &[TestOperation]) -> Vec<Vec<u8>> {
    let mut forwarded = vec![];
    for message in messages {
        peer.persist_operation(message).await.unwrap();
        for event in peer.manager.process(message).await.unwrap() {
            if let Event::Application { data, .. } = event {
                forwarded.push(data);
            }
        }
    }
    forwarded
}

#[tokio::test]
async fn independent_application_messages_are_depended_on_by_no_message() {
    for (name, config) in configs() {
        let (alice, bob) = introduced(&config).await;

        // Alice creates a space, publishes twice, adds Bob, and publishes again.
        let (space, output) = alice
            .manager
            .create_space(SpaceId::digest(b"test"), &[])
            .await
            .unwrap();
        let (created, _) = split_messages(output.messages);
        let (before_1, _) = space.publish(b"one").await.unwrap();
        let (before_2, _) = space.publish(b"two").await.unwrap();
        let (auth, welcome, _) =
            split_space_output(space.add(bob.manager.id(), Access::read()).await.unwrap());
        let (after, _) = space.publish(b"three").await.unwrap();

        let application: HashSet<_> = [&before_1, &before_2, &after]
            .iter()
            .map(|message| message.hash())
            .collect();
        let depends_on_application = [&before_2, &welcome, &after].iter().any(|message| {
            message
                .header
                .extensions
                .dependencies()
                .iter()
                .any(|dependency| application.contains(dependency))
        });
        assert_eq!(
            depends_on_application, !config.independent_application_messages,
            "{name}"
        );

        // Bob, holding none of the application messages before the last, reads the last.
        let pruned: Vec<_> = created.into_iter().chain([auth, welcome, after]).collect();
        assert_eq!(
            processed(&bob, &pruned).await,
            vec![b"three".to_vec()],
            "{name}"
        );
    }
}

#[tokio::test]
async fn independent_application_messages_of_a_removed_member_reach_the_application() {
    for (name, config) in configs() {
        let (alice, bob) = introduced(&config).await;

        // Alice creates a space where Bob has write access.
        let space_id = SpaceId::digest(b"test");
        let (alice_space, output) = alice
            .manager
            .create_space(space_id, &[(bob.manager.id(), Access::write())])
            .await
            .unwrap();
        let (messages, _) = split_messages(output.messages);
        processed(&bob, &messages).await;

        // Bob publishes, and Alice removes him before she processes his message.
        let bob_space = bob.manager.space(space_id).joined().await.unwrap();
        let (message, _) = bob_space.publish(b"Hello, Alice!").await.unwrap();
        alice_space.remove(bob.manager.id()).await.unwrap();

        // Bob's claim to write access was historically valid: kept in the causal graph, his
        // message is processed but not forwarded; independent, it is forwarded for the
        // application to judge.
        let forwarded = processed(&alice, &[message]).await;
        let expected = match config.independent_application_messages {
            true => vec![b"Hello, Alice!".to_vec()],
            false => vec![],
        };
        assert_eq!(forwarded, expected, "{name}");
    }
}
