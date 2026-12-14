// SPDX-License-Identifier: MIT OR Apache-2.0

//! Serializable configuration object.
use std::fmt::Debug;
use std::time::Duration;

#[cfg(any(test, feature = "test_utils"))]
use p2panda_encryption::key_bundle::Lifetime;
use serde::{Deserialize, Serialize};

/// Configuration for a spaces instance.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    /// When a key bundle should be considered expired and thus invalid.
    pub pre_key_lifetime: Duration,

    /// Rotate our own pre-keys after this duration, to allow some time between peers receiving our
    /// new one and the old one expiring.
    pub pre_key_rotate_after: Duration,

    /// Keep application messages out of each space's causal graph.
    ///
    /// By default every space message, application messages included, depends on the graph tips
    /// its author had seen, so a peer processes a message only once it holds every message before
    /// it. An application which prunes the application messages of its spaces (after taking a
    /// snapshot of the state they built, say) would leave the messages after them waiting forever
    /// on the ones it pruned.
    ///
    /// When this is set, application messages depend only on the control messages their
    /// decryption needs, and no message depends on them. Control messages stop ordering the
    /// application messages their authors had seen, so a member removed after publishing may have
    /// its messages processed after its removal: they are then still forwarded, as their claim to
    /// write access was historically valid, and the application decides whether to keep them.
    pub independent_application_messages: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            // TODO: Use Duration::from_days() once stabilized:
            // https://github.com/rust-lang/rust/issues/120301
            pre_key_lifetime: Duration::from_hours(24 * 90), // 90 days
            pre_key_rotate_after: Duration::from_hours(24 * 60), // 60 days
            independent_application_messages: false,
        }
    }
}

#[cfg(any(test, feature = "test_utils"))]
impl Config {
    #[allow(unused)]
    pub(crate) fn lifetime(&self) -> Lifetime {
        Lifetime::new(self.pre_key_lifetime.as_secs())
    }
}
