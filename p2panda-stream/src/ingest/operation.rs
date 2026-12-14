// SPDX-License-Identifier: MIT OR Apache-2.0

//! Methods to handle p2panda operations.
use std::sync::Arc;

use p2panda_core::prune::validate_prunable_backlink;
use p2panda_core::{
    AnyHeader, AnyOperation, Extensions, Hash, LogId, Operation, SeqNum, VerifyingKey,
};
use p2panda_store::Transaction;
use p2panda_store::logs::LogStore;
use p2panda_store::operations::OperationStore;
use p2panda_store::topics::TopicStore;
use thiserror::Error;

use crate::ingest::ooo::{OooBuffer, OooResult};

/// Result of _ingesting_ an operation (validation, de-duplication, optional ooo-buffering and
/// writing to store) using [`ingest_operation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngestResult<E> {
    /// Validated and inserted operation into store.
    Inserted,

    /// Duplicate operation which was ignored.
    AlreadyExists,

    /// Operation freed buffered items which are now in-order.
    ///
    /// The incoming operation itself is also included in the array.
    Ordered(Vec<Operation<E>>),

    /// Out-of-order operation which was moved to internal buffer.
    OutOfOrder,

    /// Operation was from before a pruning point and was ignored.
    Outdated,
}

/// Decides whether a log may start at an operation past its first, when this node holds none of
/// that log.
///
/// An application which prunes logs by its own means, for example behind a snapshot of the state
/// they produced, vouches for the operations before such a start: the node then takes the log from
/// there, as though the operation carried a prune flag, without deleting anything. Without it, a
/// node only takes a log from its first operation or from one carrying a prune flag.
///
/// It is consulted for the first operation of a log only: once a node holds any operation of a
/// log, every later one must link back to the one before it.
#[derive(Clone)]
#[allow(clippy::type_complexity)]
pub struct LogStart<L, E>(Arc<dyn Fn(&Operation<E>, &L) -> bool + Send + Sync>);

impl<L, E> LogStart<L, E> {
    /// Vouches for each log starting where `vouches` answers true.
    pub fn new(vouches: impl Fn(&Operation<E>, &L) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(vouches))
    }

    /// Whether the application vouches for the operations before this one in its log.
    pub fn vouches(&self, operation: &Operation<E>, log_id: &L) -> bool {
        (self.0)(operation, log_id)
    }
}

impl<L, E> std::fmt::Debug for LogStart<L, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LogStart")
    }
}

/// Checks an incoming operation to ensure correct formatting and log integrity before persisting it
/// into the store when valid. This function is idempotent; duplicate operations are ignored.
///
/// See [`validate_operation`] for an alternative method to validate an operation without
/// persistence.
///
/// Can optionally be extended with an [`OooBuffer`] (Out-Of-Order) for offering a configurable
/// window for incoming operations to wait in memory if they can't be validated yet due to missing
/// predecessors, and with a [`LogStart`] for taking logs whose earlier operations were pruned.
pub async fn ingest_operation<S, L, E, TP>(
    store: &S,
    ooo: Option<&OooBuffer<L, E>>,
    // TODO: We probably want to use AnyOperation here and convert to Operation<E> in the ingest
    // processor (and not inside of this method).
    operation: &Operation<E>,
    log_id: &L,
    topic: &TP,
    prune_flag: bool,
    log_start: Option<&LogStart<L, E>>,
) -> Result<IngestResult<E>, IngestError>
where
    S: Transaction
        + OperationStore<Operation<E>, Hash>
        + LogStore<AnyOperation, VerifyingKey, L, SeqNum, Hash>
        + TopicStore<TP, VerifyingKey, L>,
    L: LogId,
    E: Extensions,
{
    // 1. Operation format validation
    // ==============================

    // Check if hash associated to struct ("checksum") is matching the header's digest.
    if operation.hash != operation.header.hash() {
        return Err(IngestError::HashMismatch);
    }

    // Validate operation format.
    p2panda_core::validate_operation(operation).map_err(IngestError::InvalidOperation)?;

    let permit = store
        .begin()
        .await
        .map_err(|err| IngestError::StoreError(err.to_string()))?;

    // 2. Deduplication
    // ================

    // Ignore insertion if operation already exists.
    let already_exists = store
        .has_operation_tx(&operation.hash)
        .await
        .map_err(|err| IngestError::StoreError(err.to_string()))?;

    if already_exists {
        // Every operation should have it's author and log associated with the topic. This is to
        // account for the case where a single operation is processed on multiple topics.
        let verifying_key = operation.header.verifying_key;
        <S as TopicStore<TP, VerifyingKey, L>>::associate_tx(store, topic, &verifying_key, log_id)
            .await
            .map_err(|err| IngestError::StoreError(err.to_string()))?;

        store
            .commit(permit)
            .await
            .map_err(|err| IngestError::StoreError(err.to_string()))?;

        return Ok(IngestResult::AlreadyExists);
    }

    // 3. Log start
    // ============

    // Get log frontier.
    let latest_header = store
        .get_latest_entry_tx(&operation.header.verifying_key, log_id)
        .await
        .map_err(|err| IngestError::StoreError(err.to_string()))?
        .map(|operation| operation.header);

    // Ask the application, if this node holds none of the log, whether it vouches for the log
    // starting at this operation.
    let vouched_start = starts_log(latest_header.as_ref(), operation, log_id, log_start);

    // 4. Out-of-order buffering (optional)
    // ====================================

    let result = if let Some(ooo) = ooo {
        // Handle out-of-order operations. This gives us a bounded window of buffering
        // ooo-operations until they are in-order without rejecting them.
        match ooo
            .process(
                operation,
                latest_header.as_ref(),
                log_id,
                prune_flag || vouched_start,
            )
            .await
        {
            // Operation is in-order, process it normally.
            OooResult::InOrder(operation) => {
                check_log_and_insert(store, operation, log_id, topic, prune_flag, vouched_start)
                    .await?;
                IngestResult::Inserted
            }

            // Buffered operations are now in order, we process them all in bulk.
            OooResult::Ordered(operations) => {
                for operation in &operations {
                    check_log_and_insert(
                        store,
                        operation,
                        log_id,
                        topic,
                        prune_flag,
                        vouched_start,
                    )
                    .await?;
                }

                IngestResult::Ordered(operations)
            }

            OooResult::OutOfOrder => return Ok(IngestResult::OutOfOrder),
            OooResult::Outdated => return Ok(IngestResult::Outdated),
        }
    } else {
        // We don't handle out-of-order operations, continue to validate and insert if operation is
        // in-order, otherwise reject it.
        check_log_and_insert(store, operation, log_id, topic, prune_flag, vouched_start).await?;
        IngestResult::Inserted
    };

    store
        .commit(permit)
        .await
        .map_err(|err| IngestError::StoreError(err.to_string()))?;

    Ok(result)
}

async fn check_log_and_insert<S, L, E, TP>(
    store: &S,
    operation: &Operation<E>,
    log_id: &L,
    topic: &TP,
    prune_flag: bool,
    vouched_start: bool,
) -> Result<(), IngestError>
where
    S: Transaction
        + OperationStore<Operation<E>, Hash>
        + LogStore<AnyOperation, VerifyingKey, L, SeqNum, Hash>
        + TopicStore<TP, VerifyingKey, L>,
    L: LogId,
    E: Extensions,
{
    // 5. Log integrity checks
    // =======================

    let latest_header = store
        .get_latest_entry_tx(&operation.header.verifying_key, log_id)
        .await
        .map_err(|err| IngestError::StoreError(err.to_string()))?
        .map(|operation| operation.header);

    // If no pruning flag is set, and the application does not vouch for the log starting here, we
    // expect the log to have integrity with the previously given operation.
    //
    // TODO: We can remove the header Clone and Into here once we update OperationStore to use
    // AnyOperation. See issue: https://github.com/p2panda/p2panda/issues/1018.
    let without_backlink = prune_flag || (vouched_start && latest_header.is_none());
    validate_prunable_backlink(
        latest_header.as_ref(),
        &operation.header.clone().into(),
        without_backlink,
    )
    .map_err(IngestError::InvalidOperation)?;

    // 6. Write to database
    // ====================

    // Insert operation into store and associate its log with the given topic.
    let verifying_key = operation.header.verifying_key;

    store
        .insert_operation_tx(&operation.hash, operation, log_id)
        .await
        .map_err(|err| IngestError::StoreError(err.to_string()))?;

    <S as TopicStore<TP, VerifyingKey, L>>::associate_tx(store, topic, &verifying_key, log_id)
        .await
        .map_err(|err| IngestError::StoreError(err.to_string()))?;

    Ok(())
}

/// Whether the application vouches for a log starting at this operation: only asked when this node
/// holds none of the log, see [`LogStart`].
fn starts_log<L, E, H>(
    latest_header: Option<&H>,
    operation: &Operation<E>,
    log_id: &L,
    log_start: Option<&LogStart<L, E>>,
) -> bool {
    latest_header.is_none() && log_start.is_some_and(|start| start.vouches(operation, log_id))
}

/// Checks an incoming operation to ensure correct formatting and log integrity.
pub async fn validate_operation<S, L, E, TP>(
    store: &S,
    operation: &Operation<E>,
    log_id: &L,
    prune_flag: bool,
) -> Result<(), IngestError>
where
    S: Transaction
        + OperationStore<Operation<E>, Hash>
        + LogStore<AnyOperation, VerifyingKey, L, SeqNum, Hash>
        + TopicStore<TP, VerifyingKey, L>,
    L: LogId,
    E: Extensions,
{
    // Check if hash associated to struct ("checksum") is matching the header's digest.
    if operation.hash != operation.header.hash() {
        return Err(IngestError::HashMismatch);
    }

    // Validate operation format.
    p2panda_core::validate_operation(operation).map_err(IngestError::InvalidOperation)?;

    let permit = store
        .begin()
        .await
        .map_err(|err| IngestError::StoreError(err.to_string()))?;

    let latest_header = store
        .get_latest_entry_tx(&operation.header.verifying_key, log_id)
        .await
        .map_err(|err| IngestError::StoreError(err.to_string()))?
        .map(|operation| operation.header);

    // If no pruning flag is set, we expect the log to have integrity with the previously given
    // operation.
    //
    // TODO: We can remove the header Clone and Into here once we update OperationStore to use
    // AnyOperation. See issue: https://github.com/p2panda/p2panda/issues/1018.
    let header: AnyHeader = operation.header.clone().into();
    validate_prunable_backlink(latest_header.as_ref(), &header, prune_flag)
        .map_err(IngestError::InvalidOperation)?;

    store
        .commit(permit)
        .await
        .map_err(|err| IngestError::StoreError(err.to_string()))?;

    Ok(())
}

/// Errors which can occur due to invalid operations or critical storage failures.
#[derive(Clone, Debug, PartialEq, Error)]
pub enum IngestError {
    /// Operation can not be authenticated, has broken log- or payload integrity or doesn't follow
    /// the p2panda specification.
    #[error("invalid operation: {0}")]
    InvalidOperation(#[from] p2panda_core::OperationError),

    /// Hash delivered with operation ("checksum") does not match digest of header.
    #[error("hash associated with operation does not match header digest")]
    HashMismatch,

    /// Critical storage failure occurred. This is usually a reason to panic.
    #[error("critical storage failure: {0}")]
    StoreError(String),
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use p2panda_core::test_utils::TestLog;
    use p2panda_core::{Hash, Header, Operation, SigningKey, Topic, VerifyingKey};
    use p2panda_store::logs::LogStore;
    use p2panda_store::topics::TopicStore;
    use p2panda_store::{SqliteStore, tx_unwrap};

    use crate::ingest::ooo::OooBuffer;

    use super::{IngestResult, LogStart, ingest_operation};

    #[tokio::test]
    async fn valid_log() {
        let store = SqliteStore::temporary().await;
        let log = TestLog::new();

        for i in 0..128 {
            let operation = log.operation(format!("{i}").as_bytes(), ());
            let result = ingest_operation(&store, None, &operation, &1, &1, false, None).await;
            assert!(result.is_ok());
        }
    }

    #[tokio::test]
    async fn deduplicate_operations() {
        let store = SqliteStore::temporary().await;
        let log = TestLog::new();
        let operation = log.operation(b"same same", ());

        let result = ingest_operation(&store, None, &operation, &1, &1, false, None)
            .await
            .unwrap();
        std::assert_matches!(result, IngestResult::<()>::Inserted);

        // Inserting duplicates is ok and are silently ignored.
        let result = ingest_operation(&store, None, &operation, &1, &1, false, None)
            .await
            .unwrap();
        std::assert_matches!(result, IngestResult::AlreadyExists);
    }

    #[tokio::test]
    async fn topic_association() {
        let store = SqliteStore::temporary().await;

        let log_0 = TestLog::new();
        let log_1 = TestLog::new();
        let log_2 = TestLog::new();

        let dogs = [2; 32];
        let cats = [3; 32];

        ingest_operation(
            &store,
            None,
            &log_0.operation(b"Do", ()),
            &0,
            &dogs,
            false,
            None,
        )
        .await
        .unwrap();

        ingest_operation(
            &store,
            None,
            &log_0.operation(b"Re", ()),
            &0,
            &dogs,
            false,
            None,
        )
        .await
        .unwrap();

        ingest_operation(
            &store,
            None,
            &log_1.operation(b"Mi", ()),
            &1,
            &dogs,
            false,
            None,
        )
        .await
        .unwrap();

        ingest_operation(
            &store,
            None,
            &log_2.operation(b"Fa", ()),
            &2,
            &cats,
            false,
            None,
        )
        .await
        .unwrap();

        ingest_operation(
            &store,
            None,
            &log_2.operation(b"So", ()),
            &2,
            &cats,
            false,
            None,
        )
        .await
        .unwrap();

        ingest_operation(
            &store,
            None,
            &log_2.operation(b"La", ()),
            &2,
            &cats,
            false,
            None,
        )
        .await
        .unwrap();

        // Topic "dogs" contains two logs: 0 with two operations and 1 with one operation.
        let authors =
            <SqliteStore as TopicStore<[u8; 32], VerifyingKey, usize>>::resolve(&store, &dogs)
                .await
                .unwrap();
        assert_eq!(*authors.get(&log_0.author()).unwrap(), [0]);
        assert_eq!(*authors.get(&log_1.author()).unwrap(), [1]);

        let operation = tx_unwrap!(
            store,
            store
                .get_latest_entry_tx(&log_0.author(), &0)
                .await
                .unwrap()
                .unwrap()
        );
        assert_eq!(operation.header.seq_num, 1);

        // Topic "cats" contains one log: 2 with four operations.
        let authors =
            <SqliteStore as TopicStore<[u8; 32], VerifyingKey, usize>>::resolve(&store, &cats)
                .await
                .unwrap();
        assert_eq!(*authors.get(&log_2.author()).unwrap(), [2]);

        let operation = tx_unwrap!(
            store,
            store
                .get_latest_entry_tx(&log_2.author(), &2)
                .await
                .unwrap()
                .unwrap()
        );
        assert_eq!(operation.header.seq_num, 2);
    }

    #[tokio::test]
    async fn missing_prefix() {
        let store = SqliteStore::temporary().await;
        let signing_key = SigningKey::generate();

        // Create an operation which has already advanced in the log (it has a backlink and higher
        // sequence number).
        let header = Header::builder()
            // we'll be missing 11 operations between the first and this one
            .chain(12, Hash::digest(b"mock operation"))
            .build(&signing_key, ());

        let operation = Operation::from_parts(header, None);
        let result = ingest_operation(&store, None, &operation, &1, &1, false, None).await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn ignore_outdated_pruned_operations() {
        let store = SqliteStore::temporary().await;
        let signing_key = SigningKey::generate();

        // 1. Create an advanced operation in a log which assumes that all previous operations have
        //    been pruned.
        let header = Header::builder()
            .chain(1, Hash::digest(b"mock operation"))
            .build(&signing_key, ());
        let operation = Operation::from_parts(header, None);

        let prune_flag = true; // Ingest does not do any pruning, but the flag affects validation.
        let result = ingest_operation(&store, None, &operation, &1, &1, prune_flag, None).await;
        assert!(result.is_ok());

        // 2. Create an operation which is from an "outdated" seq from before the log was pruned.
        let header = Header::builder().build(&signing_key, ());
        let operation = Operation::from_parts(header, None);

        let result = ingest_operation(&store, None, &operation, &1, &1, false, None).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn ooo_operation_before_pruning_point() {
        let log = TestLog::new();

        let store = SqliteStore::temporary().await;
        let ooo = OooBuffer::with_capacity(32);

        let operation_0 = log.operation(b"This is a poopy message.", ());
        let operation_1 = log.operation(b"There's nothing to see.", ());

        let log_id = 0;
        let topic = Topic::random();

        // Ingest second operation in log (seq_num=1) which has a pruning point. We expect this to
        // be a valid operation and successfully ingested.
        let result = ingest_operation(
            &store,
            Some(&ooo),
            &operation_1,
            &log_id,
            &topic,
            true,
            None,
        )
        .await;
        assert_matches!(result, Ok(IngestResult::<()>::Inserted));

        // The next operation is "from the past" (out-of-order) and already redundant due to pruning
        // of the log before.
        let result = ingest_operation(
            &store,
            Some(&ooo),
            &operation_0,
            &log_id,
            &topic,
            false,
            None,
        )
        .await;
        assert_matches!(result, Ok(IngestResult::Outdated));
    }

    #[tokio::test]
    async fn ooo_operations() {
        let log = TestLog::new();

        let store = SqliteStore::temporary().await;
        let ooo = OooBuffer::with_capacity(32);

        let operation_0 = log.operation(b"Order", ());
        let operation_1 = log.operation(b"Please", ());
        let operation_2 = log.operation(b"!", ());

        let log_id = 0;
        let topic = Topic::random();

        let result = ingest_operation(
            &store,
            Some(&ooo),
            &operation_1,
            &log_id,
            &topic,
            false,
            None,
        )
        .await;
        assert_matches!(result, Ok(IngestResult::OutOfOrder));

        let result = ingest_operation(
            &store,
            Some(&ooo),
            &operation_2,
            &log_id,
            &topic,
            false,
            None,
        )
        .await;
        assert_matches!(result, Ok(IngestResult::OutOfOrder));

        let result = ingest_operation(
            &store,
            Some(&ooo),
            &operation_0,
            &log_id,
            &topic,
            false,
            None,
        )
        .await;
        assert_eq!(
            result,
            Ok(IngestResult::Ordered(vec![
                operation_0,
                operation_1,
                operation_2
            ]))
        );
    }

    #[tokio::test]
    async fn a_log_starts_where_the_application_vouches_it_does() {
        let log = TestLog::new();
        let operations: Vec<Operation<()>> = (0..6)
            .map(|i| log.operation(format!("{i}").as_bytes(), ()))
            .collect();
        let vouching = |vouches: bool| {
            let asked = Arc::new(AtomicUsize::new(0));
            let counted = asked.clone();
            let start = LogStart::new(move |_: &Operation<()>, _: &usize| {
                counted.fetch_add(1, Ordering::SeqCst);
                vouches
            });
            (start, asked)
        };

        // Without a log start, a log can't begin past its first operation.
        let store = SqliteStore::temporary().await;
        let result = ingest_operation(&store, None, &operations[2], &1, &1, false, None).await;
        assert!(result.is_err());

        // Nor when the application doesn't vouch for the operations before it.
        let (refusing, _) = vouching(false);
        let result =
            ingest_operation(&store, None, &operations[2], &1, &1, false, Some(&refusing)).await;
        assert!(result.is_err());

        // When it does, the log starts there, with or without an out-of-order buffer, and the
        // operations after it link back as usual: the application is asked once, for the start.
        for ooo in [None, Some(OooBuffer::with_capacity(32))] {
            let store = SqliteStore::temporary().await;
            let (vouched, asked) = vouching(true);
            for operation in &operations[2..4] {
                let result = ingest_operation(
                    &store,
                    ooo.as_ref(),
                    operation,
                    &1,
                    &1,
                    false,
                    Some(&vouched),
                )
                .await;
                std::assert_matches!(result, Ok(IngestResult::Inserted));
            }
            assert_eq!(asked.load(Ordering::SeqCst), 1);

            // A gap after the start is still refused, or waits in the buffer.
            let result = ingest_operation(
                &store,
                ooo.as_ref(),
                &operations[5],
                &1,
                &1,
                false,
                Some(&vouched),
            )
            .await;
            match ooo {
                None => assert!(result.is_err()),
                Some(_) => std::assert_matches!(result, Ok(IngestResult::OutOfOrder)),
            }
            assert_eq!(asked.load(Ordering::SeqCst), 1);
        }
    }
}
