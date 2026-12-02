use std::{
    future::Future,
    ops::RangeInclusive,
    str::FromStr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use anyhow::{bail, Context, Result};
use custom_ring_interface::{storage::StorageError, storage_instruction::tag, STORAGE_PROGRAM_ID};
use futures::{stream, StreamExt};
use sea_orm::{ConnectionTrait, DatabaseConnection, DatabaseTransaction, TransactionTrait};
use solana_address::Address;
use solana_transaction_status_client_types::TransactionDetails;
use thiserror::Error;
use zolana_ring_client::cpi_parent;

use crate::{
    block::{BlockInfo, BlockMetadata, Instruction, InstructionGroup},
    member_registry::plant_tree,
    rpc::{RpcError, SolanaRpc},
    storage::{
        self, BlockJournal, BlockUndo, ProjectedAccount, ProjectedStore, RegistryState,
        RegistryUndo, RingCursor, StorageRoot,
    },
    storage_registry, tracking_registry,
};

const MAX_RETRY_DELAY_SECS: u64 = 15;
const GET_BLOCKS_PAGE: u64 = 4096;
/// Lower bound on the blocks fetched before a batch is applied.
pub(crate) const MIN_BLOCK_BATCH: usize = 32;
/// Journal rows older than the deepest confirmed fork are pruned.
const JOURNAL_RETENTION_SLOTS: u64 = 8_192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StartSlot {
    /// Refused when the stored cursor started elsewhere.
    Slot(u64),
    /// The confirmed slot when the index is created.
    Latest,
}

impl FromStr for StartSlot {
    type Err = std::num::ParseIntError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "latest" => Ok(Self::Latest),
            slot => slot.parse().map(Self::Slot),
        }
    }
}

/// Set while the index holds the confirmed tip, cleared by a failed round.
#[derive(Clone, Debug, Default)]
pub(crate) struct Readiness(Arc<AtomicBool>);

impl Readiness {
    pub(crate) fn is_ready(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    fn mark(&self) {
        self.0.store(true, Ordering::Release);
    }

    fn clear(&self) {
        self.0.store(false, Ordering::Release);
    }
}

pub(crate) struct Indexer {
    pub db: Arc<DatabaseConnection>,
    pub rpc: Arc<SolanaRpc>,
    /// `None` resumes the stored cursor only.
    pub start: Option<StartSlot>,
    /// Concurrent `getBlock` requests.
    pub block_fetches: usize,
    pub readiness: Readiness,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Progress {
    CaughtUp,
    Behind,
}

impl Indexer {
    /// Two rounds of fetches per batch bound the blocks held in memory.
    fn batch_len(&self) -> usize {
        MIN_BLOCK_BATCH.max(self.block_fetches.saturating_mul(2))
    }

    pub(crate) fn spawn(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            // A restarted index serves again only after its first catch up.
            if let Err(error) = self.suspend().await {
                log::error!(
                    "cannot mark ring lookups unavailable ({})",
                    zolana_ring_indexer::redact::redacted(&format!("{error:#}"))
                );
            }
            let mut delay = 1;
            loop {
                match self.synchronize().await {
                    Ok(Progress::Behind) => {
                        delay = 1;
                        continue;
                    }
                    Ok(Progress::CaughtUp) => {
                        self.readiness.mark();
                        delay = 1;
                    }
                    Err(error) => {
                        log::error!(
                            "ring indexer failed ({})",
                            zolana_ring_indexer::redact::redacted(&format!("{error:#}"))
                        );
                        self.readiness.clear();
                        if let Err(error) = self.suspend().await {
                            log::error!(
                                "cannot mark ring lookups unavailable ({})",
                                zolana_ring_indexer::redact::redacted(&format!("{error:#}"))
                            );
                        }
                        delay = (delay * 2).min(MAX_RETRY_DELAY_SECS);
                    }
                }
                tokio::time::sleep(Duration::from_secs(delay)).await;
            }
        })
    }

    pub(crate) async fn synchronize(&self) -> Result<Progress> {
        let db = self.db.as_ref();
        let mut cursor = self.cursor().await?;
        // Orphaned commits rewind before the scan resumes.
        let mut finalized_slot = None;
        while let Some(tip) = &cursor.tip {
            if self.canonical(tip).await? {
                break;
            }
            let finalized = match finalized_slot {
                Some(slot) => slot,
                None => {
                    let slot = self.rpc.get_finalized_slot().await?;
                    finalized_slot = Some(slot);
                    slot
                }
            };
            if tip.slot <= finalized {
                bail!(
                    "upstream missing finalized slot {} at finalized slot {finalized}",
                    tip.slot
                );
            }
            self.rewind_tip(&mut cursor).await?;
        }
        // Scanning from the canonical tip includes slots a fork filled.
        cursor.scanned_slot = cursor.tip_slot();
        let target = self.rpc.get_slot().await?;
        if cursor.scanned_slot < target {
            let batch = block_batch(
                &self.rpc,
                cursor.scanned_slot + 1..=target,
                self.batch_len(),
            )
            .await?;
            for block in self.fetch_blocks(batch.slots).await {
                let block = block?;
                if cursor
                    .tip
                    .as_ref()
                    .is_some_and(|tip| !tip.is_parent_of(&block.metadata))
                {
                    bail!("ring block parent mismatch");
                }
                let tx = db.begin().await?;
                self.apply_block(&tx, &block, &mut cursor).await?;
                tx.commit().await?;
            }
            cursor.scanned_slot = batch.scanned_slot;
            storage::save_cursor(db, &cursor).await?;
            let pruned_below = cursor.scanned_slot.saturating_sub(JOURNAL_RETENTION_SLOTS);
            storage::prune(db, pruned_below).await?;
        }
        if cursor.scanned_slot < target {
            return Ok(Progress::Behind);
        }
        cursor.resume(db).await?;
        Ok(Progress::CaughtUp)
    }

    /// The cursor stores the last scanned slot, one before the first indexed one.
    pub(crate) async fn cursor(&self) -> Result<RingCursor> {
        let db = self.db.as_ref();
        match (storage::cursor(db).await?, self.start) {
            (Some(cursor), Some(StartSlot::Slot(slot)))
                if cursor.start_slot != slot.saturating_sub(1) =>
            {
                bail!(
                    "the stored ring index starts after slot {}, not before slot {slot}",
                    cursor.start_slot
                )
            }
            (Some(cursor), _) => Ok(cursor),
            (None, start) => {
                let scanned = match start.context("the ring index is empty, pass a start slot")? {
                    StartSlot::Slot(slot) => slot.saturating_sub(1),
                    StartSlot::Latest => self.rpc.get_slot().await?,
                };
                let cursor = RingCursor::new(scanned);
                storage::save_cursor(db, &cursor).await?;
                Ok(cursor)
            }
        }
    }

    async fn suspend(&self) -> Result<()> {
        let db = self.db.as_ref();
        if let Some(mut cursor) = storage::cursor(db).await? {
            cursor.suspend(db).await?;
        }
        Ok(())
    }

    pub(crate) async fn rewind_tip(&self, cursor: &mut RingCursor) -> Result<()> {
        let db = self.db.as_ref();
        cursor.suspend(db).await?;
        let tx = db.begin().await?;
        storage::rollback(&tx, cursor).await?;
        tx.commit().await?;
        Ok(())
    }

    /// A pruned slot reads as noncanonical.
    async fn canonical(&self, meta: &BlockMetadata) -> Result<bool> {
        match self
            .rpc
            .get_block(meta.slot, TransactionDetails::None)
            .await
        {
            Ok(block) => Ok(block.blockhash == meta.blockhash.to_string()),
            Err(error) if error.is_slot_skipped() => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    async fn fetch_blocks(&self, slots: Vec<u64>) -> Vec<Result<BlockInfo>> {
        stream::iter(slots)
            .map(|slot| async move {
                let block = self.rpc.get_block(slot, TransactionDetails::Full).await?;
                Ok(BlockInfo::parse(block, slot)?)
            })
            .buffered(self.block_fetches.max(1))
            .collect()
            .await
    }

    pub(crate) async fn apply_block(
        &self,
        tx: &DatabaseTransaction,
        block: &BlockInfo,
        cursor: &mut RingCursor,
    ) -> Result<()> {
        let undo = BlockWork { tx, block }.run().await?;
        storage::save_journal(
            tx,
            &BlockJournal {
                metadata: block.metadata.clone(),
                previous_tip: cursor.tip.clone(),
                undo,
            },
        )
        .await?;
        cursor.tip = Some(block.metadata.clone());
        cursor.scanned_slot = block.metadata.slot;
        // Each block commits its rows with the cursor, and every read confirms its root at the tip.
        storage::save_cursor(tx, cursor).await
    }
}

#[derive(Debug, Error)]
pub(crate) enum ApplyError {
    /// Confined to one ring.
    #[error("{0}")]
    Fault(String),
    #[error(transparent)]
    Retry(#[from] anyhow::Error),
}

impl From<sea_orm::DbErr> for ApplyError {
    fn from(error: sea_orm::DbErr) -> Self {
        Self::Retry(error.into())
    }
}

impl From<RpcError> for ApplyError {
    fn from(error: RpcError) -> Self {
        Self::Retry(error.into())
    }
}

pub(crate) fn fault(reason: impl Into<String>) -> ApplyError {
    ApplyError::Fault(reason.into())
}

/// A refused change writes no row.
async fn keep(
    savepoint: DatabaseTransaction,
    saved: Result<(), ApplyError>,
) -> Result<(), ApplyError> {
    match saved {
        Ok(()) => savepoint.commit().await?,
        Err(_) => savepoint.rollback().await?,
    }
    saved
}

/// A database failure retries, any other storage error is the ring's deterministic inconsistency.
pub(crate) fn from_storage(error: anyhow::Error) -> ApplyError {
    // Only the shared codecs raise a custom error, for a stored value they refuse.
    let failed = |cause: &(dyn std::error::Error + 'static)| {
        cause
            .downcast_ref::<sea_orm::DbErr>()
            .is_some_and(|error| !matches!(error, sea_orm::DbErr::Custom(_)))
    };
    if error.chain().any(failed) {
        return ApplyError::Retry(error);
    }
    fault(format!("{error:#}"))
}

/// `call` fails on data the program refuses.
pub(crate) struct RegistryInstruction<K> {
    pub registry: Address,
    pub call: Result<K, StorageError>,
}

pub(crate) trait RegistryCall<A: ProjectedAccount>: Send + Sized {
    /// The state an `Initialize` leaves, `None` off the canonical address and for any other call.
    fn created(&self, registry: Address) -> Option<RegistryState<A>>;

    fn create<C: ConnectionTrait>(
        store: &ProjectedStore<'_, C, A>,
        state: &RegistryState<A>,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            plant_tree(store.tree()).await?;
            store
                .save_root(&StorageRoot::current(&*state.account))
                .await?;
            store.save_state(state).await
        }
    }

    fn project<C: ConnectionTrait>(
        self,
        projection: Projection<'_, '_, C, A>,
    ) -> impl Future<Output = Result<(), ApplyError>> + Send;
}

pub(crate) struct Projection<'p, 'c, C, A: ProjectedAccount> {
    pub store: &'p ProjectedStore<'c, C, A>,
    pub state: &'p mut RegistryState<A>,
    pub slot: u64,
}

struct BlockWork<'a> {
    tx: &'a DatabaseTransaction,
    block: &'a BlockInfo,
}

impl BlockWork<'_> {
    async fn run(self) -> Result<BlockUndo> {
        let mut undo = BlockUndo::default();
        for transaction in self
            .block
            .transactions
            .iter()
            .filter(|tx| tx.error.is_none())
        {
            for group in &transaction.instruction_groups {
                self.project_instruction(&group.outer_instruction, None, &mut undo)
                    .await?;
                for (index, instruction) in group.inner_instructions.iter().enumerate() {
                    self.project_instruction(instruction, Some((group, index)), &mut undo)
                        .await?;
                }
            }
        }
        Ok(undo)
    }

    async fn project_instruction(
        &self,
        instruction: &Instruction,
        inner: Option<(&InstructionGroup, usize)>,
        undo: &mut BlockUndo,
    ) -> Result<()> {
        if instruction.program_id != STORAGE_PROGRAM_ID {
            return Ok(());
        }
        if instruction.data.first() == Some(&tag::EMIT_EVENT) {
            let decoded = inner
                .and_then(|(group, index)| applying_parent(group, index))
                .and_then(|parent| tracking_registry::decode_event(parent, instruction));
            if let Some(decoded) = decoded {
                self.project(decoded, &mut undo.tracking).await?;
            }
        } else if let Some(decoded) = tracking_registry::decode(instruction) {
            self.project(decoded, &mut undo.tracking).await?;
        } else if let Some(decoded) = storage_registry::decode(instruction) {
            self.project(decoded, &mut undo.storage).await?;
        }
        Ok(())
    }

    /// A refused change stops only its registry.
    async fn project<A: ProjectedAccount, K: RegistryCall<A>>(
        &self,
        instruction: RegistryInstruction<K>,
        undo: &mut Vec<RegistryUndo<A>>,
    ) -> Result<()> {
        let RegistryInstruction { registry, call } = instruction;
        let store = ProjectedStore::<_, A>::new(self.tx, registry.to_bytes());
        let Some(before) = store.state().await? else {
            if let Some(created) = call.as_ref().ok().and_then(|call| call.created(registry)) {
                K::create(&store, &created).await?;
                undo.push(store.undo(None));
            }
            return Ok(());
        };
        if before.fault.is_some() {
            return Ok(());
        }
        let outcome = match call {
            Ok(call) => self.advance(before.clone(), call).await,
            Err(error) => Err(fault(error.to_string())),
        };
        undo.push(match outcome {
            Ok(()) => store.undo(Some(before)),
            Err(ApplyError::Fault(reason)) => store.quarantine(before, reason).await?,
            Err(ApplyError::Retry(error)) => return Err(error),
        });
        Ok(())
    }

    async fn advance<A: ProjectedAccount, K: RegistryCall<A>>(
        &self,
        mut state: RegistryState<A>,
        call: K,
    ) -> Result<(), ApplyError> {
        let savepoint = self.tx.begin().await?;
        let store = ProjectedStore::<_, A>::new(&savepoint, state.registry);
        let projected = call
            .project(Projection {
                store: &store,
                state: &mut state,
                slot: self.block.metadata.slot,
            })
            .await;
        let saved = match projected {
            Ok(()) => store.save_state(&state).await.map_err(ApplyError::Retry),
            Err(error) => Err(error),
        };
        keep(savepoint, saved).await
    }
}

/// The event's direct caller, trusted only as a storage `ApplyEnrollments` the transaction ran.
fn applying_parent(group: &InstructionGroup, index: usize) -> Option<&Instruction> {
    cpi_parent(
        &group.outer_instruction,
        &group.inner_instructions,
        index,
        |instruction| instruction.stack_height.unwrap_or(1),
    )
    .filter(|parent| {
        parent.program_id == STORAGE_PROGRAM_ID
            && parent.data.first() == Some(&tag::APPLY_ENROLLMENTS)
    })
}

pub(crate) struct BlockBatch {
    pub slots: Vec<u64>,
    pub scanned_slot: u64,
}

pub(crate) async fn block_batch(
    rpc: &SolanaRpc,
    slots: RangeInclusive<u64>,
    batch_len: usize,
) -> Result<BlockBatch> {
    let mut start = *slots.start();
    let target = *slots.end();
    let mut batch = Vec::new();
    loop {
        let end = target.min(start.saturating_add(GET_BLOCKS_PAGE - 1));
        let page = confirmed_page(rpc, start..=end).await?;
        let available = batch_len - batch.len();
        if page.len() > available {
            batch.extend(page.into_iter().take(available));
            let scanned = *batch.last().context("empty block batch")?;
            return Ok(BlockBatch {
                slots: batch,
                scanned_slot: scanned,
            });
        }
        batch.extend(page);
        if end == target || batch.len() == batch_len {
            return Ok(BlockBatch {
                slots: batch,
                scanned_slot: end,
            });
        }
        start = end.checked_add(1).context("slot overflow")?;
    }
}

async fn confirmed_page(rpc: &SolanaRpc, range: RangeInclusive<u64>) -> Result<Vec<u64>> {
    let page = rpc.get_blocks(range.clone()).await?;
    if page.iter().any(|slot| !range.contains(slot))
        || page.windows(2).any(|pair| pair[0] >= pair[1])
    {
        bail!("invalid confirmed block order");
    }
    Ok(page)
}
