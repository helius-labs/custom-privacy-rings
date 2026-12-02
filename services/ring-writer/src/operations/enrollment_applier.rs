//! Batches live `EnrollmentIntent` accounts per served ring into `EnrollBatch` transactions.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use custom_ring_interface::{
    storage_instruction::ENROLLMENT_BATCH,
    tracking::{TrackingEntry, TrackingRegistry, TRACKING_ROOT_HISTORY},
    EnrollmentIntent, InstructionTag,
};
use log::warn;
use solana_address::Address;
use solana_transaction::versioned::VersionedTransaction;
use spr_client::{compile_message, ComputeBudgetConfig};
use thiserror::Error;
use tokio::sync::Mutex as AsyncMutex;
use zolana_operator_custody::{signed_transaction, OperatorSigner, SigningIdentity};
use zolana_ring_client::{
    compute_unit_limit,
    rpc::{SubmitEnrollmentRequest, SubmitEnrollmentResponse},
    CustomRing, EnrollBatch, EnrollmentIntentHost, PendingEnrollmentIntent, ProvenEnrollBatch,
};

use ring_service_core::{
    authorize::Unauthorized,
    database::Store,
    keyed_tasks::{KeyedTasks, MAX_CONCURRENT_KEYED_TASKS},
    landing::{signature_fees, Attempt, ChainOutcome, Landing},
};
use zolana_ring_indexer::redact::redacted;

use crate::{
    enrollment_rings::EnrollmentRingStore,
    error::WriterError,
    storage_chain::{ring_policy, StorageChain},
};

/// Writes one ring queues ahead of its batches, a full ring refuses the next until a batch lands.
pub(crate) const MAX_QUEUED_ENROLLMENTS: usize = 64;
/// Failed batches a write rides in before the writer drops it.
pub(crate) const MAX_ENROLLMENT_ATTEMPTS: u8 = 3;

ring_service_core::listed_refusals! {
    #[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
    #[repr(i32)]
    pub enum EnrollmentRefusal {
        #[error("enrollments are not written for the ring")]
        NotServed = -32180,
        #[error("the ring holds no initialized policy or tracking registry, or names another writer")]
        RingMissing = -32181,
        #[error("enrollment intent account is missing or invalid")]
        InvalidIntent = -32182,
        #[error(
            "the ring holds {MAX_QUEUED_ENROLLMENTS} enrollments, submit again after its next batch"
        )]
        Full = -32184,
        #[error("the enrollment writer's fee budget or the ring's share of it is spent, the operator raises it")]
        Budget = -32185,
        #[error("the enrollment writer serves its most registered rings, the operator raises the cap")]
        RingsFull = -32186,
    }
}

/// Applies queued writes of each served ring, payer is the ring's `EnrollmentWriter`.
pub struct EnrollmentApplier {
    chain: Arc<dyn StorageChain>,
    payer: SigningIdentity,
    /// Served without a registration and never dropped.
    named: Vec<Address>,
    registered: Mutex<HashSet<Address>>,
    max_rings: usize,
    store: Store,
    budget: EnrollmentBudget,
    queued_enrollments: Mutex<HashMap<Address, Arc<AsyncMutex<RingState>>>>,
}

#[must_use]
pub struct EnrollmentApplierParts {
    pub chain: Arc<dyn StorageChain>,
    pub payer: SigningIdentity,
    pub rings: Vec<Address>,
    pub budget_lamports: u64,
    pub ring_budget_lamports: u64,
    /// Registered rings, the named rings stay outside it.
    pub max_rings: usize,
    /// A durable store keeps the registered rings across a restart.
    pub store: Store,
}

/// Charged at send over the process life, a batch that never lands keeps its charge.
struct EnrollmentBudget {
    total: u64,
    per_ring: u64,
    spent: Mutex<SpentFees>,
}

#[derive(Default)]
struct SpentFees {
    total: u64,
    rings: HashMap<Address, u64>,
}

/// The writer role a batch pass reads from the ring policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriterRole {
    Held,
    Moved,
}

#[derive(Default)]
struct RingState {
    queued: VecDeque<QueuedEnrollment>,
    in_flight: Option<InFlight>,
}

#[derive(Clone)]
struct QueuedEnrollment {
    owner: [u8; 32],
    intent: Address,
    payer: Address,
    entry: TrackingEntry,
    attempts: u8,
}

struct InFlight {
    attempt: Attempt,
    writes: Vec<QueuedEnrollment>,
}

/// The fee returns to the budget unless the batch is sent.
#[must_use]
struct ReservedBatch<'a> {
    writes: Vec<QueuedEnrollment>,
    fee: EnrollmentFee<'a>,
}

struct SignedBatch {
    transaction: VersionedTransaction,
    attempt: Attempt,
}

/// One ring's roles and tracking registry as its policy pins them.
struct RingTracking {
    policy: Address,
    writer: Address,
    registry: Address,
    account: TrackingRegistry,
}

struct RingPass<'a> {
    chain: &'a dyn StorageChain,
    payer: &'a dyn OperatorSigner,
    budget: &'a EnrollmentBudget,
    ring: CustomRing,
    /// A registered ring ends its pass once its policy names another writer.
    registered: bool,
    state: &'a mut RingState,
}

impl EnrollmentApplierParts {
    /// Loads the registered rings from the store.
    pub async fn applier(self) -> Result<EnrollmentApplier, WriterError> {
        let registered = EnrollmentRingStore::new(self.store.connection(), self.payer.address())
            .rings()
            .await?;
        Ok(EnrollmentApplier {
            chain: self.chain,
            payer: self.payer,
            named: self.rings,
            registered: Mutex::new(registered.into_iter().collect()),
            max_rings: self.max_rings,
            store: self.store,
            budget: EnrollmentBudget {
                total: self.budget_lamports,
                per_ring: self.ring_budget_lamports,
                spent: Mutex::default(),
            },
            queued_enrollments: Mutex::default(),
        })
    }
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl EnrollmentBudget {
    fn batch_fee() -> u64 {
        signature_fees(1)
    }

    fn holds(&self, ring: Address, fee: u64) -> bool {
        self.spent().after(ring, fee, self).is_some()
    }

    fn reserve(&self, ring: Address, fee: u64) -> Option<EnrollmentFee<'_>> {
        let mut spent = self.spent();
        let (total, ring_total) = spent.after(ring, fee, self)?;
        spent.total = total;
        spent.rings.insert(ring, ring_total);
        Some(EnrollmentFee {
            budget: self,
            ring,
            fee,
        })
    }

    fn spent(&self) -> MutexGuard<'_, SpentFees> {
        lock_unpoisoned(&self.spent)
    }
}

#[must_use]
struct EnrollmentFee<'a> {
    budget: &'a EnrollmentBudget,
    ring: Address,
    fee: u64,
}

impl EnrollmentFee<'_> {
    fn commit(mut self) {
        self.fee = 0;
    }
}

impl Drop for EnrollmentFee<'_> {
    fn drop(&mut self) {
        if self.fee != 0 {
            let mut spent = self.budget.spent();
            spent.total -= self.fee;
            *spent.rings.entry(self.ring).or_default() -= self.fee;
        }
    }
}

impl SpentFees {
    /// The total and the ring's spend once `fee` is charged, `None` past either cap.
    fn after(&self, ring: Address, fee: u64, budget: &EnrollmentBudget) -> Option<(u64, u64)> {
        let total = self
            .total
            .checked_add(fee)
            .filter(|total| *total <= budget.total)?;
        let ring_total = self
            .rings
            .get(&ring)
            .copied()
            .unwrap_or(0)
            .checked_add(fee)
            .filter(|spent| *spent <= budget.per_ring)?;
        Some((total, ring_total))
    }
}

impl EnrollmentApplier {
    pub fn payer(&self) -> Address {
        self.payer.address()
    }

    /// A zero budget or ring budget refuses every write.
    pub const fn writes(&self) -> bool {
        self.budget.total > 0 && self.budget.per_ring > 0
    }

    pub async fn authorize_registration(
        &self,
        ring: Address,
        signer: Address,
    ) -> Result<(), WriterError> {
        let tracking = ring_tracking(self.chain.as_ref(), ring)
            .await?
            .ok_or(EnrollmentRefusal::RingMissing)?;
        if tracking.policy != signer {
            return Err(Unauthorized::NotPolicyAuthority.into());
        }
        if tracking.writer != self.payer.address() {
            return Err(EnrollmentRefusal::RingMissing.into());
        }
        Ok(())
    }

    pub async fn complete_registration(&self, ring: Address) -> Result<(), WriterError> {
        if self.named.contains(&ring) {
            return Ok(());
        }
        {
            let mut registered = self.registered();
            if registered.contains(&ring) {
                return Ok(());
            }
            if registered.len() >= self.max_rings {
                return Err(EnrollmentRefusal::RingsFull.into());
            }
            registered.insert(ring);
        }
        if let Err(error) = self.ring_store().insert(ring).await {
            self.registered().remove(&ring);
            return Err(error);
        }
        Ok(())
    }

    /// Serves the ring once its policy role signed and its policy names the payer as `EnrollmentWriter`.
    #[cfg(test)]
    pub(crate) async fn register(&self, ring: Address, signer: Address) -> Result<(), WriterError> {
        self.authorize_registration(ring, signer).await?;
        self.complete_registration(ring).await
    }

    pub async fn submit(
        &self,
        request: SubmitEnrollmentRequest,
    ) -> Result<SubmitEnrollmentResponse, WriterError> {
        let ring = request.ring.0;
        let owner = request.owner.0;
        let named = self.named.contains(&ring);
        if !named && !self.registered().contains(&ring) {
            return Err(EnrollmentRefusal::NotServed.into());
        }
        if !self.budget.holds(ring, EnrollmentBudget::batch_fee()) {
            return Err(EnrollmentRefusal::Budget.into());
        }
        let tracking = ring_tracking(self.chain.as_ref(), ring)
            .await?
            .ok_or(EnrollmentRefusal::RingMissing)?;
        if tracking.writer != self.payer.address() {
            if !named {
                self.unregister(ring).await;
            }
            return Err(EnrollmentRefusal::RingMissing.into());
        }
        let (intent_pda, _) = EnrollmentIntent::find_address(&tracking.registry, &owner);
        let (intent, entry) = load_intent(self.chain.as_ref(), intent_pda, owner)
            .await?
            .ok_or(EnrollmentRefusal::InvalidIntent)?;
        let owner_bytes = owner.to_bytes();
        let leaves = self
            .chain
            .tracking_leaves(tracking.registry, &[owner_bytes])
            .await?;
        let current = leaves
            .get(&owner_bytes)
            .map(|leaf| &leaf.record.viewing_hash);
        if !entry_applies(&entry, current) {
            return Err(EnrollmentRefusal::InvalidIntent.into());
        }
        let state = self.ring_state(ring);
        let mut state = state.lock().await;
        if let Some(existing) = state
            .queued
            .iter_mut()
            .find(|queued| queued.owner == owner_bytes)
        {
            if existing.intent != intent_pda
                || existing.payer != intent.payer
                || existing.entry != entry
            {
                existing.intent = intent_pda;
                existing.payer = intent.payer;
                existing.entry = entry;
                existing.attempts = 0;
            }
            return Ok(SubmitEnrollmentResponse {});
        }
        if state.in_flight.as_ref().is_some_and(|in_flight| {
            in_flight.writes.iter().any(|queued| {
                queued.intent == intent_pda && queued.payer == intent.payer && queued.entry == entry
            })
        }) {
            return Ok(SubmitEnrollmentResponse {});
        }
        let queued_count = state.queued.len()
            + state
                .in_flight
                .as_ref()
                .map_or(0, |in_flight| in_flight.writes.len());
        if queued_count >= MAX_QUEUED_ENROLLMENTS {
            return Err(EnrollmentRefusal::Full.into());
        }
        state.queued.push_back(QueuedEnrollment {
            owner: owner_bytes,
            intent: intent_pda,
            payer: intent.payer,
            entry,
            attempts: 0,
        });
        Ok(SubmitEnrollmentResponse {})
    }

    /// Every `interval`, the first at once.
    pub async fn run(self: Arc<Self>, interval: Duration) {
        let lookup = self.clone();
        KeyedTasks::new(MAX_CONCURRENT_KEYED_TASKS)
            .run_periodic(
                interval,
                move || {
                    let rings = lookup.served();
                    async move { rings }
                },
                move |ring| {
                    let applier = self.clone();
                    async move { applier.apply_logged(ring).await }
                },
            )
            .await;
    }

    /// One pass over the served rings in turn, a failing ring never holds up another.
    #[cfg(test)]
    pub(crate) async fn flush(&self) {
        for ring in self.served() {
            self.apply_logged(ring).await;
        }
    }

    fn served(&self) -> Vec<Address> {
        let mut rings = self.named.clone();
        rings.extend(
            self.registered()
                .iter()
                .filter(|ring| !self.named.contains(ring)),
        );
        rings
    }

    fn registered(&self) -> MutexGuard<'_, HashSet<Address>> {
        lock_unpoisoned(&self.registered)
    }

    fn ring_store(&self) -> EnrollmentRingStore<'_> {
        EnrollmentRingStore::new(self.store.connection(), self.payer.address())
    }

    /// Drops a registered ring and its queued writes, a failed delete drops it again after a restart.
    async fn unregister(&self, ring: Address) {
        if !self.registered().remove(&ring) {
            return;
        }
        lock_unpoisoned(&self.queued_enrollments).remove(&ring);
        warn!("enrollment writer dropped ring {ring}, its policy names another writer");
        if let Err(error) = self.ring_store().remove(ring).await {
            warn!(
                "enrollment writer kept the row of ring {ring} because {}",
                redacted(&error)
            );
        }
    }

    async fn apply_logged(&self, ring: Address) {
        let state = self.ring_state(ring);
        // A ring found busy sits out the tick.
        let Ok(mut state) = state.try_lock() else {
            return;
        };
        let pass = RingPass {
            chain: self.chain.as_ref(),
            payer: self.payer.as_ref(),
            budget: &self.budget,
            ring: CustomRing::new(ring),
            registered: !self.named.contains(&ring),
            state: &mut state,
        };
        let role = pass.run().await;
        drop(state);
        match role {
            Ok(WriterRole::Held) => {}
            Ok(WriterRole::Moved) => self.unregister(ring).await,
            Err(error) => warn!(
                "enrollment batch of ring {ring} failed because {}",
                redacted(&error)
            ),
        }
    }

    fn ring_state(&self, ring: Address) -> Arc<AsyncMutex<RingState>> {
        lock_unpoisoned(&self.queued_enrollments)
            .entry(ring)
            .or_default()
            .clone()
    }
}

impl<'a> RingPass<'a> {
    async fn run(mut self) -> Result<WriterRole, WriterError> {
        // 1. One batch at a time, a second proof from the same root could not land.
        if let Some(in_flight) = self.state.in_flight.as_ref() {
            match in_flight.attempt.landing(self.chain.submit()).await? {
                Landing::Pending => return Ok(WriterRole::Held),
                Landing::Landed(ChainOutcome::Confirmed { .. }) => {
                    self.state.in_flight = None;
                }
                Landing::Landed(ChainOutcome::Failed { .. }) | Landing::Expired => {
                    if let Some(in_flight) = self.state.in_flight.take() {
                        self.requeue(in_flight.writes);
                    }
                }
            }
        }
        if self.state.queued.is_empty() {
            return Ok(WriterRole::Held);
        }
        let Some(tracking) = ring_tracking(self.chain, self.ring.program_id()).await? else {
            return Ok(WriterRole::Held);
        };
        if tracking.writer != self.payer.address() {
            return Ok(if self.registered {
                WriterRole::Moved
            } else {
                WriterRole::Held
            });
        }
        // 2. The program refuses a batch that would evict a root inside its grace, waiting spends no proof.
        let slot = self.chain.submit().slot().await?;
        if slot < tracking.account.roots[TRACKING_ROOT_HISTORY - 1].expires_at() {
            return Ok(WriterRole::Held);
        }
        let writes = self.applicable(tracking.registry).await?;
        if writes.is_empty() {
            return Ok(WriterRole::Held);
        }
        let batch = self.reserved(writes)?;
        let intents: Vec<PendingEnrollmentIntent> = batch
            .writes
            .iter()
            .map(|write| PendingEnrollmentIntent {
                intent: write.intent,
                payer: write.payer,
                entry: write.entry,
            })
            .collect();
        // 3. Proving takes long, a batch landed meanwhile moves the root and leaves the proof unsent.
        let proven = self
            .chain
            .prove_enrollments(EnrollBatch {
                ring: self.ring,
                writer: self.payer.address(),
                tracking_registry: tracking.registry,
                intents: &intents,
            })
            .await;
        let proven = match proven {
            Ok(proven) => proven,
            Err(error) => {
                self.restore(batch.writes);
                return Err(error);
            }
        };
        let current = match ring_tracking(self.chain, self.ring.program_id()).await {
            Ok(current) => current,
            Err(error) => {
                self.restore(batch.writes);
                return Err(error);
            }
        };
        let Some(current) = current else {
            self.restore(batch.writes);
            return Ok(WriterRole::Held);
        };
        if current.writer != self.payer.address() {
            if !self.registered {
                self.restore(batch.writes);
                return Ok(WriterRole::Held);
            }
            return Ok(WriterRole::Moved);
        }
        if current.registry != tracking.registry
            || current.account.newest().revision != proven.revision
        {
            self.restore(batch.writes);
            return Ok(WriterRole::Held);
        }
        let mut live = Vec::with_capacity(batch.writes.len());
        let mut dropped = false;
        for write in &batch.writes {
            let owner = Address::new_from_array(write.owner);
            let current_intent = match load_intent(self.chain, write.intent, owner).await {
                Ok(intent) => intent,
                Err(error) => {
                    self.restore(batch.writes);
                    return Err(error);
                }
            };
            if intent_matches(current_intent.as_ref(), write) {
                live.push(write.clone());
            } else {
                warn!("enrollment writer dropped a cancelled or replaced intent of {owner}");
                dropped = true;
            }
        }
        if dropped {
            self.restore(live);
            return Ok(WriterRole::Held);
        }
        self.send(proven, batch).await?;
        Ok(WriterRole::Held)
    }

    fn reserved(
        &mut self,
        writes: Vec<QueuedEnrollment>,
    ) -> Result<ReservedBatch<'a>, WriterError> {
        let Some(fee) = self
            .budget
            .reserve(self.ring.program_id(), EnrollmentBudget::batch_fee())
        else {
            self.restore(writes);
            return Err(EnrollmentRefusal::Budget.into());
        };
        Ok(ReservedBatch { writes, fee })
    }

    async fn send(
        mut self,
        proven: ProvenEnrollBatch,
        batch: ReservedBatch<'_>,
    ) -> Result<(), WriterError> {
        let ReservedBatch { writes, fee } = batch;
        let SignedBatch {
            transaction,
            attempt,
        } = match self.signed_batch(&proven).await {
            Ok(signed) => signed,
            Err(error) => {
                self.restore(writes);
                return Err(error);
            }
        };
        fee.commit();
        // Held ahead of the send, a failed send can still land and the next pass reads its outcome.
        self.state.in_flight = Some(InFlight { attempt, writes });
        Ok(self.chain.submit().send(&transaction).await?)
    }

    async fn signed_batch(&self, proven: &ProvenEnrollBatch) -> Result<SignedBatch, WriterError> {
        let latest = self.chain.submit().latest_blockhash().await?;
        let message = compile_message(
            &self.payer.address(),
            std::slice::from_ref(&proven.instruction),
            latest.blockhash,
            ComputeBudgetConfig::new(compute_unit_limit(InstructionTag::EnrollBatch)),
        )?;
        let transaction = signed_transaction(&message, &[self.payer]).await?;
        Ok(SignedBatch {
            attempt: Attempt {
                signature: transaction.signatures[0],
                last_valid_block_height: latest.last_valid_block_height,
            },
            transaction,
        })
    }

    /// The oldest writes that apply in order from the current leaves, a stale one drops as one refusal fails the batch.
    async fn applicable(
        &mut self,
        registry: Address,
    ) -> Result<Vec<QueuedEnrollment>, WriterError> {
        let owners: Vec<[u8; 32]> = self.state.queued.iter().map(|write| write.owner).collect();
        let mut current: HashMap<[u8; 32], [u8; 32]> = self
            .chain
            .tracking_leaves(registry, &owners)
            .await?
            .into_iter()
            .map(|(owner, leaf)| (owner, leaf.record.viewing_hash))
            .collect();
        let mut seen_intents = HashSet::with_capacity(ENROLLMENT_BATCH);
        let mut batch = Vec::with_capacity(ENROLLMENT_BATCH);
        while batch.len() < ENROLLMENT_BATCH {
            let Some(write) = self.state.queued.pop_front() else {
                break;
            };
            let owner = Address::new_from_array(write.owner);
            let live = match load_intent(self.chain, write.intent, owner).await {
                Ok(live) => live,
                Err(error) => {
                    batch.push(write);
                    self.restore(batch);
                    return Err(error);
                }
            };
            let matches = intent_matches(live.as_ref(), &write);
            if !matches || !seen_intents.insert(write.intent) {
                warn!("enrollment writer dropped a cancelled or replaced intent of {owner}");
                continue;
            }
            if !entry_applies(&write.entry, current.get(&write.owner)) {
                warn!("enrollment writer dropped a stale or repeated write of {owner}");
                continue;
            }
            current.insert(write.owner, write.entry.viewing_hash);
            batch.push(write);
        }
        Ok(batch)
    }

    /// Back to the front in their order, no attempt is counted for a batch that was never sent.
    fn restore(&mut self, writes: Vec<QueuedEnrollment>) {
        for write in writes.into_iter().rev() {
            self.state.queued.push_front(write);
        }
    }

    /// Back to the front in their order, a write past its attempts drops so it never holds the ring.
    fn requeue(&mut self, writes: Vec<QueuedEnrollment>) {
        for mut write in writes.into_iter().rev() {
            write.attempts += 1;
            if write.attempts < MAX_ENROLLMENT_ATTEMPTS {
                self.state.queued.push_front(write);
            }
        }
    }
}

fn entry_applies(entry: &TrackingEntry, current_viewing_hash: Option<&[u8; 32]>) -> bool {
    if entry.proven {
        current_viewing_hash.is_none()
    } else {
        current_viewing_hash == Some(&entry.prior_viewing_hash)
    }
}

fn intent_matches(
    live: Option<&(EnrollmentIntent, TrackingEntry)>,
    write: &QueuedEnrollment,
) -> bool {
    live.is_some_and(|(intent, entry)| intent.payer == write.payer && *entry == write.entry)
}

async fn load_intent(
    chain: &dyn StorageChain,
    intent_pda: Address,
    owner: Address,
) -> Result<Option<(EnrollmentIntent, TrackingEntry)>, WriterError> {
    let Some(account) = chain.account(intent_pda).await? else {
        return Ok(None);
    };
    let Some(intent) = EnrollmentIntent::decode(&account.owner, &account.data) else {
        return Ok(None);
    };
    if intent.owner != owner {
        return Ok(None);
    }
    let Ok(entry) = intent.tracking_entry() else {
        return Ok(None);
    };
    Ok(Some((intent, entry)))
}

async fn ring_tracking(
    chain: &dyn StorageChain,
    ring: Address,
) -> Result<Option<RingTracking>, WriterError> {
    let Some(policy) = ring_policy(chain, ring).await? else {
        return Ok(None);
    };
    let account = chain
        .account(policy.tracking)
        .await?
        .and_then(|account| TrackingRegistry::decode(&account.owner, &account.data));
    Ok(account.map(|account| RingTracking {
        policy: policy.roles.policy,
        writer: policy.roles.enrollment_writer,
        registry: policy.tracking,
        account,
    }))
}

#[cfg(test)]
#[path = "enrollment_applier_tests.rs"]
mod enrollment_applier_tests;
