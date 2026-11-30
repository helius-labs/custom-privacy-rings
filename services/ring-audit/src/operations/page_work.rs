//! Records one page's steps, then replays them once every key they read is at hand.
//!
//! The mirror is a bounded cache of the projection. `PageWork::finish` replays the
//! steps against the page's delta, the rows it loaded and the cache. A replay that meets a key the
//! cache may have evicted loads it and replays again, so every decision reads the row storage
//! holds. Only commits and reloads fill the cache, a replay never does.

use std::collections::{hash_map::Entry, BTreeSet, HashMap};

use spr_indexer_api::{Context, Hash};
use spr_keypair::NullifierKey;
use zolana_ring_client::{history::HistoryPosition, CreatedUtxo, KnownUtxo};
use zolana_ring_keys::resolve_nullifier_key;
use zolana_ring_policy::Member;

use super::{
    read_lock, AuditStore, CreatedIn, IndexedUtxo, LateOwner, LateProgress, OwnerChange, OwnerPage,
    OwnerRange, PageDelta, StoredUtxo,
};

use crate::{
    error::{RingAuditError, ServiceError},
    projection_reads::EnrollmentKey,
    spend_machine::{InputRead, Observation, SpendRow, Transition},
    spent_index::Checkpoint,
    tracking::HeldEnrollment,
};

/// Decrypts the nullifier key an owner's enrollment encrypts, `None` on failure.
pub(crate) type KeyDecryptor<'a> = dyn Fn(&HeldEnrollment) -> Option<NullifierKey> + Sync + 'a;

/// Each round loads every key the last replay missed, a later round meets only keys an earlier
/// load revealed.
const MAX_LOAD_ROUNDS: usize = 4;

/// Late owners one page derives, the rest wait in the queue for a later page.
pub(crate) const MAX_LATE_OWNERS: usize = 8;

/// Rows one page decrypts per late owner, a larger owner resumes after its last row on the next page.
pub(crate) const MAX_LATE_UTXOS: usize = 128;

/// The steps of one page, replayed by `finish` once every key they read is at hand.
#[must_use]
pub struct PageWork<'a> {
    store: &'a AuditStore,
    steps: Vec<PageStep>,
    decryptor: &'a KeyDecryptor<'a>,
}

enum PageStep {
    RecordUtxos {
        created_in: CreatedIn,
        utxos: Vec<CreatedUtxo>,
    },
    Observe(Observation),
    MarkRead(CreatedIn),
    MarkUnread(CreatedIn),
    LateKeys,
    Checkpoint {
        position: HistoryPosition,
        terminal: Option<Context>,
    },
}

/// One replay's overlay, a later step reads what an earlier step recorded.
struct ReplayBatch<'a> {
    store: &'a AuditStore,
    fetched: &'a FetchedProjection,
    delta: PageDelta,
    /// Read to derive and dropped with the page, never persisted.
    keys: &'a mut HashMap<[u8; 32], Option<NullifierKey>>,
    decryptor: &'a KeyDecryptor<'a>,
    missing: MissingProjectionKeys,
}

/// Storage's answer for each key a replay missed, `None` where storage holds no row.
#[derive(Default)]
struct FetchedProjection {
    utxos: HashMap<[u8; 32], Option<StoredUtxo>>,
    by_nullifier: HashMap<[u8; 32], Option<[u8; 32]>>,
    rows: HashMap<[u8; 32], Option<SpendRow>>,
    owners: HashMap<OwnerRange, OwnerPage>,
    enrollments: HashMap<[u8; 32], Option<HeldEnrollment>>,
}

#[derive(Default)]
struct MissingProjectionKeys {
    utxos: BTreeSet<[u8; 32]>,
    by_nullifier: BTreeSet<[u8; 32]>,
    rows: BTreeSet<[u8; 32]>,
    owners: BTreeSet<OwnerRange>,
    enrollments: BTreeSet<[u8; 32]>,
}

impl<'a> PageWork<'a> {
    pub fn new(store: &'a AuditStore, decryptor: &'a KeyDecryptor<'a>) -> Self {
        Self {
            store,
            steps: Vec::new(),
            decryptor,
        }
    }

    pub(crate) fn store(&self) -> &'a AuditStore {
        self.store
    }

    /// A later record of a known commitment changes it only to name its mint.
    pub fn record_utxos(
        &mut self,
        created_in: CreatedIn,
        utxos: impl IntoIterator<Item = CreatedUtxo>,
    ) {
        self.steps.push(PageStep::RecordUtxos {
            created_in,
            utxos: utxos.into_iter().collect(),
        });
    }

    pub(crate) fn observe(&mut self, observation: Observation) {
        self.steps.push(PageStep::Observe(observation));
    }

    /// Retries with every other frame the backfill keeps.
    pub(crate) fn mark_unread(&mut self, frame: CreatedIn) {
        self.steps.push(PageStep::MarkUnread(frame));
    }

    pub(crate) fn mark_read(&mut self, frame: CreatedIn) {
        self.steps.push(PageStep::MarkRead(frame));
    }

    /// A late key recomputes that owner's UTXOs in bounded ranges, a failed page leaves the owner
    /// where the last committed page left it.
    pub(crate) fn late_keys(&mut self) {
        self.steps.push(PageStep::LateKeys);
    }

    /// Reads the next position with the terminal page's context, when the page ended the read.
    pub(crate) fn checkpoint(&mut self, position: HistoryPosition, terminal: Option<Context>) {
        self.steps.push(PageStep::Checkpoint { position, terminal });
    }

    /// Replays the steps until no read misses, each round loading what the last one missed.
    pub async fn finish(self) -> Result<PageDelta, RingAuditError> {
        let mut fetched = FetchedProjection::default();
        let mut keys = HashMap::new();
        for _ in 0..MAX_LOAD_ROUNDS {
            let mut replay = ReplayBatch {
                store: self.store,
                fetched: &fetched,
                delta: PageDelta::default(),
                keys: &mut keys,
                decryptor: self.decryptor,
                missing: MissingProjectionKeys::default(),
            };
            for step in &self.steps {
                replay.run(step);
            }
            replay.close();
            if replay.missing.is_empty() {
                let delta = replay.delta;
                for fault in &delta.faults {
                    log::error!(
                        "nullifier {} of {}:{} repeats a settled row",
                        Hash(fault.nullifier).to_base58(),
                        fault.frame.tx_signature,
                        fault.frame.event_index
                    );
                }
                return Ok(delta);
            }
            let missing = replay.missing;
            fetched.fetch(self.store, missing).await?;
        }
        Err(RingAuditError::Service(ServiceError::StateUnavailable))
    }
}

impl<'a> ReplayBatch<'a> {
    fn run(&mut self, step: &PageStep) {
        match step {
            PageStep::RecordUtxos { created_in, utxos } => self.record_utxos(*created_in, utxos),
            PageStep::Observe(observation) => self.observe(*observation),
            PageStep::MarkRead(frame) => {
                if !self.delta.unread.contains(frame) {
                    self.delta.read.insert(*frame);
                }
            }
            PageStep::MarkUnread(frame) => {
                self.delta.read.remove(frame);
                self.delta.unread.insert(*frame);
            }
            PageStep::LateKeys => self.late_keys(),
            PageStep::Checkpoint { position, terminal } => {
                let through = terminal.unwrap_or_else(|| self.store.context());
                self.delta.checkpoint = Some(Checkpoint {
                    position: *position,
                    through,
                });
            }
        }
    }

    fn record_utxos(&mut self, created_in: CreatedIn, utxos: &[CreatedUtxo]) {
        let assets = read_lock(&self.store.assets).clone();
        for created in utxos {
            let existing = self.utxo(&created.commitment);
            let mint = created
                .utxo
                .mint
                .or(existing.and_then(|stored| stored.utxo.mint))
                .or_else(|| Some(assets.as_ref()?.by_field(&created.utxo.asset)?.asset));
            let utxo = match existing {
                Some(stored) => StoredUtxo {
                    utxo: KnownUtxo {
                        mint,
                        ..stored.utxo
                    },
                    ..stored
                },
                None => StoredUtxo {
                    utxo: KnownUtxo {
                        mint,
                        ..created.utxo
                    },
                    created_in,
                    slot_index: created.slot_index,
                    leaf_index: created.leaf_index,
                    ring_utxo: created.ring_note,
                    nullifier: None,
                },
            };
            if existing != Some(utxo) {
                self.delta.utxos.insert(created.commitment, utxo);
            }
            self.derive(&created.commitment);
        }
    }

    /// Fills the index when the secret is readable, then moves the row it names.
    fn derive(&mut self, commitment: &[u8; 32]) {
        let Some(mut utxo) = self.utxo(commitment) else {
            return;
        };
        if utxo.ring_utxo && utxo.nullifier.is_none() {
            let nullifier_pk = utxo.utxo.owner.nullifier_pk();
            let ring = self.store.ring;
            let key = resolve_nullifier_key(nullifier_pk.as_ref(), None).or_else(|| {
                let enrolled = self.enrolled_key(&utxo.utxo.owner_key)?;
                if nullifier_pk.is_none() {
                    // 1. The held enrollment's secret derives the nullifier from the published
                    // commitment and the proven blinding, rebuilt or not. A UTXO under another key
                    // derives one no spend publishes.
                    // 2. The key, the data hashes and the spendable status need the commitment to
                    // rebuild, the UTXO keeps its commitment and owner rows either way.
                    let resolved = enrolled
                        .pubkey()
                        .ok()
                        .and_then(|key| utxo.utxo.resolve(key, ring, commitment).ok().flatten());
                    utxo.utxo = resolved.unwrap_or_else(|| utxo.utxo.unrebuilt());
                }
                resolve_nullifier_key(nullifier_pk.as_ref(), Some(enrolled))
            });
            utxo.nullifier =
                key.and_then(|key| key.nullifier(commitment, &utxo.utxo.blinding).ok());
            if utxo.nullifier.is_some() {
                self.delta.utxos.insert(*commitment, utxo);
            }
        }
        if let Some(nullifier) = utxo.nullifier {
            self.delta.by_nullifier.insert(nullifier, *commitment);
            if let Some(row) = self.row(&nullifier) {
                self.apply(row.resolve_utxo(*commitment));
            }
        }
    }

    fn observe(&mut self, observation: Observation) {
        let hit = match observation.read {
            InputRead::Spend => self.utxo_of_nullifier(&observation.nullifier),
            InputRead::Unreadable | InputRead::Padding => None,
        };
        let existing = self.row(&observation.nullifier);
        self.apply(Observation { hit, ..observation }.apply(existing.as_ref()));
    }

    /// The queue order and the loaded ranges hold across replays, so the load rounds converge.
    fn late_keys(&mut self) {
        let queued: Vec<LateOwner> = read_lock(&self.store.late_owners)
            .iter()
            .take(MAX_LATE_OWNERS)
            .map(|(owner, resume)| LateOwner {
                owner: *owner,
                resume: *resume,
            })
            .collect();
        for LateOwner { owner, resume } in queued {
            // 1. An owner with no tag holds no row, a database commit refuses it.
            let Ok(member) = Member::owner_tag(&owner) else {
                self.delta.late_owners.insert(owner, LateProgress::Done);
                continue;
            };
            let Some(page) = self.owner_page(OwnerRange {
                member: *member.as_bytes(),
                after: resume,
                limit: MAX_LATE_UTXOS,
            }) else {
                continue;
            };
            // 2. Only a UTXO still missing its nullifier derives, a resumed range skips none.
            for indexed in &page.utxos {
                if self
                    .utxo(&indexed.commitment)
                    .is_some_and(|utxo| utxo.nullifier.is_none())
                {
                    self.derive(&indexed.commitment);
                }
            }
            let progress = match page.utxos.last() {
                Some(last) if page.more => LateProgress::After(last.key),
                _ => LateProgress::Done,
            };
            self.delta.late_owners.insert(owner, progress);
        }
    }

    /// Names the owner rows the page moves and the slot its commit prunes through.
    fn close(&mut self) {
        let spent: Vec<[u8; 32]> = self
            .delta
            .rows
            .keys()
            .copied()
            .collect::<Vec<_>>()
            .iter()
            .filter_map(|nullifier| self.utxo_of_nullifier(nullifier))
            .collect();
        let touched: BTreeSet<[u8; 32]> = self.delta.utxos.keys().copied().chain(spent).collect();
        let mut owners = Vec::new();
        for commitment in touched {
            let Some(stored) = self.utxo(&commitment) else {
                continue;
            };
            // An exit leaves the ring, its UTXO never enters an owner's set.
            if !stored.ring_utxo {
                continue;
            }
            let Ok(member) = Member::owner_tag(&stored.utxo.owner_key) else {
                continue;
            };
            let spent_at = stored
                .nullifier
                .and_then(|nullifier| self.row(&nullifier))
                .map(|row| row.frame.slot);
            owners.push(OwnerChange {
                member: *member.as_bytes(),
                utxo: IndexedUtxo {
                    key: commitment,
                    commitment,
                    utxo: stored,
                    spent_at,
                },
            });
        }
        self.delta.owners = owners;
        self.delta.prune_through = self.store.read_spends().history_through();
    }

    fn utxo(&mut self, commitment: &[u8; 32]) -> Option<StoredUtxo> {
        resolve_cached(
            self.delta.utxos.get(commitment),
            self.fetched.utxos.get(commitment),
            || self.store.read_spends().utxos.get(commitment).copied(),
            &mut self.missing.utxos,
            *commitment,
        )
    }

    fn utxo_of_nullifier(&mut self, nullifier: &[u8; 32]) -> Option<[u8; 32]> {
        resolve_cached(
            self.delta.by_nullifier.get(nullifier),
            self.fetched.by_nullifier.get(nullifier),
            || {
                self.store
                    .read_spends()
                    .by_nullifier
                    .get(nullifier)
                    .copied()
            },
            &mut self.missing.by_nullifier,
            *nullifier,
        )
    }

    fn row(&mut self, nullifier: &[u8; 32]) -> Option<SpendRow> {
        resolve_cached(
            self.delta.rows.get(nullifier),
            self.fetched.rows.get(nullifier),
            || self.store.read_spends().rows.get(nullifier).copied(),
            &mut self.missing.rows,
            *nullifier,
        )
    }

    /// Storage holds the owner index, a range not yet loaded records a miss.
    fn owner_page(&mut self, range: OwnerRange) -> Option<&'a OwnerPage> {
        if let Some(page) = self.fetched.owners.get(&range) {
            return Some(page);
        }
        self.missing.owners.insert(range);
        None
    }

    fn enrolled_key(&mut self, owner_key: &[u8; 32]) -> Option<&NullifierKey> {
        let decrypted = match self.keys.entry(*owner_key) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let member = *Member::owner_tag(owner_key).ok()?.as_bytes();
                let enrollment = if let Some(loaded) = self.fetched.enrollments.get(&member) {
                    *loaded
                } else if let Some(cached) = self.store.read_enrollments().by_member(&member) {
                    Some(cached)
                } else {
                    self.missing.enrollments.insert(member);
                    return None;
                };
                entry.insert(enrollment.as_ref().and_then(self.decryptor))
            }
        };
        decrypted.as_ref()
    }

    fn apply(&mut self, transition: Transition) {
        match transition {
            Transition::Unchanged => {}
            Transition::Write(row) => {
                self.delta.rows.insert(row.nullifier, row);
            }
            Transition::Integrity(row) => self.delta.faults.push(row),
        }
    }
}

impl FetchedProjection {
    /// Storage's answer for every key a replay missed.
    async fn fetch(
        &mut self,
        store: &AuditStore,
        missing: MissingProjectionKeys,
    ) -> Result<(), RingAuditError> {
        let MissingProjectionKeys {
            utxos,
            by_nullifier,
            rows,
            owners,
            enrollments,
        } = missing;
        let utxos: Vec<[u8; 32]> = utxos.into_iter().collect();
        let found = store.utxos(&utxos).await?;
        insert_fetched(&mut self.utxos, utxos, found);

        let by_nullifier: Vec<[u8; 32]> = by_nullifier.into_iter().collect();
        let mut found = store.utxos_by_nullifiers(&by_nullifier).await?;
        for nullifier in by_nullifier {
            let hit = found.remove(&nullifier);
            if let Some((commitment, utxo)) = hit {
                self.utxos.entry(commitment).or_insert(Some(utxo));
            }
            self.by_nullifier
                .insert(nullifier, hit.map(|(commitment, _)| commitment));
        }

        let rows: Vec<[u8; 32]> = rows.into_iter().collect();
        let found = store.spend_rows(&rows).await?;
        insert_fetched(&mut self.rows, rows, found);

        for range in owners {
            let page = store.owner_page(range).await?;
            for indexed in &page.utxos {
                self.utxos
                    .entry(indexed.commitment)
                    .or_insert(Some(indexed.utxo));
            }
            self.owners.insert(range, page);
        }

        let members: Vec<[u8; 32]> = enrollments.into_iter().collect();
        let found = store.enrollments(EnrollmentKey::Member, &members).await?;
        insert_fetched(&mut self.enrollments, members, found);
        Ok(())
    }
}

impl MissingProjectionKeys {
    fn is_empty(&self) -> bool {
        self.utxos.is_empty()
            && self.by_nullifier.is_empty()
            && self.rows.is_empty()
            && self.owners.is_empty()
            && self.enrollments.is_empty()
    }
}

fn resolve_cached<V: Copy>(
    delta: Option<&V>,
    fetched: Option<&Option<V>>,
    cached: impl FnOnce() -> Option<V>,
    missing: &mut BTreeSet<[u8; 32]>,
    key: [u8; 32],
) -> Option<V> {
    if let Some(value) = delta {
        return Some(*value);
    }
    if let Some(value) = fetched {
        return *value;
    }
    let value = cached();
    if value.is_none() {
        missing.insert(key);
    }
    value
}

fn insert_fetched<V>(
    target: &mut HashMap<[u8; 32], Option<V>>,
    keys: Vec<[u8; 32]>,
    mut found: HashMap<[u8; 32], V>,
) {
    for key in keys {
        target.insert(key, found.remove(&key));
    }
}
