//! Ring notes of both rails opened into a wallet by exact tag, the pinned zolana scan skips them.
//!
//! Only [`AnonymousWallet::absorb`] stores a sync's [`ScanCommit`], a crash before the absorb repeats the read.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use solana_address::Address;
use solana_signature::Signature;
use spr_client::{AsyncRpc, IndexerRpcConfig, OutputSlot};
use spr_hasher::primitives::is_canonical_bn254_scalar_be;
use spr_keypair::{viewing_key::ViewTag, X25519Pubkey};
use spr_transaction::{
    verify_owned, DecryptionResult, OwnedUtxos, ShieldedKeys, ShieldedTransaction, WalletUtxo,
};
use zolana_ring_keys::{
    bootstrap_slot_tag, ring_body_output, RingKeys, ViewTagRequest, ViewTagStream,
};
use zolana_ring_transaction::{open_reply, RingAssets};

use crate::{
    anonymous::{AnonymousSync, AuditorRecovery, SenderClaim},
    anonymous_wallet::{AnonymousWallet, PendingClaim, PendingNote, ScanCommit},
    delivered::RingNoteCodec,
    exactly_one_each,
    exposed_notes::{verify_ring_owned, RingOwnedUtxos},
    history::HistoryPosition,
    merge_audit::RingMergeBody,
    tags::IndexerReads,
    viewing_history::ViewingHistory,
    AnonymousError, FinalizedTransactionOrigin, RingWalletSources,
};

#[derive(Clone, Default, PartialEq, Eq)]
pub struct RingConfidentialNotes {
    pub owned: OwnedUtxos,
    /// Unspent zero-key notes, outside `owned` and every automatic path.
    pub exposed_if_spent: Vec<WalletUtxo>,
}

zolana_ring_keys::redacted_debug!(RingConfidentialNotes {
    hidden: [owned, exposed_if_spent],
});

/// What a read of the whole ring opened with no tag read.
#[derive(Clone, PartialEq, Eq)]
pub struct RingFullScan {
    pub owned: RingOwnedUtxos,
    pub pending: Vec<PendingNote>,
    pub auditor_recovery: AuditorRecovery,
}

// The ring's bodies minus the unopened ones show the wallet's notes.
zolana_ring_keys::redacted_debug!(RingFullScan {
    hidden: [owned, pending, auditor_recovery],
});

/// Reads the spends of the notes it opens and the ring merges among them, the scanned transactions alone miss a spend without change.
#[must_use]
pub struct RingConfidentialScan<'a, K: ?Sized> {
    keys: &'a K,
    assets: &'a RingAssets,
    config: Option<IndexerRpcConfig>,
}

#[derive(Clone, Copy)]
struct Listed {
    entry: usize,
    stream: ViewTagStream,
    index: u64,
}

#[derive(Default)]
struct Listing {
    tags: HashMap<(X25519Pubkey, ViewTag), Listed>,
    opened: HashSet<(X25519Pubkey, ViewTag)>,
    bounds: HashMap<(usize, ViewTagStream), u64>,
}

#[derive(Default)]
struct TagRead {
    rows: Vec<ShieldedTransaction>,
    claims: Vec<PendingClaim>,
}

/// Every commitment rebuilt under the owner.
struct OpenedRows {
    notes: RingConfidentialNotes,
    /// Rebuilt under a mint `assets` does not name, nullifiers assigned.
    pending: Vec<WalletUtxo>,
}

#[derive(Default)]
struct Found {
    notes: Vec<WalletUtxo>,
    pending: Vec<WalletUtxo>,
    /// Every nullifier a read row published, the commit keeps the wallet's own.
    published: HashSet<(Option<Address>, [u8; 32])>,
    unknown_mints: BTreeSet<Address>,
    unresolved: BTreeSet<[u8; 32]>,
}

impl<'a, K: ShieldedKeys + RingKeys + ?Sized> RingConfidentialScan<'a, K> {
    pub fn new(keys: &'a K, assets: &'a RingAssets) -> Self {
        Self {
            keys,
            assets,
            config: None,
        }
    }

    pub fn with_indexer_config(mut self, config: IndexerRpcConfig) -> Self {
        self.config = Some(config);
        self
    }

    /// A sync from no stored state, for a caller that keeps no ledger between reads.
    pub async fn fetch<I: AsyncRpc + ?Sized, O: FinalizedTransactionOrigin + ?Sized>(
        &self,
        sources: &RingWalletSources<'_, I, O>,
        transactions: &[ShieldedTransaction],
    ) -> Result<RingConfidentialNotes, AnonymousError> {
        let mut wallet = AnonymousWallet::new(self.unread_history()?);
        let scan = self.sync(sources, &wallet, transactions).await?;
        let unknown_mints = scan.decrypted().unknown_mints.clone();
        wallet.absorb(scan)?;
        let RingOwnedUtxos {
            mut owned,
            exposed_if_spent,
            ..
        } = verify_ring_owned(self.keys, &wallet.decrypted())?;
        owned.unknown_mints = unknown_mints;
        Ok(RingConfidentialNotes {
            owned,
            exposed_if_spent,
        })
    }

    /// Reads from `wallet`'s committed tag positions, `transactions` open again on every call.
    pub async fn sync<I: AsyncRpc + ?Sized, O: FinalizedTransactionOrigin + ?Sized>(
        &self,
        sources: &RingWalletSources<'_, I, O>,
        wallet: &AnonymousWallet,
        transactions: &[ShieldedTransaction],
    ) -> Result<ScanCommit, AnonymousError> {
        let finalized = sources.finalized(self.config).await?;
        self.sync_finalized(&finalized, wallet, transactions).await
    }

    pub(crate) async fn sync_finalized<
        I: AsyncRpc + ?Sized,
        O: FinalizedTransactionOrigin + ?Sized,
    >(
        &self,
        sources: &crate::wallet_sync::FinalizedWalletSources<'_, I, O>,
        wallet: &AnonymousWallet,
        transactions: &[ShieldedTransaction],
    ) -> Result<ScanCommit, AnonymousError> {
        let mut history = wallet.history().clone();
        // A stored position above the finalized slot reads nothing and stays.
        if history
            .entries()
            .iter()
            .any(|entry| entry.tag_position() > Some(sources.slot))
        {
            return Ok(ScanCommit {
                recovery: crate::anonymous::RecoveryUpdate::Keep,
                starting_history: history.clone(),
                history,
                decrypted: DecryptionResult::default(),
                pending: Vec::new(),
                claims: Vec::new(),
                retried: BTreeSet::new(),
                unresolved: BTreeSet::new(),
            });
        }
        let mut reads =
            IndexerReads::configured(sources.indexer, self.config).through(sources.slot);
        // 1. A tag read before returns only rows above its key's position and a tag never read
        // returns all its rows, the ledger holds what earlier rows opened.
        let tagged = self
            .read_tags(&mut reads, sources.origin, &mut history, transactions)
            .await?;
        // 2. Every event read so far opens here, later rounds follow only spends.
        let rows = tagged.rows;
        let opened = self.open_rows(&rows)?;
        let mut found = Found {
            notes: opened
                .notes
                .owned
                .utxos
                .into_iter()
                .chain(opened.notes.exposed_if_spent)
                .collect(),
            unknown_mints: opened.notes.owned.unknown_mints,
            pending: opened.pending,
            published: rows
                .iter()
                .flat_map(|tx| tx.nullifiers.iter().map(|key| (tx.ring_program_id, *key)))
                .collect(),
            ..Found::default()
        };
        // 3. A spend without change publishes no tag of the wallet, only a nullifier read finds it.
        self.read_spends(&mut reads, sources.origin, wallet, &mut found)
            .await?;
        // 4. The commit keeps the wallet's own spent nullifiers, a foreign input of a read row stays out.
        let spent_nullifiers: HashSet<_> = wallet
            .notes()
            .iter()
            .chain(wallet.pending_notes().iter().map(PendingNote::opening))
            .chain(&found.notes)
            .chain(&found.pending)
            .filter(|note| {
                found
                    .published
                    .contains(&(note.utxo.ring_program_id, note.nullifier))
            })
            .map(|note| note.nullifier)
            .collect();
        let retried = wallet
            .merge_retries()
            .iter()
            .filter(|key| spent_nullifiers.contains(*key))
            .copied()
            .collect();
        Ok(ScanCommit {
            recovery: crate::anonymous::RecoveryUpdate::Keep,
            starting_history: wallet.history().clone(),
            history,
            decrypted: DecryptionResult {
                utxos: found.notes,
                spent_nullifiers,
                unknown_mints: found.unknown_mints,
                ..DecryptionResult::default()
            },
            pending: found.pending.into_iter().map(PendingNote::new).collect(),
            claims: tagged.claims,
            retried,
            unresolved: found.unresolved,
        })
    }

    /// Lists every stream of each held key and reads the tags no earlier round listed, until a round lists none.
    async fn read_tags<I: AsyncRpc + ?Sized, O: FinalizedTransactionOrigin + ?Sized>(
        &self,
        reads: &mut IndexerReads<'_, I>,
        origin: &O,
        history: &mut ViewingHistory,
        transactions: &[ShieldedTransaction],
    ) -> Result<TagRead, AnonymousError> {
        let held = self.keys.viewing_public_keys();
        // A held key with no entry would read nothing and report nothing missed.
        if held.iter().any(|key| history.entry(key).is_none()) {
            return Err(AnonymousError::HeldKeyNotInHistory);
        }
        let entries: Vec<usize> = (0..history.entries().len())
            .filter(|index| held.contains(&history.entries()[*index].viewing_pubkey()))
            .collect();
        let mut supplied = Some(transactions);
        let mut listing = Listing::default();
        let mut read = TagRead::default();
        let mut seen = HashSet::new();
        let mut covered: Option<u64> = None;
        loop {
            // 1. Keys at one position share a read, a moved counter lists more next round.
            let groups = self.list(history, &entries, &mut listing)?;
            if groups.is_empty() {
                break;
            }
            let mut rows = Vec::new();
            for (position, tags) in &groups {
                let from =
                    position.map_or_else(HistoryPosition::default, HistoryPosition::after_slot);
                let page = reads.tagged(tags, from, origin).await?;
                rows.extend(page.rows);
                if let Some(slot) = page.next.checkpoint() {
                    covered = Some(covered.map_or(slot, |lowest| lowest.min(slot)));
                }
            }
            for mut row in supplied
                .take()
                .unwrap_or_default()
                .iter()
                .cloned()
                .chain(rows)
            {
                let identity = event_identity(&row);
                if reads.includes(row.slot)
                    && !seen.contains(&identity)
                    && self
                        .count(&mut row, origin, history, &mut listing, &mut read)
                        .await?
                {
                    seen.insert(identity);
                    read.rows.push(row);
                }
            }
        }
        // 3. One shared position lets the held keys share one read in the next sync.
        if let Some(slot) = covered {
            for index in entries {
                history.entries_mut()[index].set_tag_position(slot);
            }
        }
        Ok(read)
    }

    /// The tags not listed before, grouped by the slot their read starts after.
    fn list(
        &self,
        history: &mut ViewingHistory,
        entries: &[usize],
        listing: &mut Listing,
    ) -> Result<BTreeMap<Option<u64>, Vec<ViewTag>>, AnonymousError> {
        let first = listing.bounds.is_empty();
        let mut groups: BTreeMap<Option<u64>, Vec<ViewTag>> = BTreeMap::new();
        let mut requests = Vec::new();
        let mut asked = Vec::new();
        for &index in entries {
            let entry = &history.entries()[index];
            let viewing_pubkey = entry.viewing_pubkey();
            if first {
                let tag = bootstrap_slot_tag(viewing_pubkey.u());
                groups.entry(entry.tag_position()).or_default().push(tag);
            }
            for (stream, counter) in entry.streams() {
                let bound = listing.bounds.entry((index, stream)).or_default();
                let fresh = *bound..counter.listed().end;
                *bound = fresh.end;
                // A later round lists only tags no stored sync read.
                let read_before = if first { counter.read_before().end } else { 0 };
                let split = read_before.min(fresh.end).max(fresh.start);
                let parts = [
                    (fresh.start..split, entry.tag_position()),
                    (split..fresh.end, None),
                ];
                for (indices, position) in parts {
                    if indices.is_empty() {
                        continue;
                    }
                    asked.push((index, stream, indices.clone(), position));
                    requests.push(ViewTagRequest {
                        viewing_pubkey,
                        stream,
                        indices,
                    });
                }
            }
        }
        let answers = exactly_one_each(self.keys.view_tags(&requests)?, requests.len())?;
        for ((entry, stream, indices, position), tags) in asked.into_iter().zip(answers) {
            let want = usize::try_from(indices.end - indices.start)
                .map_err(|_| AnonymousError::CounterOverflow)?;
            for (index, tag) in indices.zip(exactly_one_each(tags, want)?) {
                let owner = &mut history.entries_mut()[entry];
                let key = (owner.viewing_pubkey(), tag);
                if listing.opened.remove(&key) {
                    owner.found(stream, index);
                } else {
                    listing.tags.insert(
                        key,
                        Listed {
                            entry,
                            stream,
                            index,
                        },
                    );
                }
                groups.entry(position).or_default().push(tag);
            }
        }
        Ok(groups)
    }

    /// A counter moves only on a body its tag's listed key rebuilds, a reply is kept only on a body a held key rebuilds.
    async fn count<O: FinalizedTransactionOrigin + ?Sized>(
        &self,
        row: &mut ShieldedTransaction,
        origin: &O,
        history: &mut ViewingHistory,
        listing: &mut Listing,
        read: &mut TagRead,
    ) -> Result<bool, AnonymousError> {
        let Some(ring) = row.ring_program_id else {
            return Ok(false);
        };
        let codec = RingNoteCodec {
            ring,
            keys: self.keys,
            assets: self.assets,
        };
        let openings = codec.opened(row, &self.keys.viewing_public_keys())?;
        if openings.is_empty() {
            return Ok(false);
        }
        if crate::origin::verify_finalized_event(origin, row)
            .await
            .map_err(|error| AnonymousError::WalletOrigin(Box::new(error)))?
            != Some(crate::ConfirmedEventKind::Transfer)
        {
            return Ok(false);
        }
        for opened in openings {
            let Some(slot) = usize::try_from(opened.slot_index)
                .ok()
                .and_then(|position| row.output_slots.get(position))
            else {
                continue;
            };
            let key = (opened.viewing_pubkey, slot.view_tag);
            if let Some(listed) = listing.tags.remove(&key) {
                history.entries_mut()[listed.entry].found(listed.stream, listed.index);
            } else {
                listing.opened.insert(key);
            }
            let Some(sealed) = reply_of(slot) else {
                continue;
            };
            if let Some(claim) = open_reply(sealed, &opened.secret)? {
                read.claims.push(PendingClaim::of(&SenderClaim {
                    utxo_hash: slot.output_context.hash,
                    viewing_pubkey: opened.viewing_pubkey,
                    claim,
                }));
            }
        }
        Ok(true)
    }

    /// Rounds of nullifier reads until no unread nullifier of an unspent note remains.
    async fn read_spends<I: AsyncRpc + ?Sized, O: FinalizedTransactionOrigin + ?Sized>(
        &self,
        reads: &mut IndexerReads<'_, I>,
        origin: &O,
        wallet: &AnonymousWallet,
        found: &mut Found,
    ) -> Result<(), AnonymousError> {
        // 1. A stored retry is spent, its merge output opens only on a read of that spend.
        let mut queried: HashSet<[u8; 32]> = HashSet::new();
        loop {
            let unread: BTreeMap<_, _> = wallet
                .notes()
                .iter()
                .chain(wallet.pending_notes().iter().map(PendingNote::opening))
                .chain(&found.notes)
                .chain(&found.pending)
                .filter(|note| {
                    wallet.merge_retries().contains(&note.nullifier)
                        || (!wallet.is_spent(&note.nullifier)
                            && !found
                                .published
                                .contains(&(note.utxo.ring_program_id, note.nullifier)))
                })
                .filter(|note| queried.insert(note.nullifier))
                .map(|note| (note.nullifier, note.utxo.ring_program_id))
                .collect();
            if unread.is_empty() {
                return Ok(());
            }
            let mut transfers = Vec::new();
            let mut merges = Vec::new();
            let keys: Vec<_> = unread.keys().copied().collect();
            for mut row in reads.spends(&keys).await? {
                if !row
                    .nullifiers
                    .iter()
                    .any(|key| unread.get(key) == Some(&row.ring_program_id))
                {
                    continue;
                }
                let Some(kind) = crate::origin::verify_finalized_event(origin, &mut row)
                    .await
                    .map_err(|error| AnonymousError::WalletOrigin(Box::new(error)))?
                else {
                    continue;
                };
                found
                    .published
                    .extend(row.nullifiers.iter().map(|key| (row.ring_program_id, *key)));
                match kind {
                    crate::ConfirmedEventKind::Transfer => transfers.push(row),
                    crate::ConfirmedEventKind::Merge => merges.push(row),
                }
            }
            let returned = self.open_rows(&transfers)?;
            found
                .unknown_mints
                .extend(returned.notes.owned.unknown_mints);
            for utxo in returned
                .notes
                .owned
                .utxos
                .into_iter()
                .chain(returned.notes.exposed_if_spent)
            {
                let mut held = wallet.notes().iter().chain(&found.notes);
                if !held.any(|note| note.utxo_hash == utxo.utxo_hash) {
                    found.notes.push(utxo);
                }
            }
            for utxo in returned.pending {
                if !found
                    .pending
                    .iter()
                    .any(|note| note.utxo_hash == utxo.utxo_hash)
                {
                    found.pending.push(utxo);
                }
            }
            // 3. Each merge opens alone, an unregistered mint keeps only its own spends for the next sync.
            for merge in RingMerges::among(merges).0 {
                let spent: Vec<[u8; 32]> = merge
                    .nullifiers
                    .iter()
                    .filter(|key| unread.get(*key) == Some(&merge.ring_program_id))
                    .copied()
                    .collect();
                let opened = RingMerges(vec![merge]).open(self.keys, self.assets)?;
                if !opened.unknown_mints.is_empty() {
                    found.unresolved.extend(spent);
                    found
                        .unknown_mints
                        .extend(opened.unknown_mints.iter().copied());
                }
                for utxo in verify_owned(self.keys, &opened)?.utxos {
                    let mut held = wallet.notes().iter().chain(&found.notes);
                    if !held.any(|note| note.utxo_hash == utxo.utxo_hash) {
                        found.notes.push(utxo);
                    }
                }
            }
        }
    }

    /// Spent state covers `transactions` alone.
    pub fn open(
        &self,
        transactions: &[ShieldedTransaction],
    ) -> Result<RingConfidentialNotes, AnonymousError> {
        Ok(self.open_rows(transactions)?.notes)
    }

    fn open_rows(
        &self,
        transactions: &[ShieldedTransaction],
    ) -> Result<OpenedRows, AnonymousError> {
        let mut decrypted = DecryptionResult {
            spent_nullifiers: transactions
                .iter()
                .flat_map(|tx| tx.nullifiers.iter().copied())
                .collect(),
            ..DecryptionResult::default()
        };
        // 1. A row earns no trust, core counts an opening only once it rebuilds the published commitment.
        let mut rings: BTreeMap<Address, Vec<ShieldedTransaction>> = BTreeMap::new();
        for tx in transactions {
            if let Some(ring) = tx.ring_program_id {
                rings.entry(ring).or_default().push(tx.clone());
            }
        }
        let mut pending = Vec::new();
        for (ring, events) in &rings {
            let codec = RingNoteCodec {
                ring: *ring,
                keys: self.keys,
                assets: self.assets,
            };
            pending.extend(decrypted.extend_with_ring(
                self.keys,
                events,
                self.assets.registry(),
                &codec,
            )?);
        }
        // 2. Core also decodes a ring event's default-ring exits, the core scan holds those.
        decrypted
            .utxos
            .retain(|note| note.utxo.ring_program_id.is_some());
        let RingOwnedUtxos {
            owned,
            exposed_if_spent,
            ..
        } = verify_ring_owned(self.keys, &decrypted)?;
        Ok(OpenedRows {
            notes: RingConfidentialNotes {
                owned,
                exposed_if_spent,
            },
            pending,
        })
    }

    /// A wrong tag hides nothing here, every held key tries every site of `ring`.
    pub async fn full_scan<I: AsyncRpc + ?Sized, O: FinalizedTransactionOrigin + ?Sized>(
        &self,
        sources: &RingWalletSources<'_, I, O>,
        ring: Address,
    ) -> Result<RingFullScan, AnonymousError> {
        let history = self.unread_history()?.with_ring(ring, None);
        let sync = AnonymousSync::new(self.keys, self.assets);
        let sync = match self.config {
            Some(config) => sync.with_indexer_config(config),
            None => sync,
        };
        let scan = sync.full_scan(sources, &history, ring).await?;
        Ok(RingFullScan {
            owned: verify_ring_owned(self.keys, scan.decrypted())?,
            pending: scan.pending_notes().to_vec(),
            auditor_recovery: scan.auditor_recovery,
        })
    }

    /// Every held key with nothing read, the creation order invented.
    fn unread_history(&self) -> Result<ViewingHistory, AnonymousError> {
        let mut held = self.keys.viewing_public_keys().into_iter().rev();
        let current = held.next().ok_or(AnonymousError::HeldKeyNotInHistory)?;
        held.zip(1..).try_fold(
            ViewingHistory::new(current, 0),
            |history, (key, created_at)| history.with_rotated_key(key, created_at),
        )
    }
}

/// One transaction can emit several relevant events, only its signature and event index name one.
fn event_identity(tx: &ShieldedTransaction) -> (Signature, Option<u16>) {
    (tx.tx_signature, tx.event_index)
}

fn reply_of(slot: &OutputSlot) -> Option<&[u8]> {
    ring_body_output(&slot.payload)
        .map(|(_, reply)| reply)
        .filter(|reply| !reply.is_empty())
}

/// Refuses a first nullifier or ring data hash off the field, a Poseidon error past here fails the read.
pub(crate) fn is_ring_merge(tx: &ShieldedTransaction) -> bool {
    tx.ring_program_id.is_some()
        && tx.may_be_merge()
        && tx
            .nullifiers
            .first()
            .is_none_or(is_canonical_bn254_scalar_be)
        && tx
            .output_slots
            .iter()
            .filter_map(RingMergeBody::of)
            .all(|body| is_canonical_bn254_scalar_be(&body.ring_data_hash))
}

pub(crate) struct RingMerges(pub Vec<ShieldedTransaction>);

impl RingMerges {
    pub(crate) fn among(spends: Vec<ShieldedTransaction>) -> Self {
        Self(spends.into_iter().filter(is_ring_merge).collect())
    }

    pub(crate) fn open<K: ShieldedKeys + ?Sized>(
        &self,
        keys: &K,
        assets: &RingAssets,
    ) -> Result<DecryptionResult, AnonymousError> {
        let mut opened = DecryptionResult::default();
        opened.extend(keys, &self.0, assets.registry())?;
        Ok(opened)
    }
}

#[cfg(test)]
#[path = "../../tests/common/wallet_origin.rs"]
mod wallet_origin;

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use custom_ring_interface::{RecordForm, RecordKind};
    use spr_client::{
        rpc::{Context, GetShieldedTransactionsByNullifiersResponse, HistoryFilters, Page},
        ClientError, GetShieldedTransactionsByTagsResponse, OutputContext, OutputSlot,
        PaginationToken, RingHistoryOptions, TransactionEvents,
    };
    use spr_event::{encode_merge_output_data, MergeOutputDataRef};
    use spr_keypair::{
        viewing_key::ViewTag, KeypairError, ShieldedAddress, ShieldedKeypair, SigningKey,
        ViewingKey, X25519Pubkey,
    };
    use spr_transaction::{
        instructions::merge::{merge_output_blinding, merge_output_key, MergeOutputPlaintext},
        DecryptRequest, DeriveRequest, Mint, TransactionError, TransactionKeyRequest,
    };
    use zolana_ring_keys::encode_ring_body_output;
    use zolana_ring_keys::DeliveredSlot;
    use zolana_ring_keys::OutputRecord;
    use zolana_ring_keys::{RingDeliveryRequest, RingKeyError, ViewTagRequest};
    use zolana_ring_transaction::RecipientBody;

    use std::sync::Mutex;

    use spr_transaction::Utxo;

    use super::{wallet_origin::WalletChain, *};
    use crate::{viewing_history::TAG_WINDOW, NoteState};

    const NOT_IN_FIELD: [u8; 32] = [0xff; 32];
    const RING: Address = Address::new_from_array([0x90; 32]);
    const TREE: u16 = 9;
    const AMOUNT: u64 = 25;

    fn wallet(seed: u8) -> ShieldedKeypair {
        ShieldedKeypair::from_keypair(SigningKey::from_ed25519_bytes(&[seed; 32])).unwrap()
    }

    fn ring_note(owner: &ShieldedAddress, blinding: [u8; 32]) -> Utxo {
        Utxo {
            owner: owner.signing_pubkey,
            asset: Mint::SOL,
            amount: AMOUNT,
            blinding,
            ring_program_id: Some(RING),
            data: Default::default(),
        }
    }

    /// Rows each read served since the last take.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    struct Served {
        tagged: usize,
        spent: usize,
    }

    /// Answers each read from one list, in the position order Photon pages.
    #[derive(Default)]
    struct Rows {
        rows: Vec<ShieldedTransaction>,
        served: Mutex<Served>,
        ignore_selector: bool,
    }

    impl Rows {
        fn of(rows: Vec<ShieldedTransaction>) -> Self {
            Self {
                rows,
                ..Self::default()
            }
        }

        fn take_served(&self) -> Served {
            std::mem::take(&mut *self.served.lock().unwrap())
        }

        fn page(
            &self,
            filters: &HistoryFilters,
            matches: impl Fn(&ShieldedTransaction) -> bool,
        ) -> GetShieldedTransactionsByTagsResponse {
            let selected: HashSet<_> = self
                .rows
                .iter()
                .filter(|row| {
                    filters.slot.contains(row.slot) && (self.ignore_selector || matches(row))
                })
                .map(|row| (row.slot, row.tx_signature))
                .collect();
            let mut rows: Vec<ShieldedTransaction> = self
                .rows
                .iter()
                .filter(|row| selected.contains(&(row.slot, row.tx_signature)))
                .cloned()
                .collect();
            rows.sort_by_key(|row| {
                (
                    PaginationToken::new(row.slot, row.tx_signature),
                    row.event_index,
                )
            });
            let mut data: Vec<TransactionEvents<ShieldedTransaction, Signature>> = Vec::new();
            for row in rows {
                match data.last_mut() {
                    Some(last) if last.signature == row.tx_signature && last.slot == row.slot => {
                        last.events.push(row)
                    }
                    _ => data.push(TransactionEvents {
                        slot: row.slot,
                        signature: row.tx_signature,
                        events: vec![row],
                    }),
                }
            }
            terminal(self.tip(), data)
        }

        fn tip(&self) -> u64 {
            self.rows.iter().map(|tx| tx.slot).max().unwrap_or_default()
        }
    }

    fn terminal<T>(slot: u64, data: Vec<T>) -> Page<T> {
        Page {
            context: Context {
                block_time: 0,
                slot,
            },
            output_tree_id: Some(TREE),
            data,
            pagination_token: None,
        }
    }

    #[async_trait]
    impl AsyncRpc for Rows {
        async fn get_shielded_transactions_by_tags(
            &self,
            tags: Vec<[u8; 32]>,
            _pagination_token: Option<PaginationToken>,
            _limit: Option<u32>,
            filters: HistoryFilters,
            _config: Option<IndexerRpcConfig>,
        ) -> Result<GetShieldedTransactionsByTagsResponse, ClientError> {
            let page = self.page(&filters, |tx| {
                tx.output_slots
                    .iter()
                    .any(|slot| tags.contains(&slot.view_tag))
            });
            self.served.lock().unwrap().tagged += served(&page);
            Ok(page)
        }

        async fn get_shielded_transactions_by_ring(
            &self,
            options: RingHistoryOptions,
            _config: Option<IndexerRpcConfig>,
        ) -> Result<GetShieldedTransactionsByTagsResponse, ClientError> {
            Ok(self.page(&options.filters, |tx| {
                tx.ring_program_id == Some(options.ring_program_id)
            }))
        }

        async fn get_shielded_transactions_by_nullifiers(
            &self,
            nullifiers: Vec<[u8; 32]>,
            _pagination_token: Option<PaginationToken>,
            _limit: Option<u32>,
            filters: HistoryFilters,
            _config: Option<IndexerRpcConfig>,
        ) -> Result<GetShieldedTransactionsByNullifiersResponse, ClientError> {
            let page = self.page(&filters, |tx| {
                tx.nullifiers.iter().any(|spent| nullifiers.contains(spent))
            });
            self.served.lock().unwrap().spent += served(&page);
            Ok(page)
        }
    }

    fn served(page: &GetShieldedTransactionsByTagsResponse) -> usize {
        page.data.iter().map(|item| item.events.len()).sum()
    }

    struct Decoys {
        decoy: ShieldedTransaction,
        read: Mutex<Vec<ViewTag>>,
    }

    #[async_trait]
    impl AsyncRpc for Decoys {
        async fn get_shielded_transactions_by_tags(
            &self,
            tags: Vec<[u8; 32]>,
            _pagination_token: Option<PaginationToken>,
            _limit: Option<u32>,
            _filters: HistoryFilters,
            _config: Option<IndexerRpcConfig>,
        ) -> Result<GetShieldedTransactionsByTagsResponse, ClientError> {
            let tag = *tags.last().unwrap();
            let mut read = self.read.lock().unwrap();
            read.push(tag);
            let mut decoy = self.decoy.clone();
            decoy.tx_signature = Signature::from([read.len() as u8; 64]);
            decoy.output_slots[0].view_tag = tag;
            let data = (read.len() <= 3).then(|| TransactionEvents {
                slot: decoy.slot,
                signature: decoy.tx_signature,
                events: vec![decoy],
            });
            Ok(terminal(self.decoy.slot, data.into_iter().collect()))
        }
    }

    /// Answers as its keypair does, except the merge output key it fails.
    struct FailingHolder(ShieldedKeypair);

    impl ShieldedKeys for FailingHolder {
        fn address(&self) -> Result<ShieldedAddress, TransactionError> {
            self.0.address()
        }

        fn viewing_public_keys(&self) -> Vec<X25519Pubkey> {
            self.0.viewing_public_keys()
        }

        fn decrypt(
            &self,
            requests: &[DecryptRequest<'_>],
        ) -> Result<Vec<Vec<u8>>, TransactionError> {
            self.0.decrypt(requests)
        }

        fn derive(&self, requests: &[DeriveRequest]) -> Result<Vec<[u8; 32]>, TransactionError> {
            if requests
                .iter()
                .any(|request| matches!(request, DeriveRequest::MergeOutputKey { .. }))
            {
                return Err(TransactionError::Keypair(KeypairError::Poseidon(1)));
            }
            self.0.derive(requests)
        }

        fn transaction_keys(
            &self,
            requests: &[TransactionKeyRequest],
        ) -> Result<Vec<ViewingKey>, TransactionError> {
            self.0.transaction_keys(requests)
        }
    }

    impl RingKeys for FailingHolder {
        fn ring_delivery_secrets(
            &self,
            requests: &[RingDeliveryRequest],
        ) -> Result<Vec<[u8; 32]>, RingKeyError> {
            self.0.ring_delivery_secrets(requests)
        }

        fn view_tags(
            &self,
            requests: &[ViewTagRequest],
        ) -> Result<Vec<Vec<ViewTag>>, RingKeyError> {
            self.0.view_tags(requests)
        }
    }

    fn assets() -> RingAssets {
        RingAssets::new([]).unwrap()
    }

    fn hashes(notes: &[WalletUtxo]) -> Vec<[u8; 32]> {
        notes.iter().map(|note| note.utxo_hash).collect()
    }

    /// A row with no transaction key or salt, spending `first`.
    fn merge_row(slot: OutputSlot, first: [u8; 32]) -> ShieldedTransaction {
        ShieldedTransaction {
            tx_signature: Signature::from([first[0]; 64]),
            slot: 2,
            event_index: Some(0),
            tx_viewing_pk: None,
            salt: None,
            output_slots: vec![slot],
            messages: Vec::new(),
            nullifiers: vec![first],
            proofless: false,
            ring_config: None,
            ring_program_id: Some(RING),
        }
    }

    fn output_context(hash: [u8; 32]) -> OutputContext {
        OutputContext {
            hash,
            tree_id: TREE,
            leaf_index: 0,
        }
    }

    fn merge_payload(key: &[u8; 32], published: [u8; 32], mint: Mint) -> Vec<u8> {
        let salt = [8; 16];
        let ciphertext = MergeOutputPlaintext {
            amount: AMOUNT,
            mint: mint.asset,
        }
        .encrypt(key, &salt)
        .unwrap();
        encode_merge_output_data(MergeOutputDataRef {
            salt: &salt,
            ciphertext: &ciphertext,
            prefix: &[published],
        })
    }

    struct ProvenMerge {
        /// Enters the commitment, the proof holds the published value to it.
        committed: [u8; 32],
        published: [u8; 32],
    }

    impl ProvenMerge {
        /// The row of `merge_ring` under `owner`'s nonzero key and the utxo hash it commits.
        fn row(self, owner: &ShieldedKeypair, first: [u8; 32]) -> ([u8; 32], ShieldedTransaction) {
            self.row_under(owner, first, Mint::SOL)
        }

        fn row_under(
            self,
            owner: &ShieldedKeypair,
            first: [u8; 32],
            mint: Mint,
        ) -> ([u8; 32], ShieldedTransaction) {
            let address = owner.shielded_address().unwrap();
            let blinding = merge_output_blinding(&owner.nullifier_key, &first).unwrap();
            let hash = Utxo {
                asset: mint,
                ..ring_note(&address, blinding)
            }
            .hash(&address.nullifier_pubkey, &[0; 32], &self.committed, TREE)
            .unwrap();
            let key = merge_output_key(&owner.nullifier_key, &first).unwrap();
            let slot = OutputSlot {
                view_tag: first,
                output_context: output_context(hash),
                payload: merge_payload(&key, self.published, mint),
            };
            (hash, merge_row(slot, first))
        }

        /// The utxo hash the row commits and what its owner opens from the row.
        fn opened(self) -> ([u8; 32], Vec<[u8; 32]>) {
            let owner = wallet(7);
            let (hash, row) = self.row(&owner, [0x11; 32]);
            let opened = RingMerges::among(vec![row])
                .open(&owner, &assets())
                .unwrap();
            (hash, hashes(&opened.utxos))
        }
    }

    /// The blinding of `payment_event(_, 0)`.
    const PAYMENT_BLINDING: [u8; 32] = [0x13; 32];

    /// One delivered payment, every event shares one signature.
    fn payment_event(recipient: &ShieldedKeypair, event_index: u16) -> ShieldedTransaction {
        Payment {
            slot: 3,
            event_index,
            mint: Mint::SOL,
        }
        .row(recipient)
    }

    /// Events at one slot share its signature and first nullifier.
    struct Payment {
        slot: u64,
        event_index: u16,
        mint: Mint,
    }

    impl Payment {
        fn row(self, recipient: &ShieldedKeypair) -> ShieldedTransaction {
            self.sealed(recipient, [9; 16])
        }

        fn sealed(self, recipient: &ShieldedKeypair, salt: [u8; 16]) -> ShieldedTransaction {
            let address = recipient.shielded_address().unwrap();
            let tx_key = ViewingKey::new();
            let first_nullifier = [0x1e + self.slot as u8; 32];
            let view = recipient.viewing_pubkey();
            let secret = DeliveredSlot {
                agreement: &tx_key.ecdh(&view).unwrap(),
                tx_viewing_pk: tx_key.pubkey().as_bytes(),
                recipient_viewing_pk: view.as_bytes(),
                salt: &salt,
                output_index: 0,
                first_nullifier: &first_nullifier,
            }
            .secret()
            .unwrap();
            let blinding = [0x10 + self.slot as u8 + self.event_index as u8; 32];
            let hash = Utxo {
                asset: self.mint,
                ..ring_note(&address, blinding)
            }
            .hash(&address.nullifier_pubkey, &[0; 32], &[0; 32], TREE)
            .unwrap();
            let body = RecipientBody {
                record: &OutputRecord {
                    kind: RecordKind::Ring,
                    amount: AMOUNT,
                    owner_key: address.signing_pubkey.confidential_view_tag().unwrap(),
                    mint: self.mint.asset.to_bytes(),
                    blinding,
                    key: zolana_ring_transaction::record_key(
                        RecordKind::Ring,
                        address.nullifier_pubkey,
                    ),
                    ..OutputRecord::default()
                },
                form: RecordForm::default(),
                payload: None,
            }
            .seal(&secret)
            .unwrap();
            ShieldedTransaction {
                slot: self.slot,
                tx_signature: Signature::from([self.slot as u8; 64]),
                event_index: Some(self.event_index),
                tx_viewing_pk: Some(tx_key.pubkey()),
                salt: Some(salt),
                output_slots: vec![OutputSlot {
                    view_tag: bootstrap_slot_tag(view.u()),
                    output_context: output_context(hash),
                    payload: encode_ring_body_output(&body, &[]).unwrap(),
                }],
                messages: Vec::new(),
                nullifiers: vec![first_nullifier],
                proofless: false,
                ring_config: None,
                ring_program_id: Some(RING),
            }
        }
    }

    /// Spends `nullifier` at `slot` and publishes no output, no tag of the wallet finds it.
    fn spend_row(nullifier: [u8; 32], slot: u64) -> ShieldedTransaction {
        ShieldedTransaction {
            tx_signature: Signature::from([0x50 + slot as u8; 64]),
            slot,
            output_slots: Vec::new(),
            ..merge_row(
                OutputSlot {
                    view_tag: [0; 32],
                    output_context: output_context([0; 32]),
                    payload: Vec::new(),
                },
                nullifier,
            )
        }
    }

    /// Registered after the first payment under it.
    const LATE: Mint = Mint {
        asset: Address::new_from_array([0x44; 32]),
        asset_id: 5,
    };

    fn ledger(owner: &ShieldedKeypair) -> AnonymousWallet {
        AnonymousWallet::new(ViewingHistory::new(owner.viewing_pubkey(), 0))
    }

    /// Stores one sync and returns the unregistered mints it met.
    async fn absorb_sync(
        scan: &RingConfidentialScan<'_, ShieldedKeypair>,
        indexer: &Rows,
        ledger: &mut AnonymousWallet,
    ) -> BTreeSet<Address> {
        let chain = WalletChain::new(indexer.rows.clone());
        let sources = RingWalletSources {
            indexer,
            origin: &chain,
        };
        let commit = scan.sync(&sources, ledger, &[]).await.unwrap();
        let unknown = commit.decrypted().unknown_mints.clone();
        ledger.absorb(commit).unwrap();
        unknown
    }

    #[tokio::test]
    async fn a_finalized_snapshot_defers_a_payment_and_its_spend_until_the_next_sync() {
        let owner = wallet(7);
        let assets = assets();
        let scan = RingConfidentialScan::new(&owner, &assets);
        let first = payment_event(&owner, 0);
        let next = Payment {
            slot: 7,
            event_index: 0,
            mint: Mint::SOL,
        }
        .row(&owner);
        let mut stored = ledger(&owner);
        let received = Rows::of(vec![first.clone()]);
        absorb_sync(&scan, &received, &mut stored).await;
        let spend = spend_row(stored.notes()[0].nullifier, 7);
        let indexer = Rows::of(vec![first.clone(), next.clone(), spend.clone()]);
        let mut origin = WalletChain::new(vec![first, next.clone(), spend]);
        origin.finalized = 5;
        let sources = RingWalletSources {
            indexer: &indexer,
            origin: &origin,
        };
        let update = scan
            .sync(&sources, &stored, core::slice::from_ref(&next))
            .await
            .unwrap();
        stored.absorb(update).unwrap();
        assert_eq!(stored.notes().len(), 1);
        assert!(!stored.is_spent(&stored.notes()[0].nullifier));
        assert_eq!(stored.history().current().tag_position(), Some(5));
        origin.finalized = 7;
        let update = scan
            .sync(
                &RingWalletSources {
                    indexer: &indexer,
                    origin: &origin,
                },
                &stored,
                &[],
            )
            .await
            .unwrap();
        stored.absorb(update).unwrap();
        assert_eq!(stored.notes().len(), 2);
        assert!(stored.is_spent(&stored.notes()[0].nullifier));
        assert_eq!(stored.history().current().tag_position(), Some(7));
    }

    #[tokio::test]
    async fn an_omitted_zero_salt_opens_the_finalized_payment() {
        let owner = wallet(7);
        let assets = assets();
        let scan = RingConfidentialScan::new(&owner, &assets);
        let payment = Payment {
            slot: 3,
            event_index: 0,
            mint: Mint::SOL,
        }
        .sealed(&owner, [0; 16]);
        let mut origin = WalletChain::new(vec![payment.clone()]);
        origin.finalized = payment.slot;
        let indexer = Rows::of(vec![ShieldedTransaction {
            salt: None,
            ..payment
        }]);
        let sources = RingWalletSources {
            indexer: &indexer,
            origin: &origin,
        };
        let update = scan.sync(&sources, &ledger(&owner), &[]).await.unwrap();
        assert_eq!(update.decrypted().utxos.len(), 1);
        let recovered = scan.full_scan(&sources, RING).await.unwrap();
        let [note] = recovered.owned.owned.utxos.as_slice() else {
            panic!("expected one recovered note");
        };
        assert_eq!(note.utxo_hash, update.decrypted().utxos[0].utxo_hash);
    }

    #[tokio::test]
    async fn an_unconfirmed_nullifier_cannot_spend_a_wallet_note() {
        let owner = wallet(7);
        let assets = assets();
        let scan = RingConfidentialScan::new(&owner, &assets);
        let payment = payment_event(&owner, 0);
        let mut stored = ledger(&owner);
        let indexer = Rows::of(vec![payment.clone()]);
        absorb_sync(&scan, &indexer, &mut stored).await;
        let nullifier = stored.notes()[0].nullifier;
        let (_, mut merge) = ProvenMerge {
            committed: [0; 32],
            published: [0; 32],
        }
        .row(&owner, nullifier);
        merge.slot = 7;
        let mut wrong_body = merge.clone();
        wrong_body.output_slots[0].payload.clear();
        let foreign = ShieldedTransaction {
            ring_program_id: Some(Address::new_unique()),
            ..spend_row(nullifier, 8)
        };
        let origin = WalletChain::new(vec![
            payment,
            merge,
            foreign.clone(),
            spend_row([0x0a; 32], 7),
        ]);
        let mut wrong_ring = spend_row(nullifier, 7);
        wrong_ring.ring_program_id = None;
        for row in [spend_row(nullifier, 7), wrong_ring, wrong_body, foreign] {
            let indexer = Rows::of(vec![row]);
            let read = scan
                .sync(
                    &RingWalletSources {
                        indexer: &indexer,
                        origin: &origin,
                    },
                    &stored,
                    &[],
                )
                .await;
            assert!(!read
                .unwrap()
                .decrypted()
                .spent_nullifiers
                .contains(&nullifier));
            assert!(!stored.is_spent(&nullifier));
        }
    }

    #[tokio::test]
    async fn a_discarded_tag_match_cannot_admit_an_unrelated_sibling() {
        let owner = wallet(7);
        let assets = assets();
        let scan = RingConfidentialScan::new(&owner, &assets);
        let mut first = payment_event(&wallet(8), 0);
        let mut second = payment_event(&owner, 1);
        second.output_slots[0].view_tag = [0x0a; 32];
        let origin = WalletChain::new(vec![first.clone(), second.clone()]);
        first.output_slots[0].view_tag = bootstrap_slot_tag(owner.viewing_pubkey().u());
        let indexer = Rows::of(vec![first, second]);
        let update = scan
            .sync(
                &RingWalletSources {
                    indexer: &indexer,
                    origin: &origin,
                },
                &ledger(&owner),
                &[],
            )
            .await
            .unwrap();
        assert!(update.decrypted().utxos.is_empty());
    }

    #[tokio::test]
    async fn a_spend_query_checks_the_match_once_per_transaction_group() {
        let owner = wallet(7);
        let assets = assets();
        let scan = RingConfidentialScan::new(&owner, &assets);
        let mut stored = ledger(&owner);
        let payment = payment_event(&owner, 0);
        absorb_sync(&scan, &Rows::of(vec![payment.clone()]), &mut stored).await;
        let nullifier = stored.notes()[0].nullifier;
        let spend = spend_row(nullifier, 7);
        let mut sibling = spend.clone();
        sibling.event_index = Some(1);
        sibling.nullifiers = vec![[0x0a; 32]];
        sibling.ring_program_id = None;
        let indexer = Rows::of(vec![spend.clone(), sibling.clone()]);
        let origin = WalletChain::new(vec![payment, spend]);
        let update = scan
            .sync(
                &RingWalletSources {
                    indexer: &indexer,
                    origin: &origin,
                },
                &stored,
                &[],
            )
            .await
            .unwrap();
        assert!(update.decrypted().spent_nullifiers.contains(&nullifier));

        let extra = Rows {
            ignore_selector: true,
            ..Rows::of(vec![sibling])
        };
        assert!(IndexerReads::configured(&extra, None)
            .spends(&[nullifier])
            .await
            .is_err());
    }

    #[tokio::test]
    async fn a_restarted_sync_reads_no_committed_row_and_a_new_payment_and_spend_once() {
        let owner = wallet(7);
        let assets = assets();
        let scan = RingConfidentialScan::new(&owner, &assets);
        let first = payment_event(&owner, 0);
        let mut indexer = Rows::of(vec![first.clone()]);
        let mut stored = ledger(&owner);
        absorb_sync(&scan, &indexer, &mut stored).await;
        let held = stored.notes()[0].clone();
        assert_eq!(held.utxo_hash, first.output_slots[0].output_context.hash);
        assert_eq!(stored.history().current().tag_position(), Some(3));
        assert_eq!(
            indexer.take_served(),
            Served {
                tagged: 1,
                spent: 0
            }
        );

        let mut restarted = AnonymousWallet::from_json(&stored.to_json()).unwrap();
        absorb_sync(&scan, &indexer, &mut restarted).await;
        assert_eq!(indexer.take_served(), Served::default());
        assert_eq!(restarted, stored);

        let second = Payment {
            slot: 5,
            event_index: 0,
            mint: Mint::SOL,
        }
        .row(&owner);
        indexer
            .rows
            .extend([second.clone(), spend_row(held.nullifier, 5)]);
        absorb_sync(&scan, &indexer, &mut restarted).await;
        assert_eq!(
            indexer.take_served(),
            Served {
                tagged: 1,
                spent: 1
            }
        );
        assert_eq!(restarted.history().current().tag_position(), Some(5));
        let states: Vec<_> = restarted
            .notes()
            .iter()
            .map(|note| (note.utxo_hash, restarted.note_state(note)))
            .collect();
        assert_eq!(
            states,
            [
                (held.utxo_hash, NoteState::Spent),
                (
                    second.output_slots[0].output_context.hash,
                    NoteState::Spendable
                ),
            ]
        );

        absorb_sync(&scan, &indexer, &mut restarted).await;
        assert_eq!(indexer.take_served(), Served::default());
    }

    #[tokio::test]
    async fn a_pending_mint_waits_in_the_ledger_and_registers_with_no_history_read() {
        let owner = wallet(7);
        let row = Payment {
            slot: 3,
            event_index: 0,
            mint: LATE,
        }
        .row(&owner);
        let hash = row.output_slots[0].output_context.hash;
        let indexer = Rows::of(vec![row]);
        let (unregistered, registered) = (assets(), RingAssets::new([LATE]).unwrap());
        let mut stored = ledger(&owner);
        let unknown = absorb_sync(
            &RingConfidentialScan::new(&owner, &unregistered),
            &indexer,
            &mut stored,
        )
        .await;
        assert_eq!(unknown, BTreeSet::from([LATE.asset]));
        assert!(stored.notes().is_empty());
        assert_eq!(stored.pending_notes()[0].utxo_hash(), hash);

        indexer.take_served();
        absorb_sync(
            &RingConfidentialScan::new(&owner, &registered),
            &indexer,
            &mut stored,
        )
        .await;
        assert_eq!(indexer.take_served(), Served::default());
        assert!(stored.notes().is_empty());

        stored.resolve_pending(&registered);
        assert!(stored.pending_notes().is_empty());
        let owned = verify_ring_owned(&owner, &stored.decrypted())
            .unwrap()
            .owned;
        assert_eq!(hashes(&owned.utxos), [hash]);
        assert_eq!(owned.utxos[0].utxo.asset, LATE);
    }

    #[tokio::test]
    async fn a_merge_under_an_unregistered_mint_reads_its_spend_again_until_the_mint_registers() {
        let owner = wallet(7);
        let (unregistered, registered) = (assets(), RingAssets::new([LATE]).unwrap());
        let mut indexer = Rows::of(vec![Payment {
            slot: 3,
            event_index: 0,
            mint: LATE,
        }
        .row(&owner)]);
        let mut stored = ledger(&owner);
        let late_scan = RingConfidentialScan::new(&owner, &registered);
        absorb_sync(&late_scan, &indexer, &mut stored).await;
        let held = stored.notes()[0].clone();
        let (merged, merge) = ProvenMerge {
            committed: [0; 32],
            published: [0; 32],
        }
        .row_under(&owner, held.nullifier, LATE);
        indexer.rows.push(merge);
        indexer.take_served();

        let stale_scan = RingConfidentialScan::new(&owner, &unregistered);
        for _ in 0..2 {
            let unknown = absorb_sync(&stale_scan, &indexer, &mut stored).await;
            assert_eq!(unknown, BTreeSet::from([LATE.asset]));
            assert_eq!(
                indexer.take_served(),
                Served {
                    tagged: 0,
                    spent: 1
                }
            );
            assert_eq!(stored.note_state(&held), NoteState::Spent);
            assert_eq!(hashes(stored.notes()), [held.utxo_hash]);
        }

        let lagging = Rows::of(vec![indexer.rows[0].clone()]);
        absorb_sync(&late_scan, &lagging, &mut stored).await;
        assert_eq!(lagging.take_served(), Served::default());
        assert!(stored.merge_retries().contains(&held.nullifier));

        absorb_sync(&late_scan, &indexer, &mut stored).await;
        assert_eq!(
            indexer.take_served(),
            Served {
                tagged: 0,
                spent: 1
            }
        );
        assert_eq!(hashes(stored.notes()), [held.utxo_hash, merged]);
        assert!(stored.merge_retries().is_empty());

        absorb_sync(&late_scan, &indexer, &mut stored).await;
        assert_eq!(indexer.take_served(), Served::default());
    }

    #[tokio::test]
    async fn a_sync_read_before_another_commit_is_refused_whole() {
        let owner = wallet(7);
        let assets = assets();
        let scan = RingConfidentialScan::new(&owner, &assets);
        let indexer = Rows::of(vec![payment_event(&owner, 0)]);
        let mut stored = ledger(&owner);
        let (first, stale) = (
            scan.sync(
                &RingWalletSources {
                    indexer: &indexer,
                    origin: &WalletChain::new(indexer.rows.clone()),
                },
                &stored,
                &[],
            )
            .await
            .unwrap(),
            scan.sync(
                &RingWalletSources {
                    indexer: &indexer,
                    origin: &WalletChain::new(indexer.rows.clone()),
                },
                &stored,
                &[],
            )
            .await
            .unwrap(),
        );
        stored.absorb(first).unwrap();
        let committed = stored.clone();
        assert!(matches!(
            stored.absorb(stale),
            Err(AnonymousError::ScanHistoryChanged)
        ));
        assert_eq!(stored, committed);
    }

    #[tokio::test]
    async fn a_held_key_absent_from_the_ledger_refuses_the_sync() {
        let (owner, other) = (wallet(7), wallet(8));
        let assets = assets();
        let refused = RingConfidentialScan::new(&owner, &assets)
            .sync(
                &RingWalletSources {
                    indexer: &Rows::default(),
                    origin: &WalletChain::new(vec![]),
                },
                &ledger(&other),
                &[],
            )
            .await;
        assert!(matches!(refused, Err(AnonymousError::HeldKeyNotInHistory)));
    }

    #[tokio::test]
    async fn a_relabelled_opening_cannot_commit_a_note_or_advance_a_tag() {
        let owner = wallet(7);
        let assets = assets();
        let stored = ledger(&owner);
        let scan = RingConfidentialScan::new(&owner, &assets);
        let genuine = payment_event(&owner, 0);
        let origin = WalletChain::new(vec![genuine.clone()]);
        let mut relabelled = genuine.clone();
        relabelled.output_slots[0].view_tag = owner
            .view_tags(&[ViewTagRequest {
                viewing_pubkey: owner.viewing_pubkey(),
                stream: ViewTagStream::Request,
                indices: TAG_WINDOW - 1..TAG_WINDOW,
            }])
            .unwrap()[0][0];
        let wrong_index = ShieldedTransaction {
            event_index: Some(1),
            ..genuine.clone()
        };
        let wrong_signature = ShieldedTransaction {
            tx_signature: Signature::from([99; 64]),
            ..genuine.clone()
        };
        for row in [relabelled.clone(), wrong_index] {
            let indexer = Rows::of(vec![row]);
            let sources = RingWalletSources {
                indexer: &indexer,
                origin: &origin,
            };
            let update = scan.sync(&sources, &stored, &[]).await.unwrap();
            assert!(update.decrypted().utxos.is_empty());
        }
        let indexer = Rows::of(vec![wrong_signature]);
        let failed = scan
            .sync(
                &RingWalletSources {
                    indexer: &indexer,
                    origin: &origin,
                },
                &stored,
                &[],
            )
            .await;
        assert!(
            matches!(failed, Err(AnonymousError::WalletOrigin(error)) if matches!(*error, crate::AuditError::Unavailable { .. }))
        );
        assert_eq!(stored.history().current().tag_position(), None);

        let indexer = Rows::of(vec![genuine]);
        let sources = RingWalletSources {
            indexer: &indexer,
            origin: &origin,
        };
        let update = scan.sync(&sources, &stored, &[relabelled]).await.unwrap();
        assert_eq!(update.decrypted().utxos.len(), 1);
    }

    #[tokio::test]
    async fn a_decoy_under_the_highest_listed_tag_moves_no_counter_and_the_sync_reads_once() {
        let owner = wallet(7);
        let assets = assets();
        let indexer = Decoys {
            decoy: payment_event(&wallet(8), 0),
            read: Mutex::default(),
        };
        let mut stored = ledger(&owner);
        let scan = RingConfidentialScan::new(&owner, &assets);
        let sources = RingWalletSources {
            indexer: &indexer,
            origin: &WalletChain::new(vec![]),
        };
        let commit = scan.sync(&sources, &stored, &[]).await.unwrap();
        stored.absorb(commit).unwrap();
        let entry = stored.history().current();
        assert_eq!(entry.tx_count(), 0);
        assert_eq!(entry.request_count(), 0);
        let highest = owner
            .view_tags(&[ViewTagRequest {
                viewing_pubkey: owner.viewing_pubkey(),
                stream: ViewTagStream::Request,
                indices: TAG_WINDOW - 1..TAG_WINDOW,
            }])
            .unwrap();
        assert_eq!(*indexer.read.lock().unwrap(), highest[0]);
    }

    /// `merge_ring` under a nonzero key, the proven encoding and its first nullifier tag.
    #[test]
    fn a_proven_ring_merge_opens_under_the_nullifier_secret() {
        let (hash, opened) = ProvenMerge {
            committed: [0; 32],
            published: [0; 32],
        }
        .opened();
        assert_eq!(opened, [hash]);
    }

    /// `merge.go` leaves the value free, the commitment holds it and the owner rebuilds from the row.
    #[test]
    fn a_relay_chosen_ring_data_hash_binds_the_commitment_and_stays_the_owners_note() {
        let chosen = [3; 32];
        let (hash, opened) = ProvenMerge {
            committed: chosen,
            published: chosen,
        }
        .opened();
        assert_eq!(opened, [hash]);
        let (_, unbound) = ProvenMerge {
            committed: chosen,
            published: [4; 32],
        }
        .opened();
        assert!(unbound.is_empty());
    }

    #[tokio::test]
    async fn a_poseidon_error_from_the_holder_fails_fetch_and_full_scan() {
        let holder = FailingHolder(wallet(7));
        let payment = payment_event(&holder.0, 0);
        let input = holder
            .0
            .nullifier(
                &payment.output_slots[0].output_context.hash,
                &PAYMENT_BLINDING,
            )
            .unwrap();
        let (_, merge) = ProvenMerge {
            committed: [0; 32],
            published: [0; 32],
        }
        .row(&holder.0, input);
        let indexer = Rows::of(vec![payment.clone(), merge]);
        let assets = assets();
        let scan = RingConfidentialScan::new(&holder, &assets);
        let refused = |error: AnonymousError| {
            matches!(
                error,
                AnonymousError::Transaction(TransactionError::Keypair(KeypairError::Poseidon(_)))
            )
        };
        let mut origin = WalletChain::new(indexer.rows.clone());
        origin.finalized = indexer.tip();
        let sources = RingWalletSources {
            indexer: &indexer,
            origin: &origin,
        };
        assert!(refused(
            scan.fetch(&sources, core::slice::from_ref(&payment))
                .await
                .err()
                .unwrap()
        ));
        assert!(refused(scan.full_scan(&sources, RING).await.err().unwrap()));
    }

    #[test]
    fn a_published_value_outside_the_field_skips_only_its_merge() {
        let owner = wallet(7);
        let (hash, good) = ProvenMerge {
            committed: [0; 32],
            published: [0; 32],
        }
        .row(&owner, [0x11; 32]);
        let (_, bad_ring_data) = ProvenMerge {
            committed: [0; 32],
            published: NOT_IN_FIELD,
        }
        .row(&owner, [0x12; 32]);
        let (_, mut bad_first) = ProvenMerge {
            committed: [0; 32],
            published: [0; 32],
        }
        .row(&owner, [0x13; 32]);
        bad_first.nullifiers[0] = NOT_IN_FIELD;
        let opened = RingMerges::among(vec![bad_ring_data, good, bad_first])
            .open(&owner, &assets())
            .unwrap();
        assert_eq!(hashes(&opened.utxos), [hash]);
    }

    #[tokio::test]
    async fn two_events_of_one_transaction_both_open_on_fetch() {
        let owner = wallet(7);
        let (first, second) = (payment_event(&owner, 0), payment_event(&owner, 1));
        let both = [
            first.output_slots[0].output_context.hash,
            second.output_slots[0].output_context.hash,
        ];
        let assets = assets();
        let notes = RingConfidentialScan::new(&owner, &assets)
            .fetch(
                &RingWalletSources {
                    indexer: &Rows::of(vec![first.clone(), second.clone()]),
                    origin: &WalletChain::new(vec![first.clone(), second]),
                },
                core::slice::from_ref(&first),
            )
            .await
            .unwrap();
        assert_eq!(hashes(&notes.owned.utxos), both);
    }

    #[tokio::test]
    async fn an_event_read_twice_stays_one_row() {
        let owner = wallet(7);
        let assets = assets();
        let first = payment_event(&owner, 0);
        let second = payment_event(&owner, 1);
        let indexer = Rows::of(vec![first.clone(), second.clone()]);
        let origin = WalletChain::new(indexer.rows.clone());
        let sources = RingWalletSources {
            indexer: &indexer,
            origin: &origin,
        };
        let notes = RingConfidentialScan::new(&owner, &assets)
            .fetch(&sources, &[first, second])
            .await
            .unwrap();
        assert_eq!(notes.owned.utxos.len(), 2);
    }

    #[tokio::test]
    async fn a_default_ring_decoy_cannot_admit_an_unqueried_ring_sibling() {
        let owner = wallet(7);
        let assets = assets();
        let scan = RingConfidentialScan::new(&owner, &assets);
        let mut sibling = payment_event(&owner, 0);
        sibling.output_slots[0].view_tag = [0x0a; 32];
        let origin = WalletChain::new(vec![sibling.clone()]);
        let mut decoy = payment_event(&wallet(8), 1);
        decoy.ring_program_id = None;
        decoy.output_slots[0].view_tag = bootstrap_slot_tag(owner.viewing_pubkey().u());
        let indexer = Rows::of(vec![sibling, decoy]);
        let update = scan
            .sync(
                &RingWalletSources {
                    indexer: &indexer,
                    origin: &origin,
                },
                &ledger(&owner),
                &[],
            )
            .await
            .unwrap();
        assert!(update.decrypted().utxos.is_empty());
    }

    #[tokio::test]
    async fn a_required_slot_above_finality_is_refused() {
        let owner = wallet(7);
        let assets = assets();
        let payment = Payment {
            slot: 7,
            event_index: 0,
            mint: Mint::SOL,
        }
        .row(&owner);
        let indexer = Rows::of(vec![payment.clone()]);
        let mut origin = WalletChain::new(vec![payment]);
        origin.finalized = 6;
        let read = RingConfidentialScan::new(&owner, &assets)
            .with_indexer_config(IndexerRpcConfig::at_slot(7))
            .sync(
                &RingWalletSources {
                    indexer: &indexer,
                    origin: &origin,
                },
                &ledger(&owner),
                &[],
            )
            .await;
        assert!(matches!(
            read,
            Err(AnonymousError::FinalityBehind {
                required: 7,
                finalized: 6
            })
        ));
    }

    #[tokio::test]
    async fn a_finalized_slot_below_the_stored_position_reads_nothing_and_keeps_the_position() {
        let owner = wallet(7);
        let assets = assets();
        let scan = RingConfidentialScan::new(&owner, &assets);
        let first = payment_event(&owner, 0);
        let indexer = Rows::of(vec![first.clone()]);
        let mut stored = ledger(&owner);
        absorb_sync(&scan, &indexer, &mut stored).await;
        assert_eq!(stored.history().current().tag_position(), Some(3));
        indexer.take_served();
        let mut origin = WalletChain::new(vec![first]);
        origin.finalized = 2;
        let update = scan
            .sync(
                &RingWalletSources {
                    indexer: &indexer,
                    origin: &origin,
                },
                &stored,
                &[],
            )
            .await
            .unwrap();
        let before = stored.clone();
        stored.absorb(update).unwrap();
        assert_eq!(stored, before);
        assert_eq!(indexer.take_served(), Served::default());
    }
}
