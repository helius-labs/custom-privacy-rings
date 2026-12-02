use solana_address::Address;
use solana_signature::Signature;
use spr_client::{GetShieldedTransactionsByTagsResponse, OutputSlot};
use spr_hasher::primitives::is_canonical_bn254_scalar_be;
use spr_keypair::{PublicKey, ShieldedAddress};
use spr_transaction::{
    instructions::merge::MergeOutputPlaintext, DecryptionResult, DeriveRequest, Mint,
    OutputContext, ShieldedKeys, ShieldedTransaction, TransactionError, WalletUtxo,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use zolana_ring_keys::{ring_body_output, RingKeys};
use zolana_ring_transaction::{decrypt_sender_memo, DecryptedUtxo, RingAssets};

use crate::{
    anonymous::SenderClaim,
    delivered::{self, OpenedSlot},
    merge_audit::RingMergeBody,
    origin::ConfirmedEventKind,
    viewing_history::ViewingHistory,
    AnonymousError, FinalizedTransactionOrigin,
};

pub(crate) async fn verify_finalized_wallet_event<O: FinalizedTransactionOrigin + ?Sized>(
    origin: &O,
    row: &mut ShieldedTransaction,
) -> Result<Option<ConfirmedEventKind>, AnonymousError> {
    crate::origin::verify_finalized_event(origin, row)
        .await
        .map_err(|error| AnonymousError::WalletOrigin(Box::new(error)))
}

pub(crate) fn held_history_entries<K: RingKeys + ShieldedKeys + ?Sized>(
    keys: &K,
    history: &ViewingHistory,
) -> Result<Vec<usize>, AnonymousError> {
    let held = keys.viewing_public_keys();
    if held.iter().any(|key| history.entry(key).is_none()) {
        return Err(AnonymousError::HeldKeyNotInHistory);
    }
    Ok(history
        .entries()
        .iter()
        .enumerate()
        .filter(|(_, entry)| held.contains(&entry.viewing_pubkey()))
        .map(|(index, _)| index)
        .collect())
}

pub(crate) fn validate_page_events(
    page: &GetShieldedTransactionsByTagsResponse,
) -> Result<(), AnonymousError> {
    if page.data.iter().any(|row| {
        row.validate_events(|tx| (tx.slot, tx.tx_signature, tx.event_index))
            .is_err()
    }) {
        return Err(AnonymousError::InvalidHistoryPage);
    }
    Ok(())
}

pub(crate) fn decrypt_slot_sender_claim(
    slot: &OutputSlot,
    opened: &OpenedSlot,
) -> Result<Option<SenderClaim>, AnonymousError> {
    let Some((_, reply)) = ring_body_output(&slot.payload).filter(|(_, reply)| !reply.is_empty())
    else {
        return Ok(None);
    };
    Ok(
        decrypt_sender_memo(reply, &opened.secret)?.map(|claim| SenderClaim {
            utxo_hash: slot.output_context.hash,
            viewing_pubkey: opened.viewing_pubkey,
            claim,
        }),
    )
}

pub(crate) fn event_identity(tx: &ShieldedTransaction) -> (Signature, Option<u16>) {
    (tx.tx_signature, tx.event_index)
}

/// Refuses a first nullifier or ring data hash off the field before Poseidon runs.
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
            .filter_map(RingMergeBody::from_output_slot)
            .all(|body| is_canonical_bn254_scalar_be(&body.ring_data_hash))
}

pub(crate) struct MergeOutput<'t> {
    pub(crate) ring: Address,
    pub(crate) body: RingMergeBody,
    pub(crate) context: &'t OutputContext,
}

pub(crate) struct MergeKeys {
    pub(crate) owner: PublicKey,
    pub(crate) nullifier_pk: [u8; 32],
    pub(crate) key: [u8; 32],
    pub(crate) blinding: [u8; 32],
}

impl Drop for MergeKeys {
    fn drop(&mut self) {
        self.key.zeroize();
        self.blinding.zeroize();
    }
}

impl ZeroizeOnDrop for MergeKeys {}

impl MergeOutput<'_> {
    /// `None` under another wallet's secrets, only the commitment authenticates the cipher.
    pub(crate) fn rebuild(
        &self,
        keys: MergeKeys,
    ) -> Result<Option<DecryptedUtxo>, TransactionError> {
        let Ok(plaintext) = MergeOutputPlaintext::decrypt(&self.body.encrypted, &keys.key) else {
            return Ok(None);
        };
        let utxo = plaintext.into_utxo(
            keys.owner,
            Mint::new(plaintext.mint, 0),
            keys.blinding,
            Some(self.ring),
        );
        let hash = utxo.hash(
            &keys.nullifier_pk,
            &[0; 32],
            &self.body.ring_data_hash,
            self.context.tree_id,
        )?;
        Ok((hash == self.context.hash).then_some(DecryptedUtxo {
            utxo,
            nullifier_pk: keys.nullifier_pk,
            data_hash: None,
            ring_data_hash: Some(self.body.ring_data_hash),
        }))
    }
}

pub(crate) struct RebuiltMerge {
    pub(crate) first_nullifier: [u8; 32],
    pub(crate) utxo: DecryptedUtxo,
}

pub(crate) enum ResolvedMerge {
    Registered {
        first_nullifier: [u8; 32],
        utxo: WalletUtxo,
    },
    UnknownMint(WalletUtxo),
}

pub(crate) struct CandidateMerge<'t> {
    pub(crate) first_nullifier: [u8; 32],
    pub(crate) output: MergeOutput<'t>,
}

impl<'t> CandidateMerge<'t> {
    pub(crate) fn parse(tx: &'t ShieldedTransaction) -> Option<Self> {
        let [slot] = tx.output_slots.as_slice() else {
            return None;
        };
        if !is_ring_merge(tx) {
            return None;
        }
        Some(Self {
            first_nullifier: *tx.nullifiers.first()?,
            output: MergeOutput {
                ring: tx.ring_program_id?,
                body: RingMergeBody::from_output_slot(slot)?,
                context: &slot.output_context,
            },
        })
    }

    pub(crate) fn commitment(&self) -> &'t [u8; 32] {
        &self.output.context.hash
    }

    pub(crate) fn rebuild_for<K: ShieldedKeys + ?Sized>(
        &self,
        keys: &K,
        address: &ShieldedAddress,
    ) -> Result<Option<RebuiltMerge>, AnonymousError> {
        let first_nullifier = self.first_nullifier;
        let derived = Zeroizing::new(keys.derive(&[
            DeriveRequest::MergeOutputKey { first_nullifier },
            DeriveRequest::MergeOutputBlinding { first_nullifier },
        ])?);
        if derived.len() != 2 {
            return Err(TransactionError::IncompleteDerivation {
                got: derived.len(),
                want: 2,
            }
            .into());
        }
        let utxo = self.output.rebuild(MergeKeys {
            owner: address.signing_pubkey,
            nullifier_pk: address.nullifier_pubkey,
            key: derived[0],
            blinding: derived[1],
        })?;
        Ok(utxo.map(|utxo| RebuiltMerge {
            first_nullifier,
            utxo,
        }))
    }
}

pub(crate) fn resolve_merge_output(
    tx: &ShieldedTransaction,
    assets: &RingAssets,
    merge: RebuiltMerge,
) -> Result<ResolvedMerge, AnonymousError> {
    let RebuiltMerge {
        first_nullifier,
        mut utxo,
    } = merge;
    match assets.by_mint(&utxo.utxo.asset.asset) {
        Some(asset) => {
            utxo.utxo.asset = asset;
            let utxo = published_wallet_utxo(tx, 0, utxo)?;
            Ok(ResolvedMerge::Registered {
                first_nullifier,
                utxo,
            })
        }
        None => Ok(ResolvedMerge::UnknownMint(published_wallet_utxo(
            tx, 0, utxo,
        )?)),
    }
}

pub(crate) fn published_wallet_utxo(
    tx: &ShieldedTransaction,
    position: usize,
    utxo: DecryptedUtxo,
) -> Result<WalletUtxo, AnonymousError> {
    let context = &tx.output_slots[position].output_context;
    Ok(WalletUtxo {
        utxo: utxo.utxo,
        nullifier_pubkey: utxo.nullifier_pk,
        utxo_hash: context.hash,
        nullifier: [0; 32],
        tx_viewing_key: None,
        data_hash: utxo.data_hash,
        ring_data_hash: utxo.ring_data_hash,
        tree_id: context.tree_id,
        leaf_index: context.leaf_index,
        latest_tree_id: None,
        slot: tx.slot,
        tx_signature: tx.tx_signature,
        slot_index: u32::try_from(position).map_err(|_| TransactionError::TooManyOutputs)?,
    })
}

pub(crate) fn assign_and_append_nullifiers<K: ShieldedKeys + ?Sized>(
    keys: &K,
    decrypted: &mut DecryptionResult,
    mut found: Vec<WalletUtxo>,
) -> Result<(), AnonymousError> {
    if found.is_empty() {
        return Ok(());
    }
    delivered::assign_nullifiers(keys, &mut found)?;
    decrypted.utxos.extend(found);
    Ok(())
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
        if self.0.is_empty() {
            return Ok(opened);
        }
        let address = keys.address()?;
        let mut rebuilt = Vec::new();
        for tx in &self.0 {
            opened
                .spent_nullifiers
                .extend(tx.nullifiers.iter().copied());
            let Some(candidate) = CandidateMerge::parse(tx) else {
                continue;
            };
            let Some(merge) = candidate.rebuild_for(keys, &address)? else {
                continue;
            };
            match resolve_merge_output(tx, assets, merge)? {
                ResolvedMerge::Registered { utxo, .. } => rebuilt.push(utxo),
                ResolvedMerge::UnknownMint(utxo) => {
                    opened.unknown_mints.insert(utxo.utxo.asset.asset);
                }
            }
        }
        assign_and_append_nullifiers(keys, &mut opened, rebuilt)?;
        delivered::sort_by_publication(&mut opened.utxos);
        Ok(opened)
    }
}
