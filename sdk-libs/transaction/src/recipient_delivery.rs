//! Ring bodies and reply metadata, each under its own label over a CRDS slot secret.
//!
//! A ring body is the slot's proven record and its unproven payload, one stream. The proof binds the
//! record, its data hashes included, to the slot's opening and its ciphertext to the statement. The
//! payload holds the application data alone and stays the sender's word.

use custom_ring_interface::{RecordForm, RecordKind};
use solana_address::Address;
use spr_hasher::primitives::is_canonical_x25519_public_key;
use spr_interface::ZERO_NULLIFIER_PUBKEY;
use spr_keypair::{ShieldedAddress, X25519Keypair, X25519Pubkey};
use spr_transaction::{
    derive_output_blinding_seed, utxo::derive_transact_output_blinding, Blinding, Data, DataRecord,
    Mint, SppProofOutputUtxo, Utxo,
};
use zeroize::{Zeroize, Zeroizing};
use zolana_ring_keys::symmetric_apply_audit;
use zolana_ring_keys::OutputRecord;
use zolana_ring_keys::RecipientAppData;
use zolana_ring_keys::RecipientOutputForms;
use zolana_ring_keys::RecordKey;
use zolana_ring_keys::SlotSecret;
use zolana_ring_keys::RECIPIENT_BODY_LABEL;
use zolana_ring_keys::RECORD_ZERO_KEY_BIT;
use zolana_ring_keys::REPLY_LABEL;

use crate::{RingAssets, RingRailError};

/// `viewing_u || owner_key || nullifier_pk`.
const REPLY_HEAD_LEN: usize = 3 * 32;

/// Untrusted wallet hint, circuit proofs never constrain sender memo or reply metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderMemo {
    pub viewing_key: X25519Pubkey,
    pub owner_key: [u8; 32],
    pub nullifier_pk: [u8; 32],
    pub data: Data,
}

/// A decrypted reply, its sender claim stays unverified until the wallet confirms it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderMemoClaim(SenderMemo);

impl SenderMemoClaim {
    pub fn claimed(&self) -> &SenderMemo {
        &self.0
    }
}

impl SenderMemo {
    /// The head and the wincode of the data, no padding.
    pub(crate) fn encoded_len(&self) -> Result<usize, RingRailError> {
        let data = wincode::serialized_size(&self.data)
            .map_err(spr_transaction::TransactionError::from)?;
        usize::try_from(data)
            .map(|data| REPLY_HEAD_LEN + data)
            .map_err(|_| RingRailError::ReplyMetadataLength {
                reply_len: usize::MAX,
            })
    }

    fn encode(&self, reply_len: usize) -> Result<Zeroizing<Vec<u8>>, RingRailError> {
        self.data.validate()?;
        let data = Zeroizing::new(
            wincode::serialize(&self.data).map_err(spr_transaction::TransactionError::from)?,
        );
        if reply_len < REPLY_HEAD_LEN + data.len() {
            return Err(RingRailError::ReplyMetadataLength { reply_len });
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(reply_len));
        bytes.extend_from_slice(&self.viewing_key.u());
        bytes.extend_from_slice(&self.owner_key);
        bytes.extend_from_slice(&self.nullifier_pk);
        bytes.extend_from_slice(&data);
        bytes.resize(reply_len, 0);
        Ok(bytes)
    }

    /// A nonzero padding byte or a zero or non-canonical `viewing_u` opens nothing, as enrollment refuses it.
    fn decode(bytes: &[u8]) -> Option<Self> {
        let (viewing_u, rest) = bytes.split_first_chunk::<32>()?;
        if *viewing_u == [0; 32] || !is_canonical_x25519_public_key(viewing_u) {
            return None;
        }
        let (owner_key, rest) = rest.split_first_chunk::<32>()?;
        let (nullifier_pk, rest) = rest.split_first_chunk::<32>()?;
        let data: Data = wincode::deserialize(rest).ok()?;
        data.validate().ok()?;
        let used = usize::try_from(wincode::serialized_size(&data).ok()?).ok()?;
        if rest.get(used..)?.iter().any(|byte| *byte != 0) {
            return None;
        }
        Some(Self {
            viewing_key: X25519Pubkey::from_u(*viewing_u).ok()?,
            owner_key: *owner_key,
            nullifier_pk: *nullifier_pk,
            data,
        })
    }
}

/// A body its reader decrypted, the record still unchecked against the commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptedRecipientOutput {
    pub record: OutputRecord,
    pub payload: AppDataRead,
}

/// The unproven bytes past the record, a malformed one leaves the proven record whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppDataRead {
    /// A frame without data.
    Absent,
    Opened(RecipientAppData),
    Malformed,
}

/// The key a record of `kind` names for `nullifier_pk`, a ring output's nonzero key stays unpublished.
pub fn record_key(kind: RecordKind, nullifier_pk: [u8; 32]) -> RecordKey {
    match kind {
        RecordKind::Exit => carried_key(nullifier_pk),
        _ if nullifier_pk == ZERO_NULLIFIER_PUBKEY => RecordKey::Zero,
        RecordKind::Ring | RecordKind::Dummy => RecordKey::Unpublished,
    }
}

/// The key of an exit or merge record, the zero key named by its bit alone.
pub fn carried_key(nullifier_pk: [u8; 32]) -> RecordKey {
    if nullifier_pk == ZERO_NULLIFIER_PUBKEY {
        RecordKey::Zero
    } else {
        RecordKey::Carried(nullifier_pk)
    }
}

/// The nullifier key a reader rebuilds `record` under, `None` on a ring output under a nonzero key.
///
/// Readers take a ring output's nonzero key from the recipient's own address or the owner's
/// tracking leaf, never from the record.
pub fn published_nullifier_pk(record: &OutputRecord) -> Option<[u8; 32]> {
    match record.key {
        RecordKey::Zero => Some(ZERO_NULLIFIER_PUBKEY),
        RecordKey::Carried(key) => Some(key),
        RecordKey::Unpublished => None,
    }
}

/// One slot's record under the frame's form, then the payload padded to the frame's width.
#[must_use]
#[derive(Clone, Copy, Debug)]
pub struct RecipientOutput<'a> {
    pub record: &'a OutputRecord,
    pub form: RecordForm,
    /// The payload and the frame's width, absent on an exit and on a frame without data.
    pub payload: Option<(&'a RecipientAppData, usize)>,
}

impl RecipientOutput<'_> {
    /// One slot secret keys one body.
    pub fn encrypt(self, slot_secret: &SlotSecret) -> Result<Vec<u8>, RingRailError> {
        let mut buffer = Zeroizing::new(self.record.published(self.form));
        if let Some((payload, width)) = self.payload {
            let encoded = Zeroizing::new(payload.encode_padded(width)?);
            buffer.extend_from_slice(&encoded);
        }
        symmetric_apply_audit(slot_secret.as_bytes(), RECIPIENT_BODY_LABEL, &mut buffer)?;
        Ok(core::mem::take(&mut *buffer))
    }
}

/// The cipher is unauthenticated, only the commitment a reader rebuilds proves ownership.
pub fn decrypt_recipient_output(
    ciphertext: &[u8],
    slot_secret: &SlotSecret,
    form: RecordForm,
) -> Result<DecryptedRecipientOutput, RingRailError> {
    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    symmetric_apply_audit(slot_secret.as_bytes(), RECIPIENT_BODY_LABEL, &mut plaintext)?;
    let kind = match plaintext.first() {
        Some(kind) if kind & !RECORD_ZERO_KEY_BIT == RecordKind::Exit as u8 => RecordKind::Exit,
        _ => RecordKind::Ring,
    };
    let (record, payload) = plaintext
        .split_at_checked(form.published_len(kind))
        .ok_or(custom_ring_interface::CustomRingError::RingTransactLength)?;
    Ok(DecryptedRecipientOutput {
        record: OutputRecord::decode(record, form)?,
        payload: if payload.is_empty() {
            AppDataRead::Absent
        } else {
            RecipientAppData::decode(payload).map_or(AppDataRead::Malformed, AppDataRead::Opened)
        },
    })
}

/// The application data `output` sends beside its record.
pub(crate) fn recipient_app_data(output: &SppProofOutputUtxo) -> RecipientAppData {
    RecipientAppData {
        data: output.data.utxo_data().unwrap_or_default().to_vec(),
    }
}

/// Shares slot `i`'s secret, its own label keeps the body's counter from restarting.
pub fn encrypt_sender_memo(
    memo: &SenderMemo,
    memo_len: usize,
    slot_secret: &SlotSecret,
) -> Result<Vec<u8>, RingRailError> {
    apply_sender_memo_stream(memo.encode(memo_len)?, slot_secret)
}

/// The reply bytes of a slot that names no sender. Its zero `viewing_u` never decodes, where
/// random bytes would decode as a reply by chance.
pub(crate) fn encrypt_empty_sender_memo(
    memo_len: usize,
    slot_secret: &SlotSecret,
) -> Result<Vec<u8>, RingRailError> {
    apply_sender_memo_stream(Zeroizing::new(vec![0; memo_len]), slot_secret)
}

fn apply_sender_memo_stream(
    mut bytes: Zeroizing<Vec<u8>>,
    slot_secret: &SlotSecret,
) -> Result<Vec<u8>, RingRailError> {
    symmetric_apply_audit(slot_secret.as_bytes(), REPLY_LABEL, &mut bytes)?;
    Ok(core::mem::take(&mut *bytes))
}

/// `None` on a slot that names no sender.
pub fn decrypt_sender_memo(
    ciphertext: &[u8],
    slot_secret: &SlotSecret,
) -> Result<Option<SenderMemoClaim>, RingRailError> {
    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    symmetric_apply_audit(slot_secret.as_bytes(), REPLY_LABEL, &mut plaintext)?;
    Ok(SenderMemo::decode(&plaintext).map(SenderMemoClaim))
}

/// One published anonymous output, rebuilt from a body and the reader's keys.
#[derive(Clone, Copy, Debug)]
pub struct AnonymousOutput<'a> {
    pub owner: &'a ShieldedAddress,
    pub assets: &'a RingAssets,
    pub ring: Address,
    pub tree_id: u16,
    pub utxo_hash: &'a [u8; 32],
}

/// A note its reader rebuilt, a match establishes ownership.
#[derive(Clone, PartialEq, Eq)]
pub struct DecryptedUtxo {
    pub utxo: Utxo,
    /// The reader's own key or the zero key, the owner spends the note once that key is its registered one.
    pub nullifier_pk: [u8; 32],
    pub data_hash: Option<[u8; 32]>,
    pub ring_data_hash: Option<[u8; 32]>,
}

zolana_ring_keys::redacted_debug!(DecryptedUtxo {
    shown: [nullifier_pk, data_hash, ring_data_hash],
    hidden: [utxo],
});

/// A body whose rebuilt commitment names the reader.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecryptedOutput {
    Note(DecryptedUtxo),
    /// The commitment rebuilds under a mint the registry does not name, `utxo` holds its asset id at zero.
    UnknownMint(DecryptedUtxo),
}

/// `TXOB(first_nullifier, TXOS(first_nullifier, blinding_seed), position)` per output.
pub(crate) struct OutputBlindings {
    first_nullifier: [u8; 32],
    output_seed: Zeroizing<[u8; 32]>,
}

impl AnonymousOutput<'_> {
    /// Opens a body with no frame at hand, each form its length admits tried against the commitment.
    pub fn decrypt(
        &self,
        ciphertext: &[u8],
        slot_secret: &SlotSecret,
    ) -> Result<Option<DecryptedOutput>, RingRailError> {
        let mut without_data = None;
        for form in RecordForm::from_output_len(ciphertext.len()) {
            let Ok(output) = decrypt_recipient_output(ciphertext, slot_secret, form) else {
                continue;
            };
            // A form whose payload decodes wins, a malformed one still yields the note.
            match (self.decrypt_output(&output)?, &output.payload) {
                (Some(decrypted), AppDataRead::Malformed) => {
                    without_data = without_data.or(Some(decrypted));
                }
                (Some(decrypted), _) => return Ok(Some(decrypted)),
                (None, _) => {}
            }
        }
        Ok(without_data)
    }

    /// `None` unless the record names the reader as a ring output's owner and the commitment rebuilds
    /// from the record's proven hashes under the reader's own key, or the zero key the record's kind names.
    fn decrypt_output(
        &self,
        output: &DecryptedRecipientOutput,
    ) -> Result<Option<DecryptedOutput>, RingRailError> {
        let record = &output.record;
        if record.kind != RecordKind::Ring
            || record.owner_key != self.owner.signing_pubkey.confidential_view_tag()?
        {
            return Ok(None);
        }
        // No registry lookup, an owner not yet registered reads its note at once.
        let nullifier_pk = published_nullifier_pk(record).unwrap_or(self.owner.nullifier_pubkey);
        let mint = Address::new_from_array(record.mint);
        let asset = self.assets.by_mint(&mint);
        let published = |hash: [u8; 32]| Some(hash).filter(|hash| *hash != [0; 32]);
        let data_hash = published(record.data_hash);
        let ring_data_hash = published(record.ring_data_hash);
        // Data under a zero hash binds to no commitment, a lost payload leaves the note without it.
        let data = match (&output.payload, data_hash) {
            (AppDataRead::Opened(payload), Some(_)) => {
                Data::new(vec![DataRecord::UtxoData(payload.data.clone())])
            }
            _ => Data::default(),
        };
        let build_utxo = |asset: Mint| Utxo {
            owner: self.owner.signing_pubkey,
            asset,
            amount: record.amount,
            blinding: record.blinding,
            ring_program_id: Some(self.ring),
            data: data.clone(),
        };
        // The commitment reads the mint alone, the id only names a registered one.
        let mut probe = build_utxo(asset.unwrap_or(Mint {
            asset: mint,
            asset_id: 0,
        }));
        let rebuilds = probe
            .hash(
                &nullifier_pk,
                &record.data_hash,
                &record.ring_data_hash,
                self.tree_id,
            )
            .is_ok_and(|hash| hash == *self.utxo_hash);
        if !rebuilds {
            probe.blinding.zeroize();
            return Ok(None);
        }
        let decrypted = |utxo| DecryptedUtxo {
            utxo,
            nullifier_pk,
            data_hash,
            ring_data_hash,
        };
        Ok(Some(match asset {
            Some(_) => DecryptedOutput::Note(decrypted(probe)),
            None => DecryptedOutput::UnknownMint(decrypted(probe)),
        }))
    }
}

impl OutputBlindings {
    /// `blinding_seed` is the rail's `CRBS(tx_viewing_sk, salt)`.
    pub(crate) fn new(
        first_nullifier: &[u8; 32],
        blinding_seed: &[u8; 32],
    ) -> Result<Self, RingRailError> {
        Ok(Self {
            first_nullifier: *first_nullifier,
            output_seed: Zeroizing::new(derive_output_blinding_seed(
                first_nullifier,
                blinding_seed,
            )?),
        })
    }

    pub(crate) fn at(&self, position: u32) -> Result<Blinding, RingRailError> {
        Ok(derive_transact_output_blinding(
            &self.first_nullifier,
            &self.output_seed,
            position,
        )?)
    }
}

/// False for a low-order transaction key, every clamped secret refuses the same keys.
pub fn is_contributory(tx_viewing_pk: &X25519Pubkey) -> bool {
    X25519Keypair::from_bytes(&[0; 32])
        .ecdh(tx_viewing_pk)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use spr_keypair::{ShieldedKeypair, SigningKey};

    use super::*;

    const RING: Address = Address::new_from_array([42; 32]);
    const TREE: u16 = 7;
    const USDC: Mint = Mint {
        asset: Address::new_from_array([9; 32]),
        asset_id: 2,
    };
    const DATA_HASH: [u8; 32] = [1; 32];
    const RING_DATA_HASH: [u8; 32] = [2; 32];

    fn address(seed: u8) -> ShieldedAddress {
        ShieldedKeypair::from_keypair(SigningKey::from_ed25519_bytes(&[seed; 32]))
            .unwrap()
            .shielded_address()
            .unwrap()
    }

    fn record(
        owner: &ShieldedAddress,
        mint: Address,
        amount: u64,
        blinding: [u8; 32],
    ) -> OutputRecord {
        OutputRecord {
            kind: RecordKind::Ring,
            amount,
            owner_key: owner.signing_pubkey.confidential_view_tag().unwrap(),
            mint: mint.to_bytes(),
            blinding,
            key: record_key(RecordKind::Ring, owner.nullifier_pubkey),
            ..OutputRecord::default()
        }
    }

    #[test]
    fn decrypt_output_opens_under_own_or_zero_key_alone() {
        let owner = address(2);
        let blinding = [5; 32];
        let assets = RingAssets::new([USDC]).unwrap();
        let body = |key: RecordKey| DecryptedRecipientOutput {
            record: OutputRecord {
                key,
                ..record(&owner, USDC.asset, 9, blinding)
            },
            payload: AppDataRead::Absent,
        };
        let hash_under = |nullifier_pk: &[u8; 32]| {
            Utxo {
                owner: owner.signing_pubkey,
                asset: USDC,
                amount: 9,
                blinding,
                ring_program_id: Some(RING),
                data: Data::default(),
            }
            .hash(nullifier_pk, &[0; 32], &[0; 32], TREE)
            .unwrap()
        };
        let open = |hash: &[u8; 32], body: &DecryptedRecipientOutput| {
            AnonymousOutput {
                owner: &owner,
                assets: &assets,
                ring: RING,
                tree_id: TREE,
                utxo_hash: hash,
            }
            .decrypt_output(body)
            .unwrap()
        };
        for (key, published) in [
            (owner.nullifier_pubkey, RecordKey::Unpublished),
            (ZERO_NULLIFIER_PUBKEY, RecordKey::Zero),
        ] {
            assert!(matches!(
                open(&hash_under(&key), &body(published)),
                Some(DecryptedOutput::Note(DecryptedUtxo { nullifier_pk, .. })) if nullifier_pk == key
            ));
        }
        assert_eq!(
            open(&hash_under(&[0x11; 32]), &body(RecordKey::Unpublished)),
            None
        );
        assert_eq!(
            open(&hash_under(&owner.nullifier_pubkey), &body(RecordKey::Zero)),
            None
        );
    }

    #[test]
    fn data_note_rebuilds_with_malformed_payload_and_refuses_mismatched_hashes() {
        let owner = address(2);
        let blinding = [7; 32];
        let utxo = Utxo {
            owner: owner.signing_pubkey,
            asset: Mint::SOL,
            amount: 3,
            blinding,
            ring_program_id: Some(RING),
            data: Data::default(),
        };
        let hash = utxo
            .hash(&owner.nullifier_pubkey, &DATA_HASH, &RING_DATA_HASH, TREE)
            .unwrap();
        let assets = RingAssets::new([]).unwrap();
        let output = AnonymousOutput {
            owner: &owner,
            assets: &assets,
            ring: RING,
            tree_id: TREE,
            utxo_hash: &hash,
        };
        let base_record = OutputRecord {
            data_hash: DATA_HASH,
            ring_data_hash: RING_DATA_HASH,
            ..record(&owner, Mint::SOL.asset, 3, blinding)
        };
        let body = DecryptedRecipientOutput {
            record: base_record.clone(),
            payload: AppDataRead::Malformed,
        };
        let Some(DecryptedOutput::Note(note)) = output.decrypt_output(&body).unwrap() else {
            panic!("note expected")
        };
        assert_eq!(note.data_hash, Some(DATA_HASH));
        assert_eq!(note.ring_data_hash, Some(RING_DATA_HASH));
        assert_eq!(note.utxo.data, Data::default());
        for bad in [
            OutputRecord {
                data_hash: [3; 32],
                ..base_record.clone()
            },
            OutputRecord {
                ring_data_hash: [3; 32],
                ..base_record.clone()
            },
            OutputRecord {
                data_hash: [0; 32],
                ..base_record
            },
        ] {
            assert_eq!(
                output
                    .decrypt_output(&DecryptedRecipientOutput {
                        record: bad,
                        payload: AppDataRead::Absent,
                    })
                    .unwrap(),
                None
            );
        }
    }

    #[test]
    fn rebuilt_body_of_unregistered_mint_names_the_mint() {
        let owner = address(2);
        let mint = Address::new_from_array([0x44; 32]);
        let utxo = Utxo {
            owner: owner.signing_pubkey,
            asset: Mint::new(mint, 0),
            amount: 9,
            blinding: [5; 32],
            ring_program_id: Some(RING),
            data: Data::default(),
        };
        let hash = utxo
            .hash(&owner.nullifier_pubkey, &[0; 32], &[0; 32], TREE)
            .unwrap();
        let assets = RingAssets::new([USDC]).unwrap();
        let opened = AnonymousOutput {
            owner: &owner,
            assets: &assets,
            ring: RING,
            tree_id: TREE,
            utxo_hash: &hash,
        }
        .decrypt_output(&DecryptedRecipientOutput {
            record: record(&owner, mint, 9, [5; 32]),
            payload: AppDataRead::Absent,
        })
        .unwrap();
        assert!(matches!(
            opened,
            Some(DecryptedOutput::UnknownMint(DecryptedUtxo { utxo, .. })) if utxo.asset.asset == mint && utxo.amount == 9
        ));
    }

    #[test]
    fn body_with_data_under_zero_hash_opens_without_data() {
        let owner = address(1);
        let utxo = Utxo {
            owner: owner.signing_pubkey,
            asset: Mint::SOL,
            amount: 5,
            blinding: [7; 32],
            ring_program_id: Some(RING),
            data: Data::default(),
        };
        let hash = utxo
            .hash(&owner.nullifier_pubkey, &[0; 32], &[0; 32], TREE)
            .unwrap();
        let assets = RingAssets::new([]).unwrap();
        let output = AnonymousOutput {
            owner: &owner,
            assets: &assets,
            ring: RING,
            tree_id: TREE,
            utxo_hash: &hash,
        };
        let body = DecryptedRecipientOutput {
            record: record(&owner, Mint::SOL.asset, 5, [7; 32]),
            payload: AppDataRead::Opened(RecipientAppData {
                data: b"unbound".to_vec(),
            }),
        };
        let Some(DecryptedOutput::Note(opened)) = output.decrypt_output(&body).unwrap() else {
            panic!("note expected")
        };
        assert_eq!(opened.utxo, utxo);
    }
}
