//! The records, envelopes and payloads of the auditor stream, mirror of `prover/circuits/audit`.
//!
//! The sealer and every reader share these codecs, a record decoded at another length or key bit opens to noise.

use custom_ring_interface::{
    bytes::Bytes, AuditLayout, AuditStreamLayout, CustomRingError, RecordForm, RecordKind,
    SealedKeys, StreamRegion, DEFAULT_INPUT_BITS_LEN, ENTRY_RECORD_LEN, ENVELOPE_HEAD_LEN,
    ENVELOPE_KEY_LEN, EXIT_RECORD_LEN, MERGE_ENVELOPE_LEN, MERGE_RECORD_LEN,
    RECIPIENT_PAYLOAD_LENGTH_LEN, RING_RECORD_LEN, SEALED_KEY_BLOCKS, SEALED_KEY_LEN,
    TRANSFER_RECORD_LEN,
};
use spr_interface::ZERO_NULLIFIER_PUBKEY;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Set in the kind byte exactly when a live record's key is `ZERO_NULLIFIER_PUBKEY`.
pub const RECORD_ZERO_KEY_BIT: u8 = 4;

pub trait CiphertextLayout {
    /// A slot at or past `m` transmits no byte, the proof forces it empty.
    fn recipient_key(self, slot: usize) -> StreamRegion;

    /// `None` at any length but `keys_len`.
    fn split_keys(self, ciphertext: &[u8]) -> Option<SealedKeys<'_>>;

    fn ciphertext_len(self) -> usize;
}

impl CiphertextLayout for AuditStreamLayout {
    fn recipient_key(self, slot: usize) -> StreamRegion {
        StreamRegion {
            start_counter: self.first_key_counter() + (slot * SEALED_KEY_BLOCKS) as u32,
            max_blocks: SEALED_KEY_BLOCKS,
            len: if slot < self.outputs {
                SEALED_KEY_LEN
            } else {
                0
            },
        }
    }

    fn split_keys(self, ciphertext: &[u8]) -> Option<SealedKeys<'_>> {
        audit_layout(self)
            .split_keys(ciphertext)
            .filter(|_| ciphertext.len() == self.keys_len())
    }

    fn ciphertext_len(self) -> usize {
        self.envelope().len + self.keys_len()
    }
}

fn audit_layout(layout: AuditStreamLayout) -> AuditLayout {
    AuditLayout {
        entry: layout.key.entry,
        vouched: layout.vouched,
        records: layout.records,
    }
}

const RECORD_FORMS: [RecordForm; 4] = [
    record_form(false, false),
    record_form(false, true),
    record_form(true, false),
    record_form(true, true),
];

const fn record_form(data: bool, ring_data: bool) -> RecordForm {
    RecordForm { data, ring_data }
}

pub trait RecipientOutputForms: Sized {
    fn from_output_len(output_len: usize) -> impl Iterator<Item = Self>;
}

impl RecipientOutputForms for RecordForm {
    fn from_output_len(output_len: usize) -> impl Iterator<Item = Self> {
        RECORD_FORMS
            .into_iter()
            .filter(move |form| form.fits_recipient_body(output_len))
    }
}

/// A non-exit record names its key by the zero key bit alone, the proof derives the bit from the committed key.
/// A ring note spends under a nonzero key only as its owner's registered tracking key, so an accepted
/// nonzero-key spend matches the owner's immutable registered key, the one a reader takes from the owner's row.
/// An exit publishes its key, the default ring registers nobody.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RecordKey {
    /// `ZERO_NULLIFIER_PUBKEY`, named by [`RECORD_ZERO_KEY_BIT`].
    Zero,
    /// A ring output's nonzero key, its owner's registered key, or a dummy's.
    #[default]
    Unpublished,
    /// A nonzero key the record carries, an exit's or a merge output's.
    Carried([u8; 32]),
}

impl RecordKey {
    const fn encoded_bytes(self) -> [u8; 32] {
        match self {
            Self::Zero => ZERO_NULLIFIER_PUBKEY,
            Self::Unpublished => [0; 32],
            Self::Carried(key) => key,
        }
    }

    fn read(zero_key: bool, carried: Option<[u8; 32]>) -> Result<Self, CustomRingError> {
        let key = match carried {
            None if zero_key => Self::Zero,
            None => Self::Unpublished,
            Some(key) if zero_key == (key == ZERO_NULLIFIER_PUBKEY) => {
                if zero_key {
                    Self::Zero
                } else {
                    Self::Carried(key)
                }
            }
            Some(_) => return Err(CustomRingError::RingTransactLength),
        };
        Ok(key)
    }
}

/// One slot's record, the proof holds a dummy's plaintext to zero.
/// SPP commits the owner key and the mint as hashes no reader inverts, so the record carries the raw values.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct OutputRecord {
    pub kind: RecordKind,
    pub amount: u64,
    pub owner_key: [u8; 32],
    pub mint: [u8; 32],
    /// SPP's derived blinding, the recipient holds no viewing secret to derive it.
    pub blinding: [u8; 32],
    pub key: RecordKey,
    /// The proof holds both hashes to the opened note, zero under a clear form bit.
    pub data_hash: [u8; 32],
    /// Zero on an exit.
    pub ring_data_hash: [u8; 32],
}

impl Drop for OutputRecord {
    fn drop(&mut self) {
        self.blinding.zeroize();
    }
}

impl ZeroizeOnDrop for OutputRecord {}

crate::redacted_debug!(OutputRecord {
    shown: [
        kind,
        amount,
        owner_key,
        mint,
        key,
        data_hash,
        ring_data_hash
    ],
    hidden: [blinding],
});

impl OutputRecord {
    /// The bytes a slot publishes before encryption.
    pub fn published(&self, form: RecordForm) -> Zeroizing<Vec<u8>> {
        let encoded = Zeroizing::new(self.encode(form));
        Zeroizing::new(encoded[..self.published_len(form)].to_vec())
    }

    /// Refuses bytes off the published length of the kind under `form`.
    pub fn decode(published: &[u8], form: RecordForm) -> Result<Self, CustomRingError> {
        read_all(published, |bytes| {
            let head = RecordHead::read(bytes)?;
            let exit = head.record.kind == RecordKind::Exit;
            let carried = if exit { Some(*bytes.array()?) } else { None };
            let mut hash = |published: bool| {
                if published {
                    bytes.array().copied()
                } else {
                    Ok([0; 32])
                }
            };
            let data_hash = hash(form.data)?;
            let ring_data_hash = hash(form.ring_data && !exit)?;
            let mut record = head.with_key(carried)?;
            if record.kind == RecordKind::Dummy && (data_hash, ring_data_hash) != ([0; 32], [0; 32])
            {
                return Err(CustomRingError::RingTransactLength);
            }
            record.data_hash = data_hash;
            record.ring_data_hash = ring_data_hash;
            Ok(record)
        })
    }

    fn encode(&self, form: RecordForm) -> [u8; TRANSFER_RECORD_LEN] {
        let mut out = [0; TRANSFER_RECORD_LEN];
        if self.kind == RecordKind::Dummy {
            return out;
        }
        self.write_head(&mut out[..RING_RECORD_LEN]);
        let (first, second) = match self.kind {
            RecordKind::Exit => (self.key.encoded_bytes(), self.data_hash),
            RecordKind::Dummy | RecordKind::Ring if form.data => {
                (self.data_hash, self.ring_data_hash)
            }
            // A clear data bit leaves the first hash cell to the ring data hash.
            RecordKind::Dummy | RecordKind::Ring => (self.ring_data_hash, self.ring_data_hash),
        };
        out[RING_RECORD_LEN..EXIT_RECORD_LEN].copy_from_slice(&first);
        out[EXIT_RECORD_LEN..].copy_from_slice(&second);
        out
    }

    const fn published_len(&self, form: RecordForm) -> usize {
        form.published_len(self.kind)
    }

    fn write_head(&self, out: &mut [u8]) {
        out[0] = self.kind as u8
            | (u8::from(self.key.encoded_bytes() == ZERO_NULLIFIER_PUBKEY) * RECORD_ZERO_KEY_BIT);
        out[1..9].copy_from_slice(&self.amount.to_be_bytes());
        out[9..41].copy_from_slice(&self.owner_key);
        out[41..73].copy_from_slice(&self.mint);
        out[73..RING_RECORD_LEN].copy_from_slice(&self.blinding);
    }
}

/// The published prefix of a record, before its key.
struct RecordHead {
    record: OutputRecord,
    zero_key: bool,
}

impl RecordHead {
    fn read(bytes: &mut Bytes<'_>) -> Result<Self, CustomRingError> {
        let kind_byte = bytes.byte()?;
        let kind = match kind_byte & !RECORD_ZERO_KEY_BIT {
            0 => RecordKind::Dummy,
            1 => RecordKind::Ring,
            2 => RecordKind::Exit,
            _ => return Err(CustomRingError::RingTransactLength),
        };
        Ok(Self {
            record: OutputRecord {
                kind,
                amount: read_amount(bytes)?,
                owner_key: *bytes.array()?,
                mint: *bytes.array()?,
                blinding: *bytes.array()?,
                ..OutputRecord::default()
            },
            zero_key: kind_byte & RECORD_ZERO_KEY_BIT != 0,
        })
    }

    /// A dummy carries no byte and no key, every other key follows the zero key bit.
    fn with_key(mut self, carried: Option<[u8; 32]>) -> Result<OutputRecord, CustomRingError> {
        if self.record.kind == RecordKind::Dummy {
            return if self.record == OutputRecord::default()
                && !self.zero_key
                && carried.is_none_or(|key| key == [0; 32])
            {
                Ok(self.record)
            } else {
                Err(CustomRingError::RingTransactLength)
            };
        }
        self.record.key = RecordKey::read(self.zero_key, carried)?;
        Ok(self.record)
    }
}

/// A merge output's record, its seed rebuilds the blinding with no viewing secret.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct MergeRecord {
    pub record: OutputRecord,
    pub seed: [u8; 32],
}

impl Drop for MergeRecord {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl ZeroizeOnDrop for MergeRecord {}

crate::redacted_debug!(MergeRecord {
    shown: [record],
    hidden: [seed],
});

impl MergeRecord {
    /// The full record form, the merge output's key travels with its seed.
    pub fn encode(&self) -> Zeroizing<[u8; MERGE_RECORD_LEN]> {
        let mut out = Zeroizing::new([0; MERGE_RECORD_LEN]);
        if self.record.kind != RecordKind::Dummy {
            self.record.write_head(&mut out[..RING_RECORD_LEN]);
            out[RING_RECORD_LEN..EXIT_RECORD_LEN].copy_from_slice(&self.record.key.encoded_bytes());
        }
        out[EXIT_RECORD_LEN..].copy_from_slice(&self.seed);
        out
    }

    pub fn decode(plaintext: &[u8]) -> Result<Self, CustomRingError> {
        read_all(plaintext, |bytes| {
            let head = RecordHead::read(bytes)?;
            let carried = *bytes.array()?;
            Ok(Self {
                record: head.with_key(Some(carried))?,
                seed: *bytes.array()?,
            })
        })
    }
}

/// What the auditor reads first of a merge, the key pair that opens its record.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct MergeEnvelope {
    pub eph_sk: [u8; 32],
    pub recipient_u: [u8; 32],
}

crate::redacted_debug!(MergeEnvelope {
    shown: [recipient_u],
    hidden: [eph_sk],
});

impl Drop for MergeEnvelope {
    fn drop(&mut self) {
        self.eph_sk.zeroize();
    }
}

impl ZeroizeOnDrop for MergeEnvelope {}

impl MergeEnvelope {
    pub fn encode(&self) -> Zeroizing<[u8; MERGE_ENVELOPE_LEN]> {
        let mut out = Zeroizing::new([0; MERGE_ENVELOPE_LEN]);
        out[..self.eph_sk.len()].copy_from_slice(&self.eph_sk);
        out[self.eph_sk.len()..].copy_from_slice(&self.recipient_u);
        out
    }

    pub fn decode(plaintext: &[u8]) -> Result<Self, CustomRingError> {
        read_all(plaintext, |bytes| {
            Ok(Self {
                eph_sk: *bytes.array()?,
                recipient_u: *bytes.array()?,
            })
        })
    }
}

/// One default-ring input's record, zero on any other slot, never its blinding or nullifier secret.
/// A default-ring note can lack an earlier ring record, `input_commitment` names it in place of the
/// blinding and the proof holds every other field to its preimage.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EntryRecord {
    pub owner_key: [u8; 32],
    pub nullifier_pk: [u8; 32],
    pub amount: u64,
    pub mint: [u8; 32],
    /// SPP's spent UTXO hash, the value `private_tx_hash` chains.
    pub input_commitment: [u8; 32],
}

impl EntryRecord {
    fn extend(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.owner_key);
        out.extend_from_slice(&self.nullifier_pk);
        out.extend_from_slice(&self.amount.to_be_bytes());
        out.extend_from_slice(&self.mint);
        out.extend_from_slice(&self.input_commitment);
    }

    fn read(bytes: &mut Bytes<'_>) -> Result<Self, CustomRingError> {
        Ok(Self {
            owner_key: *bytes.array()?,
            nullifier_pk: *bytes.array()?,
            amount: read_amount(bytes)?,
            mint: *bytes.array()?,
            input_commitment: *bytes.array()?,
        })
    }
}

/// Entry evidence follows the sealed viewing key and note count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditEvidence {
    None,
    Entry {
        /// Bit `k` names note `k`.
        default_note_bits: u64,
        /// One per published input, record `k` names note `k`.
        inputs: Vec<EntryRecord>,
    },
}

/// The auditor derives every output blinding from the sealed viewing secret, the published salt and `n0`.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditCiphertext {
    pub tx_viewing_secret: [u8; ENVELOPE_KEY_LEN],
    pub real_inputs: u8,
    pub evidence: AuditEvidence,
}

crate::redacted_debug!(AuditCiphertext {
    shown: [real_inputs, evidence],
    hidden: [tx_viewing_secret],
});

impl Drop for AuditCiphertext {
    fn drop(&mut self) {
        self.tx_viewing_secret.zeroize();
    }
}

impl ZeroizeOnDrop for AuditCiphertext {}

impl AuditCiphertext {
    /// Writes the raw fields, use `decode` to check the counts and the zero records.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let evidence_len = match &self.evidence {
            AuditEvidence::None => 0,
            AuditEvidence::Entry { inputs, .. } => {
                DEFAULT_INPUT_BITS_LEN + ENTRY_RECORD_LEN * inputs.len()
            }
        };
        let mut out = Zeroizing::new(Vec::with_capacity(ENVELOPE_HEAD_LEN + evidence_len));
        out.extend_from_slice(&self.tx_viewing_secret);
        out.push(self.real_inputs);
        if let AuditEvidence::Entry {
            default_note_bits,
            inputs,
        } = &self.evidence
        {
            out.extend_from_slice(&default_note_bits.to_be_bytes());
            inputs.iter().for_each(|input| input.extend(&mut out));
        }
        out
    }

    /// Refuses lengths and counts outside `layout`, ciphertext authentication remains with the caller.
    pub fn decode(plaintext: &[u8], layout: AuditStreamLayout) -> Result<Self, CustomRingError> {
        // 1. The selected layout bounds both counts, read_all refuses bytes after its final record.
        layout.checked()?;
        read_all(plaintext, |bytes| {
            let tx_viewing_secret = bytes.array()?;
            let real_inputs = bytes.byte()?;
            let evidence = if layout.key.entry {
                AuditEvidence::Entry {
                    default_note_bits: u64::from_be_bytes(*bytes.array()?),
                    inputs: (0..layout.inputs)
                        .map(|_| EntryRecord::read(bytes))
                        .collect::<Result<_, CustomRingError>>()?,
                }
            } else {
                AuditEvidence::None
            };
            // 2. R notes fit the published inputs, the circuit holds every note below n.
            if usize::from(real_inputs) > layout.inputs {
                return Err(CustomRingError::RingTransactLength);
            }
            // 3. Default bits select notes below R, every other record is zero as the circuit's note selector holds it.
            // Selected values remain unverified here, the ring proof binds them to the input commitments.
            if let AuditEvidence::Entry {
                default_note_bits,
                inputs,
            } = &evidence
            {
                if default_note_bits
                    .checked_shr(u32::from(real_inputs))
                    .unwrap_or(0)
                    != 0
                {
                    return Err(CustomRingError::RingTransactLength);
                }
                for (note, record) in inputs.iter().enumerate() {
                    if default_note_bits & (1 << note) == 0 && *record != EntryRecord::default() {
                        return Err(CustomRingError::RingTransactLength);
                    }
                }
            }
            Ok(Self {
                tx_viewing_secret: *tx_viewing_secret,
                real_inputs,
                evidence,
            })
        })
    }
}

/// The recipient keys the auditor stream seals, slot `i` at key `i`.
/// The auditor reads each `V_i` here, no directory names a recipient.
pub fn encode_recipient_keys(keys: &[[u8; 32]]) -> Vec<u8> {
    keys.as_flattened().to_vec()
}

pub fn decode_recipient_keys(
    plaintext: &[u8],
    layout: AuditStreamLayout,
) -> Result<Vec<[u8; 32]>, CustomRingError> {
    read_all(plaintext, |bytes| {
        Ok(bytes.pod_slice(layout.outputs)?.to_vec())
    })
}

/// The unproven part of a recipient body, after the record under the same stream.
/// It takes the keystream from the slot's published record length, so no keystream byte covers two published bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecipientAppData {
    /// The application data, the record carries the hash the commitment reads.
    pub data: Vec<u8>,
}

impl RecipientAppData {
    /// `u16be(len) || data`, unpadded.
    pub fn encoded_len(&self) -> usize {
        RECIPIENT_PAYLOAD_LENGTH_LEN + self.data.len()
    }

    /// Zero padded to `width`, one width per frame keeps the payloads alike.
    pub fn encode_padded(&self, width: usize) -> Result<Vec<u8>, CustomRingError> {
        if width < self.encoded_len() || width > usize::from(u16::MAX) {
            return Err(CustomRingError::OutputBodyLength);
        }
        let length =
            u16::try_from(self.data.len()).map_err(|_| CustomRingError::OutputBodyLength)?;
        let mut out = Vec::with_capacity(width);
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&self.data);
        out.resize(width, 0);
        Ok(out)
    }

    pub fn decode(plaintext: &[u8]) -> Result<Self, CustomRingError> {
        let mut bytes = Bytes::new(plaintext, CustomRingError::RingTransactLength);
        let length = usize::from(u16::from_be_bytes(*bytes.array()?));
        let data = bytes.take(length)?.to_vec();
        if bytes.rest().iter().all(|byte| *byte == 0) {
            Ok(Self { data })
        } else {
            Err(CustomRingError::RingTransactLength)
        }
    }
}

fn read_amount(bytes: &mut Bytes<'_>) -> Result<u64, CustomRingError> {
    Ok(u64::from_be_bytes(*bytes.array()?))
}

fn read_all<'a, T>(
    plaintext: &'a [u8],
    read: impl FnOnce(&mut Bytes<'a>) -> Result<T, CustomRingError>,
) -> Result<T, CustomRingError> {
    let mut bytes = Bytes::new(plaintext, CustomRingError::RingTransactLength);
    let value = read(&mut bytes)?;
    if bytes.rest().is_empty() {
        Ok(value)
    } else {
        Err(CustomRingError::RingTransactLength)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: RecordForm = RecordForm {
        data: false,
        ring_data: false,
    };
    const DATA: RecordForm = RecordForm {
        data: true,
        ring_data: false,
    };
    const RING_DATA: RecordForm = RecordForm {
        data: false,
        ring_data: true,
    };
    const BOTH: RecordForm = RecordForm {
        data: true,
        ring_data: true,
    };

    fn record() -> OutputRecord {
        OutputRecord {
            kind: RecordKind::Ring,
            amount: 0x0102_0304_0506_0708,
            owner_key: [0xa1; 32],
            mint: [0xa2; 32],
            blinding: [0xa4; 32],
            key: RecordKey::Unpublished,
            data_hash: [0; 32],
            ring_data_hash: [0; 32],
        }
    }

    fn exit_record(key: RecordKey) -> OutputRecord {
        OutputRecord {
            kind: RecordKind::Exit,
            key,
            ..record()
        }
    }

    fn hashed(record: OutputRecord, form: RecordForm) -> OutputRecord {
        let ring_data = form.ring_data && record.kind != RecordKind::Exit;
        OutputRecord {
            data_hash: [0xd1; 32].map(|byte| byte * u8::from(form.data)),
            ring_data_hash: [0xd2; 32].map(|byte| byte * u8::from(ring_data)),
            ..record
        }
    }

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn secret_records_implement_zeroize_on_drop() {
        assert_zeroize_on_drop::<OutputRecord>();
        assert_zeroize_on_drop::<MergeRecord>();
    }

    #[test]
    fn the_record_lays_out_its_contract_bytes() {
        let exit = hashed(exit_record(RecordKey::Carried([0xa3; 32])), DATA).encode(DATA);
        assert_eq!(exit.len(), TRANSFER_RECORD_LEN);
        assert_eq!(exit[0], 2);
        assert_eq!(exit[1..9], 0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(exit[9..41], [0xa1; 32]);
        assert_eq!(exit[41..73], [0xa2; 32]);
        assert_eq!(exit[73..RING_RECORD_LEN], [0xa4; 32]);
        assert_eq!(exit[RING_RECORD_LEN..EXIT_RECORD_LEN], [0xa3; 32]);
        assert_eq!(exit[EXIT_RECORD_LEN..], [0xd1; 32]);
        let ring = hashed(record(), BOTH).encode(BOTH);
        assert_eq!(ring[RING_RECORD_LEN..EXIT_RECORD_LEN], [0xd1; 32]);
        assert_eq!(ring[EXIT_RECORD_LEN..], [0xd2; 32]);
        let ring = hashed(record(), RING_DATA).encode(RING_DATA);
        assert_eq!(ring[RING_RECORD_LEN..EXIT_RECORD_LEN], [0xd2; 32]);
    }

    #[test]
    fn the_zero_key_bit_names_the_zero_key() {
        let zero = OutputRecord {
            key: RecordKey::Zero,
            ..record()
        };
        assert_eq!(
            zero.encode(PLAIN)[0],
            RecordKind::Ring as u8 | RECORD_ZERO_KEY_BIT
        );
        assert_eq!(
            exit_record(RecordKey::Carried(ZERO_NULLIFIER_PUBKEY)).encode(PLAIN),
            exit_record(RecordKey::Zero).encode(PLAIN)
        );
        assert_eq!(record().encode(PLAIN)[0], RecordKind::Ring as u8);
    }
}
