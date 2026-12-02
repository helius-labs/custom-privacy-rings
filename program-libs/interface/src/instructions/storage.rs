//! The storage program's tags, instruction data and write classification.
//!
//! The apply proof, and no authority label, decides whether an update retires the older roots. The
//! instruction carries the restrictive bit and the statement binds it, so a label the writes do not
//! prove fails verification. A private mask requires its owner's tracking row unless a mint preimage
//! authenticates an asset key at the same write position.

use bytemuck::{Pod, Zeroable};
use solana_address::Address;
use zolana_ring_policy::{ListSet, Member};

use crate::{
    bytes::Bytes,
    enrollment_intent::{EnrollmentIntent, EnrollmentIntentBody, ROTATE_PAYLOAD_LEN},
    error::CustomRingError,
    instruction::{list_and_mint_entry, write_count},
    member_registry::{RecordWrite, APPLY_BATCH},
    storage::{RegistryId, Revision, StorageError},
    tracking::{check_prior_viewing_u, check_viewing_key, next_viewing_seq, TrackingEntry},
    ApplyRecordsIxData, CustomRingProof, ReaderKeyBytes, RecordWriteData,
    REGISTER_KEY_CIPHERTEXT_LEN, TAGGED_X25519_KEY_LEN,
};

pub mod tag {
    pub const INITIALIZE: u8 = 0;
    pub const UPDATE: u8 = 1;
    /// No data, the authority and the new authority both sign.
    pub const UPDATE_AUTHORITY: u8 = 4;
    /// Signed by the registry's authority, the ring's `ring_auth` for its `EnrollmentWriter`.
    pub const APPLY_ENROLLMENTS: u8 = 7;
    pub const OWNER_GRANT: u8 = 8;
    /// The ring program signs its ring PDA as creator through CPI.
    pub const INITIALIZE_TRACKING: u8 = 9;
    /// A no-op the program invokes on itself to record a `StorageEvent`.
    pub const EMIT_EVENT: u8 = 10;
    pub const SUBMIT_ENROLLMENT_INTENT: u8 = 11;
    pub const CANCEL_ENROLLMENT_INTENT: u8 = 12;
}

/// The byte after `tag::EMIT_EVENT`.
pub mod event_kind {
    pub const ENROLLMENTS_APPLIED: u8 = 1;
}

pub mod enrollment_kind {
    pub const ENROLL: u8 = 0;
    pub const ROTATE: u8 = 1;
}

pub const ENROLLMENT_BATCH: usize = 8;

/// The creator signs and becomes the authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
#[repr(C)]
pub struct InitializeIxData {
    pub registry_id: RegistryId,
    /// Little endian.
    pub grace_slots: [u8; 8],
    /// `ring_id_field` of the ring it serves, immutable, zero serves as a curator only.
    pub ring_id: [u8; 32],
    /// Nonzero lets a salted list read the registry, immutable.
    pub tracking_registry: Address,
}

/// Tag 9, accounts `payer, creator, tracking_registry, system_program`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
#[repr(C)]
pub struct InitializeTrackingIxData {
    /// `ring_id_field` of the ring program.
    pub ring_id: [u8; 32],
    pub auditor_pubkey: [u8; TAGGED_X25519_KEY_LEN],
}

/// A first enrollment's record, verified by its `RegisterKey` proof under the owner's signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
#[repr(C)]
pub struct EnrollIxData {
    /// Final once a proven entry inserts the owner's row, with `list_tag` and the ciphertext hash.
    pub nullifier_pk: [u8; 32],
    pub list_tag: [u8; 32],
    /// Canonical and nonzero, the owner's signature alone authorizes it.
    pub viewing_u: [u8; 32],
    pub eph_u: [u8; 32],
    /// The auditor derives every nullifier of the owner from the sealed secret and its private list key from the salt.
    pub ciphertext: [u8; REGISTER_KEY_CIPHERTEXT_LEN],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitEnrollmentIntentRequest<'a> {
    Enroll {
        ix: &'a EnrollIxData,
        proof: &'a CustomRingProof,
    },
    Rotate {
        viewing_u: &'a [u8; 32],
        prior_viewing_u: &'a [u8; 32],
        /// Little endian, the new key takes `prior_seq + 1`.
        prior_seq: &'a [u8; 8],
    },
}

/// Tag 7 data, accounts `authority, tracking_registry, storage_program`, followed by `count` intent and payer pairs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
#[repr(C)]
pub struct ApplyEnrollmentsIxData {
    pub revision: Revision,
    pub proof: CustomRingProof,
    pub new_root: [u8; 32],
    /// Little endian.
    pub new_next_index: [u8; 8],
    pub count: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApplyEnrollmentsRequest<'a> {
    pub ix: &'a ApplyEnrollmentsIxData,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
#[repr(C)]
pub struct EnrollmentsAppliedEvent {
    pub registry: Address,
    /// The revision `new_root` holds.
    pub revision: Revision,
    pub new_root: [u8; 32],
    /// Little endian.
    pub new_next_index: [u8; 8],
    pub count: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnrollmentEventEntry {
    pub owner: Address,
    pub change: EnrollmentEventChange,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnrollmentEventChange {
    Enroll(EnrollIxData),
    Rotate {
        viewing_u: [u8; 32],
        prior_viewing_u: [u8; 32],
        /// Little endian, the new key takes `prior_seq + 1`.
        prior_seq: [u8; 8],
    },
}

/// `tag::EMIT_EVENT || kind || body`, trusted only as the inner instruction of a successful `ApplyEnrollments` of the storage program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageEvent {
    pub header: EnrollmentsAppliedEvent,
    pub entries: Vec<EnrollmentEventEntry>,
}

/// Tag 8, accounts `payer, owner, tracking_registry, grant, system_program`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
#[repr(C)]
pub struct OwnerGrantIxData {
    pub reader: ReaderKeyBytes,
    /// One grants, zero revokes.
    pub active: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
#[repr(C)]
pub struct AssetWrite {
    pub write_index: u8,
    pub mint: Address,
}

#[must_use]
pub struct RecordWriteClassification<'a, I> {
    pub entries: I,
    pub asset_writes: &'a [AssetWrite],
}

/// Tag 1, `revision || count u8 || writes || asset_count u8 || asset writes || tracking_revision || ApplyRecordsIxData`,
/// `tracking_revision` present exactly when a private write needs its owner's row. Accounts `authority, registry`,
/// then the pinned `tracking_registry` with that revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageUpdateIxData<'a> {
    pub revision: Revision,
    pub writes: &'a [RecordWriteData],
    pub asset_writes: &'a [AssetWrite],
    /// Names the tracking root the selected rows open under, the update raises the floor to it.
    pub tracking_revision: Option<Revision>,
    pub apply: &'a ApplyRecordsIxData,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedStorageUpdate<'a> {
    pub data: StorageUpdateIxData<'a>,
    entries: Vec<RecordWrite>,
    private_writes: u16,
}

impl InitializeIxData {
    pub(crate) const SIZE: usize = core::mem::size_of::<Self>();

    pub const fn grace_slots(&self) -> u64 {
        u64::from_le_bytes(self.grace_slots)
    }
}

impl InitializeTrackingIxData {
    pub(crate) const SIZE: usize = core::mem::size_of::<Self>();
}

impl EnrollIxData {
    pub(crate) const SIZE: usize = core::mem::size_of::<Self>();
}

impl<'a> SubmitEnrollmentIntentRequest<'a> {
    const ENROLL_LEN: usize = 1 + EnrollIxData::SIZE + CustomRingProof::SIZE;
    const ROTATE_LEN: usize = 1 + ROTATE_PAYLOAD_LEN;

    pub fn parse(data: &'a [u8]) -> Result<Self, StorageError> {
        let mut bytes = Bytes::new(data, StorageError::InvalidInstructionData);
        let parsed = match bytes.byte()? {
            enrollment_kind::ENROLL => Self::Enroll {
                ix: bytes.pod()?,
                proof: bytes.pod()?,
            },
            enrollment_kind::ROTATE => Self::Rotate {
                viewing_u: bytes.array()?,
                prior_viewing_u: bytes.array()?,
                prior_seq: bytes.array()?,
            },
            _ => return Err(StorageError::InvalidInstructionData),
        };
        if !bytes.rest().is_empty() {
            return Err(StorageError::InvalidInstructionData);
        }
        Ok(parsed)
    }

    pub fn parse_instruction(data: &'a [u8]) -> Result<Self, StorageError> {
        let body = data
            .strip_prefix(&[tag::SUBMIT_ENROLLMENT_INTENT])
            .ok_or(StorageError::InvalidInstructionData)?;
        Self::parse(body)
    }

    #[cfg(test)]
    fn encode(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut data);
        data
    }

    pub fn encode_instruction(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(1 + self.encoded_len());
        data.push(tag::SUBMIT_ENROLLMENT_INTENT);
        self.encode_into(&mut data);
        data
    }

    pub fn encode_into(&self, data: &mut Vec<u8>) {
        match *self {
            Self::Enroll { ix, proof } => {
                data.push(enrollment_kind::ENROLL);
                data.extend_from_slice(bytemuck::bytes_of(ix));
                data.extend_from_slice(bytemuck::bytes_of(proof));
            }
            Self::Rotate {
                viewing_u,
                prior_viewing_u,
                prior_seq,
            } => {
                data.push(enrollment_kind::ROTATE);
                data.extend_from_slice(viewing_u);
                data.extend_from_slice(prior_viewing_u);
                data.extend_from_slice(prior_seq);
            }
        }
    }

    const fn encoded_len(&self) -> usize {
        match self {
            Self::Enroll { .. } => Self::ENROLL_LEN,
            Self::Rotate { .. } => Self::ROTATE_LEN,
        }
    }

    pub fn check(&self) -> Result<(), StorageError> {
        match *self {
            Self::Enroll { ix, .. } => ix.check(),
            Self::Rotate {
                viewing_u,
                prior_viewing_u,
                prior_seq,
            } => {
                check_viewing_key(viewing_u)?;
                check_prior_viewing_u(prior_viewing_u)?;
                next_viewing_seq(u64::from_le_bytes(*prior_seq))
                    .ok_or(StorageError::InvalidInstructionData)?;
                Ok(())
            }
        }
    }

    pub fn entry(&self, owner: &Address) -> Result<TrackingEntry, StorageError> {
        match *self {
            Self::Enroll { ix, .. } => TrackingEntry::from_enroll(owner, ix),
            Self::Rotate {
                viewing_u,
                prior_viewing_u,
                prior_seq,
            } => TrackingEntry::from_rotation(
                owner,
                viewing_u,
                prior_viewing_u,
                u64::from_le_bytes(*prior_seq),
            ),
        }
    }
}

impl<'a> ApplyEnrollmentsRequest<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, StorageError> {
        let ix: &ApplyEnrollmentsIxData =
            bytemuck::try_from_bytes(data).map_err(|_| StorageError::InvalidInstructionData)?;
        ApplyEnrollmentsIxData::check_count(ix.count)?;
        Ok(Self { ix })
    }

    pub fn encode(&self) -> &[u8] {
        bytemuck::bytes_of(self.ix)
    }
}

impl ApplyEnrollmentsIxData {
    pub const SIZE: usize = core::mem::size_of::<Self>();

    pub const fn new_next_index(&self) -> u64 {
        u64::from_le_bytes(self.new_next_index)
    }

    /// One to `ENROLLMENT_BATCH` writes.
    pub fn check_count(count: u8) -> Result<(), StorageError> {
        match usize::from(count) {
            0 => Err(StorageError::NoEnrollmentsNamed),
            1..=ENROLLMENT_BATCH => Ok(()),
            _ => Err(StorageError::BatchTooLarge),
        }
    }
}

impl EnrollmentEventEntry {
    const ENROLL_LEN: usize = 32 + 1 + EnrollIxData::SIZE;
    const ROTATE_LEN: usize = 32 + 1 + ROTATE_PAYLOAD_LEN;

    pub fn from_intent(intent: &EnrollmentIntent) -> Result<Self, StorageError> {
        let change = match intent.body().ok_or(StorageError::InvalidInstructionData)? {
            EnrollmentIntentBody::Enroll(ix) => EnrollmentEventChange::Enroll(*ix),
            EnrollmentIntentBody::Rotate {
                viewing_u,
                prior_viewing_u,
                prior_seq,
            } => EnrollmentEventChange::Rotate {
                viewing_u: *viewing_u,
                prior_viewing_u: *prior_viewing_u,
                prior_seq: prior_seq.to_le_bytes(),
            },
        };
        Ok(Self {
            owner: intent.owner,
            change,
        })
    }

    fn parse(data: &[u8]) -> Result<(Self, &[u8]), StorageError> {
        let mut bytes = Bytes::new(data, StorageError::InvalidInstructionData);
        let owner = *bytes.pod::<Address>()?;
        let change = match bytes.byte()? {
            enrollment_kind::ENROLL => EnrollmentEventChange::Enroll(*bytes.pod::<EnrollIxData>()?),
            enrollment_kind::ROTATE => EnrollmentEventChange::Rotate {
                viewing_u: *bytes.array()?,
                prior_viewing_u: *bytes.array()?,
                prior_seq: *bytes.array()?,
            },
            _ => return Err(StorageError::InvalidInstructionData),
        };
        Ok((Self { owner, change }, bytes.rest()))
    }

    fn encode_into(&self, data: &mut Vec<u8>) {
        data.extend_from_slice(self.owner.as_ref());
        match &self.change {
            EnrollmentEventChange::Enroll(ix) => {
                data.push(enrollment_kind::ENROLL);
                data.extend_from_slice(bytemuck::bytes_of(ix));
            }
            EnrollmentEventChange::Rotate {
                viewing_u,
                prior_viewing_u,
                prior_seq,
            } => {
                data.push(enrollment_kind::ROTATE);
                data.extend_from_slice(viewing_u);
                data.extend_from_slice(prior_viewing_u);
                data.extend_from_slice(prior_seq);
            }
        }
    }

    const fn encoded_len(&self) -> usize {
        match self.change {
            EnrollmentEventChange::Enroll(_) => Self::ENROLL_LEN,
            EnrollmentEventChange::Rotate { .. } => Self::ROTATE_LEN,
        }
    }

    pub fn tracking_entry(&self) -> Result<TrackingEntry, StorageError> {
        match &self.change {
            EnrollmentEventChange::Enroll(ix) => TrackingEntry::from_enroll(&self.owner, ix),
            EnrollmentEventChange::Rotate {
                viewing_u,
                prior_viewing_u,
                prior_seq,
            } => TrackingEntry::from_rotation(
                &self.owner,
                viewing_u,
                prior_viewing_u,
                u64::from_le_bytes(*prior_seq),
            ),
        }
    }
}

impl StorageEvent {
    pub fn encode(&self) -> Vec<u8> {
        let body_len: usize = self
            .entries
            .iter()
            .map(EnrollmentEventEntry::encoded_len)
            .sum();
        let mut data =
            Vec::with_capacity(2 + core::mem::size_of::<EnrollmentsAppliedEvent>() + body_len);
        data.push(tag::EMIT_EVENT);
        data.push(event_kind::ENROLLMENTS_APPLIED);
        data.extend_from_slice(bytemuck::bytes_of(&self.header));
        for entry in &self.entries {
            entry.encode_into(&mut data);
        }
        data
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        let ([tag::EMIT_EVENT, event_kind::ENROLLMENTS_APPLIED], body) =
            data.split_first_chunk::<2>()?
        else {
            return None;
        };
        let (header_bytes, mut rest) =
            body.split_at_checked(core::mem::size_of::<EnrollmentsAppliedEvent>())?;
        let header: EnrollmentsAppliedEvent =
            bytemuck::try_pod_read_unaligned(header_bytes).ok()?;
        ApplyEnrollmentsIxData::check_count(header.count).ok()?;
        let count = usize::from(header.count);
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let (entry, next) = EnrollmentEventEntry::parse(rest).ok()?;
            entries.push(entry);
            rest = next;
        }
        rest.is_empty().then_some(Self { header, entries })
    }
}

impl OwnerGrantIxData {
    pub(crate) const SIZE: usize = core::mem::size_of::<Self>();
}

impl<I> RecordWriteClassification<'_, I>
where
    I: Iterator<Item = Result<RecordWrite, CustomRingError>>,
{
    /// One bit per write whose private mask needs its owner's tracking row.
    pub fn private_writes(self) -> Result<u16, StorageError> {
        self.classify().map(|(_, private_writes)| private_writes)
    }

    fn classify(self) -> Result<(Vec<RecordWrite>, u16), StorageError> {
        let mut entries = Vec::with_capacity(self.entries.size_hint().0.min(APPLY_BATCH));
        let mut assets = self.asset_writes.iter().peekable();
        let mut private_writes = 0u16;
        let mut count = 0;
        for (index, entry) in self.entries.enumerate() {
            // 1. The batch bound fixes the bitmap width, private masks require inclusion regardless of written values.
            count = index + 1;
            storage_write_count(count)?;
            let entry = entry.map_err(|_| StorageError::InvalidInstructionData)?;
            let private = entry.mask & ListSet::PRIVATE_LISTS.record_bits() != 0;
            // 2. Mint preimages exempt only their matching private positions in strictly ascending order.
            if let Some(asset) = assets
                .peek()
                .filter(|asset| usize::from(asset.write_index) <= index)
            {
                if usize::from(asset.write_index) != index
                    || !private
                    || Member::asset(&asset.mint)
                        .map_err(|_| StorageError::InvalidAssetWrite)?
                        .as_bytes()
                        != &entry.member
                {
                    return Err(StorageError::InvalidAssetWrite);
                }
                assets.next();
            } else if private {
                private_writes |= 1u16 << index;
            }
            entries.push(entry);
        }
        // 3. Empty batches and asset positions outside the consumed writes have no valid statement.
        storage_write_count(count)?;
        if assets.next().is_some() {
            return Err(StorageError::InvalidAssetWrite);
        }
        Ok((entries, private_writes))
    }
}

impl<'a> ParsedStorageUpdate<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, StorageError> {
        // 1. The bounded write count fixes every record boundary before optional proof metadata.
        let mut bytes = Bytes::new(data, StorageError::InvalidInstructionData);
        let revision = Revision(*bytes.array()?);
        let count = usize::from(storage_write_count(usize::from(bytes.byte()?))?);
        let writes: &[RecordWriteData] = bytes.pod_slice(count)?;
        // 2. Asset preimages name write positions, their hashes and ordering are checked with the derived bitmap.
        let asset_count = usize::from(bytes.byte()?);
        if asset_count > count {
            return Err(StorageError::InvalidAssetWrite);
        }
        let asset_writes = bytes.pod_slice(asset_count)?;
        // 3. The derived bitmap, never a flag, decides whether a tracking revision follows.
        let (entries, private_writes) = RecordWriteClassification {
            entries: writes.iter().map(RecordWriteData::storage_entry),
            asset_writes,
        }
        .classify()?;
        let tracking_revision = match private_writes {
            0 => None,
            _ => Some(Revision(*bytes.array()?)),
        };
        let apply = ApplyRecordsIxData::parse(bytes.rest())
            .map_err(|_| StorageError::InvalidInstructionData)?;
        // 4. The restrictive bit has one encoding, the statement binds it.
        if apply.restrictive > 1 {
            return Err(StorageError::InvalidInstructionData);
        }
        Ok(Self {
            data: StorageUpdateIxData {
                revision,
                writes,
                asset_writes,
                tracking_revision,
                apply,
            },
            entries,
            private_writes,
        })
    }

    pub fn entries(&self) -> &[RecordWrite] {
        &self.entries
    }

    pub const fn private_writes(&self) -> u16 {
        self.private_writes
    }
}

impl RecordWriteData {
    /// The authority's write, the storage program takes no other.
    pub fn storage_entry(&self) -> Result<RecordWrite, CustomRingError> {
        list_and_mint_entry(
            self.member,
            &self.lists,
            &self.mint_policy,
            ListSet::STORAGE_WRITES,
        )
    }
}

pub fn storage_write_count(count: usize) -> Result<u8, StorageError> {
    write_count(count).map_err(|error| match error {
        CustomRingError::AuthorityBatchTooLarge => StorageError::BatchTooLarge,
        _ => StorageError::InvalidInstructionData,
    })
}

const _: () = assert!(core::mem::align_of::<AssetWrite>() == 1);
const _: () = assert!(core::mem::size_of::<AssetWrite>() == 33);
const _: () = assert!(core::mem::align_of::<InitializeIxData>() == 1);
const _: () = assert!(InitializeIxData::SIZE == 104);
const _: () = assert!(core::mem::align_of::<InitializeTrackingIxData>() == 1);
const _: () = assert!(InitializeTrackingIxData::SIZE == 65);
const _: () = assert!(core::mem::align_of::<EnrollIxData>() == 1);
const _: () = assert!(EnrollIxData::SIZE == 192);
const _: () = assert!(SubmitEnrollmentIntentRequest::ENROLL_LEN == 385);
const _: () = assert!(SubmitEnrollmentIntentRequest::ROTATE_LEN == 73);
const _: () = assert!(core::mem::align_of::<ApplyEnrollmentsIxData>() == 1);
const _: () = assert!(ApplyEnrollmentsIxData::SIZE == 241);
const _: () = assert!(core::mem::align_of::<EnrollmentsAppliedEvent>() == 1);
const _: () = assert!(core::mem::size_of::<EnrollmentsAppliedEvent>() == 81);
const _: () = assert!(EnrollmentEventEntry::ENROLL_LEN == 225);
const _: () = assert!(EnrollmentEventEntry::ROTATE_LEN == 105);
const _: () = assert!(core::mem::align_of::<OwnerGrantIxData>() == 1);
const _: () = assert!(OwnerGrantIxData::SIZE == 35);

#[cfg(test)]
mod tests {
    use super::*;

    fn enroll_data() -> EnrollIxData {
        EnrollIxData {
            nullifier_pk: [1; 32],
            list_tag: [2; 32],
            viewing_u: [3; 32],
            eph_u: [4; 32],
            ciphertext: [5; REGISTER_KEY_CIPHERTEXT_LEN],
        }
    }

    #[test]
    fn submit_enrollment_intent_round_trips_and_rejects_trailing_bytes() {
        let ix = enroll_data();
        let proof = CustomRingProof::zeroed();
        let enroll = SubmitEnrollmentIntentRequest::Enroll {
            ix: &ix,
            proof: &proof,
        };
        let body = enroll.encode();
        assert_eq!(body.len(), SubmitEnrollmentIntentRequest::ENROLL_LEN);
        assert_eq!(SubmitEnrollmentIntentRequest::parse(&body), Ok(enroll));
        let full = enroll.encode_instruction();
        assert_eq!(full[0], tag::SUBMIT_ENROLLMENT_INTENT);
        assert_eq!(
            SubmitEnrollmentIntentRequest::parse_instruction(&full),
            Ok(enroll)
        );
        let mut extended = body.clone();
        extended.push(0);
        assert_eq!(
            SubmitEnrollmentIntentRequest::parse(&extended),
            Err(StorageError::InvalidInstructionData)
        );

        let viewing_u = [6; 32];
        let prior_viewing_u = [7; 32];
        let prior_seq = 9u64.to_le_bytes();
        let rotate = SubmitEnrollmentIntentRequest::Rotate {
            viewing_u: &viewing_u,
            prior_viewing_u: &prior_viewing_u,
            prior_seq: &prior_seq,
        };
        let body = rotate.encode();
        assert_eq!(body.len(), SubmitEnrollmentIntentRequest::ROTATE_LEN);
        assert_eq!(SubmitEnrollmentIntentRequest::parse(&body), Ok(rotate));
        assert_eq!(rotate.check(), Ok(()));

        let overflow_seq = u64::MAX.to_le_bytes();
        let overflow = SubmitEnrollmentIntentRequest::Rotate {
            viewing_u: &viewing_u,
            prior_viewing_u: &prior_viewing_u,
            prior_seq: &overflow_seq,
        };
        assert_eq!(overflow.check(), Err(StorageError::InvalidInstructionData));
    }

    #[test]
    fn apply_enrollments_request_accepts_one_through_eight_only() {
        let mut ix = ApplyEnrollmentsIxData::zeroed();
        ix.count = 0;
        assert_eq!(
            ApplyEnrollmentsRequest::parse(bytemuck::bytes_of(&ix)),
            Err(StorageError::NoEnrollmentsNamed)
        );
        for count in 1..=ENROLLMENT_BATCH as u8 {
            ix.count = count;
            let parsed = ApplyEnrollmentsRequest::parse(bytemuck::bytes_of(&ix)).unwrap();
            assert_eq!(parsed.ix, &ix);
            assert_eq!(parsed.encode(), bytemuck::bytes_of(&ix));
        }
        ix.count = ENROLLMENT_BATCH as u8 + 1;
        assert_eq!(
            ApplyEnrollmentsRequest::parse(bytemuck::bytes_of(&ix)),
            Err(StorageError::BatchTooLarge)
        );
        ix.count = 1;
        let mut trailing = bytemuck::bytes_of(&ix).to_vec();
        trailing.push(0);
        assert_eq!(
            ApplyEnrollmentsRequest::parse(&trailing),
            Err(StorageError::InvalidInstructionData)
        );
    }

    #[test]
    fn storage_event_round_trips_eight_enrolls_without_proofs() {
        let ix = enroll_data();
        let entries: Vec<EnrollmentEventEntry> = (0..ENROLLMENT_BATCH)
            .map(|index| EnrollmentEventEntry {
                owner: Address::new_from_array([index as u8 + 1; 32]),
                change: EnrollmentEventChange::Enroll(ix),
            })
            .collect();
        let event = StorageEvent {
            header: EnrollmentsAppliedEvent {
                registry: Address::new_from_array([9; 32]),
                revision: Revision::from(1),
                new_root: [8; 32],
                new_next_index: 9u64.to_le_bytes(),
                count: ENROLLMENT_BATCH as u8,
            },
            entries,
        };
        let encoded = event.encode();
        assert_eq!(
            encoded.len(),
            2 + core::mem::size_of::<EnrollmentsAppliedEvent>()
                + ENROLLMENT_BATCH * EnrollmentEventEntry::ENROLL_LEN
        );
        assert_eq!(StorageEvent::decode(&encoded), Some(event));
    }
}
