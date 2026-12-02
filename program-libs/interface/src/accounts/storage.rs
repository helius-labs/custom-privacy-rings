//! The policy registry account, its root history and the rule naming the root a revision answers for at a slot.
//!
//! A ring proof opens a member's lists and mint settings under a root of a policy registry. SPP's note
//! tree only appends, so an old root of it never proves a false note. A list record changes, so an old
//! policy root can prove a revoked grant or an absence no longer true. A write that tightens a field a
//! rule reads therefore retires every earlier root at once, and any other write keeps the outgoing root
//! for a proof in flight.
//!
//! Invariants:
//! 1. An update whose apply proof sets the restrictive bit retires every earlier root in the same instruction, and a proof in flight under one of them fails and proves again. The bit is set when a write clears a grant bit, sets a deny bit, tightens a mint setting or changes an asset limit, and the statement binds it.
//! 2. Any other update keeps the outgoing root for `grace_slots` and over a full history evicts the oldest kept root, so routine writes never stall. Every served root then reads each policy field no more permissive than the newest root, and rules are monotone in those fields, so a kept root admits no transfer the newest refuses.
//! 3. Every private owner write proves the owner's row under the pinned tracking registry's root at the named revision, then raises `tracking_floor` to that revision in the same instruction. `LiveRoots::tracking` refuses a frame reading a salted list through the source under a lower revision. Without the floor an enrolled owner whose salted entry was just written names a tracking root from before its enrollment, proves its row absent and skips the salted read. Rows never leave the tree, so every root at or above the floor holds the row.
//! 4. A revision counts up by one per update and names at most one root.

use bytemuck::{Pod, Zeroable};
use solana_address::Address;
use solana_program_error::ProgramError;
use spr_hasher::{hash_chain::create_hash_chain_4_from_slice, primitives::right_align};
use thiserror::Error;
use zolana_ring_policy::registry_field;

use crate::{
    domain,
    member_registry::{MEMBER_REGISTRY_EMPTY_ROOT, QUAD_CAPACITY},
    state::ROOT_HISTORY,
    storage_instruction::{InitializeIxData, StorageUpdateIxData},
};

/// Little endian, counts a registry's updates from the sentinel root at zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
#[repr(transparent)]
pub struct Revision(pub [u8; 8]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
#[repr(C)]
pub struct Root {
    pub hash: [u8; 32],
    pub revision: Revision,
    /// Little endian slot, zero on the current root and on an empty entry.
    pub expires_at: [u8; 8],
}

/// Names one of a creator's registries in its address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
#[repr(transparent)]
pub struct RegistryId(pub [u8; 32]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
#[repr(C)]
pub struct StorageRegistry {
    pub discriminator: u8,
    /// Signs every update, `UpdateAuthority` hands it on.
    pub authority: Address,
    /// Little endian and final, how long an outgoing root serves after a write no rule reads.
    pub grace_slots: [u8; 8],
    /// Little endian, the leaf the next insert takes, the apply statement moves it.
    pub next_index: [u8; 8],
    /// Immutable, zero serves as a curator only.
    pub ring_id: [u8; 32],
    /// Immutable, a ring maps a private list only to a source pinned to its own registry.
    pub tracking_registry: Address,
    /// The highest tracking revision a private write proved a row under, frames name no older tracking root.
    pub tracking_floor: Revision,
    /// Newest first, only retired roots have an expiry.
    pub roots: [Root; ROOT_HISTORY],
}

#[must_use]
pub struct RootUpdate<'a> {
    pub slot: u64,
    pub data: &'a StorageUpdateIxData<'a>,
}

/// The image every storage program account reads through, `$valid` holds the field invariants.
macro_rules! storage_account {
    ($ty:ident, $discriminator:literal, $seed:literal, $valid:expr) => {
        impl $ty {
            /// Zero marks an uninitialized account.
            pub const DISCRIMINATOR: u8 = $discriminator;
            pub const SEED: &'static [u8] = $seed;
            pub const SIZE: usize = core::mem::size_of::<Self>();

            pub fn from_data(data: &[u8]) -> Option<&Self> {
                bytemuck::try_from_bytes::<Self>(data)
                    .ok()
                    .filter(|account| account.valid())
            }

            pub fn from_data_mut(data: &mut [u8]) -> Option<&mut Self> {
                bytemuck::try_from_bytes_mut::<Self>(data)
                    .ok()
                    .filter(|account| account.valid())
            }

            /// Host only, a registry copy overflows the 4 KB SBF stack frame.
            #[cfg(not(target_os = "solana"))]
            pub fn decode(owner: &solana_address::Address, data: &[u8]) -> Option<Self> {
                (*owner == $crate::STORAGE_PROGRAM_ID)
                    .then(|| Self::from_data(data).copied())
                    .flatten()
            }

            fn valid(&self) -> bool {
                self.discriminator == Self::DISCRIMINATOR && ($valid)(self)
            }
        }

        // Byte fields only, the `Pod` image is the account data with no padding.
        const _: () = assert!(core::mem::align_of::<$ty>() == 1);
    };
}
pub(crate) use storage_account;

storage_account!(StorageRegistry, 1, b"storage", |registry: &Self| {
    (1..=QUAD_CAPACITY).contains(&registry.next_index())
});

impl From<u64> for Revision {
    fn from(value: u64) -> Self {
        Self(value.to_le_bytes())
    }
}

impl Revision {
    pub const fn value(self) -> u64 {
        u64::from_le_bytes(self.0)
    }
}

impl Root {
    pub const fn expires_at(&self) -> u64 {
        u64::from_le_bytes(self.expires_at)
    }
}

impl StorageRegistry {
    /// The creator in the seeds keeps every other signer off its addresses.
    pub fn seeds<'a>(creator: &'a Address, registry_id: &'a RegistryId) -> [&'a [u8]; 3] {
        [Self::SEED, creator.as_ref(), &registry_id.0]
    }

    /// The program writes the fields in place with `init`.
    #[cfg(not(target_os = "solana"))]
    pub fn new(authority: Address, ix: &InitializeIxData) -> Self {
        let mut registry = Self::zeroed();
        registry.init(authority, ix);
        registry
    }

    /// Holds only the sentinel root at revision zero, written into zeroed account data.
    pub fn init(&mut self, authority: Address, ix: &InitializeIxData) {
        self.discriminator = Self::DISCRIMINATOR;
        self.authority = authority;
        self.grace_slots = ix.grace_slots;
        self.ring_id = ix.ring_id;
        self.tracking_registry = ix.tracking_registry;
        self.next_index = 1u64.to_le_bytes();
        self.roots[0].hash = MEMBER_REGISTRY_EMPTY_ROOT;
    }

    pub const fn grace_slots(&self) -> u64 {
        u64::from_le_bytes(self.grace_slots)
    }

    pub const fn next_index(&self) -> u64 {
        u64::from_le_bytes(self.next_index)
    }

    pub const fn newest(&self) -> Root {
        self.roots[0]
    }

    pub fn root(&self, revision: Revision, slot: u64) -> Result<[u8; 32], StorageError> {
        root_at(&self.roots, revision, slot)
    }

    /// A salted list may read it.
    pub fn is_private(&self) -> bool {
        self.tracking_registry != Address::default()
    }

    /// Writes nothing on a refusal.
    pub fn update(&mut self, update: RootUpdate<'_>) -> Result<(), StorageError> {
        let RootUpdate { slot, data } = update;
        if !(1..=QUAD_CAPACITY).contains(&data.apply.new_next_index()) {
            return Err(StorageError::InvalidInstructionData);
        }
        // 1. A private owner write needs a pinned tracking registry and raises the floor to its proven revision.
        // Parsing already paired the revision with a nonzero private bitmap.
        let floor = match data.tracking_revision {
            Some(_) if !self.is_private() => return Err(StorageError::PrivateWriteWithoutTracking),
            floor => floor,
        };
        // 2. The proven restrictive bit picks the retirement, the grace reaches only a batch that tightens nothing.
        let retirement = if data.apply.restrictive() {
            Retirement::Immediate
        } else {
            Retirement::Graced {
                slot,
                grace_slots: self.grace_slots(),
            }
        };
        // 3. A refusal in the history leaves the floor and the next index unwritten.
        advance_roots(
            &mut self.roots,
            data.revision,
            retirement,
            data.apply.new_root,
        )?;
        if let Some(floor) = floor.filter(|floor| floor.value() > self.tracking_floor.value()) {
            self.tracking_floor = floor;
        }
        self.next_index = data.apply.new_next_index;
        Ok(())
    }
}

/// `APPLY_RECORDS` binds the registry address and revision before the ordered writes.
pub fn chain_start(registry: &Address, revision: Revision) -> Result<[u8; 32], StorageError> {
    chain_start_under(domain::APPLY_RECORDS, registry, revision)
}

/// `statement` is the domain, a records chain never opens an enrollment proof.
pub(crate) fn chain_start_under(
    statement: u32,
    registry: &Address,
    revision: Revision,
) -> Result<[u8; 32], StorageError> {
    let registry = registry_field(registry.as_array()).map_err(|_| StorageError::HashingFailed)?;
    create_hash_chain_4_from_slice(&[
        domain::field(statement),
        registry,
        right_align(&revision.value().to_be_bytes()),
    ])
    .map_err(|_| StorageError::HashingFailed)
}

/// How an update treats the roots it replaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Retirement {
    /// The outgoing root stays served for `grace_slots`, a full history evicts its oldest root.
    Graced { slot: u64, grace_slots: u64 },
    /// The outgoing root stays served for `grace_slots`, an update that would evict an unexpired
    /// root refuses.
    ///
    /// The limit is enrollment availability. New owners can fill the kept roots, and a one entry apply
    /// spends a root as a full batch does, so enrollment waits under sustained load while enrolled
    /// owners keep their tracking witnesses.
    Retained { slot: u64, grace_slots: u64 },
    /// Every earlier root stops being served.
    Immediate,
}

pub(crate) fn check_advance_roots<const N: usize>(
    roots: &[Root; N],
    revision: Revision,
    retirement: Retirement,
) -> Result<u64, StorageError> {
    if revision != roots[0].revision {
        return Err(StorageError::RevisionChanged);
    }
    let next = revision
        .value()
        .checked_add(1)
        .ok_or(StorageError::RevisionOverflow)?;
    if let Retirement::Retained { slot, .. } = retirement {
        if slot < roots[N - 1].expires_at() {
            return Err(StorageError::RootHistoryRetained);
        }
    }
    Ok(next)
}

/// Writes nothing on a refusal, `revision` is the one the proof was made against.
pub(crate) fn advance_roots<const N: usize>(
    roots: &mut [Root; N],
    revision: Revision,
    retirement: Retirement,
    new_root: [u8; 32],
) -> Result<(), StorageError> {
    let next = check_advance_roots(roots, revision, retirement)?;
    match retirement {
        // A graced update tightens nothing, so the rotation dropping the oldest root only makes its proofs prove again.
        Retirement::Graced { slot, grace_slots } | Retirement::Retained { slot, grace_slots } => {
            // A saturated expiry never lapses.
            roots[0].expires_at = slot.saturating_add(grace_slots).to_le_bytes();
            roots.rotate_right(1);
        }
        Retirement::Immediate => roots.fill(Root::zeroed()),
    }
    roots[0] = Root {
        hash: new_root,
        revision: next.into(),
        expires_at: [0; 8],
    };
    Ok(())
}

/// The current root, or a retired one before its expiry.
pub(crate) fn root_at<const N: usize>(
    roots: &[Root; N],
    revision: Revision,
    slot: u64,
) -> Result<[u8; 32], StorageError> {
    roots
        .iter()
        // An empty entry reads revision zero, the hash test keeps it from answering for the sentinel root.
        // Only the current root carries no expiry.
        .find(|root| {
            root.hash != [0; 32]
                && root.revision == revision
                && (revision == roots[0].revision || slot < root.expires_at())
        })
        .map(|root| root.hash)
        .ok_or(StorageError::RootExpired)
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[repr(u32)]
pub enum StorageError {
    #[error("invalid registry")]
    InvalidRegistry = 9000,
    #[error("authority does not match")]
    Unauthorized = 9001,
    #[error("revision changed")]
    RevisionChanged = 9002,
    #[error("root expired or absent")]
    RootExpired = 9003,
    #[error("instruction data is invalid")]
    InvalidInstructionData = 9005,
    #[error("update carries more writes than one apply proof takes")]
    BatchTooLarge = 9006,
    #[error("apply proof does not verify")]
    ProofVerificationFailed = 9008,
    #[error("hashing failed")]
    HashingFailed = 9009,
    #[error("accounts are missing")]
    MissingAccounts = 9010,
    #[error("required signer did not sign")]
    MissingSignature = 9011,
    #[error("registry account is not writable")]
    ReadOnlyRegistry = 9012,
    #[error("system program account is invalid")]
    InvalidSystemProgram = 9013,
    #[error("registry is already initialized")]
    AlreadyInitialized = 9014,
    #[error("revision overflows u64")]
    RevisionOverflow = 9015,
    #[error("no apply key serves the write count")]
    UnsupportedBatch = 9016,
    #[error("viewing key is zero or not canonical")]
    NonCanonicalViewingKey = 9021,
    #[error("tracking registry is invalid")]
    InvalidTrackingRegistry = 9022,
    #[error("a zero nullifier key does not enroll")]
    ZeroNullifierKey = 9028,
    #[error("an apply names no enrollment")]
    NoEnrollmentsNamed = 9030,
    #[error("owner grant account is invalid")]
    InvalidOwnerGrant = 9031,
    #[error("reader key names no scheme")]
    InvalidReaderKey = 9032,
    #[error("auditor key is untagged, not canonical or of low order")]
    InvalidAuditorKey = 9033,
    #[error("asset write preimage is invalid")]
    InvalidAssetWrite = 9034,
    #[error("private write on a registry with no tracking pin")]
    PrivateWriteWithoutTracking = 9035,
    #[error("the tracking tree holds no further leaf")]
    TrackingTreeFull = 9036,
    #[error("the apply would evict a tracking root inside its grace")]
    RootHistoryRetained = 9037,
    #[error("the event self invocation needs the storage program account")]
    InvalidStorageProgram = 9041,
    #[error("the instruction before is no ed25519 instruction with one signature per write")]
    InvalidSignatureInstruction = 9042,
    #[error("a signature names another owner or message than its write")]
    OwnerSignatureMismatch = 9043,
}

impl From<StorageError> for ProgramError {
    fn from(error: StorageError) -> Self {
        Self::Custom(error as u32)
    }
}

const _: () = assert!(StorageRegistry::SIZE == 1657);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ApplyRecordsIxData, RecordWriteData, WriteRecordsIxData};

    fn write() -> RecordWriteData {
        RecordWriteData {
            member: [1; 32],
            lists: WriteRecordsIxData {
                mask: 1u64.to_le_bytes(),
                value: 1u64.to_le_bytes(),
            },
            mint_policy: crate::mint_policy_write(None),
        }
    }

    fn dummy_update<'a>(
        apply: &'a ApplyRecordsIxData,
        writes: &'a [RecordWriteData],
    ) -> StorageUpdateIxData<'a> {
        StorageUpdateIxData {
            revision: Revision::from(0),
            writes,
            asset_writes: &[],
            tracking_revision: None,
            apply,
        }
    }

    #[test]
    fn update_refuses_next_index_outside_quad_capacity() {
        let mut registry = StorageRegistry::new(
            Address::new_from_array([1; 32]),
            &InitializeIxData {
                registry_id: RegistryId([2; 32]),
                grace_slots: 10u64.to_le_bytes(),
                ring_id: [0; 32],
                tracking_registry: Address::default(),
            },
        );
        let before = registry;
        let writes = [write()];
        for bad_index in [0, QUAD_CAPACITY + 1, u64::MAX] {
            let apply = ApplyRecordsIxData {
                new_root: [9; 32],
                new_next_index: bad_index.to_le_bytes(),
                ..ApplyRecordsIxData::zeroed()
            };
            let data = dummy_update(&apply, &writes);
            assert_eq!(
                registry.update(RootUpdate {
                    slot: 10,
                    data: &data,
                }),
                Err(StorageError::InvalidInstructionData),
                "bad_index={bad_index}"
            );
            assert_eq!(registry, before);
        }
        let apply = ApplyRecordsIxData {
            new_root: [9; 32],
            new_next_index: QUAD_CAPACITY.to_le_bytes(),
            ..ApplyRecordsIxData::zeroed()
        };
        let data = dummy_update(&apply, &writes);
        registry
            .update(RootUpdate {
                slot: 10,
                data: &data,
            })
            .unwrap();
        assert_eq!(registry.next_index(), QUAD_CAPACITY);
        assert!(StorageRegistry::from_data(bytemuck::bytes_of(&registry)).is_some());
    }
}
