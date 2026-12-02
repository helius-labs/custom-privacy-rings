//! Every account read of the program, and what each read accepts as proof of the account's identity.
//!
//! Owner and discriminator suffice for an account created only at its canonical PDA. A registry any
//! authority can create gets its identity from the ring's pin, by address.
//!
//! A statement binds root values, and these rules fix the roots a frame may name:
//!
//! 1. A frame names a revision and the registry serves the root, no root value comes from the frame.
//! 2. A registry serves its current root and each retired root before its expiry.
//! 3. A batch the apply proof marks permissive retires the root under the registry's grace, an in-flight proof still settles.
//! 4. A batch the apply proof marks restrictive retires every earlier root at once, a revocation takes effect in the next transaction.
//! 5. A tracking root always retires under grace, enrollment refuses no in-flight proof.
//! 6. A floor limits that grace, a stale tracking root could prove an owner with a private entry unenrolled.
//!
//! A source that pins a tracking registry records a floor at each private write, the tracking revision the
//! write proved its rows under. `LiveRoots::tracking` refuses a frame below the highest floor among sources
//! the ring reads a private list from.

use custom_ring_interface::{
    cosign::{CoSignCover, CoSignRequirement, MAX_CO_SIGNERS},
    storage::{Revision, StorageRegistry},
    tracking::TrackingRegistry,
    CoSigner, CustomRingError, LiveRoots, MintDelegate, RingAccount, RingPolicy, RingRole,
    RootRead, SettlementAccount, TokenAccountState, TransferApproval, STORAGE_PROGRAM_ID,
};
use pinocchio::{
    account::{Ref, RefMut},
    error::ProgramError,
    sysvars::instructions::{Instructions, IntrospectedInstruction, INSTRUCTIONS_ID},
    AccountView, Address, ProgramResult,
};
use solana_loader_v3_interface::state::UpgradeableLoaderState;
use spr_interface::{BPF_LOADER_UPGRADEABLE_ID, SHIELDED_POOL_PROGRAM_ID};
use zolana_ring_policy::ring_id_field;

/// Owner and discriminator suffice, accounts are created only at their canonical PDA.
#[inline(always)]
pub(crate) fn load<'a, T: RingAccount>(
    program_id: &Address,
    account: &'a AccountView,
) -> Result<Ref<'a, T>, ProgramError> {
    OwnedAccount {
        owner: program_id,
        invalid: T::INVALID,
    }
    .load(account, T::from_data)
}

#[inline(always)]
pub(crate) fn load_mut<'a, T: RingAccount>(
    program_id: &Address,
    account: &'a mut AccountView,
) -> Result<RefMut<'a, T>, ProgramError> {
    OwnedAccount {
        owner: program_id,
        invalid: T::INVALID,
    }
    .load_mut(account, T::from_data_mut)
}

/// An account `owner` holds with bytes `decode` accepts, `invalid` for any other or a held borrow.
#[must_use]
struct OwnedAccount<'a> {
    owner: &'a Address,
    invalid: CustomRingError,
}

impl OwnedAccount<'_> {
    #[inline(always)]
    fn load<'b, T: ?Sized>(
        self,
        account: &'b AccountView,
        decode: impl FnOnce(&[u8]) -> Option<&T>,
    ) -> Result<Ref<'b, T>, ProgramError> {
        if !account.owned_by(self.owner) {
            return Err(self.invalid.into());
        }
        let data = account.try_borrow().map_err(|_| self.invalid)?;
        Ref::filter_map(data, decode).map_err(|_| self.invalid.into())
    }

    #[inline(always)]
    fn load_mut<'b, T: ?Sized>(
        self,
        account: &'b mut AccountView,
        decode: impl FnOnce(&mut [u8]) -> Option<&mut T>,
    ) -> Result<RefMut<'b, T>, ProgramError> {
        if !account.owned_by(self.owner) {
            return Err(self.invalid.into());
        }
        let data = account.try_borrow_mut().map_err(|_| self.invalid)?;
        RefMut::filter_map(data, decode).map_err(|_| self.invalid.into())
    }
}

/// The ring account whose `role` the signer holds, the processor checks the signature.
#[must_use]
pub(crate) struct RoleHolder<'a> {
    pub program_id: &'a Address,
    pub role: RingRole,
    pub signer: &'a AccountView,
}

impl RoleHolder<'_> {
    #[inline(always)]
    pub fn load<'a>(self, ring: &'a AccountView) -> Result<Ref<'a, RingPolicy>, ProgramError> {
        let ring = load::<RingPolicy>(self.program_id, ring)?;
        ring.check_role(self.role, self.signer.address())?;
        Ok(ring)
    }

    #[inline(always)]
    pub fn load_mut<'a>(
        self,
        ring: &'a mut AccountView,
    ) -> Result<RefMut<'a, RingPolicy>, ProgramError> {
        let ring = load_mut::<RingPolicy>(self.program_id, ring)?;
        ring.check_role(self.role, self.signer.address())?;
        Ok(ring)
    }
}

/// Any authority's registry, the storage program creates it only at its canonical PDA.
pub(crate) fn load_storage_registry(
    account: &AccountView,
) -> Result<Ref<'_, StorageRegistry>, ProgramError> {
    OwnedAccount {
        owner: &STORAGE_PROGRAM_ID,
        invalid: CustomRingError::InvalidStorageRegistry,
    }
    .load(account, StorageRegistry::from_data)
}

/// A registry fit to hold the ring's records, one own registry per ring, its ring id scopes every address.
pub(crate) fn load_records_registry<'a>(
    program_id: &Address,
    account: &'a AccountView,
) -> Result<Ref<'a, StorageRegistry>, ProgramError> {
    let registry = load_storage_registry(account)?;
    let ring_id = ring_id_field(program_id.as_array()).map_err(CustomRingError::from)?;
    if registry.ring_id != ring_id {
        return Err(CustomRingError::RecordsRegistryOtherRing.into());
    }
    Ok(registry)
}

/// The ring's live registries, read where an instruction names them after the ring account.
pub(crate) struct RingRegistries<'a> {
    own: Option<Ref<'a, StorageRegistry>>,
    curator: Option<Ref<'a, StorageRegistry>>,
    tracking: Ref<'a, TrackingRegistry>,
    tracking_floor: Revision,
}

impl RingRegistries<'_> {
    pub fn roots(&self, slot: u64) -> LiveRoots<'_> {
        LiveRoots {
            own: self.own.as_deref(),
            curator: self.curator.as_deref(),
            tracking: &self.tracking,
            tracking_floor: self.tracking_floor,
            slot,
        }
    }
}

#[must_use]
pub(crate) struct RegistrySlots<'a> {
    pub ring: &'a RingPolicy,
    pub read: RootRead,
}

impl RegistrySlots<'_> {
    /// Own, curator, then tracking, each compared with the ring's pin before its bytes are read.
    #[inline(never)]
    pub fn load<'b>(
        self,
        mut next: impl FnMut() -> Result<&'b AccountView, ProgramError>,
    ) -> Result<RingRegistries<'b>, ProgramError> {
        let mut bound_account = |bound: &Address| {
            let account = next()?;
            if account.address() != bound {
                return Err(ProgramError::from(CustomRingError::UnboundRegistry));
            }
            Ok(account)
        };
        let ring = self.ring;
        let mut tracking_floor = 0;
        let mut storage = |bound: Option<Address>| {
            bound
                .map(|bound| {
                    let source = load_storage_registry(bound_account(&bound)?)?;
                    // A private list's source pins the ring's tracking registry, its floor counts those revisions.
                    ring.check_source_pair(&bound, &source)?;
                    tracking_floor =
                        u64::max(tracking_floor, ring.tracking_floor(&bound, &source).value());
                    Ok::<_, ProgramError>(source)
                })
                .transpose()
        };
        let own = storage(self.ring.own_registry(self.read))?;
        let curator = storage(self.ring.curator_registry(self.read))?;
        let tracking = load_tracking_registry(bound_account(&self.ring.tracking)?)?;
        Ok(RingRegistries {
            own,
            curator,
            tracking,
            tracking_floor: tracking_floor.into(),
        })
    }
}

/// Any creator can make one with a matching `ring_id`, a caller compares the address.
fn load_tracking_registry(
    account: &AccountView,
) -> Result<Ref<'_, TrackingRegistry>, ProgramError> {
    OwnedAccount {
        owner: &STORAGE_PROGRAM_ID,
        invalid: CustomRingError::InvalidTrackingRegistry,
    }
    .load(account, TrackingRegistry::from_data)
}

/// The shielded pool by address, its account position differs per forwarded layout.
#[inline(always)]
pub(crate) fn validate_spp_program(accounts: &[AccountView]) -> ProgramResult {
    let spp_id = Address::from(SHIELDED_POOL_PROGRAM_ID);
    if !accounts
        .iter()
        .any(|account| account.address() == &spp_id && account.executable())
    {
        return Err(CustomRingError::InvalidShieldedPoolProgram.into());
    }
    Ok(())
}

pub(crate) fn check_funding_signer(
    accounts: &[AccountView],
    index: usize,
) -> Result<&AccountView, ProgramError> {
    let funder = accounts
        .get(index)
        .ok_or(ProgramError::NotEnoughAccountKeys)?;
    if !funder.is_signer() {
        return Err(CustomRingError::MissingFundingSigner.into());
    }
    Ok(funder)
}

/// `None` for every account but the instructions sysvar.
fn load_instructions(
    account: &AccountView,
) -> Result<Option<Instructions<Ref<'_, [u8]>>>, ProgramError> {
    if account.address() != &INSTRUCTIONS_ID {
        return Ok(None);
    }
    Instructions::try_from(account).map(Some)
}

#[derive(Clone, Copy)]
pub(crate) struct TransferCall<'a> {
    pub program_id: &'a Address,
    pub ring: &'a Address,
    /// From the tag.
    pub data: &'a [u8],
    pub accounts: &'a [AccountView],
}

impl TransferCall<'_> {
    fn digest(&self) -> Result<[u8; 32], CustomRingError> {
        TransferApproval::digest(
            self.program_id,
            self.data,
            self.accounts.iter().map(AccountView::address),
        )
    }
}

enum ListedInstruction {
    /// No approval of the ring under the record.
    Unrelated,
    Refused(CustomRingError),
    Approves,
}

#[must_use]
struct TransferApprovalSearch<'a> {
    call: &'a TransferCall<'a>,
    record: &'a Address,
    signer: &'a Address,
}

impl TransferApprovalSearch<'_> {
    /// Refuses with the last listed approval's reason, a record may approve several transfers of one transaction.
    #[inline(never)]
    fn find(self, instructions: &Instructions<Ref<'_, [u8]>>) -> ProgramResult {
        let position = instructions.load_current_index();
        let mut refusal = CustomRingError::MissingTransferApproval;
        for index in 0..instructions.num_instructions() {
            match self.read(&instructions.load_instruction_at(index)?, position)? {
                ListedInstruction::Unrelated => {}
                ListedInstruction::Refused(reason) => refusal = reason,
                ListedInstruction::Approves => return Ok(()),
            }
        }
        Err(refusal.into())
    }

    /// The transaction's signer flag stands for the signature, the runtime runs every listed instruction or none.
    fn read(
        &self,
        listed: &IntrospectedInstruction<'_>,
        position: u16,
    ) -> Result<ListedInstruction, ProgramError> {
        if listed.get_program_id() != self.call.program_id
            || listed.num_account_metas() < TransferApproval::ACCOUNTS
        {
            return Ok(ListedInstruction::Unrelated);
        }
        let Some(approval) = TransferApproval::parse(listed.get_instruction_data()) else {
            return Ok(ListedInstruction::Unrelated);
        };
        let account = |index| listed.get_instruction_account_at(index);
        if &account(TransferApproval::RING_ACCOUNT)?.key != self.call.ring
            || &account(TransferApproval::RECORD_ACCOUNT)?.key != self.record
        {
            return Ok(ListedInstruction::Unrelated);
        }
        let co_signer = account(TransferApproval::CO_SIGNER_ACCOUNT)?;
        let refusal = if &co_signer.key != self.signer {
            CustomRingError::UnauthorizedCoSigner
        } else if !co_signer.is_signer() {
            CustomRingError::MissingCoSigner
        } else if u16::from(approval.position) != position {
            CustomRingError::TransferApprovalOtherPosition
        } else if approval.digest != self.call.digest()? {
            CustomRingError::TransferApprovalOtherCall
        } else {
            return Ok(ListedInstruction::Approves);
        };
        Ok(ListedInstruction::Refused(refusal))
    }
}

#[must_use]
struct CoSignerSlot<'a> {
    call: &'a TransferCall<'a>,
    record: &'a AccountView,
    /// The record's signer, or the instructions sysvar listing its approval.
    signer: &'a AccountView,
}

impl CoSignerSlot<'_> {
    fn verify(self, requirement: CoSignRequirement) -> Result<CoSignCover, ProgramError> {
        let cover = requirement.cover(&*load::<CoSigner>(self.call.program_id, self.record)?)?;
        if let Some(instructions) = load_instructions(self.signer)? {
            TransferApprovalSearch {
                call: self.call,
                record: self.record.address(),
                signer: &cover.signer,
            }
            .find(&instructions)?;
            return Ok(cover);
        }
        if !self.signer.is_signer() {
            return Err(CustomRingError::MissingCoSigner.into());
        }
        if self.signer.address() != &cover.signer {
            return Err(CustomRingError::UnauthorizedCoSigner.into());
        }
        Ok(cover)
    }
}

/// `[record, signer]` pairs lead the slice until the demand is covered, each pair covers a new class.
#[derive(Default)]
pub(crate) struct CoSigners {
    signers: [Address; MAX_CO_SIGNERS],
    len: usize,
}

impl CoSigners {
    /// The pairs from index `first` of the call's accounts.
    pub fn verify(
        call: &TransferCall<'_>,
        first: usize,
        requirement: Option<CoSignRequirement>,
    ) -> Result<Self, ProgramError> {
        let mut co_signers = Self::default();
        co_signers.len = CoSignRequirement::pairs(requirement, |pair, current| {
            let [record, signer] = call
                .accounts
                .get(first + 2 * pair..)
                .and_then(|rest| rest.first_chunk())
                .ok_or(ProgramError::NotEnoughAccountKeys)?;
            let cover = CoSignerSlot {
                call,
                record,
                signer,
            }
            .verify(current)?;
            *co_signers
                .signers
                .get_mut(pair)
                .ok_or(CustomRingError::TooManyAccounts)? = cover.signer;
            Ok::<_, ProgramError>(cover)
        })?;
        Ok(co_signers)
    }

    pub fn as_slice(&self) -> &[Address] {
        &self.signers[..self.len]
    }

    pub fn contains(&self, address: &Address) -> bool {
        self.as_slice().contains(address)
    }
}

pub(crate) fn load_mint_delegate_asset(
    mint: &AccountView,
    signer: &Address,
) -> Result<[u8; 32], CustomRingError> {
    let data = mint
        .try_borrow()
        .map_err(|_| CustomRingError::UnauthorizedDelegate)?;
    MintDelegate {
        mint: mint.address(),
        owner: mint.owner(),
        data: &data,
        signer,
    }
    .asset()
}

pub(crate) struct LoadedSettlement<'a>(pub &'a AccountView);

impl SettlementAccount for LoadedSettlement<'_> {
    fn address(&self) -> &Address {
        self.0.address()
    }

    fn owner(&self) -> &Address {
        self.0.owner()
    }

    fn token_account(&self) -> Result<TokenAccountState, CustomRingError> {
        let data = self
            .0
            .try_borrow()
            .map_err(|_| CustomRingError::AnonymousExitTokenAccountInvalid)?;
        TokenAccountState::unpack(&data)
    }
}

/// Passes only the program's nonzero loader-v3 upgrade authority.
#[must_use]
pub(crate) struct UpgradeAuthorityCheck<'a> {
    pub program_id: &'a Address,
    pub authority: &'a AccountView,
    pub program: &'a AccountView,
    pub program_data: &'a AccountView,
}

impl UpgradeAuthorityCheck<'_> {
    pub fn verify(self) -> ProgramResult {
        let unauthorized = CustomRingError::UnauthorizedInitializer;
        if self.program.address() != self.program_id
            || self.program.owner().as_array() != &BPF_LOADER_UPGRADEABLE_ID
        {
            return Err(unauthorized.into());
        }
        let Some(UpgradeableLoaderState::Program {
            programdata_address,
        }) = loader_state(self.program)?
        else {
            return Err(unauthorized.into());
        };
        if self.program_data.address().as_array() != programdata_address.as_array()
            || self.program_data.owner().as_array() != &BPF_LOADER_UPGRADEABLE_ID
        {
            return Err(unauthorized.into());
        }
        // Initialize requires a live upgrade authority before binary freeze.
        let Some(UpgradeableLoaderState::ProgramData {
            upgrade_authority_address: Some(upgrade_authority),
            ..
        }) = loader_state(self.program_data)?
        else {
            return Err(unauthorized.into());
        };
        let upgrade_authority = upgrade_authority.to_bytes();
        if upgrade_authority == [0; 32] || upgrade_authority != self.authority.address().to_bytes()
        {
            return Err(unauthorized.into());
        }
        Ok(())
    }
}

/// bincode reads only the enum, the trailing ELF bytes of program data stay untouched.
fn loader_state(account: &AccountView) -> Result<Option<UpgradeableLoaderState>, ProgramError> {
    let data = account
        .try_borrow()
        .map_err(|_| ProgramError::AccountBorrowFailed)?;
    Ok(
        bincode::serde::decode_from_slice(&data, bincode::config::legacy())
            .ok()
            .map(|(state, _)| state),
    )
}
