//! Account access of the Storage program, each account an instruction reads or writes loads here.
//!
//! Guarantees:
//! 1. A registry or grant loads only when the program owns it, at its exact size and under its discriminator.
//! 2. A created account takes its canonical bump from the derivation, never from instruction data.
//!
//! Relies on:
//! 1. The processor checks the signature of each creator or owner a seed names, ahead of its `init` or `write`.

use custom_ring_interface::{
    storage::{Revision, StorageError, StorageRegistry},
    storage_instruction::{
        InitializeIxData, InitializeTrackingIxData, OwnerGrantIxData, SubmitEnrollmentIntentRequest,
    },
    tracking::TrackingRegistry,
    EnrollmentIntent, NewEnrollmentIntent, OwnerGrant,
};
use pinocchio::{
    account::{Ref, RefMut},
    cpi::{Seed, Signer},
    error::ProgramError,
    AccountView, Address, ProgramResult,
};

/// Seeds of the longest PDA here and its bump.
const MAX_SIGNER_SEEDS: usize = 6;

#[must_use]
pub(crate) struct RegistryInit<'a> {
    pub program_id: &'a Address,
    pub payer: &'a AccountView,
    pub creator: &'a Address,
    pub ix: &'a InitializeIxData,
}

impl RegistryInit<'_> {
    #[inline(always)]
    pub fn init(self, account: &mut AccountView) -> ProgramResult {
        CanonicalPda {
            program_id: self.program_id,
            payer: self.payer,
            seeds: &StorageRegistry::seeds(self.creator, &self.ix.registry_id),
            invalid: StorageError::InvalidRegistry,
        }
        .create(account, StorageRegistry::SIZE)?;
        bytemuck::try_from_bytes_mut::<StorageRegistry>(&mut account.try_borrow_mut()?)
            .map_err(|_| StorageError::InvalidRegistry)?
            .init(*self.creator, self.ix);
        Ok(())
    }
}

/// Creates a registry the ring pins by address, its seeds and ring id authenticate nothing.
#[must_use]
pub(crate) struct TrackingRegistryInit<'a> {
    pub program_id: &'a Address,
    pub payer: &'a AccountView,
    pub creator: &'a Address,
    pub ix: &'a InitializeTrackingIxData,
}

impl TrackingRegistryInit<'_> {
    #[inline(always)]
    pub fn init(self, account: &mut AccountView) -> ProgramResult {
        CanonicalPda {
            program_id: self.program_id,
            payer: self.payer,
            seeds: &TrackingRegistry::seeds(self.creator, &self.ix.ring_id),
            invalid: StorageError::InvalidTrackingRegistry,
        }
        .create(account, TrackingRegistry::SIZE)?;
        bytemuck::try_from_bytes_mut::<TrackingRegistry>(&mut account.try_borrow_mut()?)
            .map_err(|_| StorageError::InvalidTrackingRegistry)?
            .init(*self.creator, self.ix);
        Ok(())
    }
}

/// One owner's consent to one reader, whose signature the processor checked.
#[must_use]
pub(crate) struct OwnerGrantWrite<'a> {
    pub program_id: &'a Address,
    pub payer: &'a AccountView,
    pub owner: &'a Address,
    pub registry: &'a Address,
    pub ix: &'a OwnerGrantIxData,
}

impl OwnerGrantWrite<'_> {
    /// Creates the grant, a later call changes only whether it is active.
    #[inline(always)]
    pub fn write(self, account: &mut AccountView) -> ProgramResult {
        // The derivation names the owner, whose signature the processor checked.
        let pda = CanonicalPda {
            program_id: self.program_id,
            payer: self.payer,
            seeds: &OwnerGrant::seeds(self.registry, self.owner, &self.ix.reader),
            invalid: StorageError::InvalidOwnerGrant,
        };
        if account.data_len() == 0 {
            pda.create(account, OwnerGrant::SIZE)?;
            let grant = OwnerGrant {
                discriminator: OwnerGrant::DISCRIMINATOR,
                active: self.ix.active,
            };
            account
                .try_borrow_mut()?
                .copy_from_slice(bytemuck::bytes_of(&grant));
            return Ok(());
        }
        pda.bump(account)?;
        if !account.owned_by(self.program_id) {
            return Err(StorageError::InvalidOwnerGrant.into());
        }
        RefMut::filter_map(account.try_borrow_mut()?, OwnerGrant::from_data_mut)
            .map_err(|_| StorageError::InvalidOwnerGrant)?
            .active = self.ix.active;
        Ok(())
    }
}

/// Any creator's registry, the storage program never reads a ring's trust from it.
#[inline(always)]
pub(crate) fn load_tracking_registry<'a>(
    program_id: &Address,
    account: &'a AccountView,
) -> Result<Ref<'a, TrackingRegistry>, ProgramError> {
    ProgramAccount {
        program_id,
        invalid: StorageError::InvalidTrackingRegistry,
    }
    .load(account, TrackingRegistry::from_data)
}

/// The pinned registry's root at `revision`, a row proven under another registry guards no salted read.
#[must_use]
pub(crate) struct PinnedTrackingRoot<'a> {
    pub program_id: &'a Address,
    pub registry: &'a StorageRegistry,
    pub revision: Revision,
    pub slot: u64,
}

impl PinnedTrackingRoot<'_> {
    #[inline(always)]
    pub fn load(self, account: &AccountView) -> Result<[u8; 32], ProgramError> {
        if account.address() != &self.registry.tracking_registry {
            return Err(StorageError::InvalidTrackingRegistry.into());
        }
        Ok(load_tracking_registry(self.program_id, account)?.root(self.revision, self.slot)?)
    }
}

#[inline(always)]
pub(crate) fn load_tracking_registry_mut<'a>(
    program_id: &Address,
    account: &'a mut AccountView,
) -> Result<RefMut<'a, TrackingRegistry>, ProgramError> {
    let invalid = StorageError::InvalidTrackingRegistry;
    ProgramAccount {
        program_id,
        invalid,
    }
    .load_mut(account, invalid, TrackingRegistry::from_data_mut)
}

#[inline(always)]
pub(crate) fn load_registry_mut<'a>(
    program_id: &Address,
    account: &'a mut AccountView,
) -> Result<RefMut<'a, StorageRegistry>, ProgramError> {
    ProgramAccount {
        program_id,
        invalid: StorageError::InvalidRegistry,
    }
    .load_mut(
        account,
        StorageError::ReadOnlyRegistry,
        StorageRegistry::from_data_mut,
    )
}

/// The program's account with bytes `decode` accepts, `invalid` for any other.
#[must_use]
struct ProgramAccount<'a> {
    program_id: &'a Address,
    invalid: StorageError,
}

impl ProgramAccount<'_> {
    #[inline(always)]
    fn load<'b, T: ?Sized>(
        self,
        account: &'b AccountView,
        decode: impl FnOnce(&[u8]) -> Option<&T>,
    ) -> Result<Ref<'b, T>, ProgramError> {
        if !account.owned_by(self.program_id) {
            return Err(self.invalid.into());
        }
        Ref::filter_map(account.try_borrow()?, decode).map_err(|_| self.invalid.into())
    }

    /// `read_only` refuses a read-only account the program owns, ahead of its bytes.
    #[inline(always)]
    fn load_mut<'b, T: ?Sized>(
        self,
        account: &'b mut AccountView,
        read_only: StorageError,
        decode: impl FnOnce(&mut [u8]) -> Option<&mut T>,
    ) -> Result<RefMut<'b, T>, ProgramError> {
        if !account.owned_by(self.program_id) {
            return Err(self.invalid.into());
        }
        if !account.is_writable() {
            return Err(read_only.into());
        }
        RefMut::filter_map(account.try_borrow_mut()?, decode).map_err(|_| self.invalid.into())
    }
}

#[inline(always)]
pub(crate) fn check_authority(
    registry: &StorageRegistry,
    authority: &AccountView,
) -> ProgramResult {
    if authority.address() != &registry.authority {
        return Err(StorageError::Unauthorized.into());
    }
    Ok(())
}

#[must_use]
pub(crate) struct EnrollmentIntentInit<'a> {
    pub program_id: &'a Address,
    pub payer: &'a AccountView,
    pub owner: &'a Address,
    pub registry: &'a Address,
}

impl<'a> EnrollmentIntentInit<'a> {
    fn seeds(&self) -> [&'a [u8]; 3] {
        EnrollmentIntent::seeds(self.registry, self.owner)
    }

    pub fn check_uninitialized(&self, account: &AccountView) -> Result<u8, StorageError> {
        let seeds = self.seeds();
        let bump = CanonicalPda {
            program_id: self.program_id,
            payer: self.payer,
            seeds: &seeds,
            invalid: StorageError::InvalidInstructionData,
        }
        .bump(account)?;
        if account.data_len() != 0 {
            return Err(StorageError::AlreadyInitialized);
        }
        Ok(bump)
    }

    #[inline(always)]
    pub fn create(
        self,
        account: &mut AccountView,
        bump: u8,
        request: SubmitEnrollmentIntentRequest<'_>,
    ) -> ProgramResult {
        let seeds = self.seeds();
        CanonicalPda {
            program_id: self.program_id,
            payer: self.payer,
            seeds: &seeds,
            invalid: StorageError::InvalidInstructionData,
        }
        .create_with_bump(account, EnrollmentIntent::SIZE, bump)?;
        let mut data = account.try_borrow_mut()?;
        let intent = bytemuck::try_from_bytes_mut::<EnrollmentIntent>(&mut data)
            .map_err(|_| StorageError::InvalidInstructionData)?;
        NewEnrollmentIntent {
            owner: *self.owner,
            payer: *self.payer.address(),
            request,
        }
        .write_into(intent);
        Ok(())
    }
}

#[must_use]
pub(crate) struct EnrollmentIntentPda<'a> {
    pub program_id: &'a Address,
    pub registry: &'a Address,
    pub owner: &'a Address,
}

impl EnrollmentIntentPda<'_> {
    #[inline(always)]
    pub fn check(self, account: &AccountView) -> Result<(), StorageError> {
        let (address, _) = Address::derive_program_address(
            &EnrollmentIntent::seeds(self.registry, self.owner),
            self.program_id,
        )
        .ok_or(StorageError::InvalidInstructionData)?;
        if account.address() != &address {
            return Err(StorageError::InvalidInstructionData);
        }
        Ok(())
    }
}

#[inline(always)]
pub(crate) fn load_enrollment_intent<'a>(
    program_id: &Address,
    account: &'a AccountView,
) -> Result<Ref<'a, EnrollmentIntent>, ProgramError> {
    ProgramAccount {
        program_id,
        invalid: StorageError::InvalidInstructionData,
    }
    .load(account, EnrollmentIntent::from_data)
}

pub(crate) fn close_into(
    account: &mut AccountView,
    rent_recipient: &mut AccountView,
    invalid: StorageError,
) -> ProgramResult {
    if !account.is_writable() || !rent_recipient.is_writable() {
        return Err(invalid.into());
    }
    if account.address() == rent_recipient.address() {
        return Err(invalid.into());
    }
    account.try_borrow_mut()?.fill(0);
    let refund = rent_recipient
        .lamports()
        .checked_add(account.lamports())
        .ok_or(ProgramError::ArithmeticOverflow)?;
    rent_recipient.set_lamports(refund);
    account.set_lamports(0);
    account.close()
}

/// The event self invocation resolves the program from the instruction's accounts.
#[inline(always)]
pub(crate) fn check_storage_program(
    program_id: &Address,
    account: &AccountView,
) -> Result<(), StorageError> {
    if account.address() != program_id {
        return Err(StorageError::InvalidStorageProgram);
    }
    Ok(())
}

#[inline(always)]
pub(crate) fn check_signer(account: &AccountView) -> Result<(), StorageError> {
    if !account.is_signer() {
        return Err(StorageError::MissingSignature);
    }
    Ok(())
}

/// The PDA of `seeds`, `invalid` for another address or a read-only account.
#[must_use]
struct CanonicalPda<'a, const N: usize> {
    program_id: &'a Address,
    payer: &'a AccountView,
    seeds: &'a [&'a [u8]; N],
    invalid: StorageError,
}

impl<const N: usize> CanonicalPda<'_, N> {
    const FITS: () = assert!(N < MAX_SIGNER_SEEDS);

    /// The canonical bump, never one from instruction data.
    fn bump(&self, account: &AccountView) -> Result<u8, StorageError> {
        let () = Self::FITS;
        let (address, bump) =
            Address::derive_program_address(self.seeds, self.program_id).ok_or(self.invalid)?;
        if account.address() != &address || !account.is_writable() {
            return Err(self.invalid);
        }
        Ok(bump)
    }

    /// Refuses an occupied account and handles a donated balance.
    #[inline(always)]
    fn create(self, account: &mut AccountView, size: usize) -> ProgramResult {
        let bump = self.bump(account)?;
        self.create_with_bump(account, size, bump)
    }

    #[inline(always)]
    fn create_with_bump(self, account: &mut AccountView, size: usize, bump: u8) -> ProgramResult {
        let () = Self::FITS;
        if account.data_len() != 0 {
            return Err(StorageError::AlreadyInitialized.into());
        }
        let bump = [bump];
        // The slot past the last seed keeps the bump, the slice below ends on it.
        let mut signer_seeds: [Seed; MAX_SIGNER_SEEDS] =
            core::array::from_fn(|_| Seed::from(&bump));
        for (slot, seed) in signer_seeds.iter_mut().zip(self.seeds) {
            *slot = Seed::from(*seed);
        }
        pinocchio_system::create_account_with_minimum_balance_signed(
            account,
            size,
            self.program_id,
            self.payer,
            None,
            &[Signer::from(&signer_seeds[..=N])],
        )
    }
}
