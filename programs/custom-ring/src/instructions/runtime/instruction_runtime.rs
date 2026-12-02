//! Shared instruction plumbing, and the one place the program signs as `ring_auth`.
//!
//! SPP accepts a ring's call on that one signature. `PlacedRingAuth` exists only after an address
//! check, and every signed call goes through it. A forwarded list also passes the slot check.

use custom_ring_interface::{CustomRingError, RingAccount};
use pinocchio::{
    address::address_eq,
    cpi::{invoke_signed_with_bounds, invoke_signed_with_slice, Seed, Signer, MAX_CPI_ACCOUNTS},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    AccountView, Address, ProgramResult,
};
use spr_interface::{RING_AUTH_PDA_SEED, SHIELDED_POOL_PROGRAM_ID};
use wincode::{config::DefaultConfig, SchemaRead};

const _: () = assert!(custom_ring_interface::MAX_SPP_CPI_ACCOUNTS == MAX_CPI_ACCOUNTS);

/// Seeds of the longest PDA here and its bump.
const MAX_SIGNER_SEEDS: usize = 3;

/// Instruction data of `T`, trailing bytes refused.
#[inline(never)]
pub(crate) fn parse<'a, T: SchemaRead<'a, DefaultConfig, Dst = T>>(
    data: &'a [u8],
) -> Result<T, CustomRingError> {
    wincode::deserialize_exact(data).map_err(|_| CustomRingError::InvalidInstructionData)
}

pub(crate) fn no_data(data: &[u8]) -> Result<(), CustomRingError> {
    if !data.is_empty() {
        return Err(CustomRingError::InvalidInstructionData);
    }
    Ok(())
}

pub(crate) fn check_system_program(account: &AccountView) -> Result<(), CustomRingError> {
    if !pinocchio_system::check_id(account.address()) {
        return Err(CustomRingError::InvalidSystemProgram);
    }
    Ok(())
}

#[must_use]
pub(crate) struct Pda<'a, const N: usize> {
    pub program_id: &'a Address,
    pub seeds: &'a [&'a [u8]; N],
}

impl<const N: usize> Pda<'_, N> {
    const FITS: () = assert!(N < MAX_SIGNER_SEEDS);

    /// Creates `T`'s account at the canonical address and returns its bump, refusing an occupied one.
    #[inline(never)]
    pub fn create<T: RingAccount>(
        &self,
        payer: &AccountView,
        account: &mut AccountView,
    ) -> Result<u8, ProgramError> {
        let () = Self::FITS;
        let (_, bump) = Address::derive_program_address(self.seeds, self.program_id)
            .filter(|(derived, _)| address_eq(account.address(), derived))
            .ok_or(T::INVALID)?;
        if account.data_len() != 0 {
            return Err(T::EXISTS.into());
        }
        let bump_seed = [bump];
        // The slot past the last seed keeps the bump, the slice below ends on it.
        let mut signer_seeds: [Seed; MAX_SIGNER_SEEDS] =
            core::array::from_fn(|_| Seed::from(&bump_seed));
        for (slot, seed) in signer_seeds.iter_mut().zip(self.seeds) {
            *slot = Seed::from(*seed);
        }
        pinocchio_system::create_account_with_minimum_balance_signed(
            account,
            T::SIZE,
            self.program_id,
            payer,
            None,
            &[Signer::from(&signer_seeds[..=N])],
        )?;
        Ok(bump)
    }
}

/// Refunds the rent and closes, `mismatch` when the recipient is the account.
pub(crate) fn close_into(
    account: &mut AccountView,
    rent_recipient: &mut AccountView,
    mismatch: CustomRingError,
) -> ProgramResult {
    if account.address() == rent_recipient.address() {
        return Err(mismatch.into());
    }
    let refund = rent_recipient
        .lamports()
        .checked_add(account.lamports())
        .ok_or(ProgramError::ArithmeticOverflow)?;
    rent_recipient.set_lamports(refund);
    account.set_lamports(0);
    account.close()
}

pub(crate) struct RingAuth {
    address: Address,
    bump: u8,
}

pub(crate) struct PlacedRingAuth(RingAuth);

impl RingAuth {
    pub fn derive(program_id: &Address) -> Result<Self, CustomRingError> {
        let (address, bump) = Address::derive_program_address(&[RING_AUTH_PDA_SEED], program_id)
            .ok_or(CustomRingError::MissingRingAuth)?;
        Ok(Self { address, bump })
    }

    /// A direct SPP call names the PDA as `account`.
    pub fn check_account(self, account: &AccountView) -> Result<PlacedRingAuth, CustomRingError> {
        if account.address() != &self.address {
            return Err(CustomRingError::MissingRingAuth);
        }
        Ok(PlacedRingAuth(self))
    }

    /// SPP reads every copy of the PDA as signed, a forwarded list holds it at `index` alone.
    /// A second copy would pass as an owner or a funder under the ring's own signature.
    pub fn check_slot(
        self,
        accounts: &[AccountView],
        index: usize,
    ) -> Result<PlacedRingAuth, CustomRingError> {
        if accounts.get(index).map(AccountView::address) != Some(&self.address) {
            return Err(CustomRingError::MissingRingAuth);
        }
        if accounts
            .iter()
            .enumerate()
            .any(|(position, account)| position != index && account.address() == &self.address)
        {
            return Err(CustomRingError::RingAuthOutOfSlot);
        }
        Ok(PlacedRingAuth(self))
    }
}

impl PlacedRingAuth {
    pub fn invoke<A: AsRef<AccountView>>(&self, accounts: &[A], data: &[u8]) -> ProgramResult {
        self.invoke_program(
            &Address::new_from_array(SHIELDED_POOL_PROGRAM_ID),
            accounts,
            data,
        )
    }

    /// Raises the PDA alone to a signer.
    #[inline(never)]
    pub fn invoke_program<A: AsRef<AccountView>>(
        &self,
        program_id: &Address,
        accounts: &[A],
        data: &[u8],
    ) -> ProgramResult {
        if accounts.len() > MAX_CPI_ACCOUNTS {
            return Err(CustomRingError::TooManyAccounts.into());
        }
        let RingAuth { address, bump } = &self.0;
        let metas: Vec<InstructionAccount> = accounts
            .iter()
            .map(|account| {
                let account = account.as_ref();
                let is_signer = account.is_signer() || address_eq(account.address(), address);
                InstructionAccount::new(account.address(), account.is_writable(), is_signer)
            })
            .collect();
        let bump = [*bump];
        let seeds = [Seed::from(RING_AUTH_PDA_SEED), Seed::from(&bump)];
        let instruction = InstructionView {
            program_id,
            accounts: &metas,
            data,
        };
        invoke_signed_with_slice(&instruction, accounts, &[Signer::from(seeds.as_slice())])
    }

    #[inline(never)]
    pub fn invoke_program_bounded<const MAX: usize, A: AsRef<AccountView>>(
        &self,
        program_id: &Address,
        accounts: &[A],
        data: &[u8],
    ) -> ProgramResult {
        if accounts.len() > MAX {
            return Err(CustomRingError::TooManyAccounts.into());
        }
        let RingAuth { address, bump } = &self.0;
        let mut metas: [InstructionAccount; MAX] =
            core::array::from_fn(|_| InstructionAccount::readonly(address));
        for (slot, account) in metas.iter_mut().zip(accounts) {
            let account = account.as_ref();
            let is_signer = account.is_signer() || address_eq(account.address(), address);
            *slot = InstructionAccount::new(account.address(), account.is_writable(), is_signer);
        }
        let bump = [*bump];
        let seeds = [Seed::from(RING_AUTH_PDA_SEED), Seed::from(&bump)];
        let instruction = InstructionView {
            program_id,
            accounts: &metas[..accounts.len()],
            data,
        };
        invoke_signed_with_bounds::<MAX, _>(
            &instruction,
            accounts,
            &[Signer::from(seeds.as_slice())],
        )
    }
}
