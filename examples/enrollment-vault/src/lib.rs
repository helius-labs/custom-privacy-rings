use custom_ring_interface::{
    storage_instruction::{tag as storage_tag, SubmitEnrollmentIntentRequest},
    tag,
    transfer_cpi::RingTransferCpi,
    STORAGE_PROGRAM_ID,
};
use pinocchio::{
    cpi::{invoke_signed, Seed, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    AccountView, Address, ProgramResult,
};

pinocchio::entrypoint!(process_instruction);

const OWNER_SEED: &[u8] = b"owner";

struct VaultState {
    manager: Address,
    ring: Address,
    tracking: Address,
}

impl VaultState {
    fn load(program_id: &Address, vault: &AccountView) -> Result<Self, ProgramError> {
        if !vault.owned_by(program_id) {
            return Err(ProgramError::InvalidAccountData);
        }
        let state = vault.try_borrow()?;
        let ([manager, ring, tracking], []) = state.as_chunks::<32>() else {
            return Err(ProgramError::InvalidAccountData);
        };
        let [manager, ring, tracking] = [*manager, *ring, *tracking].map(Address::new_from_array);
        Ok(Self {
            manager,
            ring,
            tracking,
        })
    }
}

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let (owner, bump) = Address::derive_program_address(&[OWNER_SEED], program_id)
        .ok_or(ProgramError::InvalidSeeds)?;
    let bump = [bump];
    let seeds = [Seed::from(OWNER_SEED), Seed::from(&bump)];
    let signer = Signer::from(seeds.as_slice());
    match data.first().copied() {
        Some(tag::TRANSFER) => {
            let [manager, vault, ring, transfer @ ..] = &*accounts else {
                return Err(ProgramError::NotEnoughAccountKeys);
            };
            let state = VaultState::load(program_id, vault)?;
            if !manager.is_signer() {
                return Err(ProgramError::MissingRequiredSignature);
            }
            if manager.address() != &state.manager
                || vault.address() != &owner
                || ring.address() != &state.ring
            {
                return Err(ProgramError::InvalidArgument);
            }
            RingTransferCpi {
                ring_program: &state.ring,
                owner: &owner,
                accounts: transfer,
                data,
            }
            .invoke_signed(signer)
        }
        Some(storage_tag::SUBMIT_ENROLLMENT_INTENT) => {
            let [payer, manager, vault, tracking_registry, intent, system_program, storage_program] =
                &*accounts
            else {
                return Err(ProgramError::NotEnoughAccountKeys);
            };
            let state = VaultState::load(program_id, vault)?;
            if !manager.is_signer() || !payer.is_signer() {
                return Err(ProgramError::MissingRequiredSignature);
            }
            if manager.address() != &state.manager
                || vault.address() != &owner
                || payer.address() == &owner
                || tracking_registry.address() != &state.tracking
                || storage_program.address() != &STORAGE_PROGRAM_ID
            {
                return Err(ProgramError::InvalidArgument);
            }
            let _ = SubmitEnrollmentIntentRequest::parse_instruction(data)?;
            let metas = [
                InstructionAccount::writable_signer(payer.address()),
                InstructionAccount::readonly_signer(vault.address()),
                InstructionAccount::readonly(tracking_registry.address()),
                InstructionAccount::writable(intent.address()),
                InstructionAccount::readonly(system_program.address()),
            ];
            let instruction = InstructionView {
                program_id: &STORAGE_PROGRAM_ID,
                accounts: &metas,
                data,
            };
            invoke_signed(
                &instruction,
                &[payer, vault, tracking_registry, intent, system_program],
                &[signer],
            )
        }
        Some(storage_tag::CANCEL_ENROLLMENT_INTENT) => {
            if data.len() != 1 {
                return Err(ProgramError::InvalidInstructionData);
            }
            let [manager, payer, vault, tracking_registry, intent, storage_program] = &*accounts
            else {
                return Err(ProgramError::NotEnoughAccountKeys);
            };
            let state = VaultState::load(program_id, vault)?;
            if !manager.is_signer() {
                return Err(ProgramError::MissingRequiredSignature);
            }
            if manager.address() != &state.manager
                || vault.address() != &owner
                || tracking_registry.address() != &state.tracking
                || storage_program.address() != &STORAGE_PROGRAM_ID
            {
                return Err(ProgramError::InvalidArgument);
            }
            let metas = [
                InstructionAccount::readonly_signer(vault.address()),
                InstructionAccount::writable(payer.address()),
                InstructionAccount::readonly(tracking_registry.address()),
                InstructionAccount::writable(intent.address()),
            ];
            let instruction = InstructionView {
                program_id: &STORAGE_PROGRAM_ID,
                accounts: &metas,
                data,
            };
            invoke_signed(
                &instruction,
                &[vault, payer, tracking_registry, intent],
                &[signer],
            )
        }
        _ => Err(ProgramError::InvalidInstructionData),
    }
}
