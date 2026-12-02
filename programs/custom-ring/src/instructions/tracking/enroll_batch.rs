//! Forwards a batch of enrollment intents to the ring's tracking registry.

use custom_ring_interface::{
    storage_instruction::{tag as storage_tag, ApplyEnrollmentsIxData, ENROLLMENT_BATCH},
    CustomRingError, RingRole, STORAGE_PROGRAM_ID,
};
use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use spr_account_checks::AccountIterator;

use crate::instructions::{instruction_runtime::RingAuth, loader::RoleHolder};

const MAX_FORWARDED: usize = 3 + 2 * ENROLLMENT_BATCH;

#[inline(never)]
pub(crate) fn process_enroll_batch_ix(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    {
        let mut iter = AccountIterator::new(accounts);
        let writer = iter.next_signer("writer")?;
        let ring = iter.next_account("ring")?;
        let _ring_auth = iter.next_account("ring_auth")?;
        let tracking = iter.next_mut("tracking_registry")?;
        let _storage_program = iter.next_account("storage_program")?;
        let policy = RoleHolder {
            program_id,
            role: RingRole::EnrollmentWriter,
            signer: writer,
        }
        .load(ring)?;
        if tracking.address() != &policy.tracking {
            return Err(CustomRingError::InvalidTrackingRegistry.into());
        }
    }
    if accounts.len().saturating_sub(5) > 2 * ENROLLMENT_BATCH {
        return Err(CustomRingError::TooManyAccounts.into());
    }
    let forwarded = accounts
        .get(2..)
        .ok_or(ProgramError::NotEnoughAccountKeys)?;
    let placed = RingAuth::derive(program_id)?.check_slot(forwarded, 0)?;
    if data.len() != ApplyEnrollmentsIxData::SIZE {
        return Err(CustomRingError::InvalidInstructionData.into());
    }
    let mut storage_data = [0u8; 1 + ApplyEnrollmentsIxData::SIZE];
    storage_data[0] = storage_tag::APPLY_ENROLLMENTS;
    storage_data[1..].copy_from_slice(data);
    placed.invoke_program_bounded::<MAX_FORWARDED, _>(&STORAGE_PROGRAM_ID, forwarded, &storage_data)
}
