use custom_ring_interface::{
    storage::StorageError, storage_instruction::SubmitEnrollmentIntentRequest, RegisterKeyCheck,
};
use pinocchio::{AccountView, Address, ProgramResult};

use crate::loader::{
    check_signer, close_into, load_enrollment_intent, load_tracking_registry, EnrollmentIntentInit,
    EnrollmentIntentPda,
};

pub(crate) fn process_submit_enrollment_intent_ix(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let request = SubmitEnrollmentIntentRequest::parse(data)?;
    let [payer_account, owner_account, registry_account, intent_account, system_program_account, ..] =
        accounts
    else {
        return Err(StorageError::MissingAccounts.into());
    };
    check_signer(payer_account)?;
    check_signer(owner_account)?;
    if !pinocchio_system::check_id(system_program_account.address()) {
        return Err(StorageError::InvalidSystemProgram.into());
    }
    request.check()?;
    let (ring_id, auditor_pubkey) = {
        let registry = load_tracking_registry(program_id, registry_account)?;
        (registry.ring_id, registry.auditor_pubkey)
    };
    let intent_init = EnrollmentIntentInit {
        program_id,
        payer: payer_account,
        owner: owner_account.address(),
        registry: registry_account.address(),
    };
    let bump = intent_init.check_uninitialized(intent_account)?;
    if let SubmitEnrollmentIntentRequest::Enroll { ix, proof } = request {
        RegisterKeyCheck {
            ring_id: &ring_id,
            auditor_pubkey: &auditor_pubkey,
            owner: owner_account.address(),
            ix,
            proof,
        }
        .verify()?;
    }
    intent_init.create(intent_account, bump, request)
}

pub(crate) fn process_cancel_enrollment_intent_ix(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if !data.is_empty() {
        return Err(StorageError::InvalidInstructionData.into());
    }
    let [owner_account, payer_account, registry_account, intent_account, ..] = accounts else {
        return Err(StorageError::MissingAccounts.into());
    };
    check_signer(owner_account)?;
    let _ = load_tracking_registry(program_id, registry_account)?;
    EnrollmentIntentPda {
        program_id,
        registry: registry_account.address(),
        owner: owner_account.address(),
    }
    .check(intent_account)?;
    {
        let intent = load_enrollment_intent(program_id, intent_account)?;
        if intent.owner != *owner_account.address() || intent.payer != *payer_account.address() {
            return Err(StorageError::Unauthorized.into());
        }
    }
    close_into(
        intent_account,
        payer_account,
        StorageError::InvalidInstructionData,
    )
}
