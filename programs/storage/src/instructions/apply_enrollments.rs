use custom_ring_interface::{
    chain_link,
    key_catalog::RingCircuit,
    storage::StorageError,
    storage_instruction::{
        ApplyEnrollmentsRequest, EnrollmentEventEntry, EnrollmentsAppliedEvent, StorageEvent,
        ENROLLMENT_BATCH,
    },
    tracking::{tracking_chain_start, TrackingRootUpdate},
    verifying_key, ApplyEnrollmentsStatement, RingProof,
};
use pinocchio::{
    sysvars::{clock::Clock, Sysvar},
    AccountView, Address, ProgramResult,
};

use crate::{
    emit_event,
    loader::{
        check_signer, check_storage_program, close_into, load_enrollment_intent,
        load_tracking_registry_mut, EnrollmentIntentPda,
    },
};

pub(crate) fn process_apply_enrollments_ix(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let request = ApplyEnrollmentsRequest::parse(data)?;
    let ix = request.ix;
    let count = usize::from(ix.count);
    let [authority_account, registry_account, program_account, remaining @ ..] = accounts else {
        return Err(StorageError::MissingAccounts.into());
    };
    if remaining.len() < 2 * count {
        return Err(StorageError::MissingAccounts.into());
    }
    if remaining.len() > 2 * count {
        return Err(StorageError::InvalidInstructionData.into());
    }
    check_signer(authority_account)?;
    check_storage_program(program_id, program_account)?;
    let registry_address = *registry_account.address();
    let (old_root, old_next_index, update) = {
        let registry = load_tracking_registry_mut(program_id, registry_account)?;
        if authority_account.address() != &registry.authority {
            return Err(StorageError::Unauthorized.into());
        }
        let update = TrackingRootUpdate {
            revision: ix.revision,
            slot: Clock::get()?.slot,
            new_root: ix.new_root,
            new_next_index: ix.new_next_index(),
        };
        registry.check_update(&update)?;
        (registry.roots[0].hash, registry.next_index(), update)
    };
    let chain_start = tracking_chain_start(&registry_address, ix.revision)?;
    let mut chain = chain_start;
    let mut entries = Vec::with_capacity(count);
    let mut seen_intents = [Address::default(); ENROLLMENT_BATCH];
    let mut pairs = &*remaining;
    let mut index = 0;
    while let [intent_account, payer_account, rest @ ..] = pairs {
        pairs = rest;
        let intent_address = *intent_account.address();
        if seen_intents[..index].contains(&intent_address) {
            return Err(StorageError::InvalidInstructionData.into());
        }
        seen_intents[index] = intent_address;
        index += 1;
        if !intent_account.is_writable() || !payer_account.is_writable() {
            return Err(StorageError::InvalidInstructionData.into());
        }
        if intent_address == *payer_account.address()
            || payer_account.address() == &registry_address
        {
            return Err(StorageError::InvalidInstructionData.into());
        }
        let intent = load_enrollment_intent(program_id, intent_account)?;
        EnrollmentIntentPda {
            program_id,
            registry: &registry_address,
            owner: &intent.owner,
        }
        .check(intent_account)?;
        if payer_account.address() != &intent.payer {
            return Err(StorageError::Unauthorized.into());
        }
        let entry_hash = intent
            .tracking_entry()?
            .hash()
            .map_err(|_| StorageError::HashingFailed)?;
        chain = chain_link(&chain, &entry_hash).map_err(|_| StorageError::HashingFailed)?;
        entries.push(EnrollmentEventEntry::from_intent(&intent)?);
    }
    let count_u64 = u64::from(ix.count);
    let statement = ApplyEnrollmentsStatement {
        old_root,
        new_root: ix.new_root,
        old_next_index,
        new_next_index: ix.new_next_index(),
        chain_start,
        chain_end: chain,
        count: count_u64,
    };
    RingProof {
        proof: &ix.proof,
        statement: statement.hash().map_err(|_| StorageError::HashingFailed)?,
        key: RingCircuit::apply_enrollments(count_u64)
            .and_then(verifying_key)
            .ok_or(StorageError::UnsupportedBatch)?,
    }
    .verify()
    .map_err(|_| StorageError::ProofVerificationFailed)?;
    let new_revision = {
        let mut registry = load_tracking_registry_mut(program_id, registry_account)?;
        registry.update(update)?;
        registry.newest().revision
    };
    let mut pairs = remaining;
    while let [intent_account, payer_account, rest @ ..] = pairs {
        close_into(
            intent_account,
            payer_account,
            StorageError::InvalidInstructionData,
        )?;
        pairs = rest;
    }
    let header = EnrollmentsAppliedEvent {
        registry: registry_address,
        revision: new_revision,
        new_root: ix.new_root,
        new_next_index: ix.new_next_index,
        count: ix.count,
    };
    emit_event(program_id, &StorageEvent { header, entries })
}
