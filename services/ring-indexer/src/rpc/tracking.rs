use custom_ring_interface::{
    check_member,
    key_catalog::RecordPools,
    storage::{Revision, StorageError},
    storage_instruction::ApplyEnrollmentsIxData,
    tagged_x25519,
    tracking::{owner_member, tracking_chain_start, viewing_hash, TrackingEntry, TrackingRegistry},
};
use sea_orm::{ConnectionTrait, DatabaseConnection};
use solana_address::Address;
use spr_hasher::primitives::hash_bytes;
use spr_indexer_api::{Base64String, Hash};
use zolana_ring_indexer::{
    tracking::{
        GetTrackingApplyProofInputsRequest, GetTrackingApplyProofInputsResponse,
        GetTrackingOpeningsRequest, GetTrackingOpeningsResponse, GetTrackingRecordPoolRequest,
        GetTrackingRecordPoolResponse, GetTrackingRecordsRequest, GetTrackingRecordsResponse,
        RingTrackingEntryView, RingTrackingRecordView, RingTrackingSealView, RingTrackingWriteView,
    },
    tree::{Canopy, LoadedTreeError, RecordTreeError, TrackingRecord, TrackingWriteProofInput},
};

use super::{
    internal, path_view, registry_apply_proof_inputs, registry_openings, registry_record_pool,
    registry_records, validation, ChainSource, ServedRegistry,
};
use crate::{error::RingApiError, storage::TrackingStore};

impl ServedRegistry for TrackingRegistry {
    type RecordView = RingTrackingRecordView;
    type WriteView = RingTrackingWriteView;
    const KIND: &'static str = "tracking";

    fn pool_width(pools: RecordPools) -> usize {
        pools.tracking
    }

    fn canopy(openings: usize) -> Result<Canopy, RecordTreeError> {
        Canopy::covering_tracking(openings)
    }

    fn chain_start(registry: &Address, revision: Revision) -> Result<[u8; 32], StorageError> {
        tracking_chain_start(registry, revision)
    }

    fn apply_error(error: LoadedTreeError) -> RingApiError {
        validation(error)
    }

    fn write_view(write: &TrackingWriteProofInput) -> Self::WriteView {
        write_view(write)
    }

    async fn record_view<C: ConnectionTrait>(
        store: &TrackingStore<'_, C>,
        record: &TrackingRecord,
        version: u64,
    ) -> Result<Self::RecordView, RingApiError> {
        tracking_record_view(store, record, version).await
    }
}

pub(crate) async fn tracking_openings(
    db: &DatabaseConnection,
    chain: &impl ChainSource,
    request: GetTrackingOpeningsRequest,
) -> Result<GetTrackingOpeningsResponse, RingApiError> {
    registry_openings::<TrackingRegistry>(db, chain, request).await
}

pub(crate) async fn tracking_records(
    db: &DatabaseConnection,
    chain: &impl ChainSource,
    request: GetTrackingRecordsRequest,
) -> Result<GetTrackingRecordsResponse, RingApiError> {
    registry_records::<TrackingRegistry>(db, chain, request).await
}

pub(crate) async fn tracking_record_pool(
    db: &DatabaseConnection,
    chain: &impl ChainSource,
    request: GetTrackingRecordPoolRequest,
) -> Result<GetTrackingRecordPoolResponse, RingApiError> {
    registry_record_pool::<TrackingRegistry>(db, chain, request).await
}

/// Entries apply in request order from the current root as the next `ApplyEnrollments`.
pub(crate) async fn tracking_apply_proof_inputs(
    db: &DatabaseConnection,
    chain: &impl ChainSource,
    request: GetTrackingApplyProofInputsRequest,
) -> Result<GetTrackingApplyProofInputsResponse, RingApiError> {
    let count = u8::try_from(request.entries.len()).map_err(validation)?;
    ApplyEnrollmentsIxData::check_count(count).map_err(validation)?;
    let entries = request
        .entries
        .iter()
        .map(tracking_entry)
        .collect::<Result<Vec<_>, _>>()?;
    registry_apply_proof_inputs::<TrackingRegistry>(db, chain, &request.registry, entries).await
}

/// Serves a key only under `viewing_hash` and ciphertext under `ct_hash` of the leaf.
async fn tracking_record_view<C: ConnectionTrait>(
    store: &TrackingStore<'_, C>,
    record: &TrackingRecord,
    version: u64,
) -> Result<RingTrackingRecordView, RingApiError> {
    if record.member == [0; 32] {
        return Ok(record_view(record));
    }
    let key = store
        .leaf_key(&record.member, version)
        .await
        .map_err(internal)?
        .ok_or_else(|| internal("a tracking leaf has no viewing key"))?;
    let encrypted = &key.encrypted;
    let owner = Address::new_from_array(encrypted.owner);
    if viewing_hash(&key.viewing_u, key.seq).map_err(internal)? != record.viewing_hash
        || hash_bytes(&encrypted.ciphertext).map_err(internal)? != record.ct_hash
        || owner_member(&owner).map_err(internal)? != record.member
    {
        return Err(internal(
            "a stored key or ciphertext disagrees with its leaf",
        ));
    }
    Ok(RingTrackingRecordView {
        seal: Some(RingTrackingSealView {
            owner: owner.into(),
            viewing_u: Base64String(key.viewing_u.to_vec()),
            seq: key.seq,
            eph_pk: Base64String(tagged_x25519(&encrypted.eph_u).to_vec()),
            ciphertext: Base64String(encrypted.ciphertext.to_vec()),
        }),
        ..record_view(record)
    })
}

fn record_view(record: &TrackingRecord) -> RingTrackingRecordView {
    RingTrackingRecordView {
        member: Hash(record.member),
        next: Hash(record.next),
        nullifier_pk: Hash(record.nullifier_pk),
        ct_hash: Hash(record.ct_hash),
        list_tag: Hash(record.list_tag),
        viewing_hash: Hash(record.viewing_hash),
        seal: None,
    }
}

fn write_view(write: &TrackingWriteProofInput) -> RingTrackingWriteView {
    let entry = &write.entry;
    RingTrackingWriteView {
        member: Hash(entry.member),
        proven: entry.proven,
        present: write.present,
        nullifier_pk: Hash(entry.nullifier_pk),
        ct_hash: Hash(entry.ct_hash),
        list_tag: Hash(entry.list_tag),
        viewing_hash: Hash(entry.viewing_hash),
        prior_viewing_hash: Hash(entry.prior_viewing_hash),
        slot: path_view(write.slot.index, &write.slot.siblings),
        low: record_view(&write.low),
        low_path: path_view(write.low_path.index, &write.low_path.siblings),
    }
}

fn tracking_entry(view: &RingTrackingEntryView) -> Result<TrackingEntry, RingApiError> {
    check_member(&view.member.0).map_err(validation)?;
    Ok(TrackingEntry {
        member: view.member.0,
        nullifier_pk: view.nullifier_pk.0,
        ct_hash: view.ct_hash.0,
        list_tag: view.list_tag.0,
        viewing_hash: view.viewing_hash.0,
        prior_viewing_hash: view.prior_viewing_hash.0,
        proven: view.proven,
    })
}
