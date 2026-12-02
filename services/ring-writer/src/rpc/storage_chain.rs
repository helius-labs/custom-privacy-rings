use std::{collections::HashMap, future::Future, sync::Arc};

use async_trait::async_trait;
use custom_ring_interface::{
    storage::StorageRegistry, ApplyRecordsIxData, RingAccount, RingPolicy,
};
use solana_account::Account;
use solana_address::Address;
use spr_client::{AsyncProverClient, AsyncRpc, AsyncSolanaRpc, AsyncSprClient, AsyncSprIndexer};
use zolana_ring_client::{
    AsyncRingIndexer, AuditError, EnrollBatch, ProvenEnrollBatch, RegisteredKeys, RingClient,
    StorageApplyProof, TrackingLeaf,
};
use zolana_ring_indexer::rpc::{
    GetStorageApplyProofInputsRequest, GetStorageApplyProofInputsResponse,
    GetStorageMemberOpeningsRequest, GetStorageMemberOpeningsResponse,
};
use zolana_ring_member_registry::ApplyProofInputs;

use ring_service_core::{
    landing::{ChainSubmit, SolanaChain},
    upstream::{ChainSource, OpeningFetch, RingConfiguration, TransactionSource, UpstreamClients},
    ServiceError,
};

use crate::error::WriterError;

#[async_trait]
pub trait StorageChain: Send + Sync {
    fn submit(&self) -> &dyn ChainSubmit;

    async fn account(&self, address: Address) -> Result<Option<Account>, WriterError>;

    async fn ring_config(&self, ring: Address) -> Result<Option<RingConfiguration>, WriterError>;

    async fn member_openings(
        &self,
        request: GetStorageMemberOpeningsRequest,
    ) -> Result<GetStorageMemberOpeningsResponse, ServiceError>;

    async fn apply_inputs(
        &self,
        request: GetStorageApplyProofInputsRequest,
    ) -> Result<GetStorageApplyProofInputsResponse, WriterError>;

    async fn prove_apply(
        &self,
        inputs: &ApplyProofInputs,
        registry: &StorageRegistry,
    ) -> Result<ApplyRecordsIxData, WriterError>;

    /// The batch's writes applied in order from the current root.
    async fn prove_enrollments(
        &self,
        batch: EnrollBatch<'_>,
    ) -> Result<ProvenEnrollBatch, WriterError>;

    /// Each present owner's leaf under the registry's newest root.
    async fn tracking_leaves(
        &self,
        registry: Address,
        owners: &[[u8; 32]],
    ) -> Result<HashMap<[u8; 32], TrackingLeaf>, WriterError>;
}

impl OpeningFetch for dyn StorageChain {
    fn fetch_openings(
        &self,
        request: GetStorageMemberOpeningsRequest,
    ) -> impl Future<Output = Result<GetStorageMemberOpeningsResponse, ServiceError>> + Send {
        self.member_openings(request)
    }
}

/// `None` until `Initialize` wrote the ring's policy.
pub async fn ring_policy(
    chain: &dyn StorageChain,
    ring: Address,
) -> Result<Option<RingPolicy>, WriterError> {
    let (address, bump) = Address::find_program_address(&[RingPolicy::SEED], &ring);
    let account = chain.account(address).await?;
    Ok(account.and_then(|account| {
        RingPolicy::decode(&account.owner, &ring, &account.data)
            .filter(|policy| policy.bump == bump)
    }))
}

pub async fn storage_registry(
    chain: &dyn StorageChain,
    address: Address,
) -> Result<Option<StorageRegistry>, WriterError> {
    Ok(chain
        .account(address)
        .await?
        .and_then(|account| StorageRegistry::decode(&account.owner, &account.data)))
}

pub struct LiveStorageChain {
    source: ChainSource,
    client: Arc<RingClient<AsyncSolanaRpc, AsyncSprIndexer>>,
    submit: Arc<SolanaChain>,
}

impl LiveStorageChain {
    pub fn new(upstreams: &UpstreamClients<'_>, prover_url: &str) -> Self {
        let prover = || AsyncProverClient::new(prover_url.to_owned());
        let zolana = AsyncSprClient::new(upstreams.rpc(), upstreams.indexer(), prover());
        Self {
            source: upstreams.source(),
            client: Arc::new(RingClient::new(zolana, prover())),
            submit: Arc::new(SolanaChain::from(upstreams.rpc())),
        }
    }

    pub fn client(&self) -> &Arc<RingClient<AsyncSolanaRpc, AsyncSprIndexer>> {
        &self.client
    }

    pub fn submission_chain(&self) -> Arc<dyn ChainSubmit> {
        self.submit.clone()
    }
}

#[async_trait]
impl StorageChain for LiveStorageChain {
    fn submit(&self) -> &dyn ChainSubmit {
        self.submit.as_ref()
    }

    async fn account(&self, address: Address) -> Result<Option<Account>, WriterError> {
        Ok(self.client.spr().get_account(address).await?)
    }

    async fn ring_config(&self, ring: Address) -> Result<Option<RingConfiguration>, WriterError> {
        Ok(self.source.ring_config(ring).await?)
    }

    async fn member_openings(
        &self,
        request: GetStorageMemberOpeningsRequest,
    ) -> Result<GetStorageMemberOpeningsResponse, ServiceError> {
        Ok(self.source.storage_member_openings(request).await?)
    }

    async fn apply_inputs(
        &self,
        request: GetStorageApplyProofInputsRequest,
    ) -> Result<GetStorageApplyProofInputsResponse, WriterError> {
        Ok(self
            .client
            .indexer()
            .get_storage_apply_proof_inputs(request)
            .await?)
    }

    async fn prove_apply(
        &self,
        inputs: &ApplyProofInputs,
        registry: &StorageRegistry,
    ) -> Result<ApplyRecordsIxData, WriterError> {
        StorageApplyProof {
            inputs,
            registry,
            asset_writes: &[],
        }
        .prove(&self.client)
        .await
        .map_err(|error| WriterError::StorageUpdate(error.into()))
    }

    async fn prove_enrollments(
        &self,
        batch: EnrollBatch<'_>,
    ) -> Result<ProvenEnrollBatch, WriterError> {
        batch
            .prove(&self.client)
            .await
            .map_err(|error| WriterError::StorageUpdate(error.into()))
    }

    async fn tracking_leaves(
        &self,
        registry: Address,
        owners: &[[u8; 32]],
    ) -> Result<HashMap<[u8; 32], TrackingLeaf>, WriterError> {
        let client = self.client.spr();
        RegisteredKeys { registry, owners }
            .leaves(client, client)
            .await
            .map_err(|error| AuditError::from(error).into())
    }
}
