//! The zolana client beside the ring prover a ring operation needs.

use std::sync::Arc;

use spr_client::{
    check_service_url,
    prover::{
        indexed::{ProofDataSource, Request as IndexedRequest},
        tee::TeePolicy,
        Delivery, ExpectedProvingKey, MergeInputs, ProveRequest, Prover, ProverExt, ProvingKeySet,
        TransferInputs,
    },
    AsyncIndexer, AsyncProverClient, AsyncSprClient, AsyncSprIndexer, ClientError, Proof,
};
use zeroize::Zeroizing;

use crate::AsyncRingIndexer;

pub trait RingIndexerBackend: AsyncIndexer + AsyncRingIndexer {}

impl<I: AsyncIndexer + AsyncRingIndexer> RingIndexerBackend for I {}

pub struct RingProver(RingProverBackend);

enum RingProverBackend {
    Server(Box<AsyncProverClient>),
    Custom(Arc<dyn Prover>),
}

impl RingProver {
    pub fn server(&self) -> Option<&AsyncProverClient> {
        match &self.0 {
            RingProverBackend::Server(prover) => Some(prover.as_ref()),
            RingProverBackend::Custom(_) => None,
        }
    }

    pub fn indexed_prover(&self) -> Option<&AsyncProverClient> {
        self.server()
            .filter(|prover| prover.proof_data_source() == ProofDataSource::Prover)
    }

    pub fn key_set(&self) -> Option<&ProvingKeySet> {
        match &self.0 {
            RingProverBackend::Server(prover) => prover.key_set(),
            RingProverBackend::Custom(prover) => prover.key_set(),
        }
    }

    #[must_use]
    pub fn with_proof_data_source(self, source: ProofDataSource) -> Self {
        match self.0 {
            RingProverBackend::Server(prover) => Self(RingProverBackend::Server(Box::new(
                prover.with_proof_data_source(source),
            ))),
            custom @ RingProverBackend::Custom(_) => Self(custom),
        }
    }

    pub async fn prove(
        &self,
        request: &(impl ProveRequest + Sync + ?Sized),
    ) -> Result<Proof, ClientError> {
        match &self.0 {
            RingProverBackend::Server(prover) => prover.prove(request).await,
            RingProverBackend::Custom(prover) => {
                let owned = OwnedProveRequest {
                    body: request.body()?,
                    proving_key: request.proving_key()?,
                    delivery: request.delivery(),
                };
                prove_on_blocking_pool(Arc::clone(prover), move |prover| prover.prove(&owned)).await
            }
        }
    }

    pub async fn prove_transfer_ring(&self, inputs: &TransferInputs) -> Result<Proof, ClientError> {
        match &self.0 {
            RingProverBackend::Server(prover) => prover.prove_transfer_ring(inputs).await,
            RingProverBackend::Custom(prover) => {
                let inputs = inputs.clone();
                prove_on_blocking_pool(Arc::clone(prover), move |prover| {
                    prover.prove_transfer_ring(&inputs)
                })
                .await
            }
        }
    }

    pub async fn prove_ring_authority(
        &self,
        inputs: &TransferInputs,
    ) -> Result<Proof, ClientError> {
        match &self.0 {
            RingProverBackend::Server(prover) => prover.prove_ring_authority(inputs).await,
            RingProverBackend::Custom(prover) => {
                let inputs = inputs.clone();
                prove_on_blocking_pool(Arc::clone(prover), move |prover| {
                    prover.prove_ring_authority(&inputs)
                })
                .await
            }
        }
    }

    pub async fn prove_merge_ring(&self, inputs: &MergeInputs) -> Result<Proof, ClientError> {
        match &self.0 {
            RingProverBackend::Server(prover) => prover.prove_merge_ring(inputs).await,
            RingProverBackend::Custom(prover) => {
                let inputs = inputs.clone();
                prove_on_blocking_pool(Arc::clone(prover), move |prover| {
                    prover.prove_merge_ring(&inputs)
                })
                .await
            }
        }
    }

    pub async fn prove_indexed<Q: IndexedRequest>(
        &self,
        request: &Q,
    ) -> Result<Q::Output, ClientError> {
        match &self.0 {
            RingProverBackend::Server(prover) => prover.prove_indexed(request).await,
            RingProverBackend::Custom(_) => Err(ClientError::Prover(
                "indexed proving requires a prover server".to_owned(),
            )),
        }
    }
}

pub struct RingClient<R, I = AsyncSprIndexer> {
    spr: AsyncSprClient<R, I>,
    prover: RingProver,
}

impl<R, I> RingClient<R, I> {
    pub fn new(spr: AsyncSprClient<R, I>, prover: AsyncProverClient) -> Self {
        Self {
            spr,
            prover: RingProver(RingProverBackend::Server(Box::new(prover))),
        }
    }

    pub fn with_prover(spr: AsyncSprClient<R, I>, prover: impl Prover + 'static) -> Self {
        Self {
            spr,
            prover: RingProver(RingProverBackend::Custom(Arc::new(prover))),
        }
    }

    #[must_use]
    pub fn with_proof_data_source(mut self, source: ProofDataSource) -> Self {
        self.spr = self.spr.with_proof_data_source(source);
        self.prover = self.prover.with_proof_data_source(source);
        self
    }

    pub fn spr(&self) -> &AsyncSprClient<R, I> {
        &self.spr
    }

    pub fn rpc(&self) -> &R {
        self.spr.rpc()
    }

    pub fn indexer(&self) -> &I {
        self.spr.indexer()
    }

    pub fn prover(&self) -> &RingProver {
        &self.prover
    }

    /// The prover server when it fetches the proof data, `None` when the client fetches it.
    pub fn indexed_prover(&self) -> Option<&AsyncProverClient> {
        self.prover.indexed_prover()
    }

    pub async fn prove_request(
        &self,
        request: &(impl ProveRequest + Sync + ?Sized),
    ) -> Result<Proof, ClientError> {
        self.prover.prove(request).await
    }
}

impl<R> RingClient<R, AsyncSprIndexer> {
    pub fn from_urls(
        rpc: R,
        indexer_url: impl AsRef<str>,
        prover_url: impl Into<String>,
        prover_tee: Option<TeePolicy>,
    ) -> Result<Self, ClientError> {
        let indexer_url = indexer_url.as_ref();
        let prover_url = prover_url.into();
        check_service_url(indexer_url, "indexer_url")?;
        check_service_url(&prover_url, "prover_url")?;
        Ok(Self::from_urls_allowing_insecure_http(
            rpc,
            indexer_url,
            prover_url,
            prover_tee,
        ))
    }

    pub fn from_urls_allowing_insecure_http(
        rpc: R,
        indexer_url: impl AsRef<str>,
        prover_url: impl Into<String>,
        prover_tee: Option<TeePolicy>,
    ) -> Self {
        let prover_url = prover_url.into();
        let spr = AsyncSprClient::from_urls_allowing_insecure_http(
            rpc,
            indexer_url,
            prover_url.clone(),
            prover_tee.clone(),
        );
        let prover = AsyncProverClient::new(prover_url);
        let prover = match prover_tee {
            Some(policy) => prover.with_tee(policy),
            None => prover,
        };
        Self::new(spr, prover)
    }
}

struct OwnedProveRequest {
    body: Zeroizing<String>,
    proving_key: ExpectedProvingKey,
    delivery: Delivery,
}

impl ProveRequest for OwnedProveRequest {
    fn body(&self) -> Result<Zeroizing<String>, ClientError> {
        Ok(self.body.clone())
    }

    fn proving_key(&self) -> Result<ExpectedProvingKey, ClientError> {
        Ok(self.proving_key.clone())
    }

    fn delivery(&self) -> Delivery {
        self.delivery
    }
}

async fn prove_on_blocking_pool(
    prover: Arc<dyn Prover>,
    prove: impl FnOnce(&dyn Prover) -> Result<Proof, ClientError> + Send + 'static,
) -> Result<Proof, ClientError> {
    tokio::task::spawn_blocking(move || prove(prover.as_ref()))
        .await
        .map_err(|error| ClientError::Prover(format!("prover task failed ({error})")))?
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoopRpc;

    #[test]
    fn from_urls_rejects_plaintext_non_loopback() {
        assert!(matches!(
            RingClient::from_urls(
                NoopRpc,
                "http://indexer.example.com",
                "https://prover.example.com",
                None
            ),
            Err(ClientError::InsecureServiceUrl {
                field: "indexer_url",
                ..
            })
        ));
        assert!(matches!(
            RingClient::from_urls(
                NoopRpc,
                "https://indexer.example.com",
                "http://prover.example.com",
                None
            ),
            Err(ClientError::InsecureServiceUrl {
                field: "prover_url",
                ..
            })
        ));
        assert!(RingClient::from_urls(
            NoopRpc,
            "http://127.0.0.1:8784",
            "http://localhost:3001",
            None
        )
        .is_ok());
        assert!(RingClient::from_urls(
            NoopRpc,
            "https://indexer.example.com",
            "https://prover.example.com",
            None
        )
        .is_ok());
    }
}
