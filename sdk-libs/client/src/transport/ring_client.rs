//! The zolana client beside the ring prover a ring operation needs.

use spr_client::{
    check_service_url,
    prover::{
        indexed::{ProofDataSource, Request as IndexedRequest},
        tee::TeePolicy,
        MergeInputs, ProveRequest, TransferInputs,
    },
    AsyncIndexer, AsyncProverClient, AsyncSprClient, AsyncSprIndexer, ClientError, Proof,
};

use crate::AsyncRingIndexer;

pub trait RingIndexerBackend: AsyncIndexer + AsyncRingIndexer {}

impl<I: AsyncIndexer + AsyncRingIndexer> RingIndexerBackend for I {}

pub struct RingProver(Box<AsyncProverClient>);

impl RingProver {
    pub(crate) fn indexed_prover(&self) -> Option<&AsyncProverClient> {
        (self.0.proof_data_source() == ProofDataSource::Prover).then_some(self.0.as_ref())
    }

    #[must_use]
    pub fn with_proof_data_source(self, source: ProofDataSource) -> Self {
        Self(Box::new(self.0.with_proof_data_source(source)))
    }

    pub async fn prove(
        &self,
        request: &(impl ProveRequest + Sync + ?Sized),
    ) -> Result<Proof, ClientError> {
        self.0.prove(request).await
    }

    pub(crate) async fn prove_transfer_ring(
        &self,
        inputs: &TransferInputs,
    ) -> Result<Proof, ClientError> {
        self.0.prove_transfer_ring(inputs).await
    }

    pub(crate) async fn prove_ring_authority(
        &self,
        inputs: &TransferInputs,
    ) -> Result<Proof, ClientError> {
        self.0.prove_ring_authority(inputs).await
    }

    pub(crate) async fn prove_merge_ring(
        &self,
        inputs: &MergeInputs,
    ) -> Result<Proof, ClientError> {
        self.0.prove_merge_ring(inputs).await
    }

    pub(crate) async fn prove_indexed<Q: IndexedRequest>(
        &self,
        request: &Q,
    ) -> Result<Q::Output, ClientError> {
        self.0.prove_indexed(request).await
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
            prover: RingProver(Box::new(prover)),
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
    pub(crate) fn indexed_prover(&self) -> Option<&AsyncProverClient> {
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
