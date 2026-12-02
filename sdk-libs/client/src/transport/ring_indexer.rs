use async_trait::async_trait;
use spr_api::{ApiError, BlockingInsideRuntime, SprApi};
use spr_client::{
    indexer::{indexer_error, AsyncSprIndexer, SprIndexer},
    AsyncSprClient, Blocking, ClientError, SprClient,
};
use spr_indexer_api::RpcMethod;
use thiserror::Error;
use zolana_ring_indexer::{
    rpc::{
        method::{
            GetStorageApplyProofInputs, GetStorageMemberOpenings, GetStorageMemberRecords,
            GetStorageRecordPool,
        },
        RingIndexerError as RingIndexerRpcError,
    },
    tracking::method::{
        GetTrackingApplyProofInputs, GetTrackingOpenings, GetTrackingRecordPool, GetTrackingRecords,
    },
};

#[derive(Debug, Error)]
pub enum RingIndexerError {
    #[error(transparent)]
    Refused(#[from] RingIndexerRpcError),
    #[error(transparent)]
    Client(#[from] ClientError),
}

impl From<BlockingInsideRuntime> for RingIndexerError {
    fn from(error: BlockingInsideRuntime) -> Self {
        Self::Client(error.into())
    }
}

macro_rules! ring_indexer {
    ($($name:ident => $method:ty),+ $(,)?) => {
        pub trait RingIndexer {
            $(fn $name(
                &self,
                _request: <$method as RpcMethod>::Request,
            ) -> Result<<$method as RpcMethod>::Response, RingIndexerError> {
                Err(unsupported::<$method>())
            })+
        }

        #[async_trait]
        pub trait AsyncRingIndexer: Send + Sync {
            $(async fn $name(
                &self,
                _request: <$method as RpcMethod>::Request,
            ) -> Result<<$method as RpcMethod>::Response, RingIndexerError> {
                Err(unsupported::<$method>())
            })+
        }

        impl RingIndexer for SprIndexer {
            $(fn $name(
                &self,
                request: <$method as RpcMethod>::Request,
            ) -> Result<<$method as RpcMethod>::Response, RingIndexerError> {
                self.runtime().block_on(call::<$method>(self.api(), request))
            })+
        }

        #[async_trait]
        impl AsyncRingIndexer for AsyncSprIndexer {
            $(async fn $name(
                &self,
                request: <$method as RpcMethod>::Request,
            ) -> Result<<$method as RpcMethod>::Response, RingIndexerError> {
                call::<$method>(self.api(), request).await
            })+
        }

        impl<R, I: RingIndexer> RingIndexer for SprClient<R, I> {
            $(fn $name(
                &self,
                request: <$method as RpcMethod>::Request,
            ) -> Result<<$method as RpcMethod>::Response, RingIndexerError> {
                self.indexer().$name(request)
            })+
        }

        #[async_trait]
        impl<I: RingIndexer + Send + Sync + 'static> AsyncRingIndexer for Blocking<I> {
            $(async fn $name(
                &self,
                request: <$method as RpcMethod>::Request,
            ) -> Result<<$method as RpcMethod>::Response, RingIndexerError> {
                let indexer = self.clone();
                tokio::task::spawn_blocking(move || indexer.inner().$name(request))
                    .await
                    .map_err(|error| {
                        ClientError::Rpc(format!("blocking call failed: {error}"))
                    })?
            })+
        }

        #[async_trait]
        impl<R: Send + Sync, I: AsyncRingIndexer> AsyncRingIndexer for AsyncSprClient<R, I> {
            $(async fn $name(
                &self,
                request: <$method as RpcMethod>::Request,
            ) -> Result<<$method as RpcMethod>::Response, RingIndexerError> {
                self.indexer().$name(request).await
            })+
        }
    };
}

ring_indexer! {
    get_storage_member_openings => GetStorageMemberOpenings,
    get_storage_member_records => GetStorageMemberRecords,
    get_storage_record_pool => GetStorageRecordPool,
    get_storage_apply_proof_inputs => GetStorageApplyProofInputs,
    get_tracking_openings => GetTrackingOpenings,
    get_tracking_records => GetTrackingRecords,
    get_tracking_record_pool => GetTrackingRecordPool,
    get_tracking_apply_proof_inputs => GetTrackingApplyProofInputs,
}

async fn call<M: RpcMethod>(
    api: &SprApi,
    request: M::Request,
) -> Result<M::Response, RingIndexerError> {
    api.call::<M>(request).await.map_err(ring_error)
}

fn ring_error(error: ApiError) -> RingIndexerError {
    if let ApiError::JsonRpc {
        code: Some(code), ..
    } = &error
    {
        if let Some(refusal) = RingIndexerRpcError::from_code(*code) {
            return refusal.into();
        }
    }
    indexer_error(error).into()
}

fn unsupported<M: RpcMethod>() -> RingIndexerError {
    ClientError::UnsupportedRpcMethod(M::NAME).into()
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use http::{HeaderMap, StatusCode};
    use serde_json::{json, Value};
    use spr_api::{
        BlockingHttpClient, BlockingSprApi, HttpClient, HttpFuture, HttpRequest, HttpResponse,
    };
    use spr_indexer_api::{Hash, SerializablePubkey};
    use zolana_ring_indexer::rpc::GetStorageMemberRecordsRequest;

    use super::*;

    #[derive(Clone, Debug)]
    struct Canned {
        response: Value,
        sent: Arc<Mutex<Option<(String, Value)>>>,
    }

    impl Canned {
        fn new(response: Value) -> Self {
            Self {
                response,
                sent: Arc::default(),
            }
        }

        fn answer(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
            let body = serde_json::from_slice(&request.body).unwrap();
            *self.sent.lock().unwrap() = Some((request.url.clone(), body));
            Ok(HttpResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: serde_json::to_vec(&self.response).unwrap(),
            })
        }

        fn sent(&self) -> (String, Value) {
            self.sent.lock().unwrap().clone().unwrap()
        }
    }

    impl HttpClient for Canned {
        fn send<'a>(&'a self, request: HttpRequest) -> HttpFuture<'a> {
            let answer = self.answer(request);
            Box::pin(async move { answer })
        }
    }

    impl BlockingHttpClient for Canned {
        fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
            self.answer(request)
        }
    }

    fn rpc_result(result: Value) -> Value {
        json!({"id": "test-account", "jsonrpc": "2.0", "result": result})
    }

    fn query() -> GetStorageMemberRecordsRequest {
        GetStorageMemberRecordsRequest {
            registry: SerializablePubkey::from([1; 32]),
            expected_root: Hash([5; 32]),
            start_index: 1,
            limit: 1,
        }
    }

    fn page_result(slot: u64) -> Value {
        rpc_result(json!({
            "context": {"blockTime": 90, "slot": slot},
            "root": {"root": Hash([5; 32]), "revision": 3, "nextIndex": 1},
            "records": [],
            "nextLeafIndex": null,
        }))
    }

    #[test]
    fn storage_page_transport_returns_the_page() {
        let http = Canned::new(page_result(20));
        let indexer =
            SprIndexer::with_api(BlockingSprApi::with_client("http://indexer", http.clone()));
        let response = indexer.get_storage_member_records(query()).unwrap();
        let (url, body) = http.sent();
        assert_eq!(url, "http://indexer/getStorageMemberRecords");
        assert_eq!(body["method"], "getStorageMemberRecords");
        assert_eq!(body["params"], serde_json::to_value(query()).unwrap());
        assert_eq!(response.context.slot, 20);
        assert_eq!(response.root.revision, 3);
    }

    #[tokio::test]
    async fn async_storage_page_transport_returns_the_page() {
        let http = Canned::new(page_result(21));
        let indexer =
            AsyncSprIndexer::with_api(SprApi::with_client("http://indexer", http.clone()));
        let response = indexer.get_storage_member_records(query()).await.unwrap();
        assert_eq!(http.sent().1["method"], "getStorageMemberRecords");
        assert_eq!(response.context.slot, 21);
        assert!(response.records.is_empty());
    }

    #[test]
    fn preserves_ring_error_codes() {
        for expected in [
            RingIndexerRpcError::RegistryOutOfSync,
            RingIndexerRpcError::RegistryRootChanged,
            RingIndexerRpcError::RegistryPageGap,
        ] {
            let error = ring_error(ApiError::JsonRpc {
                method: GetStorageMemberRecords::NAME,
                code: Some(i64::from(expected.code())),
                message: Some("projection error".into()),
            });
            assert!(
                matches!(error, RingIndexerError::Refused(refused) if refused == expected),
                "{expected:?}"
            );
        }
        let other = ring_error(ApiError::JsonRpc {
            method: GetStorageMemberRecords::NAME,
            code: Some(-32603),
            message: Some("internal".into()),
        });
        assert!(matches!(
            other,
            RingIndexerError::Client(ClientError::IndexerUnavailable(_))
        ));
    }
}
