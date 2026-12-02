//! Token buckets per client and method class, and per signing key over accepted writes.

use std::{
    collections::{BTreeSet, HashMap},
    future::Future,
    net::Ipv6Addr,
    num::NonZeroU32,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, Instant},
};

use clap::Args;
use hyper::{
    header::{HeaderValue, CONTENT_TYPE, RETRY_AFTER},
    StatusCode,
};
use jsonrpsee::{
    core::{
        middleware::{Batch, Notification, RpcServiceT},
        BoxError,
    },
    server::{HttpBody, HttpRequest, HttpResponse, MethodResponse},
    types::{ErrorObjectOwned, Id, Request},
};
use solana_address::Address;
use thiserror::Error;
use tower::{Layer, Service};

use zolana_ring_client::rpc::{
    CoSignTransactionRequest, CreateRecordsRegistryRequest, EditCoSignListRequest,
    PrepareAuthorityTransferRequest, RefuseListApprovalRequest, RegisterEnrollmentRingRequest,
    SetMergeSettingsRequest, SetReaderGrantRequest, SubmitRecordUpdateRequest, SubmitRelayRequest,
    CO_SIGN_TRANSACTION, CREATE_AUDITOR_KEY, CREATE_RECORDS_REGISTRY, EDIT_CO_SIGN_LIST,
    GET_AUDITED_MERGES, GET_AUDITED_UTXOS, GET_CO_SIGN_LISTS, GET_DECRYPTED_TRANSACTIONS,
    GET_DELEGATE_NOTES, GET_LIST_SALT, GET_PENDING_LIST_APPROVALS, GET_RECORD_UPDATE_STATUS,
    GET_RELAY_QUOTE, GET_RELAY_STATUS, GET_SPEND_COVERAGE, GET_WALLET_ACTIVITY, GET_WALLET_STATUS,
    HEALTH, PREPARE_AUTHORITY_TRANSFER, PREPARE_RELAY, REFUSE_LIST_APPROVAL,
    REGISTER_ENROLLMENT_RING, RELEASE_DELEGATE_SNAPSHOT, RELEASE_WALLET_SNAPSHOT, RING_STATUS,
    SET_MERGE_SETTINGS, SET_READER_GRANT, SUBMIT_ENROLLMENT, SUBMIT_RECORD_UPDATE, SUBMIT_RELAY,
};

use ring_cosigner::cosigner::DirectCoSign;

use ring_service_core::client_identity::{
    ApiKeyDigest, ClientIdentity, ClientIdentityPolicy, PeerAddress, UnknownApiKey,
};

use ring_service_core::ServiceError;

/// Past it the bucket nearest to full is dropped.
const MAX_BUCKETS: usize = 65_536;
/// An IPv6 /48 spends the rates of this many /64 clients.
const NETWORK_CLIENTS: NonZeroU32 = NonZeroU32::new(16).unwrap();
const UNKNOWN_API_KEY: i32 = -32254;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BucketRate {
    pub per_minute: NonZeroU32,
    pub burst: NonZeroU32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientRates {
    pub public_reads: BucketRate,
    pub signed_reads: BucketRate,
    /// Also the rate of each signing key.
    pub signed_writes: BucketRate,
}

#[derive(Clone, Debug, Default)]
pub struct ClientLimits {
    pub rates: ClientRates,
    pub identity: ClientIdentityPolicy,
}

#[derive(Debug, Args)]
pub struct ClientLimitArgs {
    #[arg(
        long,
        env = "RING_RPC_PUBLIC_READS_PER_MINUTE",
        default_value_t = DEFAULT_RATES.public_reads.per_minute
    )]
    pub public_reads_per_minute: NonZeroU32,
    #[arg(
        long,
        env = "RING_RPC_PUBLIC_READ_BURST",
        default_value_t = DEFAULT_RATES.public_reads.burst
    )]
    pub public_read_burst: NonZeroU32,
    #[arg(
        long,
        env = "RING_RPC_SIGNED_READS_PER_MINUTE",
        default_value_t = DEFAULT_RATES.signed_reads.per_minute
    )]
    pub signed_reads_per_minute: NonZeroU32,
    #[arg(
        long,
        env = "RING_RPC_SIGNED_READ_BURST",
        default_value_t = DEFAULT_RATES.signed_reads.burst
    )]
    pub signed_read_burst: NonZeroU32,
    #[arg(
        long,
        env = "RING_RPC_SIGNED_WRITES_PER_MINUTE",
        default_value_t = DEFAULT_RATES.signed_writes.per_minute
    )]
    pub signed_writes_per_minute: NonZeroU32,
    #[arg(
        long,
        env = "RING_RPC_SIGNED_WRITE_BURST",
        default_value_t = DEFAULT_RATES.signed_writes.burst
    )]
    pub signed_write_burst: NonZeroU32,
    /// A peer IP or CIDR whose `x-forwarded-for` names the client, repeatable.
    #[arg(
        long = "trusted-proxy",
        env = "RING_RPC_TRUSTED_PROXIES",
        value_delimiter = ','
    )]
    pub trusted_proxies: Vec<ring_service_core::client_identity::TrustedProxy>,
    /// Lowercase hex SHA-256 of an `x-api-key` or `api-key` query value, repeatable.
    #[arg(
        long = "api-key-sha256",
        env = "RING_RPC_API_KEY_SHA256S",
        value_delimiter = ','
    )]
    pub api_key_sha256s: Vec<ApiKeyDigest>,
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[repr(i32)]
pub(crate) enum RateLimit {
    #[error("client exceeds its public read rate")]
    PublicReads = -32250,
    #[error("client exceeds its signed read rate")]
    SignedReads = -32251,
    #[error("client exceeds its signed write rate")]
    SignedWrites = -32252,
    #[error("signing key exceeds its signed write rate")]
    SigningKey = -32253,
}

/// Rides a refused answer to the HTTP layer for its 429.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RateLimited {
    limit: RateLimit,
    retry_after: Duration,
}

enum Admission {
    Limited(RateLimited),
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum MethodClass {
    PublicRead,
    SignedRead,
    SignedWrite,
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RatedCall {
    PublicRead,
    SignedRead,
    /// Claimed by the request, unverified until the answer succeeds.
    SignedWrite {
        signer: Option<Address>,
    },
    /// A name no method registers, the server refuses it.
    Unregistered,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum BucketKey {
    Client(MethodClass, ClientIdentity),
    Network(MethodClass, Ipv6Addr),
    Signer(Address),
}

#[derive(Clone, Copy, Debug)]
struct Charge {
    key: BucketKey,
    rate: BucketRate,
}

/// GCRA buckets, a bucket whose arrival is not past now is full and equals an absent one.
#[derive(Default)]
struct Buckets {
    arrivals: HashMap<BucketKey, Instant>,
    by_arrival: BTreeSet<(Instant, BucketKey)>,
}

pub(crate) struct ClientRateLimiter {
    rates: ClientRates,
    buckets: Mutex<Buckets>,
}

#[derive(Clone)]
pub(crate) struct ClientRate<S> {
    pub(crate) service: S,
    pub(crate) limiter: Arc<ClientRateLimiter>,
}

#[derive(Clone)]
pub(crate) struct ClientLayer(Arc<ClientIdentityPolicy>);

#[derive(Clone)]
pub(crate) struct ClientService<Inner> {
    inner: Inner,
    policy: Arc<ClientIdentityPolicy>,
}

const DEFAULT_RATES: ClientRates = ClientRates {
    public_reads: BucketRate::new(600, 60),
    signed_reads: BucketRate::new(120, 20),
    signed_writes: BucketRate::new(30, 10),
};

impl BucketRate {
    /// Panics on zero, for constants only.
    pub(crate) const fn new(per_minute: u32, burst: u32) -> Self {
        let Some(per_minute) = NonZeroU32::new(per_minute) else {
            panic!("bucket rate is zero");
        };
        let Some(burst) = NonZeroU32::new(burst) else {
            panic!("bucket burst is zero");
        };
        Self { per_minute, burst }
    }

    fn interval(self) -> Duration {
        Duration::from_secs(60) / self.per_minute.get()
    }

    fn capacity(self) -> Duration {
        self.interval().saturating_mul(self.burst.get())
    }

    fn shared_by(self, clients: NonZeroU32) -> Self {
        Self {
            per_minute: self.per_minute.saturating_mul(clients),
            burst: self.burst.saturating_mul(clients),
        }
    }
}

impl Default for ClientRates {
    fn default() -> Self {
        DEFAULT_RATES
    }
}

impl ClientLimitArgs {
    pub fn client_limits(&self) -> ClientLimits {
        ClientLimits {
            rates: ClientRates {
                public_reads: BucketRate {
                    per_minute: self.public_reads_per_minute,
                    burst: self.public_read_burst,
                },
                signed_reads: BucketRate {
                    per_minute: self.signed_reads_per_minute,
                    burst: self.signed_read_burst,
                },
                signed_writes: BucketRate {
                    per_minute: self.signed_writes_per_minute,
                    burst: self.signed_write_burst,
                },
            },
            identity: ClientIdentityPolicy::default()
                .with_trusted_proxies(self.trusted_proxies.iter().copied())
                .with_api_keys(self.api_key_sha256s.iter().copied()),
        }
    }
}

impl RateLimit {
    pub(crate) const fn code(self) -> i32 {
        self as i32
    }

    #[cfg(test)]
    pub(crate) fn codes() -> Vec<ring_service_core::error::RefusalCode> {
        use ring_service_core::error::RefusalCode;
        let code = |limit: Self, name| RefusalCode {
            code: limit.code(),
            name,
        };
        vec![
            code(Self::PublicReads, "RateLimit::PublicReads"),
            code(Self::SignedReads, "RateLimit::SignedReads"),
            code(Self::SignedWrites, "RateLimit::SignedWrites"),
            code(Self::SigningKey, "RateLimit::SigningKey"),
            RefusalCode {
                code: UNKNOWN_API_KEY,
                name: "UnknownApiKey",
            },
        ]
    }
}

impl RateLimited {
    fn retry_after_secs(self) -> u64 {
        self.retry_after.as_secs() + u64::from(self.retry_after.subsec_nanos() > 0)
    }
}

impl From<RateLimited> for ErrorObjectOwned {
    fn from(limited: RateLimited) -> Self {
        let retry_after_ms = u64::try_from(limited.retry_after.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        ErrorObjectOwned::owned(
            limited.limit.code(),
            limited.limit.to_string(),
            Some(serde_json::json!({ "retryAfterMs": retry_after_ms })),
        )
    }
}

impl ClientRateLimiter {
    pub(crate) fn new(rates: ClientRates) -> Self {
        Self {
            rates,
            buckets: Mutex::default(),
        }
    }

    /// Charges the client at once, the signing key only through `record_accepted`.
    fn admit(
        &self,
        client: ClientIdentity,
        call: RatedCall,
        now: Instant,
    ) -> Result<(), Admission> {
        let mut buckets = self.buckets.lock().map_err(|_| Admission::Unavailable)?;
        let class = call.class();
        let rate = self.rates.for_class(class);
        let client_charge = Charge {
            key: BucketKey::Client(class, client),
            rate,
        };
        let network_charge = client.network().map(|network| Charge {
            key: BucketKey::Network(class, network),
            rate: rate.shared_by(NETWORK_CLIENTS),
        });
        let (arrivals, waits): (Vec<_>, Vec<_>) = std::iter::once(client_charge)
            .chain(network_charge)
            .map(|charge| {
                buckets
                    .within_burst(charge, now)
                    .map(|arrival| (charge.key, arrival))
            })
            .partition(Result::is_ok);
        // The longest wait, a shorter one leaves the other bucket refusing.
        if let Some(retry_after) = waits.into_iter().filter_map(Result::err).max() {
            return Err(Admission::limited(class.limit(), retry_after));
        }
        for (key, arrival) in arrivals.into_iter().flatten() {
            buckets.record(key, arrival, now);
        }
        if let Some(signer) = call.signer() {
            buckets
                .within_burst(self.signer_charge(signer), now)
                .map_err(|retry_after| Admission::limited(RateLimit::SigningKey, retry_after))?;
        }
        Ok(())
    }

    /// Runs on success only, after the service verified the signer.
    fn record_accepted(&self, call: RatedCall, now: Instant) {
        let Some(signer) = call.signer() else {
            return;
        };
        if let Ok(mut buckets) = self.buckets.lock() {
            buckets.spend(self.signer_charge(signer), now);
        }
    }

    fn signer_charge(&self, signer: Address) -> Charge {
        Charge {
            key: BucketKey::Signer(signer),
            rate: self.rates.signed_writes,
        }
    }
}

impl Buckets {
    /// The arrival a charge moves its bucket to, or the wait past the burst.
    fn within_burst(&self, charge: Charge, now: Instant) -> Result<Instant, Duration> {
        let debt = self.debt_after(charge, now);
        let capacity = charge.rate.capacity();
        if debt > capacity {
            return Err(debt - capacity);
        }
        now.checked_add(debt).ok_or(capacity)
    }

    /// Spends past the burst too, the debt stops at a full burst.
    fn spend(&mut self, charge: Charge, now: Instant) {
        let debt = self.debt_after(charge, now).min(charge.rate.capacity());
        if let Some(arrival) = now.checked_add(debt) {
            self.record(charge.key, arrival, now);
        }
    }

    fn debt_after(&self, charge: Charge, now: Instant) -> Duration {
        let owed = self
            .arrivals
            .get(&charge.key)
            .map_or(Duration::ZERO, |arrival| {
                arrival.saturating_duration_since(now)
            });
        owed.saturating_add(charge.rate.interval())
    }

    fn record(&mut self, key: BucketKey, arrival: Instant, now: Instant) {
        if let Some(previous) = self.arrivals.insert(key, arrival) {
            self.by_arrival.remove(&(previous, key));
        }
        self.by_arrival.insert((arrival, key));
        while let Some(&(oldest, evicted)) = self.by_arrival.first() {
            if oldest > now && self.arrivals.len() <= MAX_BUCKETS {
                break;
            }
            self.by_arrival.pop_first();
            self.arrivals.remove(&evicted);
        }
    }
}

impl Admission {
    fn limited(limit: RateLimit, retry_after: Duration) -> Self {
        Self::Limited(RateLimited { limit, retry_after })
    }

    fn response(self, id: Id<'_>) -> MethodResponse {
        match self {
            Self::Limited(limited) => {
                let mut refused = MethodResponse::error(id, limited);
                refused.extensions_mut().insert(limited);
                refused
            }
            Self::Unavailable => {
                MethodResponse::error(id, ErrorObjectOwned::from(ServiceError::StateUnavailable))
            }
        }
    }
}

impl ClientRates {
    fn for_class(&self, class: MethodClass) -> BucketRate {
        match class {
            MethodClass::PublicRead => self.public_reads,
            MethodClass::SignedRead => self.signed_reads,
            MethodClass::SignedWrite => self.signed_writes,
        }
    }
}

impl MethodClass {
    fn limit(self) -> RateLimit {
        match self {
            Self::PublicRead => RateLimit::PublicReads,
            Self::SignedRead => RateLimit::SignedReads,
            Self::SignedWrite => RateLimit::SignedWrites,
        }
    }
}

impl<S> RpcServiceT for ClientRate<S>
where
    S: RpcServiceT<MethodResponse = MethodResponse> + Send + Sync + Clone + 'static,
{
    type MethodResponse = S::MethodResponse;
    type NotificationResponse = S::NotificationResponse;
    type BatchResponse = S::BatchResponse;

    fn call<'a>(
        &self,
        request: Request<'a>,
    ) -> impl Future<Output = Self::MethodResponse> + Send + 'a {
        let now = Instant::now();
        let call = RatedCall::from_request(&request);
        let admission = match request.extensions().get::<ClientIdentity>() {
            Some(client) => self.limiter.admit(*client, call, now),
            None => Err(Admission::Unavailable),
        };
        let service = self.service.clone();
        let limiter = self.limiter.clone();
        async move {
            if let Err(refusal) = admission {
                return refusal.response(request.id);
            }
            let response = service.call(request).await;
            if response.is_success() {
                limiter.record_accepted(call, Instant::now());
            }
            response
        }
    }

    fn batch<'a>(
        &self,
        requests: Batch<'a>,
    ) -> impl Future<Output = Self::BatchResponse> + Send + 'a {
        self.service.batch(requests)
    }

    fn notification<'a>(
        &self,
        notification: Notification<'a>,
    ) -> impl Future<Output = Self::NotificationResponse> + Send + 'a {
        self.service.notification(notification)
    }
}

impl RatedCall {
    pub(crate) fn class(self) -> MethodClass {
        match self {
            Self::PublicRead => MethodClass::PublicRead,
            Self::SignedRead => MethodClass::SignedRead,
            Self::SignedWrite { .. } | Self::Unregistered => MethodClass::SignedWrite,
        }
    }

    fn signer(self) -> Option<Address> {
        match self {
            Self::SignedWrite { signer } => signer,
            Self::PublicRead | Self::SignedRead | Self::Unregistered => None,
        }
    }

    pub(crate) fn from_request(request: &Request<'_>) -> Self {
        let params = request.params();
        let write = |signer: Option<Address>| Self::SignedWrite { signer };
        match request.method_name() {
            HEALTH
            | RING_STATUS
            | GET_RECORD_UPDATE_STATUS
            | GET_RELAY_QUOTE
            | GET_RELAY_STATUS => Self::PublicRead,
            CREATE_AUDITOR_KEY
            | GET_DECRYPTED_TRANSACTIONS
            | GET_WALLET_ACTIVITY
            | GET_AUDITED_MERGES
            | GET_AUDITED_UTXOS
            | GET_WALLET_STATUS
            | RELEASE_WALLET_SNAPSHOT
            | GET_SPEND_COVERAGE
            | GET_DELEGATE_NOTES
            | RELEASE_DELEGATE_SNAPSHOT
            | GET_LIST_SALT
            | GET_PENDING_LIST_APPROVALS
            | GET_CO_SIGN_LISTS => Self::SignedRead,
            SUBMIT_RECORD_UPDATE => write(
                params
                    .parse::<SubmitRecordUpdateRequest>()
                    .ok()
                    .map(|request| request.signer.0),
            ),
            REFUSE_LIST_APPROVAL => write(
                params
                    .parse::<RefuseListApprovalRequest>()
                    .ok()
                    .map(|request| request.auth.authority.0),
            ),
            CREATE_RECORDS_REGISTRY => write(
                params
                    .parse::<CreateRecordsRegistryRequest>()
                    .ok()
                    .map(|request| request.auth.authority.0),
            ),
            REGISTER_ENROLLMENT_RING => write(
                params
                    .parse::<RegisterEnrollmentRingRequest>()
                    .ok()
                    .map(|request| request.auth.authority.0),
            ),
            EDIT_CO_SIGN_LIST => write(
                params
                    .parse::<EditCoSignListRequest>()
                    .ok()
                    .map(|request| request.auth.authority.0),
            ),
            SET_READER_GRANT => write(
                params
                    .parse::<SetReaderGrantRequest>()
                    .ok()
                    .and_then(|request| request.wallet)
                    .map(|wallet| wallet.0),
            ),
            SET_MERGE_SETTINGS => write(
                params
                    .parse::<SetMergeSettingsRequest>()
                    .ok()
                    .map(|request| request.owner.0),
            ),
            PREPARE_AUTHORITY_TRANSFER => write(
                params
                    .parse::<PrepareAuthorityTransferRequest>()
                    .ok()
                    .map(|request| request.delegate.0),
            ),
            // Enrollment submission carries no caller signature.
            SUBMIT_ENROLLMENT => write(None),
            SUBMIT_RELAY => write(
                params
                    .parse::<SubmitRelayRequest>()
                    .ok()
                    .map(|request| request.signer.0),
            ),
            CO_SIGN_TRANSACTION => write(
                params
                    .parse::<CoSignTransactionRequest>()
                    .ok()
                    .and_then(|request| DirectCoSign::fee_payer(&request)),
            ),
            // Relay intent signer sits in sealed inputs.
            PREPARE_RELAY => write(None),
            _ => Self::Unregistered,
        }
    }
}

impl ClientLayer {
    pub(crate) fn new(policy: ClientIdentityPolicy) -> Self {
        Self(Arc::new(policy))
    }
}

impl<Inner> Layer<Inner> for ClientLayer {
    type Service = ClientService<Inner>;

    fn layer(&self, inner: Inner) -> Self::Service {
        ClientService {
            inner,
            policy: self.0.clone(),
        }
    }
}

impl<Inner, B> Service<HttpRequest<B>> for ClientService<Inner>
where
    Inner: Service<HttpRequest<B>, Response = HttpResponse>,
    Inner::Error: Into<BoxError> + 'static,
    Inner::Future: Send + 'static,
{
    type Response = HttpResponse;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, mut request: HttpRequest<B>) -> Self::Future {
        let identity = request
            .extensions()
            .get::<PeerAddress>()
            .map(|peer| self.policy.identify(peer.0.ip(), &request));
        match identity {
            Some(Ok(client)) => {
                request.extensions_mut().insert(client);
            }
            Some(Err(UnknownApiKey)) => {
                return Box::pin(async { Ok(unknown_api_key()) });
            }
            // The RPC layer refuses a call with no client.
            None => {}
        }
        let future = self.inner.call(request);
        Box::pin(async move {
            let mut response = future.await.map_err(Into::into)?;
            if let Some(limited) = response.extensions().get::<RateLimited>().copied() {
                *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
                response
                    .headers_mut()
                    .insert(RETRY_AFTER, HeaderValue::from(limited.retry_after_secs()));
            }
            Ok(response)
        })
    }
}

/// The body names no call id, the request body is never read.
fn unknown_api_key() -> HttpResponse {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "error": { "code": UNKNOWN_API_KEY, "message": "api key is unknown" },
        "id": null,
    });
    let mut response = HttpResponse::new(HttpBody::from(body.to_string()));
    *response.status_mut() = StatusCode::UNAUTHORIZED;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    #[test]
    fn the_64s_of_one_ipv6_48_share_its_signed_write_rate() {
        let limiter = ClientRateLimiter::new(ClientRates {
            signed_writes: BucketRate::new(1, 2),
            ..ClientRates::default()
        });
        let now = Instant::now();
        let write = RatedCall::SignedWrite { signer: None };
        let admit = |address: &str| {
            let client = ClientIdentity::Address(address.parse().expect("IPv6 client"));
            limiter.admit(client, write, now)
        };

        for subnet in 0..NETWORK_CLIENTS.get() {
            for _ in 0..2 {
                assert!(
                    admit(&format!("2001:db8:0:{subnet:x}::")).is_ok(),
                    "{subnet}"
                );
            }
        }
        assert!(matches!(
            admit("2001:db8:0:ffff::"),
            Err(Admission::Limited(RateLimited {
                limit: RateLimit::SignedWrites,
                ..
            }))
        ));
        assert!(admit("2001:db8:1::").is_ok());
    }

    #[test]
    fn unauthenticated_submit_enrollment_never_charges_victim_signer_bucket() {
        use zolana_ring_client::rpc::SubmitEnrollmentRequest;

        let limiter = ClientRateLimiter::new(ClientRates {
            signed_writes: BucketRate::new(1, 2),
            ..ClientRates::default()
        });
        let now = Instant::now();
        let victim = Address::new_from_array([0xab; 32]);
        let params = serde_json::value::to_raw_value(&SubmitEnrollmentRequest {
            ring: Address::new_from_array([0xcd; 32]).into(),
            owner: victim.into(),
        })
        .expect("params");
        let request = Request::borrowed(SUBMIT_ENROLLMENT, Some(&params), Id::Number(1));
        let enrollment = RatedCall::from_request(&request);
        assert_eq!(enrollment, RatedCall::SignedWrite { signer: None });

        for octet in 1u8..=8 {
            let attacker = ClientIdentity::Address(IpAddr::from([198, 51, 100, octet]));
            assert!(limiter.admit(attacker, enrollment, now).is_ok());
            limiter.record_accepted(enrollment, now);
        }

        let victim_client = ClientIdentity::Address(IpAddr::from([203, 0, 113, 1]));
        let victim_write = RatedCall::SignedWrite {
            signer: Some(victim),
        };
        assert!(limiter.admit(victim_client, victim_write, now).is_ok());
    }
}
