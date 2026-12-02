use std::{
    borrow::Cow,
    collections::HashSet,
    net::IpAddr,
    num::{NonZeroU32, NonZeroU64, NonZeroUsize},
    path::PathBuf,
    time::Duration,
};

use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use p256::elliptic_curve::subtle::ConstantTimeEq;
use solana_address::Address;
use solana_hash::Hash;
use spr_keypair::X25519Keypair;
use spr_rpc_http::forward::UpstreamUrl;
use thiserror::Error;
use zolana_operator_custody::{
    CustodyError, KeyArn, Kms, KmsEndpoint, RpcCustody, SecretContext, SecretPurpose, SignerRef,
    SigningIdentity, WrappedSecret,
};

use crate::{client_rate::ClientLimitArgs, server::BindPolicy};
use ring_audit::wallet_snapshots::WalletSnapshotLimits;
use ring_cosigner::{cosign::ApproveClass, cosign_limits::OutflowCap};
use ring_service_core::{
    database::{default_max_connections, is_memory_url},
    keys::KeySource,
    keys::{GrantRowsSecret, RootSecret},
    kms::{KmsArgs, KmsNetwork, MissingRegion, RemoteCluster},
    origins::OriginTransport,
};
use ring_writer::record_update::ReaderGrantStore;

const DEFAULT_ENROLLMENT_MAX_RINGS: usize = 256;

#[derive(Debug, Parser)]
#[command(
    name = "ring-rpc",
    about = "Ring RPC for a custom ring with an auditor"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    Serve(Box<ServeArgs>),
    Provision(ProvisionArgs),
    SignerRef(SignerRefArgs),
}

#[derive(Args)]
#[command(group(
    ArgGroup::new("manifest").args(["custody", "custody_json"]).required(true)
))]
pub struct ServeArgs {
    #[arg(long, env = "RING_RPC_BIND", default_value = "127.0.0.1")]
    pub bind: IpAddr,
    #[arg(long, env = "RING_RPC_PORT", default_value_t = 8785)]
    pub port: u16,
    #[arg(
        long,
        env = "RING_RPC_INDEXER_URL",
        default_value = "http://127.0.0.1:8786"
    )]
    pub indexer_url: String,
    #[arg(
        long,
        env = "RING_RPC_SOLANA_RPC_URL",
        default_value = "http://127.0.0.1:8899"
    )]
    pub rpc_url: String,
    #[command(flatten)]
    secrets: SecretArgs,
    #[arg(long, env = "RING_RPC_CUSTODY")]
    custody: Option<PathBuf>,
    #[arg(long, env = "RING_RPC_CUSTODY_JSON")]
    custody_json: Option<String>,
    #[arg(long, env = "RING_RPC_RING_PROGRAM_ID")]
    ring_program_id: Option<Address>,
    /// The classes the co-signer signs for, none refuses every operation.
    #[arg(
        long,
        env = "RING_RPC_CO_SIGNER_APPROVE",
        value_enum,
        value_delimiter = ','
    )]
    pub co_signer_approve: Vec<ApproveClass>,
    /// The most each owner moves out of the ring of a mint in a window, as `<mint>:<cap>:<window slots>`.
    #[arg(
        long = "co-signer-exit-cap",
        env = "RING_RPC_CO_SIGNER_EXIT_CAPS",
        value_delimiter = ','
    )]
    pub co_signer_exit_caps: Vec<OutflowCap>,
    #[arg(
        long = "allow-origin",
        env = "RING_RPC_ALLOW_ORIGINS",
        value_delimiter = ','
    )]
    pub allow_origins: Vec<String>,
    #[arg(long, env = "RING_RPC_WEBAUTHN_RP_ID")]
    pub webauthn_rp_id: Option<String>,
    #[arg(long, env = "RING_RPC_MAX_CONNECTIONS", default_value = "256")]
    pub max_connections: NonZeroU32,
    #[arg(long, env = "RING_RPC_WALLET_SNAPSHOTS", default_value_t = WalletSnapshotLimits::default().store)]
    pub wallet_snapshots: NonZeroUsize,
    #[arg(long, env = "RING_RPC_WALLET_SNAPSHOTS_PER_PRINCIPAL", default_value_t = WalletSnapshotLimits::default().principal_wallet)]
    pub wallet_snapshots_per_principal: NonZeroUsize,
    #[arg(long, env = "RING_RPC_REQUEST_TIMEOUT_SECS", default_value = "30")]
    pub request_timeout_secs: NonZeroU64,
    #[arg(long, env = "RING_RPC_UPSTREAM_TIMEOUT_SECS", default_value = "10")]
    pub upstream_timeout_secs: NonZeroU64,
    /// Photon's private registry, set to have Photon forward the served methods here.
    #[arg(long, env = "RING_RPC_PHOTON_REGISTRY_URL", requires = "public_url")]
    pub photon_registry_url: Option<UpstreamUrl>,
    /// The service URL Photon connects to.
    #[arg(long, env = "RING_RPC_PUBLIC_URL", requires = "photon_registry_url")]
    pub public_url: Option<UpstreamUrl>,
    /// Lamports reserved and spent over the store's life on the fee, tree fees and setup rent of every relayed message, zero sends none.
    #[arg(long, env = "RING_RPC_RELAY_BUDGET_LAMPORTS", default_value_t = 0)]
    pub relay_budget_lamports: u64,
    /// Lamports one signer holds outstanding at once, the fees of its attempts that never landed stay counted, zero sends none.
    #[arg(
        long,
        env = "RING_RPC_RELAY_SIGNER_BUDGET_LAMPORTS",
        default_value_t = 0,
        requires = "relay_budget_lamports"
    )]
    pub relay_signer_budget_lamports: u64,
    /// `postgres://` or `sqlite://` URL of the service store, also turns the record writer on.
    #[arg(long, env = "RING_RPC_STORE_URL", requires = "prover_url")]
    pub store_url: Option<String>,
    #[arg(long, env = "RING_RPC_MAX_DB_CONNECTIONS", requires = "store_url")]
    pub max_db_connections: Option<NonZeroU32>,
    /// Stable per deployed replica and unique among live ones, a restart then writes at once.
    #[arg(long, env = "RING_RPC_REPLICA_ID", requires = "store_url")]
    pub replica_id: Option<String>,
    /// Serves the ring keys the record writer and the relay prove with.
    #[arg(long, env = "RING_RPC_PROVER_URL")]
    pub prover_url: Option<String>,
    /// Lamports the enrollment writer spends on batch fees over the process life, zero refuses every write.
    #[arg(long, env = "RING_RPC_ENROLLMENT_BUDGET_LAMPORTS", default_value_t = 0)]
    pub enrollment_budget_lamports: u64,
    /// Lamports one ring's batches spend over the process life, a tenth of the budget when unset.
    #[arg(long, env = "RING_RPC_ENROLLMENT_RING_BUDGET_LAMPORTS")]
    pub enrollment_ring_budget_lamports: Option<u64>,
    /// Rings `registerEnrollmentRing` adds, the rings of `--enrollment-apply-ring` aside.
    #[arg(long, env = "RING_RPC_ENROLLMENT_MAX_RINGS")]
    enrollment_max_rings: Option<usize>,
    /// A ring whose pending enrollments the applier sends without a registration.
    #[arg(
        long = "enrollment-apply-ring",
        env = "RING_RPC_ENROLLMENT_APPLY_RINGS",
        value_delimiter = ','
    )]
    pub enrollment_apply_rings: Vec<Address>,
    /// Serve plain HTTP on a public address and accept plain HTTP origins, test deployments only.
    #[arg(long, env = "RING_RPC_INSECURE_PUBLIC_BIND")]
    pub insecure_public_bind: bool,
    /// The one store the service reads reader grants from.
    #[arg(
        long,
        env = "RING_RPC_READER_GRANTS",
        value_enum,
        default_value_t = ReaderGrantStore::Tree,
        requires_if("database", "store_url")
    )]
    pub reader_grants: ReaderGrantStore,
    #[command(flatten)]
    pub client_limits: ClientLimitArgs,
}

impl std::fmt::Debug for ServeArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use zolana_ring_indexer::redact::redacted;
        f.debug_struct("ServeArgs")
            .field("bind", &self.bind)
            .field("port", &self.port)
            .field("indexer_url", &redacted(&self.indexer_url))
            .field("rpc_url", &redacted(&self.rpc_url))
            .field("secrets", &self.secrets)
            .field("custody", &self.custody)
            .field(
                "custody_json",
                &self.custody_json.as_ref().map(|_| "<redacted>"),
            )
            .field("ring_program_id", &self.ring_program_id)
            .field("co_signer_approve", &self.co_signer_approve)
            .field("co_signer_exit_caps", &self.co_signer_exit_caps)
            .field("allow_origins", &self.allow_origins)
            .field("webauthn_rp_id", &self.webauthn_rp_id)
            .field("max_connections", &self.max_connections)
            .field("wallet_snapshots", &self.wallet_snapshots)
            .field(
                "wallet_snapshots_per_principal",
                &self.wallet_snapshots_per_principal,
            )
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("upstream_timeout_secs", &self.upstream_timeout_secs)
            .field(
                "photon_registry_url",
                &self.photon_registry_url.as_ref().map(redacted),
            )
            .field("public_url", &self.public_url.as_ref().map(redacted))
            .field("relay_budget_lamports", &self.relay_budget_lamports)
            .field(
                "relay_signer_budget_lamports",
                &self.relay_signer_budget_lamports,
            )
            .field("store_url", &self.store_url.as_ref().map(|_| "<redacted>"))
            .field("max_db_connections", &self.max_db_connections)
            .field("replica_id", &self.replica_id)
            .field("prover_url", &self.prover_url.as_ref().map(redacted))
            .field(
                "enrollment_budget_lamports",
                &self.enrollment_budget_lamports,
            )
            .field(
                "enrollment_ring_budget_lamports",
                &self.enrollment_ring_budget_lamports,
            )
            .field("enrollment_max_rings", &self.enrollment_max_rings)
            .field("enrollment_apply_rings", &self.enrollment_apply_rings)
            .field("insecure_public_bind", &self.insecure_public_bind)
            .field("reader_grants", &self.reader_grants)
            .field("client_limits", &self.client_limits)
            .finish()
    }
}

#[derive(Debug, Args)]
struct SecretArgs {
    #[command(flatten)]
    kms: KmsArgs,
    #[arg(long, env = "RING_RPC_DEPLOYMENT", value_parser = clap::builder::NonEmptyStringValueParser::new())]
    deployment: String,
}

#[derive(Debug, Args)]
pub struct ProvisionArgs {
    #[command(flatten)]
    secrets: SecretArgs,
    #[arg(long)]
    wrapping_key_arn: KeyArn,
    #[arg(long, value_enum)]
    purpose: Purpose,
    #[arg(long)]
    genesis_hash: Hash,
    #[arg(long, required_if_eq("purpose", "auditor"))]
    ring_program_id: Option<Address>,
}

#[derive(Debug, Args)]
pub struct SignerRefArgs {
    #[command(flatten)]
    kms: KmsArgs,
    #[arg(long)]
    key_arn: KeyArn,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Purpose {
    Auditor,
    AuditorRoot,
    GrantRows,
}

/// No two roles share a secret.
pub struct ServeKeys {
    pub auditor: KeySource,
    pub service: SigningIdentity,
    pub storage_authority: Option<SigningIdentity>,
    pub co_signer: Option<SigningIdentity>,
    pub grant_rows: Option<GrantRowsSecret>,
    pub fee_payer: Option<SigningIdentity>,
    pub enrollment_applier: Option<SigningIdentity>,
}

#[derive(Debug, Error)]
pub enum CustodyConfigError {
    #[error("cannot read the custody manifest")]
    File(#[from] std::io::Error),
    #[error("invalid custody manifest")]
    Manifest(#[from] serde_json::Error),
    #[error(transparent)]
    MissingRegion(#[from] MissingRegion),
    #[error("only a single ring auditor requires a ring program ID")]
    AuditorRing,
    #[error(transparent)]
    RemoteCluster(#[from] RemoteCluster),
    #[error("the store URL names an in-memory SQLite database")]
    MemoryStore,
    #[error("the store and its storage authority must be configured together")]
    StorageAuthority,
    #[error("configure a prover for a store or an enrollment applier")]
    Prover,
    #[error("the co-signer and fee payer require a store")]
    SigningStore,
    #[error("the co-signer requires a fee payer")]
    CoSignerFeePayer,
    #[error("approval classes require a co-signer")]
    Approval,
    #[error("exit caps require a co-signer")]
    ExitCaps,
    #[error("each exit cap names its own mint")]
    RepeatedExitCap,
    #[error("relay budgets require a fee payer")]
    RelayBudget,
    #[error("enrollment options require an enrollment applier")]
    Enrollment,
    #[error("dynamic enrollment registration requires a durable store")]
    EnrollmentStore,
    #[error("database reader grants require a wrapped grant rows secret")]
    GrantRows,
    #[error("each signing role requires a distinct address")]
    SharedAddress,
    #[error("the grant rows secret matches the auditor secret")]
    SharedSecret,
    #[error(transparent)]
    RootSecret(#[from] ring_service_core::keys::RootSecretError),
    #[error(transparent)]
    GrantRowsSecret(#[from] ring_service_core::keys::GrantRowsSecretError),
    #[error(transparent)]
    Kms(#[from] CustodyError),
}

impl ProvisionArgs {
    pub async fn provision(self) -> Result<WrappedSecret, CustodyConfigError> {
        let purpose = self.secret_purpose()?;
        let kms = self
            .secrets
            .kms
            .endpoint()?
            .connect(&self.genesis_hash)
            .await?;
        let context = SecretContext {
            deployment: &self.secrets.deployment,
            genesis: &self.genesis_hash,
            purpose,
        };
        Ok(kms.provision(self.wrapping_key_arn, context).await?)
    }

    fn secret_purpose(&self) -> Result<SecretPurpose, CustodyConfigError> {
        match (self.purpose, self.ring_program_id) {
            (Purpose::Auditor, Some(ring)) => Ok(SecretPurpose::Auditor(ring)),
            (Purpose::AuditorRoot, None) => Ok(SecretPurpose::AuditorRoot),
            (Purpose::GrantRows, None) => Ok(SecretPurpose::GrantRows),
            _ => Err(CustodyConfigError::AuditorRing),
        }
    }
}

impl SignerRefArgs {
    pub async fn resolve(self) -> Result<SignerRef, CustodyConfigError> {
        Ok(self.kms.endpoint()?.signer_ref(self.key_arn).await?)
    }
}

impl ServeArgs {
    pub fn enrollment_ring_budget(&self) -> u64 {
        self.enrollment_ring_budget_lamports
            .unwrap_or(self.enrollment_budget_lamports.div_ceil(10))
    }

    pub fn enrollment_max_rings(&self) -> usize {
        if self.store_url.is_some() {
            self.enrollment_max_rings
                .unwrap_or(DEFAULT_ENROLLMENT_MAX_RINGS)
        } else {
            0
        }
    }

    pub fn origin_transport(&self) -> OriginTransport {
        if self.insecure_public_bind {
            OriginTransport::InsecureHttp
        } else {
            OriginTransport::SecureOnly
        }
    }

    pub fn bind_policy(&self) -> BindPolicy {
        if self.insecure_public_bind {
            BindPolicy::InsecurePublic
        } else {
            BindPolicy::LoopbackOnly
        }
    }

    pub fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout_secs.get())
    }

    pub fn upstream_timeout(&self) -> Duration {
        Duration::from_secs(self.upstream_timeout_secs.get())
    }

    pub fn store_max_connections(&self, store_url: &str) -> u32 {
        self.max_db_connections
            .map(NonZeroU32::get)
            .unwrap_or_else(|| default_max_connections(store_url))
    }

    /// KMS opens each secret and pins each signer of a manifest the arguments accept.
    pub async fn read_keys(
        &self,
        genesis_hash: &[u8; 32],
    ) -> Result<ServeKeys, CustodyConfigError> {
        let endpoint = self.secrets.kms.endpoint()?;
        let manifest = self.checked_manifest(&self.custody_json()?, &endpoint)?;
        let genesis = Hash::new_from_array(*genesis_hash);
        let kms = endpoint.connect(&genesis).await?;
        let context = |purpose| SecretContext {
            deployment: &self.secrets.deployment,
            genesis: &genesis,
            purpose,
        };
        let purpose = self
            .ring_program_id
            .map_or(SecretPurpose::AuditorRoot, SecretPurpose::Auditor);
        let secret = kms.open(&manifest.auditor, context(purpose)).await?;
        let grant_rows = match &manifest.grant_rows {
            Some(wrapped) => {
                let grant = kms.open(wrapped, context(SecretPurpose::GrantRows)).await?;
                if bool::from(secret.as_slice().ct_eq(grant.as_slice())) {
                    return Err(CustodyConfigError::SharedSecret);
                }
                Some(GrantRowsSecret::unwrapped(grant)?)
            }
            None => None,
        };
        let auditor = match self.ring_program_id {
            Some(ring) => {
                let checked = RootSecret::unwrapped(secret)?;
                KeySource::Local {
                    ring,
                    auditor: X25519Keypair::from_bytes(checked.as_bytes()),
                }
            }
            None => KeySource::Derived(RootSecret::unwrapped(secret)?),
        };
        let (service, storage_authority, co_signer, fee_payer, enrollment_applier) = tokio::try_join!(
            kms.signer(&manifest.service),
            optional_signer(&kms, manifest.storage_authority.as_ref()),
            optional_signer(&kms, manifest.co_signer.as_ref()),
            optional_signer(&kms, manifest.fee_payer.as_ref()),
            optional_signer(&kms, manifest.enrollment_applier.as_ref()),
        )?;
        Ok(ServeKeys {
            auditor,
            service,
            storage_authority,
            co_signer,
            grant_rows,
            fee_payer,
            enrollment_applier,
        })
    }

    fn custody_json(&self) -> Result<Cow<'_, str>, CustodyConfigError> {
        Ok(match &self.custody {
            Some(path) => Cow::Owned(std::fs::read_to_string(path)?),
            None => Cow::Borrowed(self.custody_json.as_deref().unwrap_or_default()),
        })
    }

    fn checked_manifest(
        &self,
        json: &str,
        endpoint: &KmsEndpoint,
    ) -> Result<RpcCustody, CustodyConfigError> {
        let network = KmsNetwork {
            bind: self.bind,
            rpc_url: &self.rpc_url,
        };
        network.check(endpoint)?;
        let manifest: RpcCustody = serde_json::from_str(json)?;
        self.validate(&manifest)?;
        Ok(manifest)
    }

    fn validate(&self, manifest: &RpcCustody) -> Result<(), CustodyConfigError> {
        if self.store_url.as_deref().is_some_and(is_memory_url) {
            return Err(CustodyConfigError::MemoryStore);
        }
        let store = self.store_url.is_some();
        let applier = manifest.enrollment_applier.is_some();
        if store != manifest.storage_authority.is_some() {
            return Err(CustodyConfigError::StorageAuthority);
        }
        if (store || applier) != self.prover_url.is_some() {
            return Err(CustodyConfigError::Prover);
        }
        if !store && (manifest.co_signer.is_some() || manifest.fee_payer.is_some()) {
            return Err(CustodyConfigError::SigningStore);
        }
        // Only the relay serves `coSignTransaction`.
        if manifest.co_signer.is_some() && manifest.fee_payer.is_none() {
            return Err(CustodyConfigError::CoSignerFeePayer);
        }
        if !self.co_signer_approve.is_empty() && manifest.co_signer.is_none() {
            return Err(CustodyConfigError::Approval);
        }
        if !self.co_signer_exit_caps.is_empty() && manifest.co_signer.is_none() {
            return Err(CustodyConfigError::ExitCaps);
        }
        let mut mints = HashSet::new();
        if !self
            .co_signer_exit_caps
            .iter()
            .all(|cap| mints.insert(cap.mint))
        {
            return Err(CustodyConfigError::RepeatedExitCap);
        }
        if (self.relay_budget_lamports != 0 || self.relay_signer_budget_lamports != 0)
            && manifest.fee_payer.is_none()
        {
            return Err(CustodyConfigError::RelayBudget);
        }
        if !applier
            && (!self.enrollment_apply_rings.is_empty()
                || self.enrollment_budget_lamports != 0
                || self.enrollment_ring_budget_lamports.is_some()
                || self.enrollment_max_rings.is_some())
        {
            return Err(CustodyConfigError::Enrollment);
        }
        if !store && self.enrollment_max_rings.is_some_and(|limit| limit > 0) {
            return Err(CustodyConfigError::EnrollmentStore);
        }
        if self.reader_grants == ReaderGrantStore::Database && manifest.grant_rows.is_none() {
            return Err(CustodyConfigError::GrantRows);
        }
        let mut addresses = HashSet::new();
        if !manifest
            .signers()
            .all(|signer| addresses.insert(signer.address))
        {
            return Err(CustodyConfigError::SharedAddress);
        }
        Ok(())
    }
}

async fn optional_signer(
    kms: &Kms,
    identity: Option<&SignerRef>,
) -> Result<Option<SigningIdentity>, CustodyError> {
    match identity {
        Some(identity) => kms.signer(identity).await.map(Some),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use std::{mem::discriminant, sync::Arc};

    use serde_json::json;
    use solana_keypair::Keypair;
    use solana_signer::Signer;

    use super::*;
    use ring_relay::relay_services::RelayServicesInit;
    use ring_service_core::{
        database::{fixture::StoreDirectory, ServiceStore, Store},
        upstream::Upstreams,
    };

    use ring_writer::storage_chain::LiveStorageChain;

    use crate::hub::{Hub, ServiceIdentity};

    const KEY_ARN: &str =
        "arn:aws:kms:us-east-1:123456789012:key/1a2b3c4d-0000-4000-8000-000000000000";
    const UNREACHABLE: &str = "http://127.0.0.1:1";
    const AWS_KMS: [&str; 2] = ["--kms-region", "us-east-1"];
    const LOCAL_KMS: [&str; 2] = ["--localnet-kms", "127.0.0.1:4566"];
    const STORE: [&str; 4] = [
        "--store-url",
        "sqlite://ring-rpc.sqlite",
        "--prover-url",
        UNREACHABLE,
    ];

    fn address(seed: u8) -> String {
        Address::new_from_array([seed; 32]).to_string()
    }

    /// The auditor secret and the service signer, then each named role under the address of its seed.
    fn custody(roles: &[(&str, u8)]) -> String {
        let wrapped = json!({ "key_arn": KEY_ARN, "ciphertext": "AA==" });
        let signer = |seed: u8| json!({ "key_arn": KEY_ARN, "address": address(seed) });
        let mut manifest = json!({ "auditor": wrapped, "service": signer(1) });
        for (role, seed) in roles {
            manifest[*role] = match *role {
                "grant_rows" => wrapped.clone(),
                _ => signer(*seed),
            };
        }
        manifest.to_string()
    }

    /// No ambient variable reaches the parse.
    fn parse_arguments<T: Into<std::ffi::OsString> + Clone>(
        arguments: impl IntoIterator<Item = T>,
    ) -> Result<Cli, clap::Error> {
        use clap::{CommandFactory, FromArgMatches};
        let matches = Cli::command()
            .mut_subcommands(|command| command.mut_args(|arg| arg.env(None::<&str>)))
            .try_get_matches_from(arguments)?;
        Cli::from_arg_matches(&matches)
    }

    fn serve(flags: &[&str], custody: &str) -> Result<ServeArgs, clap::Error> {
        let fixed = [
            "ring-rpc",
            "serve",
            "--deployment",
            "test",
            "--custody-json",
            custody,
        ];
        match parse_arguments(fixed.iter().chain(flags))?.command {
            Command::Serve(args) => Ok(*args),
            _ => panic!("serve parses as another command"),
        }
    }

    /// The manifest the arguments accept, no KMS call is made.
    fn checked(flags: &[&str], custody: &str) -> Result<RpcCustody, CustodyConfigError> {
        let args = serve(flags, custody).expect("serve flags");
        args.checked_manifest(&args.custody_json()?, &args.secrets.kms.endpoint()?)
    }

    fn checked_on_aws(flags: &[&str], custody: &str) -> Result<RpcCustody, CustodyConfigError> {
        checked(&[&AWS_KMS, flags].concat(), custody)
    }

    #[test]
    fn each_role_option_without_its_counterpart_is_refused_by_name() {
        use CustodyConfigError::*;
        let ring = address(9);
        let exit_cap = format!("{}:100:50", address(8));
        let twice = format!("{exit_cap},{}:200:60", address(8));
        let stored = |flags: &[&'static str]| [&STORE[..], flags].concat();
        let cases: Vec<(&str, Vec<&str>, String, CustodyConfigError)> = vec![
            (
                "an in-memory store URL",
                vec![
                    "--store-url",
                    "sqlite::memory:",
                    "--prover-url",
                    UNREACHABLE,
                ],
                custody(&[("storage_authority", 2)]),
                MemoryStore,
            ),
            (
                "a store URL in memory mode",
                vec![
                    "--store-url",
                    "sqlite://ring-rpc.sqlite?mode=memory",
                    "--prover-url",
                    UNREACHABLE,
                ],
                custody(&[("storage_authority", 2)]),
                MemoryStore,
            ),
            (
                "a store without a storage authority",
                stored(&[]),
                custody(&[]),
                StorageAuthority,
            ),
            (
                "a storage authority without a store",
                vec![],
                custody(&[("storage_authority", 2)]),
                StorageAuthority,
            ),
            (
                "a prover without a store or an applier",
                vec!["--prover-url", UNREACHABLE],
                custody(&[]),
                Prover,
            ),
            (
                "an applier without a prover",
                vec![],
                custody(&[("enrollment_applier", 5)]),
                Prover,
            ),
            (
                "a co-signer without a store",
                vec![],
                custody(&[("co_signer", 3)]),
                SigningStore,
            ),
            (
                "a fee payer without a store",
                vec![],
                custody(&[("fee_payer", 4)]),
                SigningStore,
            ),
            (
                "a co-signer without a fee payer",
                stored(&[]),
                custody(&[("storage_authority", 2), ("co_signer", 3)]),
                CoSignerFeePayer,
            ),
            (
                "approval classes without a co-signer",
                vec!["--co-signer-approve", "transfers"],
                custody(&[]),
                Approval,
            ),
            (
                "exit caps without a co-signer",
                vec!["--co-signer-exit-cap", &exit_cap],
                custody(&[]),
                ExitCaps,
            ),
            (
                "an exit cap naming its mint twice",
                [&STORE[..], &["--co-signer-exit-cap", &twice]].concat(),
                custody(&[("storage_authority", 2), ("co_signer", 3), ("fee_payer", 4)]),
                RepeatedExitCap,
            ),
            (
                "a relay budget without a fee payer",
                vec!["--relay-budget-lamports", "1"],
                custody(&[]),
                RelayBudget,
            ),
            (
                "a relay signer budget without a fee payer",
                vec![
                    "--relay-budget-lamports",
                    "0",
                    "--relay-signer-budget-lamports",
                    "1",
                ],
                custody(&[]),
                RelayBudget,
            ),
            (
                "a named ring without an applier",
                vec!["--enrollment-apply-ring", &ring],
                custody(&[]),
                Enrollment,
            ),
            (
                "an enrollment budget without an applier",
                vec!["--enrollment-budget-lamports", "1"],
                custody(&[]),
                Enrollment,
            ),
            (
                "an enrollment ring budget without an applier",
                vec!["--enrollment-ring-budget-lamports", "0"],
                custody(&[]),
                Enrollment,
            ),
            (
                "the default ring count stated without an applier",
                vec!["--enrollment-max-rings", "256"],
                custody(&[]),
                Enrollment,
            ),
            (
                "database reader grants without a grant rows secret",
                stored(&["--reader-grants", "database"]),
                custody(&[("storage_authority", 2)]),
                GrantRows,
            ),
            (
                "two roles pinning one address",
                stored(&[]),
                custody(&[("storage_authority", 2), ("co_signer", 2), ("fee_payer", 4)]),
                SharedAddress,
            ),
            (
                "a role pinning the service address",
                stored(&[]),
                custody(&[("storage_authority", 1)]),
                SharedAddress,
            ),
        ];
        for (case, flags, custody, expected) in cases {
            let refused = checked_on_aws(&flags, &custody).expect_err(case);
            assert_eq!(
                discriminant(&refused),
                discriminant(&expected),
                "{case} refused as {refused}"
            );
        }
    }

    #[test]
    fn a_manifest_with_every_role_and_its_options_is_accepted() {
        let ring = address(9);
        let exit_caps = format!("{}:100:50,{}:200:60", address(7), address(8));
        let flags = [
            &STORE[..],
            &[
                "--replica-id",
                "replica-a",
                "--co-signer-approve",
                "transfers,deposits",
                "--co-signer-exit-cap",
                &exit_caps,
                "--relay-budget-lamports",
                "1000",
                "--relay-signer-budget-lamports",
                "100",
                "--enrollment-apply-ring",
                &ring,
                "--enrollment-budget-lamports",
                "1000",
                "--enrollment-ring-budget-lamports",
                "7",
                "--enrollment-max-rings",
                "4",
                "--reader-grants",
                "database",
            ],
        ]
        .concat();
        let roles = [
            ("storage_authority", 2),
            ("co_signer", 3),
            ("fee_payer", 4),
            ("enrollment_applier", 5),
            ("grant_rows", 0),
        ];
        let manifest = checked_on_aws(&flags, &custody(&roles)).expect("every role");
        assert_eq!(manifest.signers().count(), 5);
        checked_on_aws(&[], &custody(&[])).expect("the auditor and the service alone");
    }

    #[test]
    fn an_applier_serves_without_a_store_and_its_ring_budget_defaults_to_a_tenth() {
        let applier = custody(&[("enrollment_applier", 5)]);
        let prover = ["--prover-url", UNREACHABLE];
        let budgeted = [&prover[..], &["--enrollment-budget-lamports", "1000"]].concat();
        checked_on_aws(&budgeted, &applier).expect("an applier without a store");
        let defaults = serve(&budgeted, &applier).expect("flags");
        assert_eq!(defaults.enrollment_ring_budget(), 100);
        assert_eq!(defaults.enrollment_max_rings(), 0);
        let flags = [
            &budgeted[..],
            &[
                "--enrollment-ring-budget-lamports",
                "7",
                "--enrollment-max-rings",
                "3",
            ],
        ]
        .concat();
        assert!(matches!(
            checked_on_aws(&flags, &applier),
            Err(CustodyConfigError::EnrollmentStore)
        ));
        let durable = custody(&[("enrollment_applier", 5), ("storage_authority", 2)]);
        let flags = [&flags[..], &["--store-url", "sqlite://audit"]].concat();
        checked_on_aws(&flags, &durable).expect("durable registrations");
        let configured = serve(&flags, &durable).expect("flags");
        assert_eq!(configured.enrollment_ring_budget(), 7);
        assert_eq!(configured.enrollment_max_rings(), 3);

        for (budget, expected) in [("0", 0), ("1", 1), ("9", 1), ("10", 1)] {
            let small = [&prover[..], &["--enrollment-budget-lamports", budget]].concat();
            let parsed = serve(&small, &applier).expect("flags");
            assert_eq!(parsed.enrollment_ring_budget(), expected, "budget {budget}");
        }
    }

    #[test]
    fn a_local_kms_serves_only_a_loopback_bind_and_cluster() {
        let cases: [(&[&str], bool); 6] = [
            (&[], true),
            (&["--rpc-url", "http://localhost:8899"], true),
            (&["--bind", "::1", "--rpc-url", "http://[::1]:8899"], true),
            (&["--bind", "0.0.0.0"], false),
            (&["--rpc-url", "https://api.devnet.solana.com"], false),
            (&["--rpc-url", "not a url"], false),
        ];
        for (flags, accepted) in cases {
            let checked = checked(&[&LOCAL_KMS, flags].concat(), &custody(&[]));
            if accepted {
                drop(checked.expect("a loopback deployment"));
            } else {
                assert!(
                    matches!(checked, Err(CustodyConfigError::RemoteCluster(_))),
                    "{flags:?}"
                );
            }
        }
        let remote = ["--bind", "0.0.0.0", "--rpc-url", "https://rpc.example"];
        checked_on_aws(&remote, &custody(&[])).expect("AWS KMS serves a remote cluster");
    }

    #[test]
    fn the_kms_endpoint_is_one_region_or_one_local_address() {
        let endpoint =
            |flags: &[&str]| serve(flags, &custody(&[])).map(|args| args.secrets.kms.endpoint());
        assert!(matches!(
            endpoint(&["--kms-region", "eu-west-1"]).expect("flags"),
            Ok(KmsEndpoint::Aws { region }) if region == "eu-west-1"
        ));
        assert!(matches!(
            endpoint(&LOCAL_KMS).expect("flags"),
            Ok(KmsEndpoint::Localnet(address)) if address.port() == 4566
        ));
        assert!(matches!(
            endpoint(&["--kms-region", ""]).expect("flags"),
            Err(MissingRegion)
        ));
        assert!(endpoint(&[&AWS_KMS[..], &LOCAL_KMS].concat()).is_err());
    }

    #[test]
    fn an_invalid_manifest_is_refused_as_a_manifest_error() {
        let mut unknown: serde_json::Value = serde_json::from_str(&custody(&[])).expect("json");
        unknown["operator"] = unknown["service"].clone();
        let mut alias = unknown.clone();
        alias.as_object_mut().expect("object").remove("operator");
        alias["service"]["key_arn"] = json!("alias/ring-rpc-service");
        let mut no_service = alias.clone();
        no_service
            .as_object_mut()
            .expect("object")
            .remove("service");
        for manifest in [
            "{".to_owned(),
            unknown.to_string(),
            alias.to_string(),
            no_service.to_string(),
        ] {
            assert!(
                matches!(
                    checked_on_aws(&[], &manifest),
                    Err(CustodyConfigError::Manifest(_))
                ),
                "{manifest}"
            );
        }
    }

    #[test]
    fn a_manifest_comes_from_one_flag_and_a_missing_file_is_a_file_error() {
        let parse = |flags: &[&str]| {
            let fixed = ["ring-rpc", "serve", "--deployment", "test"];
            parse_arguments(fixed.iter().chain(&AWS_KMS).chain(flags))
        };
        assert!(parse(&[]).is_err());
        assert!(parse(&["--custody", "/custody.json", "--custody-json", "{}"]).is_err());
        let Command::Serve(args) = parse(&["--custody", "/nonexistent/custody.json"])
            .expect("a manifest path")
            .command
        else {
            panic!("serve parses as another command");
        };
        assert!(matches!(
            args.custody_json(),
            Err(CustodyConfigError::File(_))
        ));
    }

    fn provision(flags: &[&str]) -> Result<ProvisionArgs, clap::Error> {
        let genesis = Hash::new_from_array([7; 32]).to_string();
        let fixed = [
            "ring-rpc",
            "provision",
            "--deployment",
            "test",
            "--wrapping-key-arn",
            KEY_ARN,
            "--genesis-hash",
            &genesis,
        ];
        match parse_arguments(fixed.iter().chain(&AWS_KMS).chain(flags))?.command {
            Command::Provision(args) => Ok(args),
            _ => panic!("provision parses as another command"),
        }
    }

    #[test]
    fn only_a_single_ring_auditor_secret_binds_a_ring() {
        let ring = Address::new_from_array([9; 32]);
        let ring_flag = ["--ring-program-id", &ring.to_string()];
        let purpose = |name: &'static str, flags: &[&str]| {
            provision(&[&["--purpose", name], flags].concat()).map(|args| args.secret_purpose())
        };
        assert!(matches!(
            purpose("auditor", &ring_flag).expect("flags"),
            Ok(SecretPurpose::Auditor(bound)) if bound == ring
        ));
        assert!(matches!(
            purpose("auditor-root", &[]).expect("flags"),
            Ok(SecretPurpose::AuditorRoot)
        ));
        assert!(matches!(
            purpose("grant-rows", &[]).expect("flags"),
            Ok(SecretPurpose::GrantRows)
        ));
        for name in ["auditor-root", "grant-rows"] {
            assert!(
                matches!(
                    purpose(name, &ring_flag).expect("flags"),
                    Err(CustodyConfigError::AuditorRing)
                ),
                "{name}"
            );
        }
        assert!(purpose("auditor", &[]).is_err());
    }

    #[tokio::test]
    async fn each_role_signs_with_the_identity_the_hub_was_given() {
        let [service, storage, co_signer, fee_payer] =
            [1, 2, 3, 5].map(|seed| Keypair::new_from_array([seed; 32]));
        let addresses = [&service, &storage, &co_signer, &fee_payer].map(Signer::pubkey);
        let upstreams = Upstreams {
            indexer_url: UNREACHABLE,
            rpc_url: UNREACHABLE,
            timeout: Duration::from_secs(1),
        };
        let clients = upstreams.connect().expect("upstreams");
        let chain = LiveStorageChain::new(&clients, UNREACHABLE);
        let identity = ServiceIdentity {
            genesis_hash: [1; 32],
            service: Arc::new(service),
        };
        let directory = StoreDirectory::new("role-identities");
        let store = Store::open(&directory.url(), 1).await.expect("store");
        let relay = RelayServicesInit {
            fee_payer: Arc::new(fee_payer),
            store: store.clone(),
            chain: &chain,
        }
        .build();
        let hub = Hub::builder(clients.source(), identity)
            .with_store(ServiceStore::Durable(store))
            .with_storage_chain(Arc::new(chain), Arc::new(storage))
            .with_co_signer(Arc::new(co_signer))
            .with_relay(relay)
            .derived(RootSecret::from_bytes([4; 32]).expect("root"))
            .await
            .expect("hub");

        assert_eq!(
            [
                Some(hub.service_pubkey()),
                Some(hub.record_writer().expect("writer").authority()),
                hub.co_signer().signer(),
                hub.relay().map(|relay| relay.fee_payer()),
            ],
            addresses.map(Some)
        );
    }

    #[test]
    fn max_db_connections_defaults_by_backend_and_accepts_override() {
        use ring_service_core::database::{
            POSTGRES_DEFAULT_CONNECTIONS, SQLITE_DEFAULT_CONNECTIONS,
        };

        let manifest = custody(&[("storage_authority", 2)]);
        let default_args = serve(&[&AWS_KMS[..], &STORE[..]].concat(), &manifest).expect("flags");
        assert_eq!(
            default_args.store_max_connections("sqlite://ring-rpc.sqlite"),
            SQLITE_DEFAULT_CONNECTIONS
        );
        assert_eq!(
            default_args.store_max_connections("postgres://localhost/ring"),
            POSTGRES_DEFAULT_CONNECTIONS
        );

        let override_args = serve(
            &[&AWS_KMS[..], &STORE[..], &["--max-db-connections", "16"]].concat(),
            &manifest,
        )
        .expect("override flags");
        assert_eq!(
            override_args.store_max_connections("sqlite://ring-rpc.sqlite"),
            16
        );
        assert_eq!(
            override_args.store_max_connections("postgres://localhost/ring"),
            16
        );

        assert!(serve(
            &[&AWS_KMS[..], &STORE[..], &["--max-db-connections", "0"]].concat(),
            &manifest,
        )
        .is_err());
        assert!(serve(
            &[&AWS_KMS[..], &["--max-db-connections", "8"]].concat(),
            &custody(&[]),
        )
        .is_err());
    }

    #[test]
    fn serve_args_debug_redacts_secrets_and_credentials() {
        let manifest = custody(&[("storage_authority", 2)]);
        let args = serve(
            &[
                &AWS_KMS[..],
                &[
                    "--store-url",
                    "postgres://ring_rpc:supersecretpw@db.example/ring_rpc",
                    "--rpc-url",
                    "https://rpc.example/?api-key=secret-rpc-key",
                    "--prover-url",
                    "http://127.0.0.1:3001/?token=secret-prover-tok",
                ],
            ]
            .concat(),
            &manifest,
        )
        .expect("serve args");
        let rendered = format!("{args:?}");
        assert!(!rendered.contains("supersecretpw"), "{rendered}");
        assert!(!rendered.contains("secret-rpc-key"), "{rendered}");
        assert!(!rendered.contains("secret-prover-tok"), "{rendered}");
        assert!(!rendered.contains("ciphertext"), "{rendered}");
    }
}
