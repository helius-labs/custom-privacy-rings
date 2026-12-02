//! `ring.toml`, the answers `new` recorded.

use std::{
    collections::HashMap,
    fmt,
    path::{Path, PathBuf},
    str::FromStr,
};

use anyhow::{anyhow, ensure, Context as _, Result};
use custom_ring_interface::{RingMode, RingRole};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_with::{DeserializeFromStr, SerializeDisplay};
use solana_address::{error::ParseAddressError, Address};
use spr_client::{prover::tee::TeePolicy, AsyncProverClient};
use spr_transaction::SOL_MINT;
use toml_edit::{DocumentMut, Item};
use zolana_ring_client::CoSignScope;

pub use crate::operator_manifest::OperatorManifest;
use crate::{
    context::expanded,
    file,
    macros::named_enum,
    policy::{render, PolicySpec},
};

pub(crate) const RING_TOML: &str = "ring.toml";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RingConfig {
    pub name: String,
    /// `--target` overrides it for one command.
    pub target: Target,
    pub program_id: Base58Address,
    /// Operator commands read it, a member's ring.toml names none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_manifest: Option<PathBuf>,
    /// Fixed once `init` creates the config.
    #[serde(default, skip_serializing_if = "is_default")]
    pub mode: ModeName,
    /// Presence selects the policy tier, `init` pins the compiled table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicySpec>,
    /// Applied by `cosigner set` without flags.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cosigner: Option<CoSignerSpec>,
    pub localnet: Urls,
    pub devnet: Urls,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) struct CoSignerSpec {
    pub key: Base58Address,
    pub scope: Vec<CoSignClass>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub thresholds: Vec<ThresholdSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) struct ThresholdSpec {
    pub mint: Base58Address,
    pub above: u64,
}

/// `sol` in any case names the native token, base58 any other mint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, SerializeDisplay, DeserializeFromStr)]
pub(crate) struct Mint(pub Address);

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, SerializeDisplay, DeserializeFromStr,
)]
pub(crate) struct Base58Address(pub Address);

named_enum! {
    pub(crate) enum Target("target") {
        Localnet = "localnet",
        Devnet = "devnet",
    }
}

named_enum! {
    #[derive(Default)]
    pub enum ModeName("ring mode") {
        #[default]
        Confidential = "confidential",
        Anonymous = "anonymous",
    }
}

named_enum! {
    pub(crate) enum CoSignClass("operation class") {
        Transfers = "transfers",
        Deposits = "deposits",
        Withdrawals = "withdrawals",
    }
}

named_enum! {
    pub(crate) enum RoleName("ring role") {
        Admin = "admin",
        Policy = "policy",
        Pauser = "pauser",
        CosignAdmin = "cosign-admin",
        EnrollmentWriter = "enrollment-writer",
    }
}

named_enum! {
    pub(crate) enum Service("service") {
        Rpc = "rpc",
        Indexer = "indexer",
        Prover = "prover",
        RingRpc = "ring-rpc",
    }
}

/// One value per cluster, a missing table reads as the default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(
    deny_unknown_fields,
    bound(
        serialize = "T: Serialize + Default + PartialEq",
        deserialize = "T: Deserialize<'de> + Default"
    )
)]
pub(crate) struct PerCluster<T> {
    #[serde(default, skip_serializing_if = "is_default")]
    pub localnet: T,
    #[serde(default, skip_serializing_if = "is_default")]
    pub devnet: T,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Urls {
    pub rpc: String,
    pub indexer: String,
    pub prover: String,
    /// Relative to the ring.toml directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prover_tee_policy: Option<PathBuf>,
    pub ring_rpc: String,
    /// When set, `init` accepts an auditor key only under this service key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ring_rpc_pubkey: Option<String>,
}

// A service URL may carry an API key in its userinfo, path or query.
zolana_ring_keys::redacted_debug!(Urls {
    shown: [prover_tee_policy, ring_rpc_pubkey],
    hidden: [rpc, indexer, prover, ring_rpc],
});

impl ModeName {
    pub(crate) const fn from_mode(mode: RingMode) -> Self {
        match mode {
            RingMode::Confidential => Self::Confidential,
            RingMode::Anonymous => Self::Anonymous,
        }
    }
}

impl From<RingMode> for ModeName {
    fn from(mode: RingMode) -> Self {
        Self::from_mode(mode)
    }
}

impl RoleName {
    pub(crate) const fn role(self) -> RingRole {
        match self {
            Self::Admin => RingRole::Admin,
            Self::Policy => RingRole::Policy,
            Self::Pauser => RingRole::Pauser,
            Self::CosignAdmin => RingRole::CosignAdmin,
            Self::EnrollmentWriter => RingRole::EnrollmentWriter,
        }
    }
}

impl CoSignClass {
    pub(crate) const fn scope(self) -> CoSignScope {
        match self {
            Self::Transfers => CoSignScope::TRANSFERS,
            Self::Deposits => CoSignScope::DEPOSITS,
            Self::Withdrawals => CoSignScope::WITHDRAWALS,
        }
    }
}

impl CoSignerSpec {
    /// `None` without a class, the program refuses an empty scope.
    pub(crate) fn scope(&self) -> Option<CoSignScope> {
        self.scope
            .iter()
            .map(|class| class.scope())
            .reduce(|scope, class| scope | class)
    }
}

impl FromStr for ThresholdSpec {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        let (mint, above) = value.split_once('=').ok_or("expected <mint>=<amount>")?;
        Ok(Self {
            mint: Base58Address(mint.parse::<Mint>()?.0),
            above: above
                .parse()
                .map_err(|_| format!("{above} is not an amount"))?,
        })
    }
}

impl FromStr for Mint {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        let sol = value.eq_ignore_ascii_case("sol").then_some(SOL_MINT);
        let mint = sol.map_or_else(|| value.parse(), Ok);
        mint.map(Self).map_err(|_| format!("{value} is not a mint"))
    }
}

impl fmt::Display for Mint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 == SOL_MINT {
            f.write_str("sol")
        } else {
            fmt::Display::fmt(&self.0, f)
        }
    }
}

impl FromStr for Base58Address {
    type Err = ParseAddressError;

    fn from_str(value: &str) -> Result<Self, ParseAddressError> {
        value.parse().map(Self)
    }
}

impl fmt::Display for Base58Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl<T> PerCluster<T> {
    pub(crate) fn get(&self, target: Target) -> &T {
        match target {
            Target::Localnet => &self.localnet,
            Target::Devnet => &self.devnet,
        }
    }

    pub(crate) fn get_mut(&mut self, target: Target) -> &mut T {
        match target {
            Target::Localnet => &mut self.localnet,
            Target::Devnet => &mut self.devnet,
        }
    }
}

impl<T: Default + PartialEq> PerCluster<T> {
    pub(crate) fn is_empty(&self) -> bool {
        is_default(&self.localnet) && is_default(&self.devnet)
    }
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

impl Urls {
    /// `pinned` replaces the cluster's policy file.
    pub(crate) fn prover_client(
        &self,
        root: &Path,
        pinned: Option<TeePolicy>,
    ) -> Result<AsyncProverClient> {
        let policy = match pinned {
            Some(policy) => Some(policy),
            None => self
                .prover_tee_policy
                .as_deref()
                .map(|path| read_tee_policy(&expanded(root, path)?))
                .transpose()?,
        };
        let prover = AsyncProverClient::new(self.prover.clone());
        Ok(match policy {
            Some(policy) => prover.with_tee(policy),
            None => prover,
        })
    }

    pub(crate) fn service(&self, service: Service) -> &str {
        match service {
            Service::Rpc => &self.rpc,
            Service::Indexer => &self.indexer,
            Service::Prover => &self.prover,
            Service::RingRpc => &self.ring_rpc,
        }
    }

    /// The explicit port only, a scheme default is `None`.
    pub(crate) fn port(url: &str) -> Option<u16> {
        reqwest::Url::parse(url).ok()?.port()
    }

    /// A loopback, unspecified or `localhost` host.
    pub(crate) fn is_local(url: &str) -> bool {
        Self::local_address(url).is_some_and(|ip| ip.is_loopback() || ip.is_unspecified())
    }

    pub(crate) fn is_loopback(url: &str) -> bool {
        Self::local_address(url).is_some_and(|ip| ip.is_loopback())
    }

    pub(crate) fn is_loopback_host(host: &str) -> bool {
        Self::host_address(host).is_some_and(|ip| ip.is_loopback())
    }

    fn local_address(url: &str) -> Option<std::net::IpAddr> {
        let url = reqwest::Url::parse(url).ok()?;
        Self::host_address(url.host_str()?)
    }

    fn host_address(host: &str) -> Option<std::net::IpAddr> {
        let host = host.trim_end_matches('.');
        let lower = host.to_ascii_lowercase();
        if lower == "localhost"
            || lower.strip_suffix(".localhost").is_some_and(|prefix| {
                !prefix.is_empty() && prefix.split('.').all(|label| !label.is_empty())
            })
        {
            return Some(std::net::Ipv4Addr::LOCALHOST.into());
        }
        let addr = host
            .strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .unwrap_or(host);
        addr.parse().ok()
    }

    pub(crate) fn ring_rpc_is_local(&self) -> bool {
        Self::is_local(&self.ring_rpc)
    }
}

impl RingConfig {
    pub(crate) fn operator_manifest_path(&self, root: &Path) -> Result<PathBuf> {
        let path = self
            .operator_manifest
            .as_deref()
            .context("ring.toml names no operator_manifest, an operator command needs one")?;
        expanded(root, path)
    }

    /// `.env` next to ring.toml fills `${NAME}` placeholders, the environment wins.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let mut config: Self = parse_ring_toml(path)?;
        let dotenv = load_dotenv(&path.with_file_name(".env"))?;
        for urls in [&mut config.localnet, &mut config.devnet] {
            for url in [
                &mut urls.rpc,
                &mut urls.indexer,
                &mut urls.prover,
                &mut urls.ring_rpc,
            ] {
                *url = expand_env(url, &dotenv)?;
            }
        }
        Ok(config)
    }

    pub(crate) fn urls(&self) -> &Urls {
        match self.target {
            Target::Localnet => &self.localnet,
            Target::Devnet => &self.devnet,
        }
    }

    /// `ring.toml` as text, the `[policy]` table last with its comments.
    pub(crate) fn render(&self) -> Result<String> {
        let plain = Self {
            policy: None,
            ..self.clone()
        };
        let mut document: DocumentMut = toml::to_string(&plain)?.parse()?;
        if let Some(policy) = &self.policy {
            document.insert("policy", Item::Table(render(policy)?));
        }
        Ok(document.to_string())
    }

    /// The rest of the file stays byte for byte.
    pub(crate) fn set_target(path: &Path, target: Target) -> Result<()> {
        edit(path, |document| {
            ensure!(
                document.contains_key("target"),
                "{} has no target line",
                path.display()
            );
            document["target"] = toml_edit::value(target.as_str());
            Ok(())
        })
    }
}

fn edit(path: &Path, change: impl FnOnce(&mut DocumentMut) -> Result<()>) -> Result<()> {
    let mut document = file::read(path)?
        .parse::<DocumentMut>()
        .map_err(|error| invalid_toml(path, error.span()))?;
    change(&mut document)?;
    file::write(path, document.to_string())
}

pub(crate) fn redact_url(url: &str) -> String {
    reqwest::Url::parse(url)
        .map(|url| url.origin().ascii_serialization())
        .unwrap_or_else(|_| "invalid URL".to_owned())
}

/// Every URL of `error` keeps its scheme and authority alone, a provider path carries the credential.
pub fn redact_error(error: &impl fmt::Display) -> String {
    let text = zolana_ring_indexer::redact::redacted(error);
    let mut shown = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some((before, after)) = rest.split_once("://") {
        let url_end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>'))
            .unwrap_or(after.len());
        let (url, following) = after.split_at(url_end);
        let (authority, path) = url.split_at(url.find(['/', '?', '#']).unwrap_or(url.len()));
        // Punctuation closing the sentence around the URL is no part of its path.
        let closing = path.trim_end_matches([')', ']', ':', ',', '.', ';']).len();
        shown.extend([before, "://", authority, path.split_at(closing).1]);
        rest = following;
    }
    shown.push_str(rest);
    shown
}

pub(crate) fn read_tee_policy(path: &Path) -> Result<TeePolicy> {
    let json = file::read(path)?;
    TeePolicy::from_file_json(&json)
        .with_context(|| format!("cannot parse the TEE policy {}", path.display()))
}

pub(crate) fn expand_tilde(path: &Path) -> Result<PathBuf> {
    let Ok(rest) = path.strip_prefix("~") else {
        return Ok(path.to_path_buf());
    };
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home).join(rest))
}

pub(crate) fn parse_ring_toml<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let text = file::read(path)?;
    toml::from_str(&text).map_err(|error| invalid_toml(path, error.span()))
}

fn invalid_toml(path: &Path, span: Option<std::ops::Range<usize>>) -> anyhow::Error {
    match span {
        Some(range) => anyhow!("invalid TOML in {} at byte {}", path.display(), range.start),
        None => anyhow!("invalid TOML in {}", path.display()),
    }
}

pub(crate) fn parse_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let text = file::read(path)?;
    serde_json::from_str(&text).with_context(|| format!("cannot parse {}", path.display()))
}

/// The values stay out of the process environment every spawned child inherits.
fn load_dotenv(path: &Path) -> Result<HashMap<String, String>> {
    let mut values = HashMap::new();
    if !path.exists() {
        return Ok(values);
    }
    for (index, line) in file::read(path)?.lines().map(str::trim).enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .with_context(|| format!("{} line {} requires KEY=VALUE", path.display(), index + 1))?;
        let key = key.trim().strip_prefix("export ").unwrap_or(key.trim());
        values
            .entry(key.to_owned())
            .or_insert_with(|| value.trim().trim_matches('"').to_owned());
    }
    Ok(values)
}

/// An unset name is an error, a URL never goes out with a placeholder.
fn expand_env(text: &str, dotenv: &HashMap<String, String>) -> Result<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after
            .find('}')
            .ok_or_else(|| anyhow!("unclosed placeholder in service URL"))?;
        let name = &after[..end];
        ensure!(
            name.starts_with(|c: char| c == '_' || c.is_ascii_alphabetic())
                && name.bytes().all(|c| c == b'_' || c.is_ascii_alphanumeric()),
            "invalid environment variable name in service URL"
        );
        let value = std::env::var(name)
            .ok()
            .or_else(|| dotenv.get(name).cloned())
            .ok_or_else(|| anyhow!("{name} is not set, put it in .env next to ring.toml"))?;
        out.push_str(&value);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operator_manifest::tests::scratch_dir;

    const EXAMPLE: &str = r#"
name = "demo-ring"
target = "localnet"
program_id = "9vyTbYGyh3cwxkAQpjjFQGXmdJP6p9B6YcQ5pNuXPNbh"
operator_manifest = "operator.json"

[localnet]
rpc = "http://127.0.0.1:8899"
indexer = "http://127.0.0.1:8786"
prover = "http://127.0.0.1:3001"
ring_rpc = "http://127.0.0.1:8785"

[devnet]
rpc = "https://api.devnet.solana.com"
indexer = "http://127.0.0.1:8786"
prover = "http://127.0.0.1:3001"
ring_rpc = "http://127.0.0.1:8785"
"#;

    #[test]
    fn a_cluster_tee_policy_reads_beside_ring_toml_and_a_pinned_one_replaces_it() {
        let policy = probe_policy();
        let dir = scratch_dir("cluster-tee");
        let loopback = |policy_file: Option<&str>| Urls {
            prover_tee_policy: policy_file.map(PathBuf::from),
            ..prover_urls("http://127.0.0.1:3001")
        };
        assert!(!loopback(None).prover_client(&dir, None).unwrap().has_tee());
        assert!(loopback(Some("approved.json"))
            .prover_client(&dir, None)
            .is_err());
        std::fs::write(
            dir.join("approved.json"),
            serde_json::to_string(&policy).unwrap(),
        )
        .unwrap();
        let cluster = loopback(Some("approved.json"));
        assert!(cluster.prover_client(&dir, None).unwrap().has_tee());
        std::fs::write(dir.join("approved.json"), r#"{"deployment":null}"#).unwrap();
        assert!(cluster.prover_client(&dir, None).is_err());
        assert!(cluster.prover_client(&dir, Some(policy)).unwrap().has_tee());
        let parsed: Urls = toml::from_str(
            "rpc = \"r\"\nindexer = \"i\"\nprover = \"p\"\nprover_tee_policy = \"approved.json\"\nring_rpc = \"g\"\n",
        )
        .expect("ring.toml urls");
        assert_eq!(
            parsed.prover_tee_policy,
            Some(PathBuf::from("approved.json"))
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_tee_policy_file_reads_bare_or_as_a_deployment_pin() {
        let policy = probe_policy();
        let bare = serde_json::to_string(&policy).unwrap();
        let dir = scratch_dir("tee-policy");
        for (name, json) in [
            ("bare", bare.clone()),
            ("pinned", format!(r#"{{"deployment":{bare}}}"#)),
        ] {
            let path = dir.join(format!("{name}.json"));
            std::fs::write(&path, json).unwrap();
            assert_eq!(read_tee_policy(&path).unwrap(), policy, "{name}");
        }
        let unpinned = dir.join("unpinned.json");
        std::fs::write(&unpinned, r#"{"deployment":null}"#).unwrap();
        assert!(read_tee_policy(&unpinned).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn probe_policy() -> TeePolicy {
        TeePolicy::from_json(include_str!(
            "../../../zolana/prover/tee/testdata/probe_policy.json"
        ))
        .unwrap()
    }

    fn prover_urls(prover: &str) -> Urls {
        Urls {
            rpc: "https://api.devnet.solana.com".to_owned(),
            indexer: "https://indexer.example".to_owned(),
            prover: prover.to_owned(),
            prover_tee_policy: None,
            ring_rpc: "https://ring-rpc.example".to_owned(),
            ring_rpc_pubkey: None,
        }
    }

    #[test]
    fn port_reads_the_authority_only() {
        assert_eq!(Urls::port("http://127.0.0.1:8899"), Some(8899));
        assert_eq!(Urls::port("http://[::1]:8785/path?x=1:2"), Some(8785));
        assert_eq!(Urls::port("http://localhost"), None);
        assert_eq!(Urls::port("https://example.com/?key=1:2"), None);
    }

    #[test]
    fn parses_the_recorded_answers_and_round_trips() {
        let config: RingConfig = toml::from_str(EXAMPLE).expect("parse");
        assert_eq!(config.target, Target::Localnet);
        assert_eq!(config.urls().rpc, "http://127.0.0.1:8899");
        assert_eq!(config.devnet.rpc, "https://api.devnet.solana.com");
        assert_eq!(config.urls().ring_rpc, "http://127.0.0.1:8785");
        let written = toml::to_string(&config).expect("serialize");
        assert!(!written.contains("upgrade_authority_keypair"));
        assert!(!written.contains("ring_rpc_pubkey"));
        assert!(!written.contains("policy"));
        assert_eq!(config.mode, ModeName::Confidential);
        assert!(!written.contains("mode"));
        assert_eq!(
            toml::from_str::<RingConfig>(&written).expect("reparse"),
            config
        );
    }

    #[test]
    fn an_anonymous_ring_records_its_mode() {
        let text = format!("mode = \"anonymous\"\n{EXAMPLE}");
        let config: RingConfig = toml::from_str(&text).expect("parse");
        assert_eq!(config.mode, ModeName::from_mode(RingMode::Anonymous));
        let rendered = config.render().expect("render");
        assert!(rendered.contains("mode = \"anonymous\""));
        assert_eq!(
            toml::from_str::<RingConfig>(&rendered).expect("reparse"),
            config
        );
        let refused = format!("mode = \"registry\"\n{EXAMPLE}");
        assert!(toml::from_str::<RingConfig>(&refused).is_err());
    }

    #[test]
    fn an_empty_policy_table_selects_the_policy_tier() {
        let text = EXAMPLE.replacen("\n[localnet]", "\n[policy]\n\n[localnet]", 1);
        let config: RingConfig = toml::from_str(&text).expect("parse");
        let policy = config.policy.as_ref().expect("policy tier");
        assert!(policy.rules.is_empty());
        assert!(policy.sources.is_empty());
        let rendered = config.render().expect("render");
        assert!(rendered.contains("[policy]"), "{rendered}");
        assert_eq!(
            toml::from_str::<RingConfig>(&rendered).expect("reparse"),
            config
        );
    }

    #[test]
    fn a_ring_without_an_operator_manifest_parses_and_refuses_operator_commands() {
        let member = EXAMPLE.replacen("operator_manifest = \"operator.json\"\n", "", 1);
        let config: RingConfig = toml::from_str(&member).expect("parse");
        assert_eq!(config.operator_manifest, None);
        assert!(!config
            .render()
            .expect("render")
            .contains("operator_manifest"));
        let refused = config
            .operator_manifest_path(Path::new("ring"))
            .expect_err("no manifest");
        assert_eq!(
            refused.to_string(),
            "ring.toml names no operator_manifest, an operator command needs one"
        );
        let operator: RingConfig = toml::from_str(EXAMPLE).expect("parse");
        assert_eq!(
            operator
                .operator_manifest_path(Path::new("ring"))
                .expect("named"),
            Path::new("ring/operator.json")
        );
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let text = format!("{EXAMPLE}\nextra = 1\n");
        assert!(toml::from_str::<RingConfig>(&text).is_err());
    }

    #[test]
    fn only_a_loopback_ring_rpc_counts_as_local() {
        let local = |url: &str| {
            let mut config: RingConfig = toml::from_str(EXAMPLE).expect("parse");
            config.localnet.ring_rpc = url.to_owned();
            config.urls().ring_rpc_is_local()
        };
        assert!(local("http://127.0.0.1:8785"));
        assert!(local("http://localhost:8785/"));
        assert!(local("http://rpc.localhost:8785/"));
        assert!(local("http://[::1]:8785"));
        assert!(local("http://0.0.0.0:8785"));
        assert!(!local("https://d24brah9h1i4q9.cloudfront.net"));
        assert!(!local("http://ring.example.com:8785"));
        assert!(!local("http://.localhost:8785"));
        assert!(!local("http://..localhost:8785"));
        // A host that merely starts with a loopback name is not one.
        assert!(!local("http://localhost.example.com:8785"));
    }

    #[test]
    fn one_mint_spelling_serves_every_flag() {
        for sol in ["sol", "SOL", "Sol"] {
            assert_eq!(sol.parse::<Mint>(), Ok(Mint(SOL_MINT)));
        }
        assert_eq!(Mint(SOL_MINT).to_string(), "sol");
        let mint = Address::new_from_array([7; 32]);
        assert_eq!(mint.to_string().parse::<Mint>(), Ok(Mint(mint)));
        assert!("solana".parse::<Mint>().is_err());
        let sol: ThresholdSpec = "SOL=5".parse().expect("parses");
        assert_eq!((sol.mint.0, sol.above), (SOL_MINT, 5));
        assert_eq!(
            "5".parse::<ThresholdSpec>(),
            Err("expected <mint>=<amount>".to_owned())
        );
        assert!("sol=many".parse::<ThresholdSpec>().is_err());
        assert!("mint=1".parse::<ThresholdSpec>().is_err());
    }

    #[test]
    fn ring_toml_spells_each_value_as_the_command_line_does() {
        #[derive(Debug, PartialEq, Deserialize, Serialize)]
        struct Spelled {
            target: Target,
            sol: Mint,
            mint: Mint,
            address: Base58Address,
            list: crate::ListName,
        }
        let mint = Address::new_from_array([7; 32]);
        let text = format!(
            "target = \"devnet\"\nsol = \"sol\"\nmint = \"{mint}\"\naddress = \"{mint}\"\nlist = \"private-block\"\n"
        );
        let spelled: Spelled = toml::from_str(&text).unwrap();
        assert_eq!(toml::to_string(&spelled).unwrap(), text);
        assert_eq!(
            spelled.sol,
            toml::from_str::<Spelled>(&text.replace("\"sol\"", "\"SOL\""))
                .unwrap()
                .sol
        );
        let refused = toml::from_str::<Spelled>(&text.replace("private-block", "pending"));
        assert!(refused.unwrap_err().to_string().contains("pending"));
    }

    #[test]
    fn redaction_masks_query_strings_and_api_keys() {
        assert_eq!(
            redact_url("https://devnet.helius-rpc.com/?api-key=secret"),
            "https://devnet.helius-rpc.com"
        );
        assert_eq!(redact_url("http://127.0.0.1:8899"), "http://127.0.0.1:8899");
        let redacted = |text: &str| zolana_ring_indexer::redact::redacted(&text);
        assert_eq!(
            redacted("error sending request for url (https://x/?api-key=abc&x=1): timeout"),
            "error sending request for url (https://x/?api-key=redacted&x=1): timeout"
        );
        assert_eq!(redacted("no key here"), "no key here");
    }

    #[test]
    fn runtime_errors_keep_no_url_path_userinfo_or_query() {
        for (error, shown) in [
            (
                "error sending request for url (https://rpc.example/v2/path-credential): connection refused",
                "error sending request for url (https://rpc.example): connection refused",
            ),
            (
                "get_slot: HTTPS://user:pass@rpc.example:8443/path-credential/?api-key=query-key#fragment-key",
                "get_slot: HTTPS://redacted@rpc.example:8443",
            ),
            (
                "tried \"wss://rpc.example/path-credential\", then https://rpc.example/path-credential.",
                "tried \"wss://rpc.example\", then https://rpc.example.",
            ),
            (
                "https://first.example/path-credential,https://second.example/path-credential",
                "https://first.example",
            ),
            ("password=secret at 3 of 4", "password=redacted at 3 of 4"),
        ] {
            assert_eq!(redact_error(&error), shown);
        }
    }

    #[test]
    fn urls_debug_prints_no_service_url() {
        let secret = "https://user:pass@rpc.example.com/v2/path-token?api-key=query-key";
        let urls = Urls {
            rpc: secret.to_owned(),
            indexer: secret.to_owned(),
            prover: secret.to_owned(),
            ring_rpc: secret.to_owned(),
            ..prover_urls(secret)
        };
        let printed = format!("{urls:?}");
        for part in ["pass", "path-token", "query-key"] {
            assert!(!printed.contains(part), "{printed}");
        }
    }

    #[test]
    fn url_display_removes_credentials_and_preserves_the_endpoint() {
        for input in [
            "https://alice:secret@rpc.example.com:8443/",
            "https://rpc.example.com:8443/v2/secret",
            "https://rpc.example.com:8443/?token=secret",
            "https://rpc.example.com:8443?token=secret",
            "https://rpc.example.com:8443/#secret",
        ] {
            assert_eq!(redact_url(input), "https://rpc.example.com:8443");
        }
        assert_eq!(redact_url("http://[::1]:8899/token"), "http://[::1]:8899");
        assert_eq!(redact_url("invalid secret URL"), "invalid URL");
    }

    #[test]
    fn tilde_expands_to_home() {
        std::env::set_var("HOME", "/tmp/ring-home");
        assert_eq!(
            expand_tilde(Path::new("~/.config/solana/id.json")).expect("expand"),
            PathBuf::from("/tmp/ring-home/.config/solana/id.json")
        );
        assert_eq!(
            expand_tilde(Path::new("/abs/key.json")).expect("expand"),
            PathBuf::from("/abs/key.json")
        );
    }

    #[test]
    fn set_target_rewrites_only_the_target_line() {
        let dir = scratch_dir("toml");
        let path = dir.join("ring.toml");
        std::fs::write(
            &path,
            "name = \"x\"\ntarget = \"localnet\"\n\n[localnet]\nrpc = \"a\"\n",
        )
        .expect("write");
        RingConfig::set_target(&path, Target::Devnet).expect("set");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            "name = \"x\"\ntarget = \"devnet\"\n\n[localnet]\nrpc = \"a\"\n"
        );
        std::fs::write(&path, "name = \"x\"\n").expect("write");
        let error = RingConfig::set_target(&path, Target::Devnet).expect_err("no target");
        assert!(error.to_string().ends_with("has no target line"), "{error}");
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn config_errors_report_the_location_without_url_credentials() {
        let dir = scratch_dir("config-errors");
        let path = dir.join("ring.toml");
        std::fs::write(
            &path,
            "[devnet]\nrpc = \"https://provider/private-credential",
        )
        .unwrap();
        for error in [
            RingConfig::load(&path).unwrap_err(),
            RingConfig::set_target(&path, Target::Devnet).unwrap_err(),
        ] {
            let message = format!("{error:#}");
            assert!(message.contains("at byte"));
            assert!(!message.contains("private-credential"));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_dotenv_key_fills_its_placeholder_and_stays_out_of_the_environment() {
        let dir = scratch_dir("dotenv");
        let path = dir.join("ring.toml");
        let keyed = EXAMPLE.replacen(
            "https://api.devnet.solana.com",
            "https://rpc.example/?api-key=${RING_TEST_DOTENV_KEY}",
            1,
        );
        std::fs::write(&path, keyed).expect("ring.toml");
        std::fs::write(
            dir.join(".env"),
            "export RING_TEST_DOTENV_KEY=\"k2\"\nRING_TEST_DOTENV_KEY=k3\n",
        )
        .expect(".env");
        let config = RingConfig::load(&path).expect("load");
        assert_eq!(config.devnet.rpc, "https://rpc.example/?api-key=k2");
        assert_eq!(std::env::var_os("RING_TEST_DOTENV_KEY"), None);
        std::fs::write(dir.join(".env"), "\nprivate-value").unwrap();
        let error = load_dotenv(&dir.join(".env")).unwrap_err().to_string();
        assert!(error.ends_with("line 2 requires KEY=VALUE"));
        assert!(!error.contains("private-value"));
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn urls_expand_env_placeholders_and_refuse_unset_ones() {
        std::env::set_var("RING_TEST_KEY", "k1");
        let dotenv = HashMap::from([("RING_TEST_KEY".to_owned(), "k2".to_owned())]);
        assert_eq!(
            expand_env("https://x/?api-key=${RING_TEST_KEY}", &dotenv).expect("expand"),
            "https://x/?api-key=k1"
        );
        assert_eq!(
            expand_env("http://127.0.0.1:8899", &dotenv).expect("plain"),
            "http://127.0.0.1:8899"
        );
        assert!(expand_env("${RING_TEST_UNSET_KEY}", &dotenv)
            .expect_err("unset")
            .to_string()
            .starts_with("RING_TEST_UNSET_KEY is not set"));
        assert!(expand_env("${RING_TEST_KEY", &dotenv)
            .expect_err("unclosed")
            .to_string()
            .starts_with("unclosed placeholder"));
    }
}
