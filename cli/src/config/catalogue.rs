//! Curator rings a policy reads lists from, bundled per cluster and discovered on chain.

use std::{collections::BTreeMap, io::Read, path::Path, time::Duration};

use anyhow::{anyhow, ensure, Context as _, Result};
use custom_ring_interface::{RingAccount, RingPolicy};
use serde::{Deserialize, Serialize};
use solana_address::Address;
use spr_client::{ProgramAccountsFilter, Rpc, SolanaRpc};
use spr_interface::{
    pda,
    state::{discriminator::RING_CONFIG, RingConfig as SppRingConfig},
};
use zolana_ring_client::{CustomRing, ListRegistry, PolicySources};
use zolana_ring_policy::ListId;

use crate::{
    config::{redact_url, Base58Address, PerCluster, Target},
    file,
    policy::{ListName, Pinned},
    probe, Context,
};

const BUNDLED: &str = include_str!("../../catalogue.toml");
const CATALOGUE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CATALOGUE_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(transparent)]
pub(crate) struct Catalogue {
    curators: PerCluster<BTreeMap<String, Curator>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Curator {
    pub program: Base58Address,
    /// Served from the curator's own entries.
    pub lists: Vec<ListName>,
}

impl Catalogue {
    pub(crate) fn bundled() -> Result<Self> {
        toml::from_str(BUNDLED).context("the bundled catalogue does not parse")
    }

    /// A path or an https URL replaces the bundled file.
    pub(crate) fn load(source: Option<&str>) -> Result<Self> {
        let Some(location) = source else {
            return Self::bundled();
        };
        let (shown, text) = if location.contains("://") {
            let shown = check_catalogue_url(location)?;
            let client = probe::http(CATALOGUE_TIMEOUT, CATALOGUE_TIMEOUT)?;
            let text = fetch_text(&client, location)?;
            (shown, text)
        } else {
            (location.to_owned(), file::read(Path::new(location))?)
        };
        toml::from_str(&text).with_context(|| format!("cannot parse the catalogue at {shown}"))
    }

    pub(crate) fn curators(&self, target: Target) -> &BTreeMap<String, Curator> {
        self.curators.get(target)
    }

    /// The chain's lists win, a ring without a bundled name joins under its program id.
    pub(crate) fn merge(&mut self, target: Target, discovered: impl IntoIterator<Item = Curator>) {
        let curators = self.curators.get_mut(target);
        for curator in discovered {
            let name = curators
                .iter()
                .find(|(_, known)| known.program == curator.program)
                .map_or_else(|| curator.program.to_string(), |(name, _)| name.clone());
            curators.insert(name, curator);
        }
    }

    pub(crate) fn serving(
        &self,
        target: Target,
        list: ListName,
    ) -> impl Iterator<Item = (&str, &Curator)> {
        self.curators(target)
            .iter()
            .filter(move |(_, curator)| curator.lists.contains(&list))
            .map(|(name, curator)| (name.as_str(), curator))
    }

    /// A program id as given, a name through the cluster's table.
    pub(crate) fn resolve(&self, target: Target, text: &str) -> Result<CustomRing> {
        if let Ok(program) = text.parse::<Address>() {
            return Ok(CustomRing::new(program));
        }
        let curator = self.curators(target).get(text).with_context(|| {
            format!("{text} is neither a program id nor a {target} catalogue name")
        })?;
        Ok(CustomRing::new(curator.program.0))
    }
}

/// Every ring the shielded pool registered that pins a policy.
pub(crate) fn discover(rpc: &SolanaRpc) -> Result<Vec<Curator>> {
    let filter = ProgramAccountsFilter::new(SppRingConfig::SIZE).with_memcmp(0, [RING_CONFIG]);
    let accounts = rpc.get_program_accounts_filtered(pda::shielded_pool_program_id(), &filter)?;
    let data = accounts
        .iter()
        .map(|(address, account)| (*address, &account.data[..]));
    let mut curators = Vec::new();
    for ring in registered_rings(data)?.into_iter().map(CustomRing::new) {
        let Some(account) = rpc.get_account(ring.policy_pda())? else {
            continue;
        };
        // A policy of another layout is no curator.
        let program = ring.program_id();
        let Some(policy) = RingPolicy::decode(&account.owner, &program, &account.data) else {
            continue;
        };
        if let Ok(Some(pinned)) = Pinned::from_account(Box::new(policy)) {
            curators.push(curator_of(ring, &pinned.account));
        }
    }
    Ok(curators)
}

/// The ring programs behind the shielded pool's ring configs.
pub(crate) fn registered_rings<'a>(
    accounts: impl IntoIterator<Item = (Address, &'a [u8])>,
) -> Result<Vec<Address>> {
    accounts
        .into_iter()
        .map(|(address, data)| {
            bytemuck::try_from_bytes::<SppRingConfig>(data)
                .ok()
                .filter(|config| config.has_discriminator())
                .map(|config| config.program_id)
                .with_context(|| format!("{address} is not a ring config of the shielded pool"))
        })
        .collect()
}

/// The lists a ring serves from its own records.
pub(crate) fn curator_of(ring: CustomRing, policy: &RingPolicy) -> Curator {
    Curator {
        program: Base58Address(ring.program_id()),
        lists: ListName::ALL
            .into_iter()
            .filter(|list| policy.registry_for(list.id()) == Some(ListRegistry::Own))
            .collect(),
    }
}

/// The curator must pin a policy that serves `list` from its own records.
pub(crate) fn check_curator(ctx: &Context, curator: CustomRing, list: ListId) -> Result<()> {
    let program = curator.program_id();
    let deployed = ctx.rpc().get_account(program)?.is_some();
    ensure!(deployed, "curator {program} is not deployed");
    let policy = ctx
        .block(curator.policy(ctx.chain()))?
        .with_context(|| format!("curator {program} has no ring policy"))?;
    let pinned = Pinned::from_account(policy)
        .with_context(|| format!("curator {program} pins a policy it does not reproduce"))?
        .with_context(|| format!("curator {program} pins no policy"))?;
    ensure!(
        pinned.account.registry_for(list) == Some(ListRegistry::Own),
        "curator {program} does not serve the {} list from its own records",
        list.name()
    );
    Ok(())
}

fn check_catalogue_url(location: &str) -> Result<String> {
    let parsed = reqwest::Url::parse(location).map_err(|_| anyhow!("invalid catalogue URL"))?;
    let shown = redact_url(location);
    ensure!(
        parsed.scheme() == "https",
        "catalogue URL {shown} must use https"
    );
    ensure!(parsed.has_host(), "catalogue URL {shown} names no host");
    Ok(shown)
}

fn fetch_text(client: &reqwest::blocking::Client, url: &str) -> Result<String> {
    let shown = redact_url(url);
    let response = client
        .get(url)
        .send()
        .and_then(reqwest::blocking::Response::error_for_status)
        .map_err(reqwest::Error::without_url)
        .with_context(|| format!("cannot download the catalogue at {shown}"))?;
    ensure!(
        response.status().is_success(),
        "catalogue server at {shown} returned {}",
        response.status()
    );
    if let Some(length) = response.content_length() {
        ensure!(
            length <= MAX_CATALOGUE_BYTES,
            "catalogue at {shown} exceeds {MAX_CATALOGUE_BYTES} bytes"
        );
    }
    let mut bytes = Vec::new();
    response
        .take(MAX_CATALOGUE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("cannot read the catalogue at {shown}"))?;
    ensure!(
        bytes.len() as u64 <= MAX_CATALOGUE_BYTES,
        "catalogue at {shown} exceeds {MAX_CATALOGUE_BYTES} bytes"
    );
    String::from_utf8(bytes).with_context(|| format!("catalogue at {shown} is not valid UTF-8"))
}

#[cfg(test)]
mod tests {
    use custom_ring_interface::SourceSlot;

    use super::*;

    const RING: Address = Address::new_from_array([7u8; 32]);

    fn catalogue(text: &str) -> Catalogue {
        toml::from_str(text).expect("catalogue")
    }

    fn curator(program: Address, lists: &[&str]) -> Curator {
        Curator {
            program: Base58Address(program),
            lists: lists
                .iter()
                .map(|list| list.parse().expect("list"))
                .collect(),
        }
    }

    #[test]
    fn the_bundled_catalogue_parses_with_both_clusters_empty() {
        let bundled = Catalogue::bundled().expect("bundled");
        for target in Target::ALL {
            assert!(bundled.curators(target).is_empty(), "{target:?}");
        }
    }

    #[test]
    fn discovered_rings_join_the_bundled_names_and_resolve_both_ways() {
        let mut catalogue = catalogue(&format!(
            "[devnet.desk]\nprogram = \"{RING}\"\nlists = [\"block\"]\n\n[localnet]\n"
        ));
        let other = Address::new_from_array([8u8; 32]);
        catalogue.merge(
            Target::Devnet,
            [
                curator(RING, &["block", "frozen"]),
                curator(other, &["approval"]),
            ],
        );
        let desk = &catalogue.curators(Target::Devnet)["desk"];
        assert_eq!(
            desk.lists.len(),
            2,
            "the chain's lists replace the bundled ones"
        );
        assert!(catalogue
            .curators(Target::Devnet)
            .contains_key(&other.to_string()));
        assert_eq!(
            catalogue
                .serving(Target::Devnet, "frozen".parse().expect("list"))
                .map(|(name, _)| name)
                .collect::<Vec<_>>(),
            ["desk"]
        );
        assert!(catalogue
            .serving(Target::Localnet, "frozen".parse().expect("list"))
            .next()
            .is_none());
        assert_eq!(
            catalogue
                .resolve(Target::Devnet, "desk")
                .expect("name")
                .program_id(),
            RING
        );
        assert_eq!(
            catalogue
                .resolve(Target::Localnet, &other.to_string())
                .expect("program id")
                .program_id(),
            other
        );
        assert_eq!(
            catalogue
                .resolve(Target::Localnet, "desk")
                .expect_err("unknown on localnet")
                .to_string(),
            "desk is neither a program id nor a localnet catalogue name"
        );
    }

    #[test]
    fn a_catalogue_with_an_unknown_key_is_refused() {
        assert!(toml::from_str::<Catalogue>("[mainnet]\n").is_err());
        assert!(toml::from_str::<Catalogue>(&format!(
            "[devnet.desk]\nprogram = \"{RING}\"\nlists = [\"escrow\"]\n"
        ))
        .is_err());
    }

    #[test]
    fn discovery_decodes_ring_configs_and_reads_the_lists_a_ring_serves_itself() {
        let ring = CustomRing::new(RING);
        let spp = SppRingConfig {
            discriminator: RING_CONFIG,
            authority: Address::new_from_array([1u8; 32]),
            program_id: RING,
            ring_authority_transact_is_enabled: 1,
            paused: 0,
            activated: 1,
            bump: 3,
        };
        let bytes = bytemuck::bytes_of(&spp).to_vec();
        let address = Address::new_from_array([2u8; 32]);
        assert_eq!(
            registered_rings([(address, bytes.as_slice())]).expect("decodes"),
            vec![RING]
        );
        let mut foreign = bytes.clone();
        foreign[0] = 0;
        assert_eq!(
            registered_rings([(address, foreign.as_slice())])
                .expect_err("foreign")
                .to_string(),
            format!("{address} is not a ring config of the shielded pool")
        );
        assert!(registered_rings([(address, &bytes[1..])]).is_err());

        let mut registry: Box<RingPolicy> = bytemuck::zeroed_box();
        registry.discriminator = custom_ring_interface::RING_POLICY;
        registry.sources[ListId::Block.slot()] = SourceSlot {
            list_id: ListId::Block as u8,
            registry: Address::default(),
        };
        registry.sources[ListId::Frozen.slot()] = SourceSlot {
            list_id: ListId::Frozen as u8,
            registry: Address::new_from_array([9u8; 32]),
        };
        assert_eq!(
            curator_of(ring, &registry),
            curator(RING, &["block"]),
            "a list read from another curator is not served"
        );
    }

    #[test]
    fn catalogue_load_refuses_plaintext_http_and_scrubs_credentials() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = closed.local_addr().expect("addr").port();
        drop(closed);
        for url in [
            "http://alice:hunter2@example.com/secret.toml?api-key=secret-token".to_owned(),
            "HTTP://alice:hunter2@example.com/secret.toml?token=secret-token".to_owned(),
            "http://alice:hunter2@127.0.0.1:8080/secret.toml?token=secret-token".to_owned(),
            "ftp://alice:hunter2@example.com/secret.toml?token=secret-token".to_owned(),
            format!("https://alice:hunter2@127.0.0.1:{port}/secret.toml?api-key=secret-token"),
        ] {
            let error = format!("{:#}", Catalogue::load(Some(&url)).expect_err(&url));
            for secret in ["alice", "hunter2", "secret-token", "secret.toml"] {
                assert!(!error.contains(secret), "{url} leaked {secret} in {error}");
            }
        }
        let plain = Catalogue::load(Some("http://example.com/catalogue.toml"))
            .expect_err("http refused")
            .to_string();
        assert!(plain.contains("must use https"), "{plain}");
    }

    #[test]
    fn catalogue_fetch_refuses_redirects_and_oversized_bodies() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
            thread,
        };

        fn serve_once(response: Vec<u8>) -> (String, thread::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let port = listener.local_addr().expect("addr").port();
            let handle = thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(&response);
            });
            (
                format!("http://alice:hunter2@127.0.0.1:{port}/cat.toml?api-key=secret-token"),
                handle,
            )
        }

        let client = probe::http(CATALOGUE_TIMEOUT, CATALOGUE_TIMEOUT).expect("client");

        let (url, server) = serve_once(
            b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec(),
        );
        let redirect = format!("{:#}", fetch_text(&client, &url).expect_err("redirect"));
        assert!(redirect.contains("302"), "{redirect}");
        assert!(!redirect.contains("hunter2") && !redirect.contains("secret-token"));
        server.join().expect("redirect server");

        let oversized_header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_CATALOGUE_BYTES + 1
        );
        let (url, server) = serve_once(oversized_header.into_bytes());
        let header_err = format!("{:#}", fetch_text(&client, &url).expect_err("header cap"));
        assert!(header_err.contains("exceeds"), "{header_err}");
        assert!(!header_err.contains("hunter2") && !header_err.contains("secret-token"));
        server.join().expect("header server");

        let mut streamed = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        streamed.resize(streamed.len() + MAX_CATALOGUE_BYTES as usize + 1024, b'a');
        let (url, server) = serve_once(streamed);
        let stream_err = format!("{:#}", fetch_text(&client, &url).expect_err("body cap"));
        assert!(stream_err.contains("exceeds"), "{stream_err}");
        assert!(!stream_err.contains("hunter2") && !stream_err.contains("secret-token"));
        server.join().expect("stream server");

        let body = "[devnet]\n[localnet]\n";
        let ok = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let (url, server) = serve_once(ok.into_bytes());
        assert_eq!(fetch_text(&client, &url).expect("valid body"), body);
        server.join().expect("ok server");
    }
}
