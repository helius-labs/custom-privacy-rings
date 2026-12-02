use std::fmt::Write;

use anyhow::Result;
use custom_ring_interface::{RingPolicy, RingRoles};
use solana_address::Address;
use spr_client::Rpc;
use zolana_ring_client::{live_registry, RingError, RingMode};

use crate::{
    config::{redact_error, redact_url, RingConfig, RoleName, Target},
    controls, deploy, line,
    policy::{print_pinned, Pinned},
    release::RingProgram,
    ui::{self, icon},
    Context,
};

const EXPLORER: &str = "https://explorer.solana.com/address";

/// What ring.toml records, then what the chain holds, an unreachable chain ends the listing.
pub(crate) fn run(ctx: &Context) -> Result<()> {
    let config = &ctx.config;
    line("ring", &config.name);
    line("target", config.target);
    line("program id", config.program_id);
    for (label, key) in [
        ("policy key", ctx.policy_address()),
        ("upgrade key", ctx.upgrade_authority_address()),
    ] {
        match key {
            Ok(key) => line(label, key),
            Err(error) => line(
                label,
                format_args!("unavailable ({})", redact_error(&error)),
            ),
        }
    }
    let urls = config.urls();
    for (label, url) in [
        ("rpc", &urls.rpc),
        ("indexer", &urls.indexer),
        ("prover", &urls.prover),
        ("ring rpc", &urls.ring_rpc),
    ] {
        line(label, redact_url(url));
    }
    match RingProgram::from_lock() {
        Ok(program) => line(
            "release",
            format_args!("{} {}", program.tag, program.asset.name),
        ),
        Err(error) => line("release", error),
    }
    if let Err(error) = print_chain(ctx) {
        let (rpc, error) = (redact_url(&urls.rpc), redact_error(&error));
        line("chain", format_args!("unreachable at {rpc} ({error})"));
    }
    Ok(())
}

pub(crate) fn announce(config: &RingConfig) {
    println!();
    ui::heading(
        icon::RING,
        &format!("ring {} is live on {}", config.program_id, config.target),
    );
    line("explorer", explorer_link(config));
}

pub(crate) fn print_roles(roles: &RingRoles) {
    for name in RoleName::ALL {
        line(name.as_str(), roles.key(name.role()));
    }
}

fn explorer_link(config: &RingConfig) -> String {
    let cluster = match config.target {
        Target::Devnet => "cluster=devnet".to_owned(),
        Target::Localnet => format!(
            "cluster=custom&customUrl={}",
            percent_encode(&redact_url(&config.urls().rpc))
        ),
    };
    format!("{EXPLORER}/{}?{cluster}", config.program_id)
}

fn percent_encode(text: &str) -> String {
    text.bytes().fold(String::new(), |mut out, byte| {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
        out
    })
}

fn print_chain(ctx: &Context) -> Result<()> {
    let (ring, chain) = (ctx.ring, ctx.chain());
    if let Ok(policy) = ctx.policy_address() {
        let lamports = ctx.rpc().get_balance(policy)?;
        let sol = lamports as f64 / 1e9;
        line("balance", format_args!("{sol} SOL ({lamports} lamports)"));
    }
    line("program", program_state(ctx)?);
    let status = match ctx.block(ring.status(chain)) {
        Ok(status) => status,
        Err(RingError::MissingRingConfig) => {
            line(
                "config",
                format_args!("not created ({})", ring.policy_pda()),
            );
            // Until the config exists, ring.toml names the tier.
            if ctx.config.policy.is_none() {
                line("policy", "none (audit-only ring)");
            }
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    let config = &status.config;
    let auditor = hex::encode(config.auditor_pubkey.as_bytes());
    line(
        "config",
        format_args!("{} auditor {auditor}", ring.policy_pda()),
    );
    print_roles(&config.roles);
    line("mode", mode(config.mode));
    match config.co_signer_classes {
        Some(classes) => line("co-signed classes", controls::class_names(classes)),
        None => line("co-signer", "none"),
    }
    match config.delegate {
        Some(delegate) => line("delegate", delegate),
        None => line("delegate", "none"),
    }
    print_roots(ctx, config.account())?;
    let pinned = Pinned::from_account(Box::new(*config.account()))?;
    if !config.has_policy {
        line("policy", "none (audit-only ring)");
    } else if let Some(pinned) = pinned {
        line("policy", ring.policy_pda());
        print_pinned(&pinned);
    } else {
        line("policy", "not pinned");
    }
    match status.registration {
        Some(registration) => line(
            "spp ring",
            format_args!(
                "{} activated={} paused={} authority_transact={}",
                ring.ring_auth_pda(),
                registration.activated,
                registration.paused,
                registration.authority_rail
            ),
        ),
        None => line(
            "spp ring",
            format_args!("not registered ({})", ring.ring_auth_pda()),
        ),
    }
    Ok(())
}

fn mode(mode: RingMode) -> &'static str {
    match mode {
        RingMode::Confidential => "confidential",
        RingMode::Anonymous => "anonymous",
    }
}

/// The newest root each live registry holds, a proof names its revision.
fn print_roots(ctx: &Context, policy: &RingPolicy) -> Result<()> {
    let newest = |registry: Address| -> Result<String> {
        Ok(match ctx.block(live_registry(registry, ctx.chain())) {
            Ok(registry) => format!(
                "revision {} root {}",
                registry.newest().revision.value(),
                hex::encode(registry.newest().hash)
            ),
            Err(RingError::NotStorageRegistry { .. }) => "not a storage registry".to_owned(),
            Err(error) => return Err(error.into()),
        })
    };
    line(
        "records",
        format_args!("{} {}", policy.records, newest(policy.records)?),
    );
    if let Some(curator) = policy.curator() {
        line("curator", format_args!("{curator} {}", newest(curator)?));
    }
    Ok(())
}

fn program_state(ctx: &Context) -> Result<String> {
    let Some(account) = ctx.rpc().get_account(ctx.ring.program_id())? else {
        return Ok("not deployed".to_owned());
    };
    if !account.executable {
        return Ok("account exists but is not executable".to_owned());
    }
    let Some(data) = deploy::program_data(ctx)? else {
        return Ok("deployed (not upgradeable)".to_owned());
    };
    let configured = ctx.upgrade_authority_address();
    let relation = match (data.upgrade_authority, &configured) {
        (Some(authority), Ok(configured)) if authority == *configured => "matches",
        _ => "differs from",
    };
    Ok(format!(
        "deployed, upgrade authority {}, {relation} the operator manifest {}, capacity {} bytes",
        data.upgrade_authority
            .map_or_else(|| "none (immutable)".to_owned(), |key| key.to_string()),
        configured.map_or_else(
            |error| format!("unavailable ({})", redact_error(&error)),
            |key| key.to_string()
        ),
        data.capacity
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOML: &str = r#"
name = "x"
target = "devnet"
program_id = "11111111111111111111111111111111"
operator_manifest = "operator.json"

[localnet]
rpc = "http://127.0.0.1:8899"
indexer = "i"
prover = "p"
ring_rpc = "r"

[devnet]
rpc = "https://api.devnet.solana.com"
indexer = "i"
prover = "p"
ring_rpc = "r"
"#;

    #[test]
    fn explorer_link_carries_no_rpc_credential() {
        let mut config: RingConfig = toml::from_str(TOML).expect("parse");
        config.target = Target::Localnet;
        config.localnet.rpc =
            "https://user:pass@rpc.example/path-credential?api-key=query-key".to_owned();
        assert_eq!(
            explorer_link(&config),
            "https://explorer.solana.com/address/11111111111111111111111111111111?cluster=custom&customUrl=https%3A%2F%2Frpc.example"
        );
    }

    #[test]
    fn explorer_link_names_the_cluster() {
        let mut config: RingConfig = toml::from_str(TOML).expect("parse");
        assert_eq!(
            explorer_link(&config),
            "https://explorer.solana.com/address/11111111111111111111111111111111?cluster=devnet"
        );
        config.target = Target::Localnet;
        assert_eq!(
            explorer_link(&config),
            "https://explorer.solana.com/address/11111111111111111111111111111111?cluster=custom&customUrl=http%3A%2F%2F127.0.0.1%3A8899"
        );
    }
}
