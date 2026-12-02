//! The ring's operating controls, each read back from the chain after a change.

use anyhow::{anyhow, bail, ensure, Context as _, Result};
use custom_ring_interface::RingRole;
use solana_address::Address;
use spr_keypair::X25519Keypair;
use zolana_ring_client::{
    ClearCoSigner, CoSignScope, CustomRingCoSigner, RingRegistration, SetCoSigner, SetDelegate,
};
use zolana_ring_policy::ListId;

use crate::{
    config::{Base58Address, CoSignClass, CoSignerSpec},
    line,
    list::{ListChange, ListUpdate, Subject},
    policy,
    submission::Operators,
    ui::{self, icon},
    CoSignerCommand, Context, DelegateCommand, ReaderCommand,
};

#[must_use]
pub(crate) struct DualControl {
    pub cosigner: Option<Address>,
    pub delegate: Option<Address>,
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Setup {
    NoConfig,
    AuditOnly,
    PolicyUnpinned,
    PolicyPinned,
}

pub(crate) fn cosigner(ctx: &Context, command: CoSignerCommand) -> Result<()> {
    match command {
        CoSignerCommand::Set {
            signer,
            scope,
            threshold,
        } => {
            let spec = match signer {
                Some(signer) => CoSignerSpec {
                    key: Base58Address(signer),
                    scope,
                    thresholds: threshold,
                },
                None => ctx
                    .config
                    .cosigner
                    .clone()
                    .context("no signer given and ring.toml has no [cosigner] table")?,
            };
            let scope = spec
                .scope()
                .context("the co-signer gates no operation class")?;
            let thresholds = &spec.thresholds;
            check_thresholds(scope, thresholds)?;
            DualControl {
                cosigner: Some(spec.key.0),
                delegate: ctx.ring_config()?.delegate,
            }
            .check()?;
            let payer = ctx.funded_authority()?;
            let cosign_admin = ctx.role_signer(RingRole::CosignAdmin)?;
            let set = SetCoSigner {
                ring: ctx.ring,
                payer: payer.address(),
                authority: cosign_admin.address(),
                signer: spec.key.0,
                scope,
            }
            .instruction()?;
            let current = crate::records::mint_policies(ctx)?;
            let mut desired = current.clone();
            for policy in desired.values_mut() {
                policy.withdrawal_threshold = 0;
            }
            let mut seen = std::collections::BTreeSet::new();
            for row in thresholds {
                let member = *zolana_ring_policy::Member::asset(&row.mint.0)?.as_bytes();
                ensure!(seen.insert(member), "duplicate withdrawal threshold mint");
                desired.entry(member).or_default().withdrawal_threshold = row.above;
            }
            desired.retain(|member, policy| {
                *policy != current.get(member).copied().unwrap_or_default()
            });
            // Set the co-signer before applying its threshold records.
            ctx.send_operator(
                Operators {
                    payer: payer.as_ref(),
                    signers: &[cosign_admin.as_ref()],
                },
                &[set],
            )?;
            crate::records::write_mint_policies(ctx, &desired)?;
            line("co-signer", format_args!("{} set", spec.key));
            print_cosigners(ctx, Some(spec.key.0))
        }
        CoSignerCommand::Clear { signer } => {
            let signer = cosigner_key(ctx, signer)?;
            ensure!(
                ctx.block(ctx.ring.co_signer(ctx.chain(), &signer))?
                    .is_some(),
                "{signer} holds no co-signer record"
            );
            let payer = ctx.funded_authority()?;
            let cosign_admin = ctx.role_signer(RingRole::CosignAdmin)?;
            let clear = ClearCoSigner {
                ring: ctx.ring,
                authority: cosign_admin.address(),
                signer,
                rent_recipient: payer.address(),
            }
            .instruction();
            ctx.send_operator(
                Operators {
                    payer: payer.as_ref(),
                    signers: &[cosign_admin.as_ref()],
                },
                &[clear],
            )?;
            line("co-signer", format_args!("{signer} cleared"));
            print_cosigners(ctx, None)
        }
        CoSignerCommand::Show { signer } => {
            let signer = signer.or_else(|| ctx.config.cosigner.as_ref().map(|spec| spec.key.0));
            print_cosigners(ctx, signer)
        }
    }
}

/// The named key, else the `[cosigner]` key of ring.toml.
fn cosigner_key(ctx: &Context, signer: Option<Address>) -> Result<Address> {
    match signer {
        Some(signer) => Ok(signer),
        None => Ok(ctx
            .config
            .cosigner
            .as_ref()
            .context("no signer given and ring.toml has no [cosigner] table")?
            .key
            .0),
    }
}

/// The classes some record covers, then `signer`'s record and the withdrawal thresholds.
fn print_cosigners(ctx: &Context, signer: Option<Address>) -> Result<()> {
    let Some(classes) = ctx.ring_config()?.co_signer_classes else {
        line("co-signer", "none");
        return Ok(());
    };
    line("co-signed classes", class_names(classes));
    if let Some(signer) = signer {
        match ctx.block(ctx.ring.co_signer(ctx.chain(), &signer))? {
            Some(cosigner) => print_cosigner(&cosigner),
            None => line("co-signer", format_args!("{signer} holds no record")),
        }
    }
    for (member, policy) in crate::records::mint_policies(ctx)? {
        if policy.withdrawal_threshold != 0 {
            line(
                "withdrawal threshold",
                format_args!(
                    "{} above {}",
                    hex::encode(member),
                    policy.withdrawal_threshold
                ),
            );
        }
    }
    Ok(())
}

pub(crate) fn class_names(scope: CoSignScope) -> String {
    let names: Vec<_> = CoSignClass::ALL
        .into_iter()
        .filter(|class| scope.contains(class.scope()))
        .map(CoSignClass::as_str)
        .collect();
    names.join(",")
}

pub(crate) fn print_cosigner(cosigner: &CustomRingCoSigner) {
    line("co-signer", cosigner.signer);
    line("scope", class_names(cosigner.scope));
}

/// A grant of a granted reader and a revoke of an absent one send nothing.
pub(crate) fn reader(ctx: &Context, command: ReaderCommand) -> Result<()> {
    let (change, reader) = match command {
        ReaderCommand::Grant { reader } => (ListChange::Set, reader),
        ReaderCommand::Revoke { reader } => (ListChange::Clear, reader),
    };
    let subject = Subject {
        member: reader.record_key()?,
        label: format!("reader {reader}"),
    };
    let outcomes = ListUpdate {
        list_id: ListId::Reader,
        subjects: core::slice::from_ref(&subject),
        change,
    }
    .send(ctx)?;
    let [outcome] = <[_; 1]>::try_from(outcomes).map_err(|_| anyhow!("one reader, one outcome"))?;
    line("reader", format_args!("{reader} {outcome}"));
    Ok(())
}

pub(crate) fn pause(ctx: &Context, paused: bool) -> Result<()> {
    let registration = require_initialized(ctx)?;
    let outcome = match (registration.paused == paused, paused) {
        (true, true) => "already paused",
        (true, false) => "already open",
        (false, _) => {
            let payer = ctx.funded_authority()?;
            let pauser = ctx.role_signer(RingRole::Pauser)?;
            let set = if paused {
                ctx.ring.pause(pauser.address())?
            } else {
                ctx.ring.resume(pauser.address())?
            };
            ctx.send_operator(
                Operators {
                    payer: payer.as_ref(),
                    signers: &[pauser.as_ref()],
                },
                &[set],
            )?;
            ["resumed", "paused"][usize::from(paused)]
        }
    };
    line("spp ring", outcome);
    let program = ctx.ring.program_id();
    if paused {
        ui::heading(
            icon::PAUSE,
            &format!("ring {program} refuses every operation"),
        );
    } else {
        ui::heading(icon::RESUME, &format!("ring {program} is open"));
    }
    Ok(())
}

pub(crate) fn delegate(ctx: &Context, command: DelegateCommand) -> Result<()> {
    match command {
        DelegateCommand::Set => {
            let delegate = ctx.delegate_signer()?;
            let config = ctx.ring_config()?;
            if let Some(current) = config.delegate {
                bail!("the ring already pins delegate {current}, revoke it first");
            }
            DualControl {
                cosigner: ctx.config.cosigner.as_ref().map(|spec| spec.key.0),
                delegate: Some(delegate.address()),
            }
            .check()?;
            if ctx
                .block(ctx.ring.co_signer(ctx.chain(), &delegate.address()))?
                .is_some()
            {
                bail!(
                    "{} holds a co-signer record on chain and cannot be the delegate",
                    delegate.address()
                );
            }
            ring_auditor_key(ctx)?;
            let payer = ctx.funded_authority()?;
            let admin = ctx.role_signer(RingRole::Admin)?;
            let set = SetDelegate {
                ring: ctx.ring,
                authority: admin.address(),
                delegate: delegate.address(),
            };
            ctx.send_operator(
                Operators {
                    payer: payer.as_ref(),
                    signers: &[admin.as_ref(), delegate.as_ref()],
                },
                &[set.instruction()],
            )?;
            line("delegate", format_args!("{} set", delegate.address()));
        }
        DelegateCommand::Revoke => crate::delegate::revoke(ctx)?,
        DelegateCommand::Show => {}
        DelegateCommand::Move(args) => return crate::delegate::run_move(ctx, *args),
    }
    match ctx.ring_config()?.delegate {
        Some(delegate) => line("delegate", delegate),
        None => line("delegate", "none"),
    }
    Ok(())
}

/// The auditor read key opens recovery material, it cannot authorize a transfer.
pub(crate) fn ring_auditor_key(ctx: &Context) -> Result<X25519Keypair> {
    let config = ctx.ring_config()?;
    let auditor = ctx.audit_key()?;
    ensure!(
        auditor.pubkey() == config.auditor_pubkey,
        "the KMS auditor key differs from the ring auditor {}",
        hex::encode(config.auditor_pubkey.as_bytes())
    );
    Ok(auditor)
}

pub(crate) fn require_initialized(ctx: &Context) -> Result<RingRegistration> {
    let setup = match ctx.block(ctx.ring.config(ctx.chain()))? {
        None => Setup::NoConfig,
        Some(config) if !config.has_policy => Setup::AuditOnly,
        Some(_) => match policy::pinned_if_any(ctx)? {
            Some(_) => Setup::PolicyPinned,
            None => Setup::PolicyUnpinned,
        },
    };
    let registration = ctx.block(ctx.ring.registration(ctx.chain()))?;
    registration.filter(|_| setup.complete()).with_context(|| {
        format!(
            "ring {} is not initialized, run `init` first",
            ctx.ring.program_id()
        )
    })
}

impl Setup {
    #[must_use]
    const fn complete(self) -> bool {
        matches!(self, Self::AuditOnly | Self::PolicyPinned)
    }
}

impl DualControl {
    pub(crate) fn check(self) -> Result<()> {
        if let (Some(cosigner), Some(delegate)) = (self.cosigner, self.delegate) {
            ensure!(
                cosigner != delegate,
                "{delegate} is the ring's delegate, dual control needs a co-signer other than it"
            );
        }
        Ok(())
    }
}

fn check_thresholds(scope: CoSignScope, thresholds: &[crate::config::ThresholdSpec]) -> Result<()> {
    ensure!(
        thresholds.is_empty() || scope.contains(CoSignScope::WITHDRAWALS),
        "co-signer thresholds bound withdrawals, add the withdrawals class to the scope"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn co_signer_thresholds_need_the_withdrawal_scope() {
        let row = [crate::config::ThresholdSpec {
            mint: Base58Address(Address::default()),
            above: 5,
        }];
        assert!(check_thresholds(CoSignScope::TRANSFERS, &row).is_err());
        let withdrawals = CoSignScope::TRANSFERS | CoSignScope::WITHDRAWALS;
        assert!(check_thresholds(withdrawals, &row).is_ok());
        assert!(check_thresholds(CoSignScope::TRANSFERS, &[]).is_ok());
    }

    #[test]
    fn the_delegate_never_co_signs_its_own_moves() {
        let (key, other) = (
            Address::new_from_array([1; 32]),
            Address::new_from_array([2; 32]),
        );
        let control = |cosigner, delegate| DualControl { cosigner, delegate }.check();
        assert!(control(Some(key), Some(key)).is_err());
        assert!(control(Some(key), Some(other)).is_ok());
        assert!(control(None, Some(key)).is_ok());
        assert!(control(Some(key), None).is_ok());
    }

    #[test]
    fn setup_completes_with_the_policy_only_on_a_policy_ring() {
        assert!(Setup::AuditOnly.complete());
        assert!(Setup::PolicyPinned.complete());
        assert!(!Setup::PolicyUnpinned.complete());
        assert!(!Setup::NoConfig.complete());
    }

    #[test]
    fn a_spec_scope_unions_its_classes() {
        let spec = CoSignerSpec {
            key: Base58Address(solana_address::Address::default()),
            scope: vec![CoSignClass::Deposits, CoSignClass::Withdrawals],
            thresholds: Vec::new(),
        };
        assert_eq!(
            spec.scope(),
            Some(CoSignScope::DEPOSITS | CoSignScope::WITHDRAWALS)
        );
        let empty = CoSignerSpec {
            scope: Vec::new(),
            ..spec
        };
        assert_eq!(empty.scope(), None);
    }

    #[test]
    fn delegate_set_refuses_an_on_chain_co_signer_absent_from_ring_toml() {
        use std::{
            collections::HashMap,
            io::{BufRead, BufReader, Read, Write},
            net::TcpListener,
            sync::Arc,
            thread,
            time::Duration,
        };

        use bytemuck::Zeroable;
        use custom_ring_interface::{CoSigner, NewRing, RingAccount, RingMode, RingPolicy};
        use serde_json::{json, Value};
        use solana_keypair::Keypair;
        use spr_indexer_api::Base64String;
        use spr_keypair::ViewingKey;
        use zolana_operator_custody::{KeyArn, SignerRef, SigningIdentity};

        use crate::{config::OperatorManifest, context::tests::open_with_urls};

        fn account_value(owner: Address, data: &[u8]) -> Value {
            json!({
                "lamports": 1,
                "data": [Base64String(data.to_vec()), "base64"],
                "owner": owner.to_string(),
                "executable": false,
                "rentEpoch": 0,
            })
        }

        fn serve_accounts(
            accounts: HashMap<String, Value>,
            requests: usize,
        ) -> (String, thread::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let url = format!("http://{}", listener.local_addr().expect("addr"));
            let server = thread::spawn(move || {
                for _ in 0..requests {
                    let (mut stream, _) = listener.accept().expect("accept");
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .expect("timeout");
                    let mut reader = BufReader::new(&stream);
                    let mut line = String::new();
                    reader.read_line(&mut line).expect("request line");
                    let mut content_length = 0usize;
                    loop {
                        line.clear();
                        reader.read_line(&mut line).expect("header");
                        if line == "\r\n" {
                            break;
                        }
                        if let Some((name, value)) = line.split_once(':') {
                            if name.eq_ignore_ascii_case("content-length") {
                                content_length = value.trim().parse().expect("length");
                            }
                        }
                    }
                    let mut body = vec![0u8; content_length];
                    reader.read_exact(&mut body).expect("body");
                    let request: Value = serde_json::from_slice(&body).expect("json");
                    let id = request["id"].clone();
                    let address = request["params"][0].as_str().unwrap_or_default();
                    let value = accounts.get(address).cloned().unwrap_or(Value::Null);
                    let reply = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "context": { "slot": 1 }, "value": value },
                    })
                    .to_string();
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                        reply.len()
                    )
                    .expect("write");
                }
            });
            (url, server)
        }

        let delegate_key: SigningIdentity = Arc::new(Keypair::new());
        let delegate_address = delegate_key.address();
        let key_arn: KeyArn = "arn:aws:kms:us-east-1:123456789012:key/delegate"
            .parse()
            .expect("arn");
        let pin = |address| SignerRef {
            key_arn: key_arn.clone(),
            address,
        };
        let ring_id = Address::default();
        let manifest = || OperatorManifest {
            region: "us-east-1".to_owned(),
            deployment: "test".to_owned(),
            localnet_kms: None,
            program: pin(ring_id),
            upgrade_authority: pin(ring_id),
            admin: pin(ring_id),
            policy: pin(ring_id),
            pauser: pin(ring_id),
            cosign_admin: pin(ring_id),
            enrollment_writer: pin(ring_id),
            delegate: Some(pin(delegate_address)),
            auditor: None,
            rpc_custody: None,
        };

        let (policy_pda, policy_bump) =
            Address::find_program_address(&[RingPolicy::SEED], &ring_id);
        let policy = NewRing {
            bump: policy_bump,
            mode: RingMode::Confidential,
            roles: Zeroable::zeroed(),
            auditor_pubkey: *ViewingKey::new().pubkey().as_bytes(),
            created_slot: 0,
            records: Address::default(),
            tracking: Address::default(),
        }
        .account();
        let (cosigner_pda, cosigner_bump) =
            Address::find_program_address(&[CoSigner::SEED, delegate_address.as_ref()], &ring_id);
        let cosigner = CoSigner {
            discriminator: CoSigner::DISCRIMINATOR,
            signer: delegate_address,
            scope: CoSignScope::TRANSFERS.bits(),
            bump: cosigner_bump,
        };

        let mut with_cosigner = HashMap::new();
        with_cosigner.insert(
            policy_pda.to_string(),
            account_value(ring_id, bytemuck::bytes_of(&*policy)),
        );
        with_cosigner.insert(
            cosigner_pda.to_string(),
            account_value(ring_id, bytemuck::bytes_of(&cosigner)),
        );
        let (rpc, server) = serve_accounts(with_cosigner, 2);
        let ctx = open_with_urls(&rpc, "http://127.0.0.1:8786", "http://127.0.0.1:3001").unwrap();
        assert!(ctx.config.cosigner.is_none());
        ctx.custody
            .seed_manifest(manifest(), [(pin(delegate_address), delegate_key.clone())]);
        let refused = delegate(&ctx, DelegateCommand::Set)
            .expect_err("on-chain co-signer cannot become delegate")
            .to_string();
        assert!(
            refused.contains("holds a co-signer record on chain"),
            "{refused}"
        );
        server.join().expect("server");

        let mut without_cosigner = HashMap::new();
        without_cosigner.insert(
            policy_pda.to_string(),
            account_value(ring_id, bytemuck::bytes_of(&*policy)),
        );
        let (rpc, server) = serve_accounts(without_cosigner, 3);
        let ctx = open_with_urls(&rpc, "http://127.0.0.1:8786", "http://127.0.0.1:3001").unwrap();
        ctx.custody
            .seed_manifest(manifest(), [(pin(delegate_address), delegate_key)]);
        let next = delegate(&ctx, DelegateCommand::Set)
            .expect_err("reaches auditor check when no co-signer exists")
            .to_string();
        assert!(next.contains("wrapped ring auditor"), "{next}");
        server.join().expect("server");
    }
}
