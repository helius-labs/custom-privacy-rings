//! `init`, every step skipped when the chain already holds it, so a rerun resumes.

use anyhow::{bail, ensure, Context as _, Result};
use custom_ring_interface::{storage::StorageRegistry, RingRoles};
use solana_address::Address;
use spr_client::{sign_transaction, Rpc};
use spr_keypair::X25519Pubkey;
use zolana_operator_custody::OperatorSigner;
use zolana_ring_client::{
    rpc::{read_auditor_pubkey, write_auditor_pubkey, CreateRecords, CreateRecordsRegistryRequest},
    CustomRingConfig, InitialPolicy, Initialize, InitializeStorage, ListRegistry, PolicySources,
    PolicyTable, PolicyUpdate, RecordsCreation, RingError, RingKind, SourceOwner, UpdatePolicy,
};
use zolana_ring_policy::{ListId, RuleTable};

use crate::{
    catalogue,
    config::{ModeName, Target},
    context::transaction_failure,
    deploy, fund, line,
    policy::{self, CompiledPolicy, PolicySpec},
    status,
    submission::Operators,
    Context, InitArgs, Trust,
};

const PRESENT: &str = "already present";
const CREATED: &str = "created";
const NEEDS_UPGRADE_AUTHORITY: &str = "the upgrade authority signs `Initialize`";
const POLICY_DRIFT: &str =
    "the pinned policy differs from ring.toml, `zolana-ring policy set` replaces the table";
const PARTIAL_INIT: &str =
    "the ring config exists without the policy or SPP registration `Initialize` creates";

/// `Initialize` fixes the auditor public key for the life of the ring.
#[must_use]
struct ConfigCreation<'a> {
    deployer: Option<&'a dyn OperatorSigner>,
    /// Holds the policy role and pays.
    policy_authority: &'a dyn OperatorSigner,
    auditor_pk: X25519Pubkey,
    policy: Option<&'a CompiledPolicy>,
    mode: ModeName,
    existing: Option<&'a CustomRingConfig>,
}

/// `Initialize` over the records Ring RPC holds.
#[must_use]
struct RingInitialization<'a> {
    records: Address,
    deployer: &'a dyn OperatorSigner,
    policy_authority: &'a dyn OperatorSigner,
    roles: RingRoles,
    auditor_pk: X25519Pubkey,
    kind: RingKind,
    policy: Option<&'a CompiledPolicy>,
}

#[must_use]
struct RecordsRegistry<'a> {
    authority: &'a dyn OperatorSigner,
    storage_authority: Address,
}

#[must_use]
struct RecordsPin {
    address: Address,
    expected: InitializeStorage,
}

#[must_use]
struct PolicyPin<'a> {
    authority: &'a dyn OperatorSigner,
    policy: &'a CompiledPolicy,
    outcome: &'static str,
}

pub(crate) fn run(ctx: &Context, args: InitArgs) -> Result<()> {
    let key_file = ctx.expanded_path(&args.auditor_pubkey_file)?;
    let compile = |spec: &PolicySpec| spec.compile(ctx.config.target);
    let policy = ctx.config.policy.as_ref().map(compile).transpose()?;
    let policy_authority = ctx.funded_authority()?;
    let existing = ctx.block(ctx.ring.config(ctx.chain()))?;
    // Only the upgrade authority creates the config, the policy authority pins the rest.
    let upgrade_authority = match existing {
        Some(_) => None,
        None => Some(ctx.upgrade_authority_signer()?),
    };
    if let Some(deployer) = upgrade_authority.as_ref() {
        let program = ctx.ring.program_id();
        let data = deploy::program_data(ctx)?
            .with_context(|| format!("program {program} is not deployed, run `deploy` first"))?;
        let authority = data.upgrade_authority.with_context(|| {
            format!("program {program} is immutable and has no config, nothing can create one")
        })?;
        ensure!(
            authority == deployer.address(),
            "program {program} is upgradeable by {authority}, the operator manifest names {}",
            deployer.address()
        );
    }
    let auditor_pk = match existing.as_ref() {
        Some(config) => config.auditor_pubkey,
        None => {
            let genesis_hash = ctx.rpc().genesis_hash()?;
            let authority = upgrade_authority
                .as_deref()
                .context(NEEDS_UPGRADE_AUTHORITY)?;
            let trust = ctx.trust(if args.trust_ring_rpc {
                Trust::Unpinned
            } else {
                Trust::Refuse
            })?;
            ctx.ring_rpc()?
                .release_auditor_key(
                    ctx.ring.program_id(),
                    genesis_hash,
                    &ctx.request_signer(authority),
                )?
                .require(trust)?
        }
    };
    let cached_key = key_file.try_exists()?;
    if cached_key {
        ensure!(
            read_auditor_pubkey(&key_file)? == auditor_pk,
            "auditor public key at {} differs from the ring auditor {}",
            key_file.display(),
            hex::encode(auditor_pk.as_bytes())
        );
    }
    let ring = ctx.ring;
    let created = ConfigCreation {
        deployer: upgrade_authority.as_deref(),
        policy_authority: policy_authority.as_ref(),
        auditor_pk,
        policy: policy.as_ref(),
        mode: ctx.config.mode,
        existing: existing.as_ref(),
    }
    .send(ctx, &args)?;
    let ring_config = ctx.ring_config()?;
    let records = ring_config.account().records;
    let policy = match &policy {
        None if created == CREATED => "records only, created",
        None => "records only",
        Some(policy) => PolicyPin {
            authority: policy_authority.as_ref(),
            policy,
            outcome: created,
        }
        .send(ctx)?,
    };
    let spp_ring = match ctx.block(ring.registration(ctx.chain()))? {
        Some(_) if created == CREATED => "registered",
        Some(_) => PRESENT,
        None => bail!(PARTIAL_INIT),
    };
    if !cached_key {
        write_auditor_pubkey(&key_file, &auditor_pk)?;
        line(
            "auditor pk",
            format_args!(
                "{} (written to {})",
                hex::encode(auditor_pk.as_bytes()),
                key_file.display()
            ),
        );
    }
    line("config", created);
    status::print_roles(&ring_config.roles);
    line("records", format_args!("{records} {created}"));
    line("policy", policy);
    line("spp ring", spp_ring);
    status::announce(&ctx.config);
    Ok(())
}

impl InitArgs {
    fn storage_writer(
        &self,
        manifest: Option<Address>,
        discover: impl FnOnce() -> Result<Address>,
    ) -> Result<Address> {
        if let Some(pin) = self.storage_authority {
            ensure!(
                manifest.is_none_or(|writer| writer == pin),
                "--storage-authority {pin} differs from the operator manifest"
            );
            return Ok(pin);
        }
        if let Some(pin) = manifest {
            return Ok(pin);
        }
        ensure!(
            self.trust_ring_rpc,
            "pin the records writer with --storage-authority or permit discovery with --trust-ring-rpc"
        );
        discover()
    }

    /// `None` when the run names no writer, the chain alone holds the registry's authority then.
    fn rerun_writer(
        &self,
        manifest: Option<Address>,
        discover: impl FnOnce() -> Result<Address>,
    ) -> Result<Option<Address>> {
        if self.storage_authority.is_none() && manifest.is_none() && !self.trust_ring_rpc {
            return Ok(None);
        }
        self.storage_writer(manifest, discover).map(Some)
    }
}

impl ConfigCreation<'_> {
    fn send(self, ctx: &Context, args: &InitArgs) -> Result<&'static str> {
        let policy_key = self.policy_authority.address();
        let local_writer = ctx
            .local_rpc_roles()?
            .and_then(|roles| roles.storage_authority.as_ref())
            .map(|pin| pin.address);
        let discover = || ctx.ring_rpc()?.storage_authority();
        if let Some(config) = self.existing {
            ensure!(
                config.roles.policy == policy_key,
                "the ring policy authority is {}, the operator manifest names {policy_key}",
                config.roles.policy
            );
            // The tier is immutable, transfer dispatches on it.
            ensure!(
                config.has_policy == self.policy.is_some(),
                "the ring is deployed as {}, ring.toml now selects the other tier, redeploy is not a tier change",
                if config.has_policy { "a policy ring" } else { "audit-only" }
            );
            ensure!(
                ModeName::from_mode(config.mode) == self.mode,
                "ring.toml selects the {} mode, the deployed config has another, redeploy is not a mode change",
                self.mode
            );
            if let Some(writer) = args.rerun_writer(local_writer, discover)? {
                RecordsPin {
                    address: config.account().records,
                    expected: InitializeStorage::records(ctx.ring, writer),
                }
                .require(ctx.rpc())?;
            }
            return Ok(PRESENT);
        }
        let deployer = self.deployer.context(NEEDS_UPGRADE_AUTHORITY)?;
        let storage_authority = args.storage_writer(local_writer, discover)?;
        let roles = ctx.kms_checked_roles()?;
        // The ring rpc pays every enrollment batch from the writer's balance.
        if ctx.config.target == Target::Localnet {
            ctx.fund(roles.enrollment_writer, fund::MIN_AUTHORITY_BALANCE)?;
            if let Some(writer) = local_writer {
                ctx.fund(writer, fund::MIN_AUTHORITY_BALANCE)?;
            }
        }
        let kind = match (self.mode, self.policy.is_some()) {
            (ModeName::Confidential, false) => RingKind::AuditOnly,
            (ModeName::Confidential, true) => RingKind::Policy,
            (ModeName::Anonymous, false) => RingKind::Anonymous,
            (ModeName::Anonymous, true) => RingKind::AnonymousPolicy,
        };
        let records = RecordsRegistry {
            authority: deployer,
            storage_authority,
        }
        .create(ctx)?;
        RingInitialization {
            records,
            deployer,
            policy_authority: self.policy_authority,
            roles,
            auditor_pk: self.auditor_pk,
            kind,
            policy: self.policy,
        }
        .send(ctx)?;
        Ok(CREATED)
    }
}

impl RingInitialization<'_> {
    fn send(self, ctx: &Context) -> Result<()> {
        let target = self.policy_authority.address();
        let empty = RuleTable::empty();
        let (rules, shared_sources) = match self.policy {
            Some(policy) => {
                for (list, curator) in &policy.shared_sources {
                    catalogue::check_curator(ctx, *curator, *list)?;
                }
                (
                    &policy.rules,
                    policy::curator_sources(ctx, &policy.shared_sources)?,
                )
            }
            None => (&empty, Vec::new()),
        };
        let instruction = |shared_sources: &[(ListId, Address)]| {
            Initialize {
                ring: ctx.ring,
                payer: target,
                authority: self.deployer.address(),
                auditor_pubkey: self.auditor_pk,
                kind: self.kind,
                roles: self.roles,
                policy: Some(InitialPolicy {
                    records: self.records,
                    table: PolicyTable {
                        rules,
                        shared_sources,
                    },
                }),
            }
            .instruction()
        };
        // Curators past the transaction size are pointed one by one by the policy pin.
        let initialize = match instruction(&shared_sources) {
            Err(RingError::TransactionTooLarge { .. }) if !shared_sources.is_empty() => {
                instruction(&[])?
            }
            result => result?,
        };
        let operators = Operators {
            payer: self.policy_authority,
            signers: &[self.deployer],
        };
        ctx.send_operator(operators, &[initialize])?;
        Ok(())
    }
}

impl RecordsRegistry<'_> {
    /// Ring RPC answers no signature once another sender lands the creation first.
    fn create(self, ctx: &Context) -> Result<Address> {
        let ring_rpc = ctx.ring_rpc()?;
        let creation = RecordsCreation {
            ring: ctx.ring,
            payer: self.authority.address(),
            storage_authority: self.storage_authority,
        };
        let expected = creation.storage();
        let registry = expected.registry();
        let pin = RecordsPin {
            address: registry,
            expected,
        };
        if pin.exists(ctx.rpc())? {
            return Ok(registry);
        }
        ctx.fund(creation.payer, fund::MIN_AUTHORITY_BALANCE)?;
        let (blockhash, _) = ctx.rpc().get_latest_blockhash()?;
        let message = creation.message(blockhash)?;
        let payer = ctx.request_signer(self.authority);
        let request = CreateRecordsRegistryRequest::create(
            ctx.ring_rpc_target()?,
            creation.payer,
            CreateRecords {
                message: message.serialize().into(),
            },
        )
        .sign(&payer)?;
        if let Some(storage) = ring_rpc.create_records_registry(request, creation)? {
            let transaction = sign_transaction(message, &[&payer, &storage])?;
            ctx.rpc()
                .process_transaction(transaction)
                .map_err(transaction_failure)?;
        } else {
            pin.require(ctx.rpc())?;
        }
        Ok(registry)
    }
}

impl RecordsPin {
    fn require(&self, rpc: &impl Rpc) -> Result<()> {
        ensure!(self.exists(rpc)?, "no records registry at {}", self.address);
        Ok(())
    }

    fn exists(&self, rpc: &impl Rpc) -> Result<bool> {
        let expected = &self.expected;
        ensure!(
            self.address == expected.registry(),
            "the ring records address differs from the writer pin"
        );
        let Some(account) = rpc
            .get_account(self.address)?
            .filter(|account| !deploy::system_wallet(account))
        else {
            return Ok(false);
        };
        let state = StorageRegistry::decode(&account.owner, &account.data)
            .context("invalid storage registry account")?;
        ensure!(
            state.authority == expected.creator
                && state.ring_id == expected.ring_id
                && state.tracking_registry == expected.tracking_registry
                && state.grace_slots() == expected.grace_slots,
            "the storage registry differs from the requested creation"
        );
        Ok(true)
    }
}

impl PolicyPin<'_> {
    /// Sources are pointed only over rows that agree, a drifted table stays untouched.
    fn send(self, ctx: &Context) -> Result<&'static str> {
        let Self {
            authority,
            policy,
            outcome,
        } = self;
        for (list, curator) in &policy.shared_sources {
            catalogue::check_curator(ctx, *curator, *list)?;
        }
        let shared_sources = policy::curator_sources(ctx, &policy.shared_sources)?;
        let pinned = policy::pinned_if_any(ctx)?.context(PARTIAL_INIT)?;
        policy::verify_rows(policy, &pinned).context(POLICY_DRIFT)?;
        crate::records::write_mint_policies(ctx, &policy::mint_changes(ctx, policy)?)?;
        let mut pointed = false;
        for ((list, curator), (_, registry)) in policy.shared_sources.iter().zip(&shared_sources) {
            let outcome =
                if pinned.account.registry_for(*list) == Some(ListRegistry::Curator(*registry)) {
                    PRESENT
                } else {
                    let point = UpdatePolicy {
                        ring: ctx.ring,
                        authority: authority.address(),
                        current: &pinned.account,
                        update: PolicyUpdate::Source {
                            list_id: *list,
                            source: SourceOwner::Curator(*registry),
                        },
                    }
                    .instruction()?;
                    ctx.send_operator(Operators::payer_only(authority), &[point])?;
                    pointed = true;
                    CREATED
                };
            line(
                list.name(),
                format_args!("curator {} {outcome}", curator.program_id()),
            );
        }
        let pinned = if pointed {
            policy::pinned(ctx)?
        } else {
            pinned
        };
        policy::verify_sources(ctx, policy, &pinned).context(POLICY_DRIFT)?;
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Command};
    use clap::Parser;
    use custom_ring_interface::{storage_instruction::InitializeIxData, STORAGE_PROGRAM_ID};
    use solana_account::Account;
    use zolana_ring_client::CustomRing;

    struct Chain(Option<Account>);

    impl Rpc for Chain {
        fn get_account(&self, _: Address) -> Result<Option<Account>, spr_client::ClientError> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn records_creation_requires_the_operator_writer_or_explicit_discovery() {
        let pin = Address::new_unique();
        let manifest = Address::new_unique();
        let Command::Init(mut args) = Cli::try_parse_from([
            "zolana-ring",
            "init",
            "--storage-authority",
            &pin.to_string(),
            "--trust-ring-rpc",
        ])
        .unwrap()
        .command
        else {
            panic!("init")
        };
        let no_discovery = || -> Result<Address> { panic!("unexpected discovery") };
        assert_eq!(args.storage_writer(Some(pin), no_discovery).unwrap(), pin);
        assert_eq!(args.storage_writer(None, no_discovery).unwrap(), pin);
        assert!(args.storage_writer(Some(manifest), no_discovery).is_err());
        args.storage_authority = None;
        assert_eq!(args.storage_writer(None, || Ok(pin)).unwrap(), pin);
        args.trust_ring_rpc = false;
        assert!(args.storage_writer(None, no_discovery).is_err());
        assert_eq!(
            args.storage_writer(Some(manifest), no_discovery).unwrap(),
            manifest
        );
    }

    #[test]
    fn a_rerun_checks_the_records_against_every_writer_it_names() {
        let (ring, created_by) = (
            CustomRing::new(Address::new_unique()),
            Address::new_unique(),
        );
        let created = InitializeStorage::records(ring, created_by);
        let instruction = created.instruction();
        let data: &InitializeIxData = bytemuck::from_bytes(&instruction.data[1..]);
        let chain = Chain(Some(Account {
            owner: STORAGE_PROGRAM_ID,
            data: bytemuck::bytes_of(&StorageRegistry::new(created_by, data)).to_vec(),
            ..Account::default()
        }));
        let rerun = |flags: &[&str], manifest: Option<Address>, served: Address| {
            let Command::Init(args) =
                Cli::try_parse_from([&["zolana-ring", "init"], flags].concat())
                    .unwrap()
                    .command
            else {
                panic!("init")
            };
            match args.rerun_writer(manifest, || Ok(served))? {
                Some(writer) => RecordsPin {
                    address: created.registry(),
                    expected: InitializeStorage::records(ring, writer),
                }
                .require(&chain),
                None => Ok(()),
            }
        };
        let other = Address::new_unique();
        let pin = |writer: Address| ["--storage-authority".to_owned(), writer.to_string()];
        assert!(rerun(&["--trust-ring-rpc"], None, created_by).is_ok());
        assert!(rerun(&["--trust-ring-rpc"], None, other).is_err());
        assert!(rerun(&[], Some(created_by), other).is_ok());
        assert!(rerun(&[], Some(other), created_by).is_err());
        let [flag, value] = pin(created_by);
        assert!(rerun(&[&flag, &value], None, other).is_ok());
        let [flag, value] = pin(other);
        assert!(rerun(&[&flag, &value], None, created_by).is_err());
        assert!(rerun(&[], None, other).is_ok(), "no writer named");
    }

    #[test]
    fn existing_records_match_the_signed_creation() {
        let writer = Address::new_unique();
        let expected = InitializeStorage::records(CustomRing::new(Address::new_unique()), writer);
        let pinned = RecordsPin {
            address: expected.registry(),
            expected,
        };
        let exists = |account| pinned.exists(&Chain(account));
        let account = |state: &StorageRegistry| Account {
            owner: STORAGE_PROGRAM_ID,
            data: bytemuck::bytes_of(state).to_vec(),
            ..Account::default()
        };
        let instruction = expected.instruction();
        let data: &InitializeIxData = bytemuck::from_bytes(&instruction.data[1..]);
        let opened = StorageRegistry::new(writer, data);
        assert!(pinned.require(&Chain(Some(account(&opened)))).is_ok());
        let other_registry = RecordsPin {
            address: Address::new_unique(),
            expected,
        };
        assert!(other_registry
            .require(&Chain(Some(account(&opened))))
            .is_err());
        assert!(pinned.require(&Chain(None)).is_err());
        assert!(!exists(None).unwrap());
        let prefunded = Account {
            lamports: 1,
            ..Account::default()
        };
        assert!(!exists(Some(prefunded)).unwrap());
        for other in [
            StorageRegistry {
                authority: Address::new_unique(),
                ..opened
            },
            StorageRegistry {
                tracking_registry: Address::new_unique(),
                ..opened
            },
            StorageRegistry {
                ring_id: [0; 32],
                ..opened
            },
            StorageRegistry {
                grace_slots: [0; 8],
                ..opened
            },
        ] {
            assert!(exists(Some(account(&other))).is_err());
        }
        let wrong_owner = Account {
            owner: Address::new_unique(),
            ..account(&opened)
        };
        assert!(exists(Some(wrong_owner)).is_err());
        assert!(exists(Some(Account {
            owner: STORAGE_PROGRAM_ID,
            ..Default::default()
        }))
        .is_err());
    }
}
