//! Every command but `new` reads `ring.toml`, the answers `new` recorded.

mod macros;

#[path = "config/arguments.rs"]
mod arguments;
use arguments::*;

#[path = "runtime/context.rs"]
mod context;
#[path = "runtime/operator.rs"]
mod operator;
#[path = "config/operator_manifest.rs"]
mod operator_manifest;
#[path = "runtime/submission.rs"]
mod submission;
#[cfg(test)]
use context::resolve;
pub use context::Probe;
use context::*;
pub use submission::Landing;

#[path = "runtime/chain.rs"]
mod chain;

#[path = "commands/wallet/identity/address.rs"]
mod address;
#[path = "commands/wallet/assets.rs"]
mod assets;
#[path = "commands/wallet/notes/audit.rs"]
mod audit;
#[path = "commands/ring/authority.rs"]
mod authority;
#[path = "config/catalogue.rs"]
mod catalogue;
#[path = "config/ring_config.rs"]
pub mod config;
#[path = "commands/ring/controls.rs"]
mod controls;
#[path = "commands/membership/delegate.rs"]
mod delegate;
#[path = "commands/ring/deploy.rs"]
mod deploy;
#[path = "runtime/file.rs"]
mod file;
#[path = "commands/wallet/notes/fund.rs"]
mod fund;
#[path = "commands/ring/init.rs"]
mod init;
#[path = "commands/wallet/notes/list.rs"]
mod list;
#[path = "commands/membership/list_approval.rs"]
mod list_approval;
#[path = "commands/ring/localnet.rs"]
pub mod localnet;
#[path = "commands/membership/member.rs"]
mod member;
#[path = "commands/wallet/notes/merge.rs"]
mod merge;
#[path = "commands/ring/new.rs"]
mod new;
#[path = "operations/pipeline.rs"]
mod pipeline;
#[path = "commands/policy/mod.rs"]
mod policy;
#[path = "runtime/probe.rs"]
mod probe;
#[path = "operations/records.rs"]
mod records;
#[path = "commands/ring/release.rs"]
mod release;
#[path = "commands/wallet/identity/reply_claims.rs"]
mod reply_claims;
#[path = "runtime/ring_rpc.rs"]
mod ring_rpc;
#[path = "commands/ring/status.rs"]
mod status;
#[path = "runtime/tool.rs"]
mod tool;
#[path = "commands/wallet/notes/transact.rs"]
mod transact;
#[path = "ui/terminal.rs"]
mod ui;
#[path = "commands/wallet/identity/viewing_keys.rs"]
mod viewing_keys;
#[path = "commands/wallet/mod.rs"]
mod wallet;
#[path = "ui/wizard.rs"]
mod wizard;
#[path = "runtime/workspace.rs"]
mod workspace;

use std::{
    cell::{OnceCell, RefCell},
    fmt::Display,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use anyhow::{bail, ensure, Context as _, Result};
use clap::{Args, FromArgMatches, Parser, Subcommand};
use custom_ring_interface::{CustomRingError, InstructionTag};
use solana_address::Address;
use solana_instruction::{error::InstructionError, Instruction};
use solana_keypair::Keypair;
use solana_signature::Signature;
use solana_signer::Signer;
use solana_transaction_error::TransactionError;
use spr_api::BlockingInsideRuntime;
use spr_client::{
    prover::tee::TeePolicy, Blocking, ClientError, ComputeBudgetConfig, IndexerPollConfig, Rpc,
    SolanaRpc, SprIndexer,
};
use spr_interface::error::ShieldedPoolError;
use spr_keypair::ShieldedAddress;
use zolana_ring_client::{
    compute_unit_limit, CustomRing, CustomRingConfig, ReaderKey, RingError, RingMode,
    RingOperation, RingSubmission, SettledSubmission, MERGE_DEFAULT_INPUT_COUNT,
};

use crate::{
    chain::{transaction_error, Chain},
    config::{CoSignClass, Mint, RingConfig, RoleName, Service, Target, ThresholdSpec, RING_TOML},
    list::{MemberArgs, MemberList},
    ring_rpc::Trust,
    transact::{DefaultRingInputs, Funding, OwnerAuth, Recipient},
    ui::{line, Ask},
};
pub use crate::{
    chain::{Zolana, ZolanaServices},
    config::ModeName,
    policy::ListName,
    ring_rpc::RingRpcClient,
};

const AUDITOR_PUBKEY_FILE: &str = "keys/auditor.key.pub";
pub const SENDER_KEYPAIR_FILE: &str = "keys/sender-keypair.json";
const DEFAULT_TRANSACT_AMOUNT: u64 = 100_000_000;
/// What localnet tops an account up to.
const LOCALNET_BALANCE: u64 = 100_000_000_000;
const MAX_COMPUTE_UNITS: u32 = 1_400_000;
const WAIT_TIMEOUT: Duration = Duration::from_secs(120);
const WAIT_POLL: Duration = Duration::from_millis(500);
/// About two and a half minutes, the backoff doubling to four seconds.
const INDEXER_POLL: IndexerPollConfig = IndexerPollConfig {
    num_retries: 40,
    delay_ms: 500,
    max_delay_ms: 4_000,
};

/// What a program refusal means for the operator.
fn hint(error: &ClientError) -> Option<&'static str> {
    let Some(TransactionError::InstructionError(_, InstructionError::Custom(code))) =
        transaction_error(error)
    else {
        return None;
    };
    [
        (CustomRingError::UnauthorizedInitializer as u32, "the program was deployed with an upgrade authority and only that key may create the config"),
        (CustomRingError::UnauthorizedAuthority as u32, "the signer holds another ring role, `status` shows each role key"),
        (CustomRingError::InvalidPolicyRules as u32, "the program refuses the compiled rows, the program log names the refusal"),
        (ShieldedPoolError::UnauthorizedCaller as u32, "ring creation on this cluster is gated by the SPP ring creation authority"),
    ]
    .into_iter()
    .find_map(|(known, hint)| (known == code).then_some(hint))
}

/// An `Err` from `probe` is final, the last `Retry` explains a timeout.
pub fn wait_for<T>(label: impl Display, mut probe: impl FnMut() -> Result<Probe<T>>) -> Result<T> {
    let deadline = Instant::now() + WAIT_TIMEOUT;
    let mut last = None;
    while Instant::now() < deadline {
        match probe()? {
            Probe::Ready(value) => return Ok(value),
            Probe::NotYet => {}
            Probe::Retry(error) => last = Some(error),
        }
        thread::sleep(WAIT_POLL);
    }
    let timeout = format!("timed out waiting for {label}");
    Err(match last {
        Some(error) => error.context(timeout),
        None => anyhow::anyhow!(timeout),
    })
}

/// Only an error the indexer calls transient is polled again.
pub fn wait_for_indexed_transaction<R, I: Rpc + Send + Sync + 'static>(
    zolana: &Zolana<R, I>,
    signature: Signature,
) -> Result<()> {
    zolana
        .block_on(chain::wait_for_indexed_transaction(
            zolana.as_async().indexer(),
            signature,
            INDEXER_POLL,
        ))
        .with_context(|| format!("the indexer did not index {signature}"))
}

pub fn parse_and_run() -> Result<()> {
    run(Cli::parse())
}

/// `New` runs before any ring.toml exists, `Target` and `Url` before any RPC client.
fn run(cli: Cli) -> Result<()> {
    let silent = matches!(&cli.command, Command::New(args) if args.silent);
    let mut ask = ui::ask_for(silent);
    let catalog = cli.catalog.or_else(|| std::env::var("RING_CATALOGUE").ok());
    if let Command::New(args) = cli.command {
        return new::run(args, ask.as_mut(), catalog.as_deref());
    }
    let mut config = RingConfig::load(&cli.config)?;
    let recorded = match &cli.command {
        Command::Target { target } => Some(*target),
        Command::Devnet => Some(Target::Devnet),
        Command::Localnet(_) => Some(Target::Localnet),
        _ => None,
    };
    if let Some(target) = recorded {
        RingConfig::set_target(&cli.config, target)?;
        config.target = target;
    } else if let Some(target) = cli.target {
        config.target = target;
    }
    match cli.command {
        Command::Target { target } => line("target", target),
        Command::Devnet => probe::run_devnet(&config)?,
        Command::Localnet(args) => localnet::run(&cli.config, &config, args)?,
        Command::Url { service } => println!("{}", config.urls().service(service)),
        command => {
            let prover_tee_policy = cli
                .prover_tee_policy
                .as_deref()
                .map(config::read_tee_policy)
                .transpose()?;
            let mut ctx = ContextSetup {
                config_path: cli.config,
                config,
                ask,
                catalog,
                prover_tee_policy,
                fee_payer_keypair: cli.fee_payer_keypair,
            }
            .open()?;
            dispatch(&mut ctx, command)?;
        }
    }
    Ok(())
}

fn dispatch(ctx: &mut Context, command: Command) -> Result<()> {
    match command {
        Command::Status => status::run(ctx),
        Command::Deploy { program, command } => {
            localnet::ensure_validator(ctx)?;
            match command {
                Some(DeployCommand::CloseBuffer(buffer)) => deploy::close_buffer(ctx, buffer),
                None => deploy::run(ctx, program),
            }
        }
        Command::Init(args) => init::run(ctx, args),
        Command::Pipeline(args) => pipeline::run(ctx, args),
        Command::Transact(args) => transact::run(ctx, args),
        Command::Transfer(args) => transact::run_transfer(ctx, args),
        Command::Deposit(args) => transact::run_deposit(ctx, args),
        Command::Merge(args) => merge::run(ctx, args),
        Command::RpcCheck => ring_rpc::run_check(ctx),
        Command::Authority(command) => authority::run(ctx, command),
        Command::Reader(command) => controls::reader(ctx, command),
        Command::Cosigner(command) => controls::cosigner(ctx, command),
        Command::Delegate(command) => controls::delegate(ctx, command),
        Command::Key(command) => member::key(ctx, command),
        Command::ListApproval(command) => list_approval::run(ctx, command),
        Command::List(command) => list::run(ctx, command),
        Command::Policy(command) => policy::run(ctx, command),
        Command::AuditorKey => {
            println!("{}", hex::encode(ctx.audit_key()?.pubkey().as_bytes()));
            Ok(())
        }
        Command::Audit(args) => audit::run(ctx, args),
        Command::Address(args) => address::run(ctx, args),
        Command::Balance(args) => transact::run_balance(ctx, args),
        Command::ReplyClaims(args) => reply_claims::run(ctx, args),
        Command::New(_)
        | Command::Target { .. }
        | Command::Url { .. }
        | Command::Devnet
        | Command::Localnet(_) => bail!("handled before the context loads"),
    }
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser, ValueEnum};
    use zolana_ring_policy::{ListId, Writer};

    use super::*;
    use crate::transact::AllowListing;

    #[test]
    fn the_list_arg_names_every_authority_written_list() {
        let arms: Vec<ListId> = ListName::value_variants()
            .iter()
            .map(|arm| arm.id())
            .collect();
        let authority_written: Vec<ListId> = ListId::ALL
            .into_iter()
            .filter(|list_id| matches!(list_id.writer(), Writer::Authority))
            .collect();
        assert_eq!(arms, authority_written);
        for name in ListName::value_variants() {
            assert_eq!(
                ListName::from_str(name.as_str(), false).expect("parses"),
                *name
            );
        }
    }

    #[test]
    fn the_command_tree_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn delegate_revoke_and_key_cancel_parse_with_aliases() {
        for argv in [
            ["zolana-ring", "delegate", "revoke"],
            ["zolana-ring", "delegate", "revoke-delegate"],
        ] {
            assert!(matches!(
                Cli::try_parse_from(argv).map(|cli| cli.command),
                Ok(Command::Delegate(DelegateCommand::Revoke))
            ));
        }
        for argv in [
            ["zolana-ring", "key", "cancel"],
            ["zolana-ring", "key", "cancel-enrollment-intent"],
        ] {
            assert!(matches!(
                Cli::try_parse_from(argv).map(|cli| cli.command),
                Ok(Command::Key(KeyCommand::Cancel))
            ));
        }
        assert!(matches!(
            Cli::try_parse_from(["zolana-ring", "address", "--bootstrap", "--list-salt"])
                .map(|cli| cli.command),
            Ok(Command::Address(AddressArgs {
                bootstrap: true,
                list_salt: true,
                ..
            }))
        ));
    }

    #[test]
    fn deploy_takes_its_binary_on_the_command_or_on_close_buffer_never_both() {
        let parse = |args: &[&str]| {
            let argv = ["zolana-ring", "deploy"].iter().chain(args).copied();
            Cli::try_parse_from(argv).map(|cli| cli.command)
        };
        assert!(matches!(
            parse(&[]),
            Ok(Command::Deploy {
                program: DeployArgs { program_so: None },
                command: None
            })
        ));
        assert!(matches!(
            parse(&["--program-so", "ring.so"]),
            Ok(Command::Deploy {
                program: DeployArgs { program_so: Some(binary) },
                command: None
            }) if binary == Path::new("ring.so")
        ));
        assert!(matches!(
            parse(&["close-buffer", "--program-so", "ring.so"]),
            Ok(Command::Deploy {
                program: DeployArgs { program_so: None },
                command: Some(DeployCommand::CloseBuffer(DeployArgs { program_so: Some(binary) }))
            }) if binary == Path::new("ring.so")
        ));
        assert!(parse(&["--program-so", "ring.so", "close-buffer"]).is_err());
    }

    #[test]
    fn merge_takes_an_optional_mint_in_any_spelling_and_a_bounded_count() {
        let mint = Address::new_from_array([7; 32]);
        let parse = |args: &[&str]| {
            let argv = ["zolana-ring", "merge"].iter().chain(args).copied();
            match Cli::try_parse_from(argv).map(|cli| cli.command) {
                Ok(Command::Merge(args)) => Ok(args),
                Ok(_) => panic!("merge"),
                Err(error) => Err(error),
            }
        };
        let args = parse(&["--mint", &mint.to_string(), "--count", "4"]).expect("parses");
        assert_eq!((args.mint, args.count), (Some(Mint(mint)), 4));
        for sol in ["sol", "SOL"] {
            let args = parse(&["--mint", sol]).expect("sol");
            assert_eq!(args.mint, Some(Mint(spr_transaction::SOL_MINT)));
        }
        assert_eq!(parse(&[]).expect("defaults").count, 24);
        assert!(parse(&["--count", "52"]).is_ok());
        assert!(parse(&["--count", "53"]).is_err());
        assert!(parse(&["--count", "1"]).is_err());
    }

    pub(crate) fn transfer_args(args: &[&str]) -> Result<TransferArgs, clap::Error> {
        let argv = ["zolana-ring", "transfer"].iter().chain(args).copied();
        match Cli::try_parse_from(argv).map(|cli| cli.command) {
            Ok(Command::Transfer(args)) => Ok(args),
            Ok(_) => panic!("transfer"),
            Err(error) => Err(error),
        }
    }

    #[test]
    fn transfer_takes_several_recipients_a_mint_and_its_funding() {
        let mint = Address::new_from_array([7; 32]);
        let token = Address::new_from_array([8; 32]);
        let to = |seed: u8| {
            spr_keypair::ShieldedKeypair::from_keypair(spr_keypair::SigningKey::from_ed25519_bytes(
                &[seed; 32],
            ))
            .unwrap()
            .shielded_address()
            .unwrap()
        };
        let parse = transfer_args;
        let (first, second) = (to(1).to_string(), to(2).to_string());
        let args = parse(&[
            &first,
            &second,
            "--amount",
            "123",
            "--mint",
            &mint.to_string(),
            "--token-account",
            &token.to_string(),
            "--outputs",
            "8",
        ])
        .expect("parses");
        assert_eq!(
            args.to,
            [Recipient::Shielded(to(1)), Recipient::Shielded(to(2))]
        );
        assert_eq!(args.mint, Some(Mint(mint)));
        assert_eq!(args.token_account, Some(token));
        assert_eq!((args.amount, args.outputs), (Some(123), Some(8)));
        assert_eq!(args.funding, Funding::Deposit);
        for funding in ["wallet", "held"] {
            let wallet = parse(&[&first, "--funding", funding]).expect(funding);
            assert_eq!((wallet.funding, wallet.amount), (Funding::Wallet, None));
        }
        assert!(parse(&[]).is_err(), "a transfer names a recipient");
        assert!(parse(&[&first, "--funding", "faucet"]).is_err());
        for flag in ["--allow-default-ring-inputs", "--entry-spend"] {
            assert!(parse(&[&first, flag, "always"]).is_err());
            let allowed = parse(&[&first, flag, "allow"]).expect(flag);
            assert_eq!(allowed.allow_default_ring_inputs, DefaultRingInputs::Allow);
        }
        for flag in ["--catalog", "--catalogue"] {
            let parsed =
                Cli::try_parse_from(["zolana-ring", flag, "curators.toml", "status"]).expect(flag);
            assert_eq!(parsed.catalog.as_deref(), Some("curators.toml"));
        }
    }

    #[test]
    fn transfers_spend_on_the_signer_rail_unless_the_owner_signs_in_the_proof() {
        let to = spr_keypair::ShieldedKeypair::from_keypair(
            spr_keypair::SigningKey::from_ed25519_bytes(&[1; 32]),
        )
        .unwrap()
        .shielded_address()
        .unwrap()
        .to_string();
        assert_eq!(
            transfer_args(&[&to]).expect("default").owner_auth,
            OwnerAuth::Signer
        );
        for flag in ["--owner-auth", "--owner-rail"] {
            let in_proof = transfer_args(&[&to, flag, "in-proof"]).expect("in proof");
            assert_eq!(in_proof.owner_auth, OwnerAuth::InProof);
            assert!(transfer_args(&[&to, flag, "relay"]).is_err());
            assert!(matches!(
                Cli::try_parse_from(["zolana-ring", "transact", flag, "in-proof"])
                    .map(|cli| cli.command),
                Ok(Command::Transact(TransactArgs {
                    owner_auth: OwnerAuth::InProof,
                    ..
                }))
            ));
        }
    }

    #[test]
    fn transact_writes_no_list_entry_unless_a_localnet_demo_asks() {
        let transact = |flags: &[&str]| {
            let words = ["zolana-ring", "transact"].iter().chain(flags);
            match Cli::try_parse_from(words).expect("parses").command {
                Command::Transact(args) => args,
                _ => unreachable!("transact"),
            }
        };
        assert_eq!(
            transact(&[])
                .allow_listing(Target::Localnet)
                .expect("plain"),
            AllowListing::Refuse
        );
        for flag in ["--enroll-allow", "--enrol-allow"] {
            let asked = transact(&[flag]);
            assert_eq!(
                asked.allow_listing(Target::Localnet).expect("localnet"),
                AllowListing::Enroll
            );
            assert!(asked.allow_listing(Target::Devnet).is_err());
        }
    }

    #[test]
    fn a_deposit_moves_a_nonzero_amount() {
        let deposit = |amount: &str| {
            Cli::try_parse_from(["zolana-ring", "deposit", "--amount", amount])
                .map(|cli| cli.command)
        };
        assert!(deposit("0").is_err());
        assert!(matches!(
            deposit("1"),
            Ok(Command::Deposit(DepositArgs { amount: 1, .. }))
        ));
    }

    #[test]
    fn the_pipeline_runs_init_with_the_command_defaults() {
        let pipeline: InitArgs = defaults().unwrap();
        let Command::Init(command) = Cli::try_parse_from(["zolana-ring", "init"])
            .expect("parses")
            .command
        else {
            panic!("init");
        };
        assert_eq!(command.auditor_pubkey_file, pipeline.auditor_pubkey_file);
        assert_eq!(command.trust_ring_rpc, pipeline.trust_ring_rpc);
        assert_eq!(
            resolve(Path::new("ring"), &pipeline.auditor_pubkey_file),
            Path::new("ring/keys/auditor.key.pub")
        );
        let transact: TransactArgs = defaults().unwrap();
        assert_eq!(transact.amount, DEFAULT_TRANSACT_AMOUNT);
        assert!(transact.cosigner.cosigner.is_none());
    }

    pub(crate) fn transaction_error(error: TransactionError) -> ClientError {
        ClientError::SolanaRpcTransaction {
            operation: "test",
            source: solana_rpc_client_api::client_error::Error {
                request: None,
                kind: Box::new(
                    solana_rpc_client_api::client_error::ErrorKind::TransactionError(error),
                ),
            },
        }
    }

    #[test]
    fn only_a_known_custom_instruction_error_yields_a_hint() {
        let custom = |code| {
            transaction_error(TransactionError::InstructionError(
                1,
                InstructionError::Custom(code),
            ))
        };
        assert!(hint(&custom(CustomRingError::UnauthorizedAuthority as u32))
            .is_some_and(|hint| hint.contains("another ring role")));
        assert_eq!(hint(&custom(1)), None);
        assert_eq!(
            hint(&transaction_error(TransactionError::AlreadyProcessed)),
            None
        );
        assert_eq!(hint(&ClientError::Rpc(String::new())), None);
    }

    #[test]
    fn the_indexer_wait_retries_only_a_transient_failure() {
        use std::sync::atomic::{AtomicU8, Ordering};

        use spr_client::{
            AsyncProverClient, GetShieldedTransactionsBySignatureResponse,
            IndexedShieldedTransaction, IndexerRpcConfig, ShieldedTransaction, WitnessReader,
        };

        /// Fails once, transiently when `transient`, then indexes the signature.
        struct Indexer {
            calls: AtomicU8,
            transient: bool,
        }

        impl WitnessReader for Indexer {}

        impl Rpc for Indexer {
            fn should_retry(&self, error: &ClientError) -> bool {
                matches!(error, ClientError::IndexerUnavailable(_))
            }

            fn get_shielded_transactions_by_signature(
                &self,
                _signature: Signature,
                _config: Option<IndexerRpcConfig>,
            ) -> Result<GetShieldedTransactionsBySignatureResponse, ClientError> {
                if self.calls.fetch_add(1, Ordering::Relaxed) == 0 {
                    return Err(if self.transient {
                        ClientError::IndexerUnavailable("restarting".to_owned())
                    } else {
                        ClientError::Rpc("refused".to_owned())
                    });
                }
                Ok(GetShieldedTransactionsBySignatureResponse {
                    context: spr_client::Context {
                        block_time: 0,
                        slot: 1,
                    },
                    output_tree_id: None,
                    transactions: vec![IndexedShieldedTransaction {
                        event_index: 0,
                        transaction: ShieldedTransaction {
                            slot: 1,
                            tx_signature: Signature::default(),
                            event_index: None,
                            tx_viewing_pk: None,
                            salt: None,
                            output_slots: Vec::new(),
                            messages: Vec::new(),
                            nullifiers: Vec::new(),
                            proofless: true,
                            ring_config: None,
                            ring_program_id: None,
                        },
                    }],
                })
            }
        }

        struct NoRpc;
        impl Rpc for NoRpc {}

        let client = |transient| {
            ZolanaServices {
                rpc: NoRpc,
                indexer: Indexer {
                    calls: AtomicU8::new(0),
                    transient,
                },
                prover: AsyncProverClient::local(),
                ring_prover: AsyncProverClient::local(),
            }
            .connect()
        };
        let transient = client(true);
        wait_for_indexed_transaction(&transient, Signature::default()).expect("indexed");
        assert_eq!(transient.indexer().calls.load(Ordering::Relaxed), 2);
        let permanent = client(false);
        assert!(wait_for_indexed_transaction(&permanent, Signature::default()).is_err());
        assert_eq!(permanent.indexer().calls.load(Ordering::Relaxed), 1);
    }
}
