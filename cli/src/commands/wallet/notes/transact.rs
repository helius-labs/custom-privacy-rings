//! `transact`, `transfer` and `deposit`, audited deposits and the ring transfers that spend them.

use std::str::FromStr;

use anyhow::{bail, ensure, Context as _, Result};
use custom_ring_interface::{
    cosign::{ApprovalMask, CoSignOperation, CoSignRequirement},
    RingPolicy, RingRail,
};
use solana_address::Address;
use solana_keypair::Keypair;
use solana_signature::Signature;
use solana_signer::{null_signer::NullSigner, Signer};
use spr_interface::{pda, MAX_TRANSACT_INPUTS};
use spr_keypair::{shielded::ShieldedAddress, PublicKey, ShieldedKeypair};
use spr_transaction::{
    instructions::transact::{
        canonical_shape, ConfidentialTransaction, Shape, SPP_SUPPORTED_SHAPES,
    },
    Data, ShieldedKeys, SpendableDecryptionResult, WalletUtxo, SOL_MINT,
};
use zolana_ring_client::{
    entry_shape_keyed, mint_balances, owner_record_key, rpc::DecryptedOutputKind,
    select_spend_where, shape_keyed, AnonymousMove, CoSignScope, CustomRingConfig,
    CustomRingTransfer, CustomRingTransferInput, DepositAsset, DepositRecipient, EntrySpend,
    ListRegistry, LocalSigners, PolicySources, PublicOwnerTransfer, Rail, ReaderKey, RingDeposit,
    RingDepositReceipt, RingError, RingMode, RingOperation, RingPayment, RingSubmission,
    RingTransfer,
};
use zolana_ring_keys::{
    ring_address::RING_PAYMENT_SCHEME, ListSaltHolder, RingAddress, RingPaymentRequest,
    RotatingRingKeys,
};
use zolana_ring_policy::{ListId, Member, OutflowLimit};
use zolana_ring_transaction::{RingAssets, SenderMemo};

use crate::{
    assets,
    audit::DecryptedSlot,
    fund::TopUp,
    line,
    list::{ListChange, ListUpdate, Subject},
    macros::named_enum,
    member::{applied, KeyEnrollment},
    merge::carries_no_data,
    policy, records,
    submission::MemberSigners,
    ui::{self, icon},
    wallet::WalletScan,
    BalanceArgs, Context, CosignerArg, DepositArgs, Target, TransactArgs, TransferArgs,
    DEFAULT_TRANSACT_AMOUNT, SENDER_KEYPAIR_FILE,
};

/// Covers the sender's registrations and fees.
pub(crate) const SENDER_FEE_BUDGET: u64 = 20_000_000;
/// The deposit and transact fees.
pub(crate) const PAYER_FEE_BUDGET: u64 = 10_000_000;

named_enum! {
    pub enum Funding("funding") {
        Deposit = "deposit",
        Wallet = "wallet" | "held",
    }
}

named_enum! {
    pub enum OwnerAuth("owner auth") {
        Signer = "signer",
        InProof = "in-proof",
    }
}

named_enum! {
    pub enum DefaultRingInputs("default ring inputs") {
        Refuse = "refuse",
        Allow = "allow",
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recipient {
    Shielded(ShieldedAddress),
    /// Paid under the request tag until the pair is known.
    Ring(Box<RingPaymentRequest>),
    Address(Box<RingAddress>),
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Demand {
    Deposit,
    /// A transfer under no co-sign bound, merges and delegate moves included.
    Transfer,
    /// A transfer past a co-sign bound of the pinned policy.
    Approval,
}

#[derive(Clone, PartialEq, Eq)]
struct Payments {
    mint: Address,
    payees: Payees,
    outputs: Option<usize>,
    /// Only a `zolana:` payment request carries a list salt.
    list_salts: Vec<(Member, [u8; 32])>,
}

zolana_ring_keys::redacted_debug!(Payments {
    shown: [mint, payees, outputs],
    hidden: [list_salts],
});

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Payment<T> {
    to: T,
    amount: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Payees {
    Confidential(Vec<Payment<ShieldedAddress>>),
    Anonymous {
        ring: Vec<RingPayment>,
        default_ring: Vec<Payment<ShieldedAddress>>,
        entry: EntrySpend,
    },
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reply {
    /// Left out when the transfer does not fit with it.
    Preferred,
    Required,
    Omitted,
}

#[must_use]
struct PaymentPlan<'a> {
    recipients: &'a [Recipient],
    amount: Option<u64>,
    mint: Option<Address>,
    outputs: Option<usize>,
    default_ring: bool,
    entry: EntrySpend,
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Outflow {
    mint: Address,
    amount: u64,
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Requirement {
    demanded: Option<CoSignRequirement>,
}

/// Applies only on a policy that reads the ring's own `Allow`.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllowListing {
    /// The fresh recipient has no entry, the demo stops before it deposits.
    Refuse,
    Enroll,
}

/// The demo parties a table referencing `Allow` refuses until their records carry it.
#[must_use]
struct AllowListWrite<'a> {
    parties: &'a [(&'a str, &'a ShieldedKeypair)],
    listing: AllowListing,
}

#[must_use]
struct Deposit<'a> {
    payer: &'a Keypair,
    sender: &'a ShieldedKeypair,
    held: &'a RotatingRingKeys,
    config: &'a CustomRingConfig,
    asset: DepositAsset,
    amount: u64,
    cosigner: Option<Address>,
}

#[must_use]
struct Transfer<'a> {
    config: &'a CustomRingConfig,
    assets: &'a RingAssets,
    payer: &'a Keypair,
    sender: &'a ShieldedKeypair,
    held: &'a RotatingRingKeys,
    payments: &'a Payments,
    reply: Reply,
    cosigner: Option<Address>,
    owner_auth: OwnerAuth,
    spend_public: Option<Address>,
}

enum Inputs {
    Deposits {
        asset: DepositAsset,
        amounts: [u64; 2],
        cosigner: Option<Address>,
    },
    Wallet(Vec<WalletUtxo>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Spendable {
    RingOnly,
    WithDefaultRing,
    /// The anonymous prover refuses ring and default-ring notes in one spend.
    DefaultRingOnly,
}

struct Sent {
    deposits: Vec<Signature>,
    transact: Signature,
}

fn sender_list_salt(sender: &ShieldedKeypair, ring: Address) -> Result<(Member, [u8; 32])> {
    let member = Member::from_bytes(sender.signing_pubkey().owner_proof_input_hash()?)?;
    Ok((member, sender.list_salt(&ring)?))
}

pub fn run(ctx: &Context, args: TransactArgs) -> Result<()> {
    let listing = args.allow_listing(ctx.config.target)?;
    let config = ctx.ring_config()?;
    args.owner_auth.check(config.mode)?;
    let program = ctx.ring.program_id();
    let sender = ShieldedKeypair::from_keypair(&ctx.sender()?)?;
    let held = ctx.ring_keys(&sender)?;
    let recipient = ShieldedKeypair::new_ed25519()?;
    let to = match config.mode {
        RingMode::Anonymous => Recipient::Ring(Box::new(RingPaymentRequest {
            list_salt: Some(recipient.list_salt(&program)?),
            ..RingPaymentRequest::new(RingAddress::enrolled(&recipient, program)?)
        })),
        RingMode::Confidential => Recipient::Shielded(recipient.shielded_address()?),
    };
    let mut payments = PaymentPlan::new(&[to])
        .with_amount(args.amount)
        .resolve(config.mode, program)?;
    if config.mode == RingMode::Confidential {
        payments
            .list_salts
            .push(sender_list_salt(&recipient, program)?);
    }
    let assets = assets::resolve(ctx.rpc(), SOL_MINT)?.assets;
    let demand = payments.outflow(&sender.signing_pubkey())?.demand(ctx)?;
    let inputs = Inputs::Deposits {
        asset: DepositAsset::Sol,
        amounts: [args.amount; 2],
        cosigner: args.cosigner.sign(&config, Demand::Deposit)?,
    };
    let transfer = Transfer {
        config: &config,
        assets: &assets,
        payer: ctx.member_payer(config.mode, sender.pubkey())?,
        sender: &sender,
        held: &held,
        payments: &payments,
        reply: Reply::Omitted,
        cosigner: args.cosigner.sign(&config, demand)?,
        owner_auth: args.owner_auth,
        spend_public: None,
    };
    payments.fits(&inputs)?;
    ctx.ring_rpc()?.check_serves(program)?;
    let authority = ctx.authority()?;
    let reader = ReaderKey::ed25519(authority.address())?;
    ensure!(
        granted(ctx, &reader)?,
        "reader {reader} is not granted, run `zolana-ring reader grant {reader}` first"
    );
    let parties = [("sender", &sender), ("recipient", &recipient)];
    KeyEnrollment {
        members: &[&sender, &recipient],
    }
    .ensure(ctx)?;
    AllowListWrite {
        parties: &parties,
        listing,
    }
    .send(ctx)?;
    transfer.fund(ctx, inputs.drawn_lamports())?;
    let sent = transfer.send(ctx, inputs)?;
    for (party, keys) in parties {
        let viewing = hex::encode(keys.viewing_pubkey().as_bytes());
        line(
            party,
            format_args!("{}  viewing pk {viewing}", keys.pubkey()),
        );
    }
    line("sender tag", owner_tag(&sender.shielded_address()?)?);
    line("recipient tag", owner_tag(&recipient.shielded_address()?)?);
    print_signatures(ctx, &sent)?;
    read_back(ctx, &ctx.request_signer(authority.as_ref()), sent.transact)
}

/// Zero-key notes print apart, spending one names the wallet and shows its sender the spend.
pub fn run_balance(ctx: &Context, args: BalanceArgs) -> Result<()> {
    let sender = ShieldedKeypair::from_keypair(&ctx.sender()?)?;
    let held = ctx.ring_keys(&sender)?;
    let mint = args.mint.map_or(SOL_MINT, |mint| mint.0);
    let assets = assets::resolve(ctx.rpc(), mint)?.assets;
    let scan = WalletScan {
        keys: &held,
        assets: &assets,
    };
    let scanned = if args.recover {
        scan.recover_utxos(ctx)?
    } else {
        scan.fetch_utxos(ctx)?
    };
    let all = scanned.spendable.utxos().chain(&scanned.exposed_if_spent);
    for (mint, balance) in mint_balances(all, |_| false) {
        line("mint", mint);
        line("spendable", balance.spendable);
        line("exposed if spent", balance.exposed_if_spent);
    }
    Ok(())
}

/// Every recipient is checked against the ring's mode before anything is deposited.
pub fn run_transfer(ctx: &Context, args: TransferArgs) -> Result<()> {
    let config = ctx.ring_config()?;
    args.owner_auth.check(config.mode)?;
    let sender = ShieldedKeypair::from_keypair(&ctx.sender()?)?;
    if let Some(wallet) = args.spend_public {
        ensure!(
            wallet == sender.pubkey(),
            "`--spend-public` names {wallet}, the sender is {}",
            sender.pubkey()
        );
    }
    let held = ctx.ring_keys(&sender)?;
    let reply = args.reply();
    let payments = PaymentPlan::from_args(&args).resolve(config.mode, ctx.ring.program_id())?;
    let payments = payments.with_reply(reply, &held.address()?)?;
    let total = payments.total()?;
    let demand = payments.outflow(&sender.signing_pubkey())?.demand(ctx)?;
    let resolved = assets::resolve(ctx.rpc(), payments.mint)?;
    let transfer = Transfer {
        config: &config,
        assets: &resolved.assets,
        payer: ctx.member_payer(config.mode, sender.pubkey())?,
        sender: &sender,
        held: &held,
        payments: &payments,
        reply,
        cosigner: args.cosigner.sign(&config, demand)?,
        owner_auth: args.owner_auth,
        spend_public: args.spend_public,
    };
    let inputs = match args.funding {
        Funding::Deposit => {
            ensure!(
                total >= 2,
                "amount {total} does not split across the two deposits a ring transfer spends"
            );
            let deposit_cosigner = args.cosigner.sign(&config, Demand::Deposit)?;
            let payer = transfer.payer.pubkey();
            let asset = resolved.deposit(ctx.rpc(), payer, args.token_account, total)?;
            let half = total / 2;
            Inputs::Deposits {
                asset,
                amounts: [half, total - half],
                cosigner: deposit_cosigner,
            }
        }
        Funding::Wallet => {
            ensure!(
                args.token_account.is_none(),
                "--token-account funds a deposit, `--funding wallet` deposits nothing"
            );
            Inputs::Wallet(transfer.wallet_utxos(ctx)?)
        }
    };
    payments.fits(&inputs)?;
    ctx.ring_rpc()?.check_serves(ctx.ring.program_id())?;
    // A public spend needs no row, its zero-key change serves an unenrolled wallet.
    if args.spend_public.is_none() {
        KeyEnrollment {
            members: &[&sender],
        }
        .ensure(ctx)?;
    }
    transfer.fund(ctx, inputs.drawn_lamports())?;
    let sent = transfer.send(ctx, inputs)?;
    for payment in payments.each() {
        line(
            "to",
            format_args!("{}  {} base units", payment.to, payment.amount),
        );
    }
    line("mint", payments.mint);
    let saved = sender.pubkey();
    line(
        "sender",
        format_args!("{saved}  saved in {SENDER_KEYPAIR_FILE}"),
    );
    print_signatures(ctx, &sent)?;
    Ok(())
}

pub fn run_deposit(ctx: &Context, args: DepositArgs) -> Result<()> {
    let config = ctx.ring_config()?;
    let mint = args.mint.map_or(SOL_MINT, |mint| mint.0);
    let deposit_cosigner = args.cosigner.sign(&config, Demand::Deposit)?;
    let sender = ShieldedKeypair::from_keypair(&ctx.sender()?)?;
    let held = ctx.ring_keys(&sender)?;
    let payer = ctx.member_payer(config.mode, sender.pubkey())?;
    let asset = assets::resolve(ctx.rpc(), mint)?.deposit(
        ctx.rpc(),
        payer.pubkey(),
        args.token_account,
        args.amount,
    )?;
    KeyEnrollment {
        members: &[&sender],
    }
    .ensure(ctx)?;
    let drawn = deposit_lamports(asset, args.amount);
    ctx.fund(payer.pubkey(), drawn.saturating_add(PAYER_FEE_BUDGET))?;
    let receipt = Deposit {
        payer,
        sender: &sender,
        held: &held,
        config: &config,
        asset,
        amount: args.amount,
        cosigner: deposit_cosigner,
    }
    .send(ctx)?;
    line("deposit", receipt.signature);
    line("amount", format_args!("{} base units", args.amount));
    line("mint", mint);
    line(
        "sender",
        format_args!("{}  saved in {SENDER_KEYPAIR_FILE}", sender.pubkey()),
    );
    Ok(())
}

impl FromStr for Recipient {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        if text.starts_with(RING_PAYMENT_SCHEME) {
            return text
                .parse()
                .map(|request| Self::Ring(Box::new(request)))
                .map_err(|error: zolana_ring_keys::RingKeyError| error.to_string());
        }
        if let Ok(address) = text.parse() {
            return Ok(Self::Shielded(address));
        }
        RingAddress::from_base58(text)
            .map(|address| Self::Address(Box::new(address)))
            .map_err(|_| {
                format!(
                    "{text} is neither a shielded address, a ring address nor a `zolana:` request"
                )
            })
    }
}

impl OwnerAuth {
    fn check(self, mode: RingMode) -> Result<()> {
        ensure!(
            self == Self::Signer || mode != RingMode::Anonymous,
            "--owner-auth in-proof needs a confidential ring"
        );
        Ok(())
    }
}

impl From<DefaultRingInputs> for EntrySpend {
    fn from(name: DefaultRingInputs) -> Self {
        match name {
            DefaultRingInputs::Refuse => Self::Refuse,
            DefaultRingInputs::Allow => Self::Allow,
        }
    }
}

impl<'a> PaymentPlan<'a> {
    fn new(recipients: &'a [Recipient]) -> Self {
        Self {
            recipients,
            amount: None,
            mint: None,
            outputs: None,
            default_ring: false,
            entry: EntrySpend::Refuse,
        }
    }

    fn from_args(args: &'a TransferArgs) -> Self {
        let mut plan = Self::new(&args.to).with_entry_spend(args.allow_default_ring_inputs.into());
        if let Some(amount) = args.amount {
            plan = plan.with_amount(amount);
        }
        if let Some(mint) = args.mint {
            plan = plan.with_mint(mint.0);
        }
        if let Some(outputs) = args.outputs {
            plan = plan.with_outputs(outputs);
        }
        if args.default_ring {
            plan = plan.with_default_ring();
        }
        plan
    }

    fn with_amount(self, amount: u64) -> Self {
        Self {
            amount: Some(amount),
            ..self
        }
    }

    fn with_mint(self, mint: Address) -> Self {
        Self {
            mint: Some(mint),
            ..self
        }
    }

    fn with_outputs(self, outputs: usize) -> Self {
        Self {
            outputs: Some(outputs),
            ..self
        }
    }

    /// An anonymous ring pays each shielded recipient a default-ring note.
    fn with_default_ring(self) -> Self {
        Self {
            default_ring: true,
            ..self
        }
    }

    fn with_entry_spend(self, entry: EntrySpend) -> Self {
        Self { entry, ..self }
    }

    /// A flag that differs from a request's amount or mint is refused.
    fn resolve(self, mode: RingMode, ring: Address) -> Result<Payments> {
        let requests = self
            .recipients
            .iter()
            .filter_map(|recipient| match recipient {
                Recipient::Ring(request) => Some(request),
                Recipient::Shielded(_) | Recipient::Address(_) => None,
            });
        let requested_mint = requests.clone().find_map(|request| request.mint);
        let mint = self.mint.or(requested_mint).unwrap_or(SOL_MINT);
        if let Some(asked) = requests
            .clone()
            .find_map(|request| request.mint.filter(|asked| *asked != mint))
        {
            bail!("a request asks for mint {asked}, the transfer moves {mint}");
        }
        let amount = |asked: Option<u64>| -> Result<u64> {
            let amount = match (asked, self.amount) {
                (Some(asked), Some(given)) if asked != given => {
                    bail!("a request asks for {asked} base units, --amount names {given}")
                }
                (Some(asked), _) | (None, Some(asked)) => asked,
                (None, None) => DEFAULT_TRANSACT_AMOUNT,
            };
            ensure!(amount > 0, "a payment moves a nonzero amount");
            Ok(amount)
        };
        let mut list_salts = Vec::new();
        let payees = match mode {
            RingMode::Anonymous => {
                let (mut ring_payees, mut default_ring) = (Vec::new(), Vec::new());
                for recipient in self.recipients {
                    match recipient {
                        Recipient::Ring(request) => {
                            in_ring(&request.address, ring)?;
                            if let Some(list_salt) = request.list_salt {
                                list_salts.push((
                                    Member::from_bytes(
                                        request
                                            .address
                                            .recipient
                                            .signing_pubkey
                                            .owner_proof_input_hash()?,
                                    )?,
                                    list_salt,
                                ));
                            }
                            ring_payees
                                .push(RingPayment::to_request(request, amount(request.amount)?));
                        }
                        Recipient::Address(address) => ring_payees.push(RingPayment::new(
                            in_ring(address, ring)?,
                            amount(None)?,
                        )),
                        Recipient::Shielded(address) if self.default_ring => {
                            default_ring.push(Payment {
                                to: *address,
                                amount: amount(None)?,
                            });
                        }
                        Recipient::Shielded(address) => bail!(
                            "an anonymous ring pays a `zolana:` ring address, not shielded address {address}, `--default-ring` pays it a default-ring note"
                        ),
                    }
                }
                Payees::Anonymous {
                    ring: ring_payees,
                    default_ring,
                    entry: self.entry,
                }
            }
            RingMode::Confidential if self.default_ring => {
                bail!("`--default-ring` pays out of an anonymous ring, ring {ring} is confidential")
            }
            RingMode::Confidential => {
                match self.entry {
                    EntrySpend::Refuse => {}
                    EntrySpend::Allow => bail!(
                        "`--allow-default-ring-inputs` gates the default-ring UTXOs an anonymous ring spends, ring {ring} is confidential"
                    ),
                }
                Payees::Confidential(
                    self.recipients
                        .iter()
                        .map(|recipient| match recipient {
                            Recipient::Shielded(address) => Ok(Payment {
                                to: *address,
                                amount: amount(None)?,
                            }),
                            Recipient::Address(address) => {
                                let address = in_ring(address, ring)?;
                                Ok(Payment {
                                    to: address.recipient,
                                    amount: amount(None)?,
                                })
                            }
                            Recipient::Ring(_) => bail!(
                                "a `zolana:` request pays an anonymous ring, ring {ring} is confidential"
                            ),
                        })
                        .collect::<Result<_>>()?,
                )
            }
        };
        Ok(Payments {
            mint,
            payees,
            outputs: self.outputs,
            list_salts,
        })
    }
}

impl TransferArgs {
    /// The parser refuses both flags together.
    fn reply(&self) -> Reply {
        if self.reply {
            Reply::Required
        } else if self.no_reply {
            Reply::Omitted
        } else {
            Reply::Preferred
        }
    }
}

impl Reply {
    fn first_fit<T>(
        self,
        payees: &[RingPayment],
        mut send: impl FnMut(&[RingPayment]) -> Result<T>,
    ) -> Result<T> {
        let droppable = match self {
            Self::Preferred => payees.iter().any(|payment| payment.reply.is_some()),
            Self::Required | Self::Omitted => false,
        };
        let too_wide = |refusal: &anyhow::Error| {
            matches!(
                refusal.downcast_ref(),
                Some(RingError::TransferTooWide { .. })
            )
        };
        match send(payees) {
            // 1. The size check precedes each proof, a frame it refuses was never sent.
            Err(refusal) if droppable && too_wide(&refusal) => {
                line("reply", "left out, the transfer does not fit with it");
                // 2. The same payments go out with no reply.
                let without_reply: Vec<RingPayment> = payees
                    .iter()
                    .cloned()
                    .map(|payment| RingPayment {
                        reply: None,
                        ..payment
                    })
                    .collect();
                send(&without_reply)
            }
            sent => sent,
        }
    }
}

impl Payments {
    /// On an anonymous ring `--no-reply` alone attaches none, the recipient reads a reply as a claim it must confirm.
    fn with_reply(mut self, reply: Reply, address: &ShieldedAddress) -> Result<Self> {
        let Payees::Anonymous { ring, .. } = &mut self.payees else {
            match reply {
                Reply::Required => bail!(
                    "`--reply` names the sender to an anonymous recipient, ring is confidential"
                ),
                Reply::Preferred | Reply::Omitted => return Ok(self),
            }
        };
        match reply {
            Reply::Omitted => return Ok(self),
            Reply::Preferred | Reply::Required => {}
        }
        let reply = SenderMemo {
            viewing_key: address.viewing_pubkey,
            owner_key: address.signing_pubkey.as_ed25519()?,
            nullifier_pk: address.nullifier_pubkey,
            data: Data::default(),
        };
        *ring = core::mem::take(ring)
            .into_iter()
            .map(|payment| payment.with_reply(reply.clone()))
            .collect();
        Ok(self)
    }

    /// Each recipient's shielded keys, a ring address names its member's keys.
    fn each(&self) -> Vec<Payment<&ShieldedAddress>> {
        match &self.payees {
            Payees::Confidential(payees) => payees
                .iter()
                .map(|payment| Payment {
                    to: &payment.to,
                    amount: payment.amount,
                })
                .collect(),
            Payees::Anonymous {
                ring, default_ring, ..
            } => ring
                .iter()
                .map(|payment| Payment {
                    to: &payment.to.recipient,
                    amount: payment.amount,
                })
                .chain(default_ring.iter().map(|payment| Payment {
                    to: &payment.to,
                    amount: payment.amount,
                }))
                .collect(),
        }
    }

    fn total(&self) -> Result<u64> {
        sum(&self.each())
    }

    /// A payment to the owner's own signing key stays inside the ring.
    fn to_others(&self, owner: &PublicKey) -> Result<Vec<Payment<&ShieldedAddress>>> {
        let own = owner.owner_proof_input_hash()?;
        let mut others = Vec::new();
        for payment in self.each() {
            if payment.to.signing_pubkey.owner_proof_input_hash()? != own {
                others.push(payment);
            }
        }
        Ok(others)
    }

    fn outflow(&self, owner: &PublicKey) -> Result<Outflow> {
        Ok(Outflow {
            mint: self.mint,
            amount: sum(&self.to_others(owner)?)?,
        })
    }

    fn select_wallet_utxos(
        &self,
        scanned: &SpendableDecryptionResult,
        ring: Address,
    ) -> Result<Vec<WalletUtxo>> {
        let total = self.total()?;
        let held = |kind: Spendable| -> Vec<WalletUtxo> {
            scanned
                .utxos()
                .filter(|utxo| {
                    utxo.utxo.asset.asset == self.mint
                        && kind.admits(utxo, ring)
                        && carries_no_data(utxo)
                })
                .cloned()
                .collect()
        };
        let select = |utxos: &[WalletUtxo], widest: usize| -> Result<Vec<WalletUtxo>> {
            Ok(select_spend_where(utxos, self.mint, total, widest, |_| {
                true
            })?)
        };
        let entry = match &self.payees {
            Payees::Confidential(_) => {
                return select(&held(Spendable::WithDefaultRing), MAX_TRANSACT_INPUTS)
            }
            Payees::Anonymous { entry, .. } => *entry,
        };
        let ring_utxos = held(Spendable::RingOnly);
        let (kind, utxos) = if utxo_total(&ring_utxos)? >= total {
            (Spendable::RingOnly, ring_utxos)
        } else {
            let default_utxos = held(Spendable::DefaultRingOnly);
            ensure!(
                utxo_total(&default_utxos)? >= total,
                "neither the sender's ring UTXOs nor the default-ring UTXOs alone fund the payment"
            );
            match entry {
                EntrySpend::Allow => (Spendable::DefaultRingOnly, default_utxos),
                EntrySpend::Refuse => bail!(
                    "the sender's ring UTXOs do not fund the payment, `--allow-default-ring-inputs allow` spends the default-ring UTXOs and publishes the hidden owner's key"
                ),
            }
        };
        if self.sdk_selects() {
            return Ok(utxos);
        }
        let outputs = self.anonymous_outputs();
        let widest = kind
            .widest_anonymous(outputs)
            .with_context(|| format!("no anonymous audit key carries {outputs} outputs"))?;
        select(&utxos, widest)
    }

    /// Refuses up front what the spend would refuse or ignore after the paid steps.
    fn fits(&self, inputs: &Inputs) -> Result<()> {
        match inputs {
            Inputs::Deposits { amounts, .. } => {
                let held = amounts
                    .iter()
                    .fold(0, |sum: u64, amount| sum.saturating_add(*amount));
                self.shape(amounts.len(), held)?;
                if let Payees::Anonymous { entry, .. } = self.payees {
                    match entry {
                        EntrySpend::Refuse => {}
                        EntrySpend::Allow => bail!(
                            "`--allow-default-ring-inputs allow` spends wallet default-ring UTXOs, `--funding deposit` spends fresh deposits"
                        ),
                    }
                    let outputs = self.anonymous_outputs();
                    ensure!(
                        Spendable::RingOnly
                            .widest_anonymous(outputs)
                            .is_some_and(|widest| widest >= amounts.len()),
                        "no anonymous audit key spends {} deposited UTXOs into {outputs} outputs",
                        amounts.len()
                    );
                }
            }
            Inputs::Wallet(utxos) => {
                self.shape(utxos.len(), utxo_total(utxos)?)?;
            }
        }
        Ok(())
    }

    /// The shape `--outputs` names, refused when it cannot carry the payments and the change.
    fn shape(&self, inputs: usize, held: u64) -> Result<Option<Shape>> {
        let slots = self.each().len() + usize::from(held > self.total()?);
        Ok(self
            .outputs
            .map(|outputs| canonical_shape(inputs, outputs.max(slots)))
            .transpose()?)
    }

    fn anonymous_outputs(&self) -> usize {
        self.outputs.unwrap_or(0).max(self.each().len() + 1)
    }

    /// The SDK sizes an anonymous move itself, an exit or an output floor needs the cli's own pick.
    fn sdk_selects(&self) -> bool {
        match &self.payees {
            Payees::Anonymous { default_ring, .. } => {
                default_ring.is_empty() && self.outputs.is_none()
            }
            Payees::Confidential(_) => false,
        }
    }
}

fn sum(payments: &[Payment<&ShieldedAddress>]) -> Result<u64> {
    payments
        .iter()
        .try_fold(0u64, |total, payment| total.checked_add(payment.amount))
        .context("the payments overflow a u64")
}

impl Outflow {
    /// Under the pinned policy's limits, an audit-only ring pins none.
    fn demand(self, ctx: &Context) -> Result<Demand> {
        if !ctx.ring_config()?.has_policy {
            return self.demand_under(&[]);
        }
        let member = Member::asset(&self.mint)?;
        let read = crate::records::read_one(
            &ctx.zolana,
            zolana_ring_client::MemberRecords {
                ring: ctx.ring,
                members: &[member],
            },
        )?;
        let policy = read
            .record()
            .map_or(Default::default(), |record| record.mint_policy);
        self.demand_under(&[OutflowLimit::of(&member)
            .with_cap(policy.cap)
            .with_cosign_above(policy.cosign_above)])
    }

    /// Refused past a nonzero cap before anything is deposited, approval past a nonzero bound.
    fn demand_under(self, limits: &[OutflowLimit]) -> Result<Demand> {
        let asset = *Member::asset(&self.mint)?.as_bytes();
        let over = |bound: u64| bound != 0 && self.amount > bound;
        let mut approval = false;
        for limit in limits.iter().filter(|limit| *limit.asset() == asset) {
            ensure!(
                !over(limit.cap),
                "the outflow {} passes the policy cap {} of mint {}",
                self.amount,
                limit.cap,
                self.mint
            );
            approval |= over(limit.cosign_above);
        }
        Ok(if approval {
            Demand::Approval
        } else {
            Demand::Transfer
        })
    }
}

impl CosignerArg {
    pub(crate) fn sign(
        &self,
        config: &CustomRingConfig,
        demand: Demand,
    ) -> Result<Option<Address>> {
        self.sign_for(Requirement::for_demand(config.account(), demand)?)
    }

    /// Refused when the operation demands a co-signer the operator did not pass.
    fn sign_for(&self, requirement: Requirement) -> Result<Option<Address>> {
        ensure!(
            requirement.demanded.is_none() || self.cosigner.is_some(),
            "the operation needs the co-signer's approval, pass --cosigner"
        );
        Ok(self.cosigner.filter(|_| requirement.demanded.is_some()))
    }
}

impl Requirement {
    fn for_demand(config: &RingPolicy, demand: Demand) -> Result<Self> {
        ensure!(
            demand != Demand::Approval || config.co_signers.covered().is_some(),
            "dual control needs a configured co-signer"
        );
        let operation = |spends_note, public_legs, approval| CoSignOperation {
            spends_note,
            public_legs,
            approval,
        };
        let demanded = match demand {
            Demand::Deposit => operation(false, CoSignScope::DEPOSITS, ApprovalMask::default()),
            Demand::Transfer => operation(true, CoSignScope::NONE, ApprovalMask::default()),
            Demand::Approval => operation(true, CoSignScope::NONE, ApprovalMask::OUTFLOW),
        }
        .demand();
        Ok(Self {
            demanded: demanded.requirement(config),
        })
    }
}

impl TransactArgs {
    /// List entries are the policy authority's to write, a payment writes them only in a localnet demo.
    pub fn allow_listing(&self, target: Target) -> Result<AllowListing> {
        if !self.enroll_allow {
            return Ok(AllowListing::Refuse);
        }
        ensure!(
            target == Target::Localnet,
            "`--enroll-allow` runs on localnet only"
        );
        Ok(AllowListing::Enroll)
    }
}

impl AllowListWrite<'_> {
    /// A curated `Allow` list is the curator's to write.
    fn send(self, ctx: &Context) -> Result<()> {
        let Some(pinned) = policy::pinned_if_any(ctx)? else {
            return Ok(());
        };
        if !pinned.policy.table.referenced().contains(ListId::Allow) {
            return Ok(());
        }
        if let Some(ListRegistry::Curator(registry)) = pinned.account.registry_for(ListId::Allow) {
            line("allow", format_args!("curated by {registry}"));
            return Ok(());
        }
        ensure!(
            self.listing == AllowListing::Enroll,
            "`--enroll-allow` is required on a policy that reads the ring's own allow list"
        );
        let subjects = self
            .parties
            .iter()
            .map(|(party, keys)| {
                Ok(Subject {
                    member: owner_record_key(keys.pubkey().as_array())?,
                    label: (*party).to_owned(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let outcomes = ListUpdate {
            list_id: ListId::Allow,
            subjects: &subjects,
            change: ListChange::Set,
        }
        .send(ctx)?;
        for (subject, outcome) in subjects.iter().zip(outcomes) {
            line("allow", format_args!("{} {outcome}", subject.label));
        }
        Ok(())
    }
}

impl Deposit<'_> {
    fn send(self, ctx: &Context) -> Result<RingDepositReceipt> {
        let recipient = match self.config.mode {
            RingMode::Anonymous => DepositRecipient::Anonymous { keys: self.held },
            RingMode::Confidential => DepositRecipient::Confidential(self.held.address()?),
        };
        let public_cosigner = self.cosigner.as_ref().map(NullSigner::new);
        // No spent note finds an anonymous deposit, its note takes the wallet's sender tag.
        let selected = match self.config.mode {
            RingMode::Anonymous => Some(
                ctx.anonymous_wallet_store(self.held.identity_viewing_pubkey())
                    .select(self.held)?,
            ),
            RingMode::Confidential => None,
        };
        let deposit = RingDeposit {
            ring: ctx.ring,
            payer: self.payer,
            recipient,
            tree: pda::tree(0),
            asset: self.asset,
            amount: self.amount,
            cosigner: public_cosigner
                .as_ref()
                .map(|key| key as &(dyn Signer + Sync)),
            list_salt: Some(self.sender.list_salt(&ctx.ring.program_id())?),
            tags: selected.as_ref(),
        };
        let prepared = ctx.block(deposit.prepare(ctx.chain()))?;
        let mut submission = RingSubmission::new(prepared);
        let signature = MemberSigners {
            wallet: LocalSigners {
                payer: self.payer,
                signers: &[],
            },
            cosigner: self.cosigner,
        }
        .settle(ctx, &mut submission)?;
        let Some([utxo]) = submission.deposit_utxos() else {
            bail!("the deposit has no confirmed output")
        };
        Ok(RingDepositReceipt {
            signature,
            utxo: utxo.clone(),
        })
    }
}

impl Inputs {
    fn drawn_lamports(&self) -> u64 {
        match self {
            Self::Deposits { asset, amounts, .. } => amounts.iter().fold(0, |sum, amount| {
                sum.saturating_add(deposit_lamports(*asset, *amount))
            }),
            Self::Wallet(_) => 0,
        }
    }
}

impl Transfer<'_> {
    fn wallet_utxos(&self, ctx: &Context) -> Result<Vec<WalletUtxo>> {
        let mut scanned = WalletScan {
            keys: self.held,
            assets: self.assets,
        }
        .fetch_utxos(ctx)?;
        if self.spend_public.is_some() {
            scanned
                .spendable
                .utxos_with_data
                .extend(scanned.exposed_if_spent);
        }
        self.payments
            .select_wallet_utxos(&scanned.spendable, ctx.ring.program_id())
    }

    /// Runs after the key enrollments and the allow writes, their top-ups would otherwise leave the deposits short.
    fn fund(&self, ctx: &Context, drawn: u64) -> Result<()> {
        let fees = SENDER_FEE_BUDGET + PAYER_FEE_BUDGET;
        ctx.fund(self.payer.pubkey(), drawn.saturating_add(fees))
    }

    fn send(self, ctx: &Context, inputs: Inputs) -> Result<Sent> {
        let mut deposits = Vec::new();
        let mut fund_and_spend = |inputs: Inputs| -> Result<Signature> {
            let utxos = match inputs {
                Inputs::Wallet(utxos) => utxos,
                Inputs::Deposits {
                    asset,
                    amounts,
                    cosigner,
                } => {
                    let mut deposit = |amount| -> Result<RingDepositReceipt> {
                        let receipt = Deposit {
                            payer: self.payer,
                            sender: self.sender,
                            held: self.held,
                            config: self.config,
                            asset,
                            amount,
                            cosigner,
                        }
                        .send(ctx)?;
                        ctx.wait_for_finalized(receipt.signature)?;
                        deposits.push(receipt.signature);
                        ctx.wait_for_indexed(receipt.signature)?;
                        Ok(receipt)
                    };
                    let [first, second] = amounts;
                    let receipts = [deposit(first)?, deposit(second)?];
                    self.deposited_utxos(ctx, &receipts)?
                }
            };
            self.spend(ctx, utxos)
        };
        let transact =
            fund_and_spend(inputs).map_err(|error| name_kept_deposits(error, &deposits))?;
        Ok(Sent { deposits, transact })
    }

    /// The deposited notes as the sender's own scan reads them, leaf and nullifier included.
    fn deposited_utxos(
        &self,
        ctx: &Context,
        receipts: &[RingDepositReceipt],
    ) -> Result<Vec<WalletUtxo>> {
        let scanned = self.scan(ctx)?;
        let utxos: Vec<WalletUtxo> = receipts
            .iter()
            .filter_map(|receipt| {
                // The random blinding names the note, the scan adds the deposit's empty ring data.
                scanned
                    .utxos()
                    .find(|held| held.utxo.blinding == receipt.utxo.blinding)
            })
            .cloned()
            .collect();
        ensure!(
            utxos.len() == receipts.len(),
            "the indexer returned {} of the {} deposited notes",
            utxos.len(),
            receipts.len()
        );
        Ok(utxos)
    }

    fn scan(&self, ctx: &Context) -> Result<SpendableDecryptionResult> {
        WalletScan {
            keys: self.held,
            assets: self.assets,
        }
        .fetch(ctx)
    }

    fn signers<'s>(&self, wallet: LocalSigners<'s>) -> MemberSigners<'s> {
        MemberSigners {
            wallet,
            cosigner: self.cosigner,
        }
    }

    fn spend(&self, ctx: &Context, inputs: Vec<WalletUtxo>) -> Result<Signature> {
        let shape = self.payments.shape(inputs.len(), utxo_total(&inputs)?)?;
        let tree_id = inputs
            .first()
            .context("no UTXO funds the transfer")?
            .tree_id;
        let ring = ctx.ring.program_id();
        let transaction = |inputs, fee_payer| -> Result<ConfidentialTransaction> {
            Ok(
                ConfidentialTransaction::new_with_ring(inputs, fee_payer, ring)?
                    .with_output_tree_id(tree_id)?,
            )
        };
        match &self.payments.payees {
            Payees::Confidential(payees) => {
                let payer: &(dyn Signer + Sync) = match self.owner_auth {
                    OwnerAuth::Signer => self.sender,
                    OwnerAuth::InProof => self.payer,
                };
                let mut transaction = transaction(inputs, payer.pubkey())?;
                for payment in payees {
                    if self.payments.mint == SOL_MINT {
                        transaction.transfer_sol(&payment.to, payment.amount)?;
                    } else {
                        transaction.transfer(&payment.to, self.payments.mint, payment.amount)?;
                    }
                }
                let mut transfer = self.with_list_salts(
                    CustomRingTransfer::new(CustomRingTransferInput {
                        ring: ctx.ring,
                        sender: self.held,
                        nullifier_key: Some(&self.sender.nullifier_key),
                        transaction,
                    }),
                    ring,
                )?;
                if let Some(shape) = shape {
                    transfer = transfer.with_shape(shape)?;
                }
                if let Some(cosigner) = self.cosigner {
                    transfer = transfer.with_co_signer(cosigner);
                }
                match self.owner_auth {
                    // The owner signs its spends, it pays the transaction too.
                    OwnerAuth::Signer => TopUp {
                        funder: self.payer,
                        who: self.sender.pubkey(),
                        lamports: SENDER_FEE_BUDGET,
                    }
                    .send(ctx)?,
                    OwnerAuth::InProof => {
                        transfer = transfer.with_in_proof_owner(&self.sender.signing_key);
                    }
                }
                let operation: RingOperation<'_> = match self.spend_public {
                    Some(wallet) => self
                        .named_wallet(ctx, transfer.spend_public(wallet))?
                        .into(),
                    None => transfer.into(),
                };
                self.signers(LocalSigners {
                    payer,
                    signers: &[],
                })
                .submit(ctx, operation)
            }
            Payees::Anonymous {
                ring: payees,
                default_ring,
                entry,
            } => {
                let mint = self.assets.registry().mint(&self.payments.mint)?;
                let selected = ctx
                    .anonymous_wallet_store(self.held.identity_viewing_pubkey())
                    .select(self.held)?;
                // Each attempt takes the sender tag reserved above.
                let pay = |payees: &[RingPayment]| -> Result<Signature> {
                    if let Some(wallet) = self.spend_public {
                        let mut transaction = transaction(inputs.clone(), self.payer.pubkey())?;
                        for payment in default_ring {
                            transaction.transfer_with_ring(
                                &payment.to,
                                mint,
                                payment.amount,
                                None,
                            )?;
                        }
                        let transfer = self.with_list_salts(
                            CustomRingTransfer::new(CustomRingTransferInput {
                                ring: ctx.ring,
                                sender: self.held,
                                nullifier_key: Some(&self.sender.nullifier_key),
                                transaction,
                            }),
                            ring,
                        )?;
                        let mut transfer = self.named_wallet(ctx, transfer.spend_public(wallet))?;
                        for payment in payees {
                            transfer = transfer.with_payment(payment.in_asset(mint))?;
                        }
                        let transfer = match shape {
                            Some(shape) => transfer.with_shape(shape)?,
                            None => transfer,
                        };
                        let transfer = match self.cosigner {
                            Some(cosigner) => transfer.with_co_signer(cosigner),
                            None => transfer,
                        };
                        return self
                            .signers(LocalSigners {
                                payer: self.payer,
                                signers: &[self.sender],
                            })
                            .submit(ctx, transfer.with_tags(selected.clone()));
                    }
                    // The hidden owner never signs in public, the payer funds its spend.
                    let transfer = if self.payments.sdk_selects() {
                        let select = AnonymousMove {
                            ring: ctx.ring,
                            sender: self.held,
                            nullifier_key: &self.sender.nullifier_key,
                            signer: &self.sender.signing_key,
                            payer: self.payer.pubkey(),
                            utxos: &inputs,
                            asset: mint,
                            payments: payees.to_vec(),
                            entry: *entry,
                            co_signer: self.cosigner,
                            tags: Some(&selected),
                        };
                        self.with_list_salts(ctx.block(select.select(ctx.ring_client()))?, ring)?
                    } else {
                        let mut transaction = transaction(inputs.clone(), self.payer.pubkey())?;
                        for payment in default_ring {
                            transaction.transfer_with_ring(
                                &payment.to,
                                mint,
                                payment.amount,
                                None,
                            )?;
                        }
                        let mut transfer = self
                            .with_list_salts(
                                CustomRingTransfer::new(CustomRingTransferInput {
                                    ring: ctx.ring,
                                    sender: self.held,
                                    nullifier_key: Some(&self.sender.nullifier_key),
                                    transaction,
                                }),
                                ring,
                            )?
                            .with_anonymous_signer(&self.sender.signing_key);
                        for payment in payees {
                            transfer = transfer.with_payment(payment.in_asset(mint))?;
                        }
                        let transfer = match shape {
                            Some(shape) => transfer.with_shape(shape)?,
                            None => transfer,
                        };
                        let transfer = match self.cosigner {
                            Some(cosigner) => transfer.with_co_signer(cosigner),
                            None => transfer,
                        };
                        transfer.with_tags(selected.clone())
                    };
                    self.signers(LocalSigners {
                        payer: self.payer,
                        signers: &[],
                    })
                    .submit(ctx, transfer)
                };
                self.reply.first_fit(payees, pay)
            }
        }
    }
}

impl<'a> Transfer<'a> {
    fn with_list_salts<R: Rail>(
        &self,
        mut transfer: RingTransfer<R>,
        ring: Address,
    ) -> Result<RingTransfer<R>> {
        let (sender, sender_salt) = sender_list_salt(self.sender, ring)?;
        transfer = transfer.with_list_salt(sender, sender_salt);
        for (owner, list_salt) in &self.payments.list_salts {
            transfer = transfer.with_list_salt(*owner, *list_salt);
        }
        Ok(transfer)
    }

    /// A wallet with no applied row takes zero-key change, a keyed change needs the row.
    fn named_wallet(
        &self,
        ctx: &Context,
        transfer: PublicOwnerTransfer<'a>,
    ) -> Result<PublicOwnerTransfer<'a>> {
        Ok(if applied(ctx.ring, &ctx.zolana, self.sender)? {
            transfer
        } else {
            transfer.with_zero_key_change()
        })
    }
}

impl Spendable {
    fn admits(self, utxo: &WalletUtxo, ring: Address) -> bool {
        let in_ring = utxo.utxo.ring_program_id == Some(ring);
        match self {
            Self::RingOnly => in_ring,
            Self::WithDefaultRing => in_ring || utxo.is_default_ring_spendable(),
            Self::DefaultRingOnly => utxo.is_default_ring_spendable(),
        }
    }

    /// The most inputs an anonymous key serves with room for `outputs`.
    fn widest_anonymous(self, outputs: usize) -> Option<usize> {
        let keyed = |shape: Shape| match self {
            Self::RingOnly => shape_keyed(RingRail::Anonymous, shape),
            Self::DefaultRingOnly => entry_shape_keyed(shape),
            Self::WithDefaultRing => false,
        };
        // Ordinary padding publishes every input of the SPP shape, the shape itself must carry a key.
        SPP_SUPPORTED_SHAPES
            .into_iter()
            .filter(|shape| shape.n_outputs() >= outputs && keyed(*shape))
            .map(|shape| shape.n_inputs())
            .max()
    }
}

/// A payment request or address of another ring is refused.
fn in_ring(address: &RingAddress, ring: Address) -> Result<RingAddress> {
    ensure!(
        address.ring_program_id == ring,
        "the address pays ring {}, the transfer runs in {ring}",
        address.ring_program_id
    );
    Ok(address.clone())
}

/// A rerun deposits again, the error names what the sender already holds.
fn name_kept_deposits(error: anyhow::Error, deposits: &[Signature]) -> anyhow::Error {
    if deposits.is_empty() {
        return error;
    }
    let noun = match deposits.len() {
        1 => "deposit",
        _ => "deposits",
    };
    let landed: Vec<String> = deposits.iter().map(Signature::to_string).collect();
    error.context(format!(
        "the {noun} {} landed in the sender's ring balance, `transfer --funding wallet` spends from that balance",
        landed.join(" and ")
    ))
}

fn deposit_lamports(asset: DepositAsset, amount: u64) -> u64 {
    match asset {
        DepositAsset::Sol => amount,
        DepositAsset::Spl(_) => 0,
    }
}

fn utxo_total(utxos: &[WalletUtxo]) -> Result<u64> {
    utxos
        .iter()
        .try_fold(0u64, |sum, utxo| sum.checked_add(utxo.utxo.amount))
        .context("the inputs overflow a u64")
}

fn granted(ctx: &Context, reader: &ReaderKey) -> Result<bool> {
    let read = records::read_one(
        &ctx.zolana,
        zolana_ring_client::MemberRecords {
            ring: ctx.ring,
            members: &[reader.record_key()?],
        },
    )?;
    Ok(read.listed(ListId::Reader))
}

/// The `list` member argument of a party.
fn owner_tag(address: &ShieldedAddress) -> Result<Address> {
    Ok(Address::new_from_array(address.confidential_view_tag()?))
}

fn print_signatures(ctx: &Context, sent: &Sent) -> Result<()> {
    for signature in &sent.deposits {
        line("deposit", signature);
    }
    line("transact", sent.transact);
    let meta = ctx
        .rpc()
        .fetch_confirmed_transaction(&sent.transact)?
        .transaction
        .meta;
    let logs: Option<Vec<String>> = meta.and_then(|meta| meta.log_messages.into());
    for log in logs.iter().flatten() {
        if let Some(log) = log.strip_prefix("Program log: ") {
            println!("  log       {log}");
        }
    }
    Ok(())
}

fn read_back(ctx: &Context, reader: &dyn Signer, signature: Signature) -> Result<()> {
    println!("waiting for the indexer and the ring rpc to decrypt the transaction");
    ctx.wait_for_indexed(signature)?;
    let target = ctx.ring_rpc_target()?;
    let decrypted = ctx
        .ring_rpc()?
        // The submission carries one ring operation, its SPP event sits at index zero.
        .wait_for_decrypted(target, reader, signature, 0)
        .context("the ring rpc did not decrypt the transfer")?;
    let heading = format!("auditor sees slot {} at {signature}", decrypted.slot);
    ui::heading(icon::AUDITOR, &heading);
    println!("  nullifiers {}", decrypted.nullifiers.len());
    for output in &decrypted.outputs {
        let kind = match output.kind {
            DecryptedOutputKind::Ring => "ring",
            DecryptedOutputKind::Exit => "exit",
            DecryptedOutputKind::Dummy => "dummy",
        };
        let Some(utxo) = &output.utxo else {
            println!("  slot {}  {kind}", output.slot_index);
            continue;
        };
        let slot = DecryptedSlot {
            slot: output.slot_index,
            kind,
            owner: utxo.owner_key.0,
            asset: utxo
                .mint
                .map_or_else(|| hex::encode(utxo.asset.0), |mint| mint.0.to_string()),
            amount: utxo.amount,
        };
        println!("{slot}");
    }
    for error in &decrypted.payload_errors {
        println!("  slot {} payload {:?}", error.slot_index, error.kind);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use custom_ring_interface::key_catalog::{RecordPools, TransferSpend};
    use spr_keypair::SigningKey;

    use super::*;
    use crate::tests::transfer_args;

    const RING: Address = Address::new_from_array([4; 32]);

    fn configured(scope: CoSignScope) -> Box<RingPolicy> {
        let mut config: Box<RingPolicy> = bytemuck::zeroed_box();
        config.co_signers = custom_ring_interface::CoSignerCounts::default()
            .added(scope)
            .unwrap();
        config
    }

    fn refusal<T: std::fmt::Debug>(result: Result<T>) -> String {
        result.expect_err("refused").to_string()
    }

    const ABSENT: CosignerArg = CosignerArg { cosigner: None };

    impl CosignerArg {
        fn passing(keypair: &Keypair) -> Self {
            Self {
                cosigner: Some(keypair.pubkey()),
            }
        }

        fn signs(&self, config: &RingPolicy, demand: Demand) -> Result<Option<Address>> {
            self.sign_for(Requirement::for_demand(config, demand)?)
        }
    }

    #[test]
    fn blanket_scope_and_private_approval_require_a_co_signer() {
        let key = Keypair::new();
        let transfers = configured(CoSignScope::TRANSFERS);
        assert!(refusal(ABSENT.signs(&transfers, Demand::Transfer)).contains("pass --cosigner"));
        assert_eq!(
            CosignerArg::passing(&key)
                .signs(&transfers, Demand::Transfer)
                .unwrap(),
            Some(key.pubkey())
        );
        let withdrawals = configured(CoSignScope::WITHDRAWALS);
        assert_eq!(ABSENT.signs(&withdrawals, Demand::Transfer).unwrap(), None);
        assert!(refusal(ABSENT.signs(&withdrawals, Demand::Approval)).contains("pass --cosigner"));
        let none: Box<RingPolicy> = bytemuck::zeroed_box();
        assert_eq!(ABSENT.signs(&none, Demand::Transfer).unwrap(), None);
        assert!(refusal(ABSENT.signs(&none, Demand::Approval))
            .contains("dual control needs a configured co-signer"));
    }

    #[test]
    fn deposits_and_transfers_hand_the_co_signer_only_to_the_class_it_gates() {
        let key = Keypair::new();
        let passed = CosignerArg::passing(&key);
        for (scope, deposit, transfer) in [
            (CoSignScope::DEPOSITS, true, false),
            (CoSignScope::TRANSFERS, false, true),
            (CoSignScope::WITHDRAWALS, false, false),
        ] {
            let config = configured(scope);
            let handed = |demand| passed.signs(&config, demand).unwrap().is_some();
            assert_eq!(handed(Demand::Deposit), deposit, "{scope:?}");
            assert_eq!(handed(Demand::Transfer), transfer, "{scope:?}");
        }
    }

    fn limits(cap: u64, cosign_above: u64) -> [OutflowLimit; 1] {
        [OutflowLimit::of(&Member::asset(&SOL_MINT).unwrap())
            .with_cap(cap)
            .with_cosign_above(cosign_above)]
    }

    fn sol(amount: u64) -> Outflow {
        Outflow {
            mint: SOL_MINT,
            amount,
        }
    }

    #[test]
    fn a_different_owner_charges_the_payment_and_uses_a_strict_nonzero_threshold() {
        for (threshold, amount, demand) in [
            (10, 10, Demand::Transfer),
            (10, 11, Demand::Approval),
            (0, u64::MAX, Demand::Transfer),
        ] {
            let demanded = sol(amount).demand_under(&limits(0, threshold)).unwrap();
            assert_eq!(demanded, demand);
        }
        assert_eq!(sol(u64::MAX).demand_under(&[]).unwrap(), Demand::Transfer);
        let other = Outflow {
            mint: Address::new_from_array([7; 32]),
            amount: 5,
        };
        assert_eq!(
            other.demand_under(&limits(0, 1)).unwrap(),
            Demand::Transfer,
            "another mint"
        );
    }

    #[test]
    fn a_failed_transfer_names_the_deposits_it_landed() {
        let landed = [Signature::from([1; 64]), Signature::from([2; 64])];
        let failed = name_kept_deposits(anyhow::anyhow!("the prover is down"), &landed);
        let text = format!("{failed:#}");
        assert!(text.contains("--funding wallet"), "{text}");
        for signature in landed {
            assert!(text.contains(&signature.to_string()), "{text}");
        }
        assert!(text.ends_with("the prover is down"), "{text}");
        let [first, _] = landed;
        let one = name_kept_deposits(anyhow::anyhow!("the prover is down"), &[first]);
        let text = format!("{one:#}");
        assert!(
            text.starts_with(&format!("the deposit {first} landed")),
            "{text}"
        );
        let before_any = name_kept_deposits(anyhow::anyhow!("the prover is down"), &[]);
        assert_eq!(format!("{before_any:#}"), "the prover is down");
    }

    #[test]
    fn the_payer_is_funded_with_the_sol_it_deposits() {
        let deposits = |asset| Inputs::Deposits {
            asset,
            amounts: [3, 4],
            cosigner: None,
        };
        assert_eq!(deposits(DepositAsset::Sol).drawn_lamports(), 7);
        let spl = DepositAsset::Spl(zolana_ring_client::DepositSplAccounts {
            mint: RING,
            user_token: RING,
            token_program: RING,
        });
        assert_eq!(deposits(spl).drawn_lamports(), 0);
        assert_eq!(Inputs::Wallet(Vec::new()).drawn_lamports(), 0);
    }

    #[test]
    fn an_outflow_past_the_cap_is_refused() {
        assert!(sol(10).demand_under(&limits(10, 0)).is_ok());
        assert!(refusal(sol(11).demand_under(&limits(10, 0))).contains("passes the policy cap 10"));
    }

    fn keypair(seed: u8) -> ShieldedKeypair {
        ShieldedKeypair::from_keypair(SigningKey::from_ed25519_bytes(&[seed; 32])).unwrap()
    }

    fn ring_address(seed: u8, ring: Address) -> RingAddress {
        RingAddress {
            recipient: keypair(seed).shielded_address().unwrap(),
            ring_program_id: ring,
        }
    }

    fn ring_request(seed: u8, ring: Address) -> RingPaymentRequest {
        RingPaymentRequest::new(ring_address(seed, ring))
    }

    fn request(seed: u8, ring: Address) -> Recipient {
        Recipient::Ring(Box::new(ring_request(seed, ring)))
    }

    #[test]
    fn a_ring_address_checks_its_ring_and_a_request_carries_its_optional_list_salt() {
        let member = keypair(1);
        let address = |ring| {
            Recipient::Address(Box::new(RingAddress {
                recipient: member.shielded_address().unwrap(),
                ring_program_id: ring,
            }))
        };
        let payments = PaymentPlan::new(&[address(RING)])
            .resolve(RingMode::Confidential, RING)
            .unwrap();
        assert!(payments.list_salts.is_empty());
        let foreign = Address::new_from_array([5; 32]);
        let refused = PaymentPlan::new(&[address(foreign)]).resolve(RingMode::Confidential, RING);
        assert!(refusal(refused).contains("the address pays ring"));

        let salted = Recipient::Ring(Box::new(RingPaymentRequest {
            list_salt: Some([7; 32]),
            ..RingPaymentRequest::new(RingAddress {
                recipient: member.shielded_address().unwrap(),
                ring_program_id: RING,
            })
        }));
        let anonymous = PaymentPlan::new(&[salted])
            .resolve(RingMode::Anonymous, RING)
            .unwrap();
        let owner = member.signing_pubkey().owner_proof_input_hash().unwrap();
        assert_eq!(
            anonymous.list_salts,
            [(Member::from_bytes(owner).unwrap(), [7; 32])]
        );
    }

    #[test]
    fn each_recipient_must_fit_the_rings_mode() {
        let shielded = Recipient::Shielded(keypair(1).shielded_address().unwrap());
        let ring = request(2, RING);
        assert!(PaymentPlan::new(std::slice::from_ref(&shielded))
            .resolve(RingMode::Confidential, RING)
            .is_ok());
        let refused = PaymentPlan::new(&[shielded.clone(), ring.clone()])
            .resolve(RingMode::Confidential, RING);
        assert!(refusal(refused).contains("pays an anonymous ring"));
        let anonymous = PaymentPlan::new(std::slice::from_ref(&ring))
            .resolve(RingMode::Anonymous, RING)
            .unwrap();
        assert!(matches!(
            anonymous.payees,
            Payees::Anonymous { ref ring, ref default_ring, entry: EntrySpend::Refuse }
                if ring.len() == 1 && default_ring.is_empty()
        ));
        let bare = Recipient::Address(Box::new(ring_address(3, RING)));
        let tagged = PaymentPlan::new(&[ring.clone(), bare])
            .resolve(RingMode::Anonymous, RING)
            .unwrap();
        let Payees::Anonymous { ring: payees, .. } = tagged.payees else {
            panic!("anonymous payees");
        };
        let paid: Vec<_> = payees.iter().map(|payment| payment.to.clone()).collect();
        assert_eq!(paid, [ring_address(2, RING), ring_address(3, RING)]);
        let refused =
            PaymentPlan::new(std::slice::from_ref(&shielded)).resolve(RingMode::Anonymous, RING);
        assert!(refusal(refused).contains("not shielded address"));
        let exit = PaymentPlan::new(&[shielded.clone(), ring.clone()])
            .with_default_ring()
            .resolve(RingMode::Anonymous, RING)
            .unwrap();
        assert!(matches!(
            exit.payees,
            Payees::Anonymous { ref ring, ref default_ring, .. }
                if ring.len() == 1 && default_ring.len() == 1
        ));
        let allowed = PaymentPlan::new(std::slice::from_ref(&ring))
            .with_entry_spend(EntrySpend::Allow)
            .resolve(RingMode::Anonymous, RING)
            .unwrap();
        assert!(matches!(
            allowed.payees,
            Payees::Anonymous {
                entry: EntrySpend::Allow,
                ..
            }
        ));
        let confidential = PaymentPlan::new(std::slice::from_ref(&shielded))
            .with_entry_spend(EntrySpend::Allow)
            .resolve(RingMode::Confidential, RING);
        assert!(refusal(confidential).contains("`--allow-default-ring-inputs` gates"));
        let confidential = PaymentPlan::new(&[shielded])
            .with_default_ring()
            .resolve(RingMode::Confidential, RING);
        assert!(refusal(confidential).contains("pays out of an anonymous ring"));
        let foreign = [request(2, Address::new_from_array([5; 32]))];
        let refused = PaymentPlan::new(&foreign).resolve(RingMode::Anonymous, RING);
        assert!(refusal(refused).contains("pays ring"));
    }

    #[test]
    fn a_flag_that_differs_from_a_requests_amount_or_mint_is_refused() {
        let mint = Address::new_from_array([7; 32]);
        let mut asked = ring_request(2, RING);
        asked.amount = Some(5);
        asked.mint = Some(mint);
        let recipients = [Recipient::Ring(Box::new(asked)), request(3, RING)];
        let plan = || PaymentPlan::new(&recipients);
        let resolve = |plan: PaymentPlan<'_>| plan.resolve(RingMode::Anonymous, RING);
        let resolved = resolve(plan()).unwrap();
        assert_eq!(resolved.mint, mint);
        let amounts: Vec<u64> = resolved
            .each()
            .iter()
            .map(|payment| payment.amount)
            .collect();
        assert_eq!(amounts, [5, DEFAULT_TRANSACT_AMOUNT]);
        assert!(refusal(resolve(plan().with_amount(6))).contains("--amount names 6"));
        assert!(refusal(resolve(plan().with_mint(SOL_MINT))).contains("asks for mint"));
        let zero = PaymentPlan::new(&recipients[1..]).with_amount(0);
        assert!(refusal(resolve(zero)).contains("nonzero amount"));
    }

    #[test]
    fn the_transfer_flags_reach_the_plan() {
        let Recipient::Ring(request) = request(2, RING) else {
            panic!("a ring request");
        };
        let request = request.to_string();
        let shielded = keypair(1).shielded_address().unwrap().to_string();
        let mint = Address::new_from_array([7; 32]);
        let mint_arg = mint.to_string();
        let resolve = |flags: &[&str]| {
            let argv: Vec<&str> = [
                request.as_str(),
                "--amount",
                "5",
                "--mint",
                mint_arg.as_str(),
                "--outputs",
                "4",
            ]
            .into_iter()
            .chain(flags.iter().copied())
            .collect();
            PaymentPlan::from_args(&transfer_args(&argv).unwrap())
                .resolve(RingMode::Anonymous, RING)
        };
        assert!(refusal(resolve(&[shielded.as_str()])).contains("not shielded address"));
        let payments = resolve(&[shielded.as_str(), "--default-ring"]).unwrap();
        assert_eq!(payments.mint, mint);
        assert_eq!(payments.outputs, Some(4));
        assert!(payments.each().iter().all(|payment| payment.amount == 5));
        assert!(matches!(
            payments.payees,
            Payees::Anonymous { ref default_ring, entry: EntrySpend::Refuse, .. }
                if default_ring.len() == 1
        ));
        for flags in [
            [
                "--funding",
                "wallet",
                "--allow-default-ring-inputs",
                "allow",
            ],
            ["--funding", "held", "--entry-spend", "allow"],
        ] {
            let allowed = resolve(&flags).unwrap();
            assert!(matches!(
                allowed.payees,
                Payees::Anonymous {
                    entry: EntrySpend::Allow,
                    ..
                }
            ));
        }
    }

    #[test]
    fn a_payment_to_the_senders_own_key_charges_no_outflow() {
        let sender = keypair(1);
        let mut own = sender.shielded_address().unwrap();
        own.viewing_pubkey = spr_keypair::ViewingKey::new().pubkey();
        let other = keypair(2).shielded_address().unwrap();
        let payments = Payments {
            list_salts: Vec::new(),
            mint: SOL_MINT,
            payees: Payees::Confidential(vec![
                Payment { to: own, amount: 4 },
                Payment {
                    to: other,
                    amount: 6,
                },
            ]),
            outputs: None,
        };
        assert_eq!(payments.outflow(&sender.signing_pubkey()).unwrap(), sol(6));
        assert_eq!(payments.total().unwrap(), 10);
    }

    #[test]
    fn payments_debug_prints_no_list_salt() {
        let salt = [0xab; 32];
        let payments = Payments {
            list_salts: vec![(Member::from_bytes([1; 32]).unwrap(), salt)],
            mint: SOL_MINT,
            payees: Payees::Confidential(Vec::new()),
            outputs: None,
        };
        let printed = format!("{payments:?}");
        assert!(!printed.contains(&format!("{salt:?}")), "{printed}");
        assert!(printed.contains(zolana_ring_keys::REDACTED), "{printed}");
    }

    #[test]
    fn a_payment_set_no_keyed_shape_carries_is_refused() {
        let deposits = Inputs::Deposits {
            asset: DepositAsset::Sol,
            amounts: [3, 3],
            cosigner: None,
        };
        let to = keypair(1).shielded_address().unwrap();
        let confidential = |outputs| Payments {
            list_salts: Vec::new(),
            mint: SOL_MINT,
            payees: Payees::Confidential(vec![Payment { to, amount: 6 }]),
            outputs,
        };
        assert!(confidential(None).fits(&deposits).is_ok());
        assert!(confidential(Some(4)).fits(&deposits).is_ok());
        assert!(confidential(Some(17)).fits(&deposits).is_err());
        let to = ring_address(2, RING);
        let anonymous = |count| Payments {
            list_salts: Vec::new(),
            mint: SOL_MINT,
            payees: Payees::Anonymous {
                ring: vec![RingPayment::new(to.clone(), 1); count],
                default_ring: Vec::new(),
                entry: EntrySpend::Refuse,
            },
            outputs: None,
        };
        assert!(anonymous(7).fits(&deposits).is_ok());
        let refused = refusal(anonymous(8).fits(&deposits));
        assert!(refused.contains("no anonymous audit key"), "{refused}");
    }

    fn sender() -> ShieldedAddress {
        keypair(3).shielded_address().unwrap()
    }

    fn paying_requests(flags: &[&str]) -> TransferArgs {
        let to = [2, 4].map(|seed| ring_request(seed, RING).to_string());
        let argv: Vec<&str> = to
            .iter()
            .map(String::as_str)
            .chain(flags.iter().copied())
            .collect();
        transfer_args(&argv).unwrap()
    }

    fn ring_payees(args: &TransferArgs) -> Vec<RingPayment> {
        let payments = PaymentPlan::from_args(args)
            .resolve(RingMode::Anonymous, RING)
            .unwrap()
            .with_reply(args.reply(), &sender())
            .unwrap();
        let Payees::Anonymous { ring, .. } = payments.payees else {
            panic!("anonymous payees");
        };
        ring
    }

    #[test]
    fn each_anonymous_payment_carries_the_senders_reply_by_default() {
        let sender = sender();
        let reply = Some(SenderMemo {
            viewing_key: sender.viewing_pubkey,
            owner_key: sender.signing_pubkey.as_ed25519().unwrap(),
            nullifier_pk: sender.nullifier_pubkey,
            data: Data::default(),
        });
        let asked: [&[&str]; 2] = [&[], &["--reply"]];
        for flags in asked {
            let replies: Vec<_> = ring_payees(&paying_requests(flags))
                .into_iter()
                .map(|payment| payment.reply)
                .collect();
            assert_eq!(replies, [reply.clone(), reply.clone()], "{flags:?}");
        }
    }

    #[test]
    fn no_reply_leaves_each_anonymous_payment_without_a_reply() {
        let payees = ring_payees(&paying_requests(&["--no-reply"]));
        assert_eq!(payees.len(), 2);
        assert!(payees.iter().all(|payment| payment.reply.is_none()));
    }

    #[test]
    fn a_transfer_too_wide_with_the_reply_goes_out_without_it_unless_reply_requires_it() {
        const LIMIT: usize = solana_message::v1::MAX_TRANSACTION_SIZE;
        fn too_wide() -> RingError {
            RingError::TransferTooWide {
                inputs: 2,
                outputs: 16,
                bytes: LIMIT + 1,
                limit: LIMIT,
            }
        }
        let without_reply = ring_payees(&paying_requests(&["--no-reply"]));
        let sent = |flags: &[&str], refusal: fn() -> anyhow::Error| {
            let args = paying_requests(flags);
            let fits_without_reply = |payees: &[RingPayment]| {
                if payees == without_reply {
                    Ok(())
                } else {
                    Err(refusal())
                }
            };
            args.reply()
                .first_fit(&ring_payees(&args), fits_without_reply)
        };
        sent(&[], || too_wide().into()).unwrap();
        let required = sent(&["--reply"], || too_wide().into()).unwrap_err();
        assert!(
            matches!(
                required.downcast_ref(),
                Some(RingError::TransferTooWide { .. })
            ),
            "{required}"
        );
        let same_text = sent(&[], || anyhow::anyhow!(too_wide().to_string())).unwrap_err();
        assert_eq!(same_text.to_string(), too_wide().to_string());
        let after_proof = sent(&[], || {
            RingError::TransactionTooLarge {
                bytes: LIMIT + 1,
                limit: LIMIT,
            }
            .into()
        })
        .unwrap_err();
        assert!(
            matches!(
                after_proof.downcast_ref(),
                Some(RingError::TransactionTooLarge { .. })
            ),
            "{after_proof}"
        );
        let mut attempts = 0;
        let exits_only = Reply::Preferred.first_fit(&[], |_| -> Result<()> {
            attempts += 1;
            Err(too_wide().into())
        });
        assert!(exits_only.is_err());
        assert_eq!(attempts, 1, "no reply to leave out");
    }

    #[test]
    fn a_confidential_ring_carries_no_reply_and_refuses_a_required_one() {
        let to = keypair(1).shielded_address().unwrap();
        let plain = PaymentPlan::new(&[Recipient::Shielded(to)])
            .resolve(RingMode::Confidential, RING)
            .unwrap();
        let with_reply = |flags: &[&str]| {
            let to = to.to_string();
            let argv: Vec<&str> = [to.as_str()]
                .into_iter()
                .chain(flags.iter().copied())
                .collect();
            let args = transfer_args(&argv).unwrap();
            PaymentPlan::from_args(&args)
                .resolve(RingMode::Confidential, RING)
                .unwrap()
                .with_reply(args.reply(), &sender())
        };
        assert_eq!(with_reply(&[]).unwrap(), plain);
        assert_eq!(with_reply(&["--no-reply"]).unwrap(), plain);
        assert!(refusal(with_reply(&["--reply"])).contains("ring is confidential"));
    }

    #[test]
    fn the_parser_refuses_reply_and_no_reply_together() {
        let to = ring_request(2, RING).to_string();
        let refused = transfer_args(&[&to, "--reply", "--no-reply"]).unwrap_err();
        assert_eq!(refused.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    fn held_utxo(ring: Option<Address>, amount: u64) -> WalletUtxo {
        let mut held = WalletUtxo::dummy_with_blinding([amount as u8; 32], 0).unwrap();
        held.utxo.amount = amount;
        held.utxo.ring_program_id = ring;
        held
    }

    fn scanned(utxos: Vec<WalletUtxo>) -> SpendableDecryptionResult {
        SpendableDecryptionResult {
            utxos_with_data: utxos,
            ..Default::default()
        }
    }

    fn rings(picked: Result<Vec<WalletUtxo>>) -> Vec<Option<Address>> {
        picked
            .unwrap()
            .iter()
            .map(|utxo| utxo.utxo.ring_program_id)
            .collect()
    }

    struct AnonymousPlan {
        entry: EntrySpend,
        outputs: Option<usize>,
        amount: u64,
    }

    impl AnonymousPlan {
        fn payments(self) -> Payments {
            Payments {
                list_salts: Vec::new(),
                mint: SOL_MINT,
                payees: Payees::Anonymous {
                    ring: vec![RingPayment::new(ring_address(2, RING), self.amount)],
                    default_ring: Vec::new(),
                    entry: self.entry,
                },
                outputs: self.outputs,
            }
        }
    }

    #[test]
    fn an_anonymous_ring_spends_default_ring_utxos_only_on_an_explicit_allow() {
        let ring = |amount| held_utxo(Some(RING), amount);
        let default = |amount| held_utxo(None, amount);
        let mut other_mint = ring(30);
        other_mint.utxo.asset = spr_transaction::Mint::new(Address::new_from_array([7; 32]), 7);
        let mut with_data = ring(30);
        with_data.data_hash = Some([1; 32]);
        let ring_short = scanned(vec![ring(3), default(7), other_mint, with_data]);
        let both_short = scanned(vec![ring(3), default(4)]);
        let ring_covers = scanned(vec![ring(3), ring(4), default(7)]);
        for outputs in [None, Some(4)] {
            let select = |entry, scanned| {
                AnonymousPlan {
                    entry,
                    outputs,
                    amount: 6,
                }
                .payments()
                .select_wallet_utxos(scanned, RING)
            };
            let refused = refusal(select(EntrySpend::Refuse, &ring_short));
            assert!(
                refused.contains("`--allow-default-ring-inputs allow`"),
                "{refused}"
            );
            for entry in [EntrySpend::Refuse, EntrySpend::Allow] {
                let refused = refusal(select(entry, &both_short));
                assert!(refused.contains("alone"), "{refused}");
            }
            assert_eq!(rings(select(EntrySpend::Allow, &ring_short)), [None]);
            assert_eq!(
                rings(select(EntrySpend::Allow, &ring_covers)),
                [Some(RING); 2]
            );
        }
        let plan = |outputs, amount| AnonymousPlan {
            entry: EntrySpend::Allow,
            outputs,
            amount,
        };
        let ring_wide = scanned(vec![ring(3), ring(4), ring(5)]);
        let picked = |outputs| {
            rings(
                plan(outputs, 6)
                    .payments()
                    .select_wallet_utxos(&ring_wide, RING),
            )
        };
        assert_eq!(picked(None).len(), 3, "the SDK picks from the whole pool");
        assert_eq!(picked(Some(4)).len(), 2);
        let merge = scanned((0..20).map(|_| ring(1)).chain([default(30)]).collect());
        let refused = refusal(
            plan(Some(8), 20)
                .payments()
                .select_wallet_utxos(&merge, RING),
        );
        assert!(refused.contains("merge first"), "{refused}");
        let refused = refusal(
            plan(Some(16), 6)
                .payments()
                .select_wallet_utxos(&ring_short, RING),
        );
        assert!(refused.contains("no anonymous audit key"), "{refused}");
        let entry_wide = scanned((0..9).map(|_| default(1)).collect());
        let refused = refusal(
            plan(Some(4), 9)
                .payments()
                .select_wallet_utxos(&entry_wide, RING),
        );
        assert!(refused.contains("more than 8"), "{refused}");
        let deposits = Inputs::Deposits {
            asset: DepositAsset::Sol,
            amounts: [3, 3],
            cosigner: None,
        };
        let refused = refusal(plan(None, 6).payments().fits(&deposits));
        assert!(refused.contains("`--funding deposit`"), "{refused}");
    }

    #[test]
    fn a_confidential_ring_spends_ring_and_default_ring_utxos_together() {
        let to = keypair(1).shielded_address().unwrap();
        let payments = Payments {
            list_salts: Vec::new(),
            mint: SOL_MINT,
            payees: Payees::Confidential(vec![Payment { to, amount: 6 }]),
            outputs: None,
        };
        let held = scanned(vec![held_utxo(Some(RING), 3), held_utxo(None, 4)]);
        assert_eq!(
            rings(payments.select_wallet_utxos(&held, RING)),
            [None, Some(RING)]
        );
    }

    #[test]
    fn an_anonymous_held_spend_stays_within_a_keyed_width() {
        let within = |spendable: Spendable, outputs: usize, spends_default_ring: bool| {
            let widest = spendable.widest_anonymous(outputs).unwrap();
            let key = zolana_ring_client::transfer_key(TransferSpend {
                rail: RingRail::Anonymous,
                inputs: widest,
                outputs,
                spends_default_ring,
                legs: 0,
                owners: 0,
                pools: RecordPools::default(),
                wide: false,
            });
            assert!(key.is_some(), "{outputs}");
        };
        for outputs in [2, 4, 8] {
            within(Spendable::RingOnly, outputs, false);
        }
        assert_eq!(Spendable::RingOnly.widest_anonymous(9), None);
        assert_eq!(Spendable::RingOnly.widest_anonymous(16), None);
        for outputs in [2, 4, 8] {
            within(Spendable::DefaultRingOnly, outputs, true);
        }
        assert_eq!(Spendable::WithDefaultRing.widest_anonymous(2), None);
        let in_ring = held_utxo(Some(RING), 1);
        let default = held_utxo(None, 1);
        let foreign = held_utxo(Some(Address::new_from_array([5; 32])), 1);
        for spendable in [Spendable::RingOnly, Spendable::WithDefaultRing] {
            assert!(spendable.admits(&in_ring, RING));
            assert!(!spendable.admits(&foreign, RING));
        }
        assert!(!Spendable::RingOnly.admits(&default, RING));
        assert!(Spendable::WithDefaultRing.admits(&default, RING));
        assert!(Spendable::DefaultRingOnly.admits(&default, RING));
        assert!(!Spendable::DefaultRingOnly.admits(&in_ring, RING));
        let mut ring_data = default.clone();
        ring_data.ring_data_hash = Some([0; 32]);
        assert!(!Spendable::DefaultRingOnly.admits(&ring_data, RING));
    }

    #[test]
    fn a_recipient_parses_as_a_shielded_address_a_ring_address_or_a_zolana_request() {
        let address = keypair(1).shielded_address().unwrap();
        assert_eq!(
            address.to_string().parse::<Recipient>(),
            Ok(Recipient::Shielded(address))
        );
        let Recipient::Ring(expected) = request(2, RING) else {
            panic!("a ring request");
        };
        assert_eq!(
            expected.to_string().parse::<Recipient>(),
            Ok(Recipient::Ring(expected.clone()))
        );
        let bare = ring_address(3, RING);
        assert_eq!(
            bare.to_base58().parse::<Recipient>(),
            Ok(Recipient::Address(Box::new(bare)))
        );
        assert!("zolana:not-an-address".parse::<Recipient>().is_err());
        assert!("not-an-address"
            .parse::<Recipient>()
            .unwrap_err()
            .contains("neither a shielded address, a ring address nor a `zolana:` request"));
    }
}
