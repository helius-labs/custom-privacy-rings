use anyhow::{ensure, Context as _, Result};
use custom_ring_interface::{domain, storage_instruction::EnrollIxData, EnrollmentIntent};
use solana_address::Address;
use solana_instruction::Instruction;
use solana_signature::Signature;
use solana_signer::Signer;
use spr_client::{BlockingIndexer, BlockingRpc, Rpc};
use spr_keypair::ShieldedKeypair;
use spr_transaction::ShieldedKeys;
use zolana_ring_client::{
    rpc::SubmitEnrollmentRequest, CancelEnrollmentIntent, CustomRing, Enroll, EnrollmentIntentHost,
    EnrollmentRead, OwnerEnrollment, RegisteredKeys, RingError, RingIndexer,
};
use zolana_ring_keys::ListSaltHolder;

use crate::{line, wait_for, Context, KeyCommand, Probe, Zolana};

const ENROLL_PROMPT: &str = "encrypt the member key to the ring auditor and enroll it?";
/// Covers intent PDA rent and transaction fees.
const ENROLLMENT_INTENT_BUDGET: u64 = 5_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Plan {
    AlreadyRegistered,
    Enroll,
    Declined,
}

#[must_use]
pub(crate) struct KeyEnrollment<'a> {
    pub members: &'a [&'a ShieldedKeypair],
}

pub(crate) fn key(ctx: &Context, command: KeyCommand) -> Result<()> {
    match command {
        KeyCommand::Register => register_key(ctx),
        KeyCommand::Rotate => crate::viewing_keys::rotate(ctx),
        KeyCommand::Cancel => cancel_intent(ctx),
    }
}

fn register_key(ctx: &Context) -> Result<()> {
    let sender = ctx.sender()?;
    let member = ShieldedKeypair::from_keypair(&sender)?;
    line("member", sender.pubkey());
    let registered = registered(ctx.ring, &ctx.zolana, &member)?;
    match plan(registered, || ctx.ask_yes(ENROLL_PROMPT, true))? {
        Plan::AlreadyRegistered => line("key", "already enrolled"),
        Plan::Declined => line("key", "not enrolled"),
        Plan::Enroll => {
            register(ctx, &member)?;
            line("key", "enrolled");
        }
    }
    Ok(())
}

impl KeyEnrollment<'_> {
    pub(crate) fn ensure(self, ctx: &Context) -> Result<()> {
        for member in self.members {
            let outcome = if registered(ctx.ring, &ctx.zolana, member)? {
                "already enrolled"
            } else {
                register(ctx, member)?;
                "enrolled"
            };
            line("member key", format_args!("{} {outcome}", member.pubkey()));
        }
        // The writer lands held enrollments in its next batch.
        wait_for("every member key applied", || {
            for member in self.members {
                match applied(ctx.ring, &ctx.zolana, member) {
                    Ok(true) => {}
                    Ok(false) => return Ok(Probe::NotYet),
                    Err(error) if error.is_projection_lag() => {
                        return Ok(Probe::Retry(error.into()))
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(Probe::Ready(()))
        })
    }
}

pub(crate) fn submit_enrollment(
    ctx: &Context,
    enrollment: &OwnerEnrollment,
    owner: &dyn Signer,
) -> Result<()> {
    let existing = match read_intent(ctx, enrollment.intent_pda())? {
        Some(intent) => {
            let matches = intent.owner == enrollment.owner
                && intent.tracking_entry()? == enrollment.request().entry(&enrollment.owner)?;
            ensure!(
                matches,
                "another enrollment intent is pending for {}, run `zolana-ring key cancel` first",
                enrollment.owner
            );
            true
        }
        None => false,
    };
    if !existing {
        let payer = ctx.fee_payer_or_sender()?;
        ctx.fund(payer.pubkey(), ENROLLMENT_INTENT_BUDGET)?;
        let instruction = enrollment.submit_intent_instruction(payer.pubkey());
        send_owner_intent(ctx, payer, owner, instruction)?;
    }
    ctx.ring_rpc()?
        .submit_enrollment(enrollment.notify_request())?;
    Ok(())
}

fn cancel_intent(ctx: &Context) -> Result<()> {
    let sender = ctx.sender()?;
    let owner = sender.pubkey();
    let tracking_registry = ctx.ring_config()?.account().tracking;
    let intent_pda = EnrollmentIntent::find_address(&tracking_registry, &owner).0;
    let Some(intent) = read_intent(ctx, intent_pda)? else {
        line("enrollment intent", "none");
        return Ok(());
    };
    let payer = ctx.fee_payer_or_sender()?;
    ctx.fund(payer.pubkey(), ENROLLMENT_INTENT_BUDGET)?;
    let cancel = CancelEnrollmentIntent {
        owner,
        payer: intent.payer,
        tracking_registry,
    }
    .instruction();
    let signature = send_owner_intent(ctx, payer, &sender, cancel)?;
    line("enrollment intent", format_args!("cancelled {signature}"));
    Ok(())
}

fn read_intent(ctx: &Context, intent_pda: Address) -> Result<Option<EnrollmentIntent>> {
    ctx.rpc()
        .get_account(intent_pda)?
        .map(|account| {
            EnrollmentIntent::decode(&account.owner, &account.data)
                .context("the enrollment intent account holds invalid data")
        })
        .transpose()
}

fn send_owner_intent(
    ctx: &Context,
    payer: &dyn Signer,
    owner: &dyn Signer,
    instruction: Instruction,
) -> Result<Signature> {
    if payer.pubkey() == owner.pubkey() {
        ctx.send(&[owner], &[instruction])
    } else {
        ctx.send(&[payer, owner], &[instruction])
    }
}

fn register(ctx: &Context, member: &ShieldedKeypair) -> Result<()> {
    let viewing_pubkey = ctx.ring_keys(member)?.address()?.viewing_pubkey;
    let list_salt = member.list_salt(&ctx.ring.program_id())?;
    let tracking_registry = ctx.ring_config()?.account().tracking;
    let intent_pda = EnrollmentIntent::find_address(&tracking_registry, &member.pubkey()).0;
    if let Some(existing) = read_intent(ctx, intent_pda)? {
        let expected_pk = member.nullifier_key.pubkey()?;
        let expected_tag = domain::list_tag(&list_salt)?;
        let matches = existing.owner == member.pubkey()
            && existing.enroll_data().is_some_and(|ix| {
                ix.nullifier_pk == expected_pk
                    && ix.list_tag == expected_tag
                    && ix.viewing_u == viewing_pubkey.u()
            });
        ensure!(
            matches,
            "another enrollment intent is pending for {}, run `zolana-ring key cancel` first",
            member.pubkey()
        );
        ctx.ring_rpc()?.submit_enrollment(SubmitEnrollmentRequest {
            ring: ctx.ring.program_id().into(),
            owner: member.pubkey().into(),
        })?;
        return Ok(());
    }
    let enrollment = ctx.block(
        Enroll {
            ring: ctx.ring,
            owner: member.pubkey(),
            nullifier_key: &member.nullifier_key,
            viewing_pubkey,
            list_salt: *list_salt,
        }
        .prove(ctx.ring_client()),
    )?;
    submit_enrollment(ctx, &enrollment, member)
}

fn plan(registered: bool, confirm: impl FnOnce() -> Result<bool>) -> Result<Plan> {
    Ok(if registered {
        Plan::AlreadyRegistered
    } else if confirm()? {
        Plan::Enroll
    } else {
        Plan::Declined
    })
}

/// The first key is final, the member's leaf holds it.
fn registered<R: BlockingRpc, I: BlockingIndexer + RingIndexer>(
    ring: CustomRing,
    zolana: &Zolana<R, I>,
    keys: &ShieldedKeypair,
) -> Result<bool> {
    Ok(enrollment(ring, zolana, keys)?.is_some())
}

/// An apply has landed the member's leaf under the newest tracking root.
pub(crate) fn applied<R: BlockingRpc, I: BlockingIndexer + RingIndexer>(
    ring: CustomRing,
    zolana: &Zolana<R, I>,
    keys: &ShieldedKeypair,
) -> Result<bool, RingError> {
    let chain = zolana.as_async();
    let owner = keys.pubkey().to_bytes();
    zolana.block_on(async {
        let policy = ring.require_policy(chain.rpc()).await?;
        let leaves = RegisteredKeys {
            registry: policy.tracking,
            owners: &[owner],
        }
        .leaves(chain, chain)
        .await?;
        Ok(leaves.contains_key(&owner))
    })
}

/// The member's leaf fields, `None` until the writer lands its enrollment.
pub(crate) fn enrollment<R: BlockingRpc, I: BlockingIndexer + RingIndexer>(
    ring: CustomRing,
    zolana: &Zolana<R, I>,
    keys: &ShieldedKeypair,
) -> Result<Option<EnrollIxData>> {
    let chain = zolana.as_async();
    let policy = zolana.block_on(ring.require_policy(chain.rpc()))?;
    let enrolled = zolana.block_on(
        EnrollmentRead {
            tracking_registry: policy.tracking,
            owner: keys.pubkey(),
        }
        .read(chain),
    )?;
    Ok(enrolled.map(|enrolled| enrolled.ix))
}
