//! Delegate controls and moves.

use anyhow::{anyhow, ensure, Context as _, Result};
use custom_ring_interface::RingRole;
use spr_client::{IndexerRpcConfig, Rpc};
use spr_transaction::SOL_MINT;
use zolana_ring_client::{
    DelegateMove, DelegatePayment, DelegateSource, DelegateSourceError, RecoveryStep,
    ResolvedSource, RevokeDelegate, RingRecovery, SourceMember, TrackingEnrollment,
};

use crate::{
    assets,
    controls::ring_auditor_key,
    line,
    submission::Operators,
    transact::{PAYER_FEE_BUDGET, SENDER_FEE_BUDGET},
    Context, DelegateMoveArgs,
};

const MAX_RECOVERY_PASSES: usize = 16;

pub(crate) fn revoke(ctx: &Context) -> Result<()> {
    let current = ctx
        .ring_config()?
        .delegate
        .context("the ring has no delegate")?;
    let payer = ctx.funded_authority()?;
    let admin = ctx.role_signer(RingRole::Admin)?;
    let revoke = RevokeDelegate {
        ring: ctx.ring,
        authority: admin.address(),
    }
    .instruction();
    ctx.send_operator(
        Operators {
            payer: payer.as_ref(),
            signers: &[admin.as_ref()],
        },
        &[revoke],
    )?;
    line("delegate", format_args!("{current} revoked"));
    Ok(())
}

/// The source keeps note ownership until the delegate's signed move executes.
pub(crate) fn run_move(ctx: &Context, args: DelegateMoveArgs) -> Result<()> {
    let (source, amount) = (args.source, args.amount);
    ensure!(amount > 0, "the move amount must be greater than zero");
    let mint = args.mint.map_or(SOL_MINT, |mint| mint.0);
    let config = ctx.ring_config()?;
    let delegate = ctx.delegate_signer()?;
    let stored = config.delegate.context("the ring has no delegate")?;
    ensure!(
        stored == delegate.address(),
        "the operator manifest names delegate {}, the ring pins {stored}",
        delegate.address()
    );
    // The auditor key decrypts recovery material, only the delegate signs.
    let auditor = ring_auditor_key(ctx)?;
    let chain = ctx.chain();
    let enrollment = TrackingEnrollment {
        rpc: ctx.zolana.as_async(),
        tracking_registry: config.account().tracking,
        auditor: &auditor,
    };
    let resolved = ctx
        .block(async { anyhow::Ok(ResolvedSource::resolve(source, &enrollment).await) })?
        .map_err(|error| match error {
            DelegateSourceError::Unenrolled => {
                anyhow!(
                    "member {source} has no enrolled key, it runs `zolana-ring key register` first"
                )
            }
            error => anyhow::Error::from(error).context(format!("delegate source {source}")),
        })?;
    let assets = assets::resolve(ctx.rpc(), mint)?.assets;
    let indexer_config = IndexerRpcConfig::at_slot(ctx.rpc().get_slot()?);
    let start = || {
        RingRecovery::new(ctx.ring.program_id(), &auditor)
            .with_mode(config.mode)
            .with_indexer_config(indexer_config)
            .for_member(SourceMember {
                address: &source,
                nullifier_key: resolved.nullifier_key(),
            })
    };
    let mut recovery = start();
    let mut recovered = None;
    for _ in 0..MAX_RECOVERY_PASSES {
        match ctx.block(recovery.run(chain.indexer(), chain.rpc(), &assets))? {
            RecoveryStep::Complete(notes) => {
                recovered = Some(notes);
                break;
            }
            RecoveryStep::Paused(progress) => recovery = start().with_progress(progress),
        }
    }
    let recovered = recovered.ok_or_else(|| {
        anyhow!("the indexer exceeded {MAX_RECOVERY_PASSES} delegate recovery passes")
    })?;
    resolved.check_utxos(&recovered.utxos)?;
    if !recovered.unopened.is_empty() {
        line("unopened notes", recovered.unopened.len());
    }
    let authority = ctx.authority()?;
    let transfer = ctx.block(
        DelegateMove {
            exits: Vec::new(),
            withdrawals: Vec::new(),
            ring: ctx.ring,
            delegate: delegate.address(),
            payer: authority.address(),
            sources: vec![DelegateSource {
                address: source,
                nullifier_key: resolved.nullifier_key(),
                utxos: &recovered.utxos,
            }],
            payments: args
                .to
                .iter()
                .map(|to| DelegatePayment {
                    recipient: *to,
                    mint,
                    amount,
                    tag: None,
                })
                .collect(),
            assets: assets.registry(),
            tx_viewing_key: spr_keypair::ViewingKey::new(),
        }
        .select(ctx.ring_client()),
    )?;
    ctx.require_balance(authority.address(), SENDER_FEE_BUDGET + PAYER_FEE_BUDGET)?;
    ctx.ring_rpc()?.check_serves(ctx.ring.program_id())?;
    let operators = Operators {
        payer: authority.as_ref(),
        signers: &[delegate.as_ref()],
    };
    let moved = ctx.submit_operator(transfer, operators)?;
    for to in &args.to {
        line("to", to);
    }
    line("amount", format_args!("{amount} base units each"));
    line("mint", mint);
    line("move", moved);
    Ok(())
}
