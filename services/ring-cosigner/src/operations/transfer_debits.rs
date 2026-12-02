//! Each owner's outflow of the transfer a co-signer signs, read from the frame and the note index.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    ops::Range,
    sync::Arc,
};

use custom_ring_interface::{
    settlement_mints, tag, InstructionTag, PublicLeg, PublicSlotError, PublicSlots,
    RailAuthorization, RingPolicy, RingRail, RingTransactData, TransferApproval, TransferLayout,
};
use solana_address::Address;
use solana_message::VersionedMessage;
use solana_sdk_ids::sysvar;
use spr_hasher::primitives::hash_bytes;
use spr_interface::SOL_ASSET_FIELD;
use spr_interface::{instruction::InterfaceTransfer, pda, PROGRAM_ID_PUBKEY};
use spr_transaction::SOL_MINT;
use tokio::sync::OnceCell;
use zolana_ring_client::{
    located_layout, AuditedTransaction, CoSignerPairs, CustomRing, FramedRow, OutputOpening,
    TransactionAudit,
};
use zolana_ring_policy::{
    owner_debits, DebitInput, DebitOutput, DebitTransfer, Member, PublicGross,
};
use zolana_ring_transaction::RingAssets;

use ring_service_core::upstream::TransactionSource;

use ring_audit::{
    shared::Shared,
    utxos::{AuditStore, StoredUtxo},
};

use crate::{
    cosign::{AssetFlow, CoSignError, CoSignRequest, OwnerFlow, Sender},
    cosign_limits::{FrameRead, TransferRead},
    cosign_usage::WalletInputs,
    cosigner::{ApprovedCall, FrameParties, Parties},
    error::RingCosignerError,
};

pub(crate) struct FrameSource<'a> {
    pub(crate) ring: Address,
    message: &'a VersionedMessage,
    approved_transfer: Option<&'a ApprovedCall>,
    sender: Sender,
    decoded: OnceCell<Option<DecodedFrame>>,
}

impl<'a> From<&'a CoSignRequest> for FrameSource<'a> {
    fn from(request: &'a CoSignRequest) -> Self {
        Self {
            ring: request.ring,
            message: &request.message,
            approved_transfer: request.approved_transfer.as_ref(),
            sender: request.sender,
            decoded: OnceCell::new(),
        }
    }
}

/// The one ring transfer the co-signer's signature admits.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
struct RingFrame<'m> {
    tag: u8,
    data: &'m [u8],
    accounts: Vec<Address>,
    /// Empty where the message's own instruction is the transfer.
    approvers: Vec<Approver>,
    /// A wallet message with an instruction outside the frame, one able to fund a deposit leg.
    funded_outside: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct Approver {
    record: Address,
    signer: Address,
}

/// CPI targets appear in the invoking instruction accounts.
struct ResolvedInstruction<'m> {
    position: usize,
    program: Address,
    accounts: Vec<Address>,
    data: &'m [u8],
}

enum DecodedRingCall<'m> {
    Instruction(ResolvedInstruction<'m>),
    /// The program at the approved position calls it.
    Approved {
        approval: TransferApproval,
        approvers: Vec<Approver>,
    },
}

impl<'m> DecodedRingCall<'m> {
    fn decode(message: &'m VersionedMessage, ring: Address) -> Result<Self, RingCosignerError> {
        // Version 1 carries no lookup table, one could hide the ring from the check.
        let VersionedMessage::V1(_) = message else {
            return Err(scope());
        };
        let keys = message.static_account_keys();
        let key = |index: u8| keys.get(usize::from(index)).copied().ok_or_else(scope);
        let policy = CustomRing::new(ring).policy_pda();
        let mut approvals: Vec<(TransferApproval, Approver)> = Vec::new();
        let mut holding = None;
        for (position, instruction) in message.instructions().iter().enumerate() {
            let resolved = ResolvedInstruction {
                position,
                program: key(instruction.program_id_index)?,
                accounts: instruction
                    .accounts
                    .iter()
                    .map(|index| key(*index))
                    .collect::<Result<_, _>>()?,
                data: &instruction.data,
            };
            if !resolved.contains_address(ring) && !resolved.contains_address(PROGRAM_ID_PUBKEY) {
                continue;
            }
            let approval = (resolved.program == ring)
                .then(|| TransferApproval::parse(resolved.data))
                .flatten();
            match approval {
                Some(approval) => {
                    let [named, record, signer] = resolved.accounts[..] else {
                        return Err(scope());
                    };
                    if named != policy {
                        return Err(scope());
                    }
                    approvals.push((approval, Approver { record, signer }));
                }
                None if holding.replace(resolved).is_some() => return Err(scope()),
                None => {}
            }
        }
        let held = holding.ok_or_else(scope)?;
        let Some((approval, _)) = approvals.first() else {
            return Ok(Self::Instruction(held));
        };
        let approval = *approval;
        let calls_ring = held.program != ring
            && held.program != PROGRAM_ID_PUBKEY
            && held.accounts.contains(&ring);
        if !calls_ring
            || usize::from(approval.position) != held.position
            || approvals.iter().any(|(other, _)| *other != approval)
        {
            return Err(scope());
        }
        Ok(Self::Approved {
            approval,
            approvers: approvals
                .into_iter()
                .map(|(_, approver)| approver)
                .collect(),
        })
    }
}

impl ResolvedInstruction<'_> {
    fn contains_address(&self, address: Address) -> bool {
        self.program == address || self.accounts.contains(&address)
    }
}

/// One asset's public legs, a deposit joins the volume and a withdrawal stays gross.
pub(super) struct PublicFlow {
    pub(super) mint: Address,
    /// The field the statement's gross and every note of the mint hash under.
    pub(super) asset: [u8; 32],
    pub(super) deposited: u128,
    pub(super) withdrawn: u128,
}

/// Unknown input refuses, the wallet retries once the auditor ingested the note.
const fn unavailable() -> RingCosignerError {
    RingCosignerError::CoSign(CoSignError::LimitsUnavailable)
}

const fn scope() -> RingCosignerError {
    RingCosignerError::CoSign(CoSignError::MessageScope)
}

impl FrameSource<'_> {
    pub(crate) async fn flows<S: TransactionSource + 'static>(
        &self,
        shared: &Arc<Shared<S>>,
    ) -> Result<FrameRead, RingCosignerError> {
        match self.decoded_frame(shared).await? {
            Some(decoded) => Ok(FrameRead::Transfer(decoded.flows()?)),
            None => Ok(FrameRead::Delegate),
        }
    }

    pub(crate) async fn parties<S: TransactionSource + 'static>(
        &self,
        shared: &Arc<Shared<S>>,
    ) -> Result<FrameParties, RingCosignerError> {
        match self.decoded_frame(shared).await? {
            Some(decoded) => Ok(FrameParties::Transfer(decoded.parties()?)),
            None => Ok(FrameParties::Delegate),
        }
    }

    async fn decoded_frame<S: TransactionSource + 'static>(
        &self,
        shared: &Arc<Shared<S>>,
    ) -> Result<Option<&DecodedFrame>, RingCosignerError> {
        Ok(self
            .decoded
            .get_or_try_init(|| self.decode_frame(shared))
            .await?
            .as_ref())
    }

    async fn decode_frame<S: TransactionSource + 'static>(
        &self,
        shared: &Arc<Shared<S>>,
    ) -> Result<Option<DecodedFrame>, RingCosignerError> {
        let frame = RingFrame::from_source(self)?;
        let service = shared.service(Some(self.ring))?;
        let config = service.served_config().await?.ok_or_else(unavailable)?;
        if frame.tag == tag::AUTHORITY_TRANSFER {
            return Ok(None);
        }
        let rail = InstructionTag::try_from(frame.tag)
            .and_then(|tag| RingRail::of(tag, config.mode))
            .map_err(|_| unavailable())?;
        let parsed = RingTransactData::parse(frame.data, rail).map_err(|_| unavailable())?;
        let data = parsed.data();
        let layout = frame.layout(self.ring, &config.policy, data)?;
        let tree = *frame
            .accounts
            .get(layout.output_tree())
            .ok_or_else(unavailable)?;
        let output_tree_id = shared
            .source
            .tree_id(tree)
            .await
            .map_err(|_| unavailable())?;
        let row = FramedRow {
            parsed: &parsed,
            ring: self.ring,
            auditor: &service.auditor_keypair().pubkey(),
            output_tree_id,
        }
        .row()
        .map_err(|_| unavailable())?;
        let audited = TransactionAudit::new(&row, parsed.audit_stream())
            .run(service.auditor_keypair())
            .map_err(|_| unavailable())?;
        let transfers = &data.interface_transfers;
        let mints = settlement_mints(transfers, frame.window(layout.settlement.clone())?)
            .map(|mint| mint.map(|mint| mint.copied()).map_err(|_| unavailable()))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(DecodedFrame {
            ring: self.ring,
            co_signers: frame.co_signers(self.ring, &layout)?,
            owner_signers: frame
                .window(layout.owners.clone())?
                .iter()
                .map(|owner| identity(owner.as_array()))
                .collect::<Result<_, _>>()?,
            settlements: frame.settlements(&layout, transfers)?,
            public: fold_public_flows(transfers.iter().copied().zip(mints))?,
            approval_bits: data.approval.bits(),
            hidden_sender: data.authorization != RailAuthorization::ConfidentialSigner,
            input_utxos: load_input_utxos(&shared.store(self.ring), &audited).await?,
            assets: shared.due_assets().await,
            audited,
        }))
    }
}

struct DecodedFrame {
    ring: Address,
    input_utxos: InputUtxos,
    assets: RingAssets,
    audited: AuditedTransaction,
    /// In pair order.
    co_signers: Vec<Address>,
    owner_signers: Vec<[u8; 32]>,
    public: Vec<PublicFlow>,
    settlements: PublicAccounts,
    approval_bits: u8,
    /// An input owner signs inside the proof or stays hidden.
    hidden_sender: bool,
}

impl DecodedFrame {
    fn frame_flows(&self) -> FrameFlows<'_> {
        FrameFlows {
            audited: &self.audited,
            input_utxos: &self.input_utxos,
            owner_signers: &self.owner_signers,
            public: &self.public,
            assets: &self.assets,
            ring: self.ring,
        }
    }

    fn flows(&self) -> Result<TransferRead, RingCosignerError> {
        let read = self.frame_flows().read(self.approval_bits)?;
        Ok(TransferRead {
            co_signers: self.co_signers.clone(),
            inputs: WalletInputs {
                nullifiers: self.audited.nullifiers.iter().copied().collect(),
                funding_accounts: self.settlements.funding_accounts.clone(),
            },
            ..read
        })
    }

    fn parties(&self) -> Result<Parties, RingCosignerError> {
        let flows = self.frame_flows();
        let spent = match flows.inputs() {
            Ok(spent) => spent,
            // The proof binds every owner of such a frame into the signer run.
            Err(_) if !self.hidden_sender => flows.entries()?,
            Err(unknown) => return Err(unknown),
        };
        let outputs = flows.outputs()?;
        let senders = flows
            .owner_signers
            .iter()
            .copied()
            .chain(spent.iter().map(|input| input.owner))
            .map(member)
            .collect::<Result<_, _>>()?;
        let moved = outputs
            .iter()
            .map(|output| output.asset)
            .chain(spent.iter().map(|input| input.asset))
            .map(|asset| flows.mint_of(&asset))
            .chain(flows.public.iter().map(|public| Ok(public.mint)))
            .collect::<Result<_, _>>()?;
        Ok(Parties {
            senders,
            recipients: outputs
                .iter()
                .map(|output| member(output.owner))
                .collect::<Result<_, _>>()?,
            destinations: self.settlements.withdrawals.clone(),
            assets: moved,
        })
    }
}

#[derive(Default)]
struct PublicAccounts {
    funding_accounts: BTreeSet<Address>,
    withdrawals: Vec<Address>,
}

impl<'m> RingFrame<'m> {
    /// The signature covers the whole message, debits derive from all of it or it refuses.
    fn from_source(source: &FrameSource<'m>) -> Result<Self, RingCosignerError> {
        let ring = source.ring;
        let is_wallet = matches!(source.sender, Sender::Wallet { .. });
        match DecodedRingCall::decode(source.message, ring)? {
            DecodedRingCall::Instruction(transfer) => {
                let (tag, data) = transfer.data.split_first().ok_or_else(scope)?;
                if source.approved_transfer.is_some()
                    || transfer.program != ring
                    || !matches!(*tag, tag::TRANSFER | tag::AUTHORITY_TRANSFER)
                {
                    return Err(scope());
                }
                Ok(Self {
                    tag: *tag,
                    data,
                    accounts: transfer.accounts,
                    approvers: Vec::new(),
                    funded_outside: is_wallet && source.message.instructions().len() != 1,
                })
            }
            DecodedRingCall::Approved {
                approval,
                approvers,
            } => {
                let call = source.approved_transfer.ok_or_else(scope)?;
                // A call verified under another message's approval is not the frame's.
                if call.approval() != approval {
                    return Err(scope());
                }
                let (tag, data) = call.data().split_first().ok_or_else(scope)?;
                Ok(Self {
                    tag: *tag,
                    data,
                    accounts: call.accounts().to_vec(),
                    funded_outside: is_wallet,
                    approvers,
                })
            }
        }
    }

    /// The one layout the program reads the list with, a second ring auth or a stray prefix slot refuses.
    fn layout(
        &self,
        ring: Address,
        policy: &RingPolicy,
        data: &RingTransactData<'_>,
    ) -> Result<TransferLayout, RingCosignerError> {
        located_layout(data, policy, &pda::ring_auth(&ring).0, self.accounts.iter())
            .map_err(|_| unavailable())
    }

    fn window(&self, window: Range<usize>) -> Result<&[Address], RingCosignerError> {
        self.accounts.get(window).ok_or_else(unavailable)
    }

    /// In pair order, the signer of a `[record, signer]` pair or the approver of a `[record, sysvar]` pair.
    fn co_signers(
        &self,
        ring: Address,
        layout: &TransferLayout,
    ) -> Result<Vec<Address>, RingCosignerError> {
        let ring = CustomRing::new(ring);
        layout
            .co_signer_pairs()
            .map(|(record, signer)| {
                let [record, signer] = *self.window(record..signer + 1)? else {
                    return Err(unavailable());
                };
                let signer = if signer == sysvar::instructions::ID {
                    self.approvers
                        .iter()
                        .find(|approver| approver.record == record)
                        .map(|approver| approver.signer)
                } else {
                    Some(signer)
                };
                signer
                    .filter(|signer| record == ring.co_signer_pda(signer))
                    .ok_or_else(unavailable)
            })
            .collect()
    }

    fn settlements(
        &self,
        layout: &TransferLayout,
        transfers: &[InterfaceTransfer],
    ) -> Result<PublicAccounts, RingCosignerError> {
        let mut accounts = PublicAccounts::default();
        for leg in layout.legs(transfers) {
            match leg.funder {
                // The reserved accounts hold a leg's funds before the message runs.
                Some(_) if self.funded_outside => return Err(scope()),
                Some(index) => {
                    let signer = self.accounts.get(index).ok_or_else(unavailable)?;
                    let [_, source] = leg.asset_and_user(&self.accounts).ok_or_else(unavailable)?;
                    accounts.funding_accounts.extend([*signer, *source]);
                }
                None => {
                    let [_, destination] =
                        leg.asset_and_user(&self.accounts).ok_or_else(unavailable)?;
                    accounts.withdrawals.push(*destination);
                }
            }
        }
        Ok(accounts)
    }
}

/// The program's fold bounds each net to a u64 magnitude, a gross past `u64::MAX` stays exact.
fn fold_public_flows(
    named_legs: impl ExactSizeIterator<Item = (InterfaceTransfer, Option<Address>)>,
) -> Result<Vec<PublicFlow>, RingCosignerError> {
    // 1. Each leg names its mint, the first leg of a mint opens its slot as the fold orders them.
    let mut mints: Vec<(Address, [u8; 32])> = Vec::new();
    let mut legs = Vec::with_capacity(named_legs.len());
    for (transfer, named) in named_legs {
        let mint = named.unwrap_or(SOL_MINT);
        if !mints.iter().any(|(known, _)| *known == mint) {
            let asset = named.map_or(Ok(SOL_ASSET_FIELD), |mint| {
                hash_bytes(mint.as_array()).map_err(|_| unavailable())
            })?;
            mints.push((mint, asset));
        }
        legs.push(Ok(PublicLeg {
            transfer,
            mint: named.map(|mint| mint.to_bytes()),
        }));
    }
    // 2. The canonical fold refuses a net the program refuses, its gross is the withdrawal sum.
    let slots = PublicSlots::fold::<PublicSlotError>(legs).map_err(|_| unavailable())?;
    if slots.len() != mints.len() {
        return Err(unavailable());
    }
    // 3. Deposits are the gross plus the signed net, the net counts a deposit positive.
    mints
        .into_iter()
        .zip(slots.gross().into_iter().zip(slots.amounts()))
        .map(|((mint, asset), (withdrawn, net))| {
            let deposited = i128::try_from(withdrawn)
                .ok()
                .and_then(|gross| gross.checked_add(net))
                .and_then(|deposited| u128::try_from(deposited).ok())
                .ok_or_else(unavailable)?;
            Ok(PublicFlow {
                mint,
                asset,
                deposited,
                withdrawn,
            })
        })
        .collect()
}

/// A public leg has no owner on the frame, it joins the first sender or a no-spend frame's ring tag.
pub(super) struct OwnerFlows<'a> {
    pub(super) inputs: &'a [DebitInput],
    pub(super) outputs: &'a [DebitOutput],
    pub(super) owner_signers: &'a [[u8; 32]],
    pub(super) public: &'a [PublicFlow],
    /// Only ring caps read a public leg, the tag answers for no owner cap.
    pub(super) no_spend_owner: Member,
}

impl OwnerFlows<'_> {
    /// One row per nonzero debit or public leg, each owner and asset once.
    pub(super) fn rows(
        self,
        mint_of: impl Fn(&[u8; 32]) -> Result<Address, RingCosignerError>,
    ) -> Result<Vec<OwnerFlow>, RingCosignerError> {
        // Only an input owner holds a nonzero debit, the proof binds each to the rail's senders.
        let senders: Vec<[u8; 32]> = self
            .inputs
            .iter()
            .map(|input| input.owner)
            .chain(self.owner_signers.iter().copied())
            .collect();
        let public_gross: Vec<PublicGross> = self
            .public
            .iter()
            .map(|public| PublicGross {
                asset: public.asset,
                gross: public.withdrawn,
            })
            .collect();
        let assets: Vec<[u8; 32]> = self
            .outputs
            .iter()
            .map(|output| output.asset)
            .chain(self.inputs.iter().map(|input| input.asset))
            .chain(public_gross.iter().map(|public| public.asset))
            .collect();
        // The frame names no payer of an exit, so each owner exits up to all that leaves.
        let leaving = self.leaving(&mint_of)?;
        let mut flows = owner_debits(&DebitTransfer {
            senders: &senders,
            assets: &assets,
            inputs: self.inputs,
            outputs: self.outputs,
            public_gross: &public_gross,
        })
        .iter()
        .map(|debit| {
            let asset = mint_of(&debit.asset)?;
            let left = leaving.get(&asset).copied().unwrap_or_default();
            Ok(OwnerFlow {
                owner: member(debit.owner)?,
                flow: AssetFlow {
                    asset,
                    debit: debit.debit,
                    charged_outflow: debit.charged_outflow,
                    exiting: debit.charged_outflow.min(left),
                    deposited: 0,
                    withdrawn: 0,
                },
            })
        })
        .collect::<Result<Vec<_>, RingCosignerError>>()?;
        for public in self.public {
            let owner = senders
                .first()
                .map_or(Ok(self.no_spend_owner), |sender| member(*sender))?;
            let joined = flows
                .iter()
                .position(|flow| flow.flow.asset == public.mint && flow.owner == owner);
            let row = match joined {
                Some(row) => row,
                None => {
                    flows.push(OwnerFlow {
                        owner,
                        flow: AssetFlow {
                            asset: public.mint,
                            debit: 0,
                            charged_outflow: 0,
                            exiting: 0,
                            deposited: 0,
                            withdrawn: 0,
                        },
                    });
                    flows.len() - 1
                }
            };
            flows[row].flow.deposited = public.deposited;
            flows[row].flow.withdrawn = public.withdrawn;
        }
        Ok(flows)
    }

    /// An asset with no exit and no withdrawal has no entry.
    fn leaving(
        &self,
        mint_of: impl Fn(&[u8; 32]) -> Result<Address, RingCosignerError>,
    ) -> Result<BTreeMap<Address, u128>, RingCosignerError> {
        let mut leaving = BTreeMap::<Address, u128>::new();
        let mut leave = |mint: Address, amount: u128| {
            let total = leaving.entry(mint).or_default();
            *total = total.saturating_add(amount);
        };
        for public in self.public.iter().filter(|public| public.withdrawn != 0) {
            leave(public.mint, public.withdrawn);
        }
        let exits = self
            .outputs
            .iter()
            .filter(|output| !output.ring && output.amount != 0);
        for exit in exits {
            // A public leg names its mint, the registry answers for an exit the frame's notes fund.
            let named = self.public.iter().find(|public| public.asset == exit.asset);
            let mint = named.map_or_else(|| mint_of(&exit.asset), |public| Ok(public.mint))?;
            leave(mint, exit.amount.into());
        }
        Ok(leaving)
    }
}

type InputUtxos = HashMap<[u8; 32], ([u8; 32], StoredUtxo)>;

async fn load_input_utxos(
    store: &AuditStore,
    audited: &AuditedTransaction,
) -> Result<InputUtxos, RingCosignerError> {
    Ok(store.utxos_by_nullifiers(&audited.nullifiers).await?)
}

struct FrameFlows<'a> {
    audited: &'a AuditedTransaction,
    input_utxos: &'a InputUtxos,
    /// Public signers screened on a transfer with no UTXO spend.
    owner_signers: &'a [[u8; 32]],
    public: &'a [PublicFlow],
    assets: &'a RingAssets,
    ring: Address,
}

impl FrameFlows<'_> {
    fn read(&self, approval_bits: u8) -> Result<TransferRead, RingCosignerError> {
        let inputs = self.inputs()?;
        let moved = OwnerFlows {
            inputs: &inputs,
            outputs: &self.outputs()?,
            owner_signers: self.owner_signers,
            public: self.public,
            no_spend_owner: Member::owner_tag(self.ring.as_array()).map_err(|_| unavailable())?,
        };
        Ok(TransferRead {
            flows: moved.rows(|asset| self.mint_of(asset))?,
            spends_utxo: !inputs.is_empty(),
            approval_bits: Some(approval_bits),
            co_signers: Vec::new(),
            inputs: WalletInputs::default(),
        })
    }

    /// Proof `R` must match resolved UTXOs plus entry records.
    fn inputs(&self) -> Result<Vec<DebitInput>, RingCosignerError> {
        let audited = self.audited;
        let mut inputs = Vec::new();
        for nullifier in &audited.nullifiers {
            if let Some((_, stored)) = self.input_utxos.get(nullifier) {
                inputs.push(DebitInput {
                    owner: identity(&stored.utxo.owner_key)?,
                    asset: stored.utxo.asset,
                    amount: stored.utxo.amount,
                });
            }
        }
        inputs.extend(self.entries()?);
        if inputs.len() == usize::from(audited.real_inputs) {
            Ok(inputs)
        } else {
            Err(unavailable())
        }
    }

    /// The frame's proven entry evidence, a default-ring note holds no index row.
    fn entries(&self) -> Result<Vec<DebitInput>, RingCosignerError> {
        self.audited
            .entries
            .iter()
            .map(|entry| {
                Ok(DebitInput {
                    owner: identity(&entry.owner_key)?,
                    asset: entry.asset,
                    amount: entry.amount,
                })
            })
            .collect()
    }

    /// A slot with no proven record could return funds, the outflow stays unknown.
    fn outputs(&self) -> Result<Vec<DebitOutput>, RingCosignerError> {
        if self.audited.unopened().is_some() {
            return Err(unavailable());
        }
        let mut outputs = Vec::new();
        for output in &self.audited.outputs {
            let (ring, utxo) = match &output.opening {
                OutputOpening::Dummy => continue,
                OutputOpening::Ring { utxo, .. } => (true, utxo),
                OutputOpening::Exit(utxo) => (false, utxo),
            };
            outputs.push(DebitOutput {
                ring,
                owner: identity(&utxo.owner_key)?,
                asset: utxo.asset,
                amount: utxo.amount,
            });
        }
        Ok(outputs)
    }

    fn mint_of(&self, asset: &[u8; 32]) -> Result<Address, RingCosignerError> {
        self.public
            .iter()
            .find(|public| public.asset == *asset)
            .map(|public| public.mint)
            .or_else(|| self.assets.by_field(asset).map(|mint| mint.asset))
            .ok_or_else(unavailable)
    }
}

fn identity(owner_key: &[u8; 32]) -> Result<[u8; 32], RingCosignerError> {
    Member::owner_tag(owner_key)
        .map(|member| *member.as_bytes())
        .map_err(|_| unavailable())
}

fn member(owner: [u8; 32]) -> Result<Member, RingCosignerError> {
    Member::from_bytes(owner).map_err(|_| unavailable())
}

#[cfg(test)]
#[path = "frame_flows_tests.rs"]
mod frame_flows_tests;

#[cfg(test)]
mod tests {
    use solana_instruction::{AccountMeta, Instruction};
    use spr_client::{compile_message, ComputeBudgetConfig};
    use zolana_ring_client::rpc::ApprovedTransfer;
    use zolana_ring_client::ApprovalEncode;

    use super::*;
    use crate::cosigner::ApprovedCall;

    const RING: Address = Address::new_from_array([0x11; 32]);
    const PAYER: Address = Address::new_from_array([0x22; 32]);
    const OTHER_PROGRAM: Address = Address::new_from_array([0x33; 32]);

    fn ring_instruction(tag: u8) -> Instruction {
        Instruction {
            program_id: RING,
            accounts: vec![AccountMeta::new(PAYER, true)],
            data: vec![tag, 1, 2],
        }
    }

    fn message(instructions: &[Instruction]) -> VersionedMessage {
        compile_message(
            &PAYER,
            instructions,
            solana_hash::Hash::default(),
            ComputeBudgetConfig::new(1),
        )
        .expect("message")
    }

    fn direct(message: &VersionedMessage) -> FrameSource<'_> {
        FrameSource {
            ring: RING,
            message,
            approved_transfer: None,
            sender: Sender::Wallet {
                last_valid_block_height: 0,
            },
            decoded: OnceCell::new(),
        }
    }

    fn refuses_scope(instructions: &[Instruction]) {
        assert!(matches!(
            RingFrame::from_source(&direct(&message(instructions))).err(),
            Some(RingCosignerError::CoSign(CoSignError::MessageScope))
        ));
    }

    /// A gross past `u64::MAX` under a valid net passes exact, an aggregate the program refuses refuses here.
    #[test]
    fn a_gross_past_u64_passes_and_an_invalid_aggregate_refuses() {
        let deposit = |amount| InterfaceTransfer::SolDeposit { amount };
        let withdrawal = |amount| InterfaceTransfer::SolWithdrawal { amount };
        let fold = |transfers: &[InterfaceTransfer]| {
            fold_public_flows(transfers.iter().map(|transfer| (*transfer, None)))
        };
        let past_u64 = u128::from(u64::MAX) + 1;
        for (transfers, deposited, withdrawn) in [
            (
                [withdrawal(u64::MAX), deposit(u64::MAX), withdrawal(1)],
                u128::from(u64::MAX),
                past_u64,
            ),
            (
                [deposit(u64::MAX), withdrawal(u64::MAX), deposit(1)],
                past_u64,
                u128::from(u64::MAX),
            ),
        ] {
            let flows = fold(&transfers).expect("a valid net");
            assert_eq!(flows.len(), 1);
            assert_eq!(
                (flows[0].deposited, flows[0].withdrawn),
                (deposited, withdrawn)
            );
        }
        for invalid in [
            vec![withdrawal(u64::MAX), withdrawal(1)],
            vec![deposit(5), withdrawal(5)],
        ] {
            assert!(matches!(
                fold(&invalid),
                Err(RingCosignerError::CoSign(CoSignError::LimitsUnavailable))
            ));
        }
    }

    const VECTOR: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/rpc/owner_debits.json"
    );

    /// Two rows of one owner aggregate, an exit leaves, a credit never moves, a public-funded transfer joins its signer.
    fn vector_cases() -> serde_json::Value {
        let field = |byte: u8| hex::encode(right_aligned(byte));
        let input = |owner: u8, asset: u8, amount: u64| serde_json::json!({"owner": field(owner), "asset": field(asset), "amount": amount});
        let output = |ring: bool, owner: u8, asset: u8, amount: u64| serde_json::json!({"ring": ring, "owner": field(owner), "asset": field(asset), "amount": amount});
        let public = |asset: u8, deposited: u64, withdrawn: u64| serde_json::json!({"mint": hex::encode(mint_of_field(asset)), "asset": field(asset), "deposited": deposited, "withdrawn": withdrawn});
        serde_json::json!([
            {"name": "one owner keeps change", "inputs": [input(1, 7, 30), input(1, 7, 20)], "outputs": [output(true, 2, 7, 15), output(true, 1, 7, 35)], "ownerSigners": [field(1)], "public": []},
            {"name": "an exit to the owner leaves the ring", "inputs": [input(1, 7, 30)], "outputs": [output(false, 1, 7, 30)], "ownerSigners": [field(1)], "public": [public(7, 0, 30)]},
            {"name": "a credit of another owner never moves", "inputs": [input(1, 7, 30), input(2, 7, 10)], "outputs": [output(true, 2, 7, 25), output(true, 3, 7, 15)], "ownerSigners": [field(1), field(2)], "public": []},
            {"name": "two assets of two owners", "inputs": [input(1, 7, 30), input(2, 8, 10)], "outputs": [output(true, 3, 7, 30), output(true, 3, 8, 10)], "ownerSigners": [field(1), field(2)], "public": []},
            {"name": "a public funded transfer joins its signer", "inputs": [], "outputs": [output(true, 3, 7, 40)], "ownerSigners": [field(1)], "public": [public(7, 40, 0)]}
        ])
    }

    fn right_aligned(byte: u8) -> [u8; 32] {
        let mut field = [0; 32];
        field[31] = byte;
        field
    }

    fn mint_of_field(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn bytes32(value: &serde_json::Value) -> [u8; 32] {
        hex::decode(value.as_str().expect("hex"))
            .expect("hex")
            .try_into()
            .expect("32 bytes")
    }

    fn rows_of(case: &serde_json::Value) -> Vec<serde_json::Value> {
        let inputs: Vec<DebitInput> = case["inputs"]
            .as_array()
            .expect("inputs")
            .iter()
            .map(|input| DebitInput {
                owner: bytes32(&input["owner"]),
                asset: bytes32(&input["asset"]),
                amount: input["amount"].as_u64().expect("amount"),
            })
            .collect();
        let outputs: Vec<DebitOutput> = case["outputs"]
            .as_array()
            .expect("outputs")
            .iter()
            .map(|output| DebitOutput {
                ring: output["ring"].as_bool().expect("ring"),
                owner: bytes32(&output["owner"]),
                asset: bytes32(&output["asset"]),
                amount: output["amount"].as_u64().expect("amount"),
            })
            .collect();
        let owner_signers: Vec<[u8; 32]> = case["ownerSigners"]
            .as_array()
            .expect("signers")
            .iter()
            .map(bytes32)
            .collect();
        let public: Vec<PublicFlow> = case["public"]
            .as_array()
            .expect("public")
            .iter()
            .map(|flow| PublicFlow {
                mint: Address::new_from_array(bytes32(&flow["mint"])),
                asset: bytes32(&flow["asset"]),
                deposited: flow["deposited"].as_u64().expect("deposited").into(),
                withdrawn: flow["withdrawn"].as_u64().expect("withdrawn").into(),
            })
            .collect();
        OwnerFlows {
            inputs: &inputs,
            outputs: &outputs,
            owner_signers: &owner_signers,
            public: &public,
            no_spend_owner: Member::from_bytes([0xee; 32]).expect("tag"),
        }
        .rows(|asset| Ok(Address::new_from_array([asset[31]; 32])))
        .expect("rows")
        .into_iter()
        .map(|row| {
            serde_json::json!({
                "owner": hex::encode(row.owner.as_bytes()),
                "mint": hex::encode(row.flow.asset.to_bytes()),
                "debit": row.flow.charged_outflow,
                "deposited": row.flow.deposited,
                "withdrawn": row.flow.withdrawn,
            })
        })
        .collect()
    }

    /// `UPDATE_RING_VECTORS=1` rewrites the file.
    #[test]
    fn the_owner_debits_vector_holds() {
        let cases: Vec<serde_json::Value> = vector_cases()
            .as_array()
            .expect("cases")
            .iter()
            .map(|case| {
                let mut case = case.clone();
                case["flows"] = serde_json::Value::Array(rows_of(&case));
                case
            })
            .collect();
        let built = serde_json::json!({ "cases": cases });
        if std::env::var_os("UPDATE_RING_VECTORS").is_some() {
            let pretty = serde_json::to_string_pretty(&built).expect("json");
            std::fs::write(VECTOR, pretty + "\n").expect("vector");
        }
        let pinned: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(VECTOR).expect("vector")).expect("json");
        assert_eq!(built, pinned);
    }

    const LAYOUT_VECTOR: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/proof/transfer-layout.json"
    );

    /// One case of the shared vector, its ring program is `RING`.
    struct LayoutCase {
        name: String,
        data: Vec<u8>,
        policy: RingPolicy,
        accounts: Vec<Address>,
        windows: serde_json::Value,
    }

    fn layout_cases() -> Vec<LayoutCase> {
        let vector: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(LAYOUT_VECTOR).expect("vector"))
                .expect("json");
        let bytes = |value: &serde_json::Value| hex::decode(value.as_str().expect("hex")).unwrap();
        vector["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .map(|case| LayoutCase {
                name: case["name"].as_str().expect("name").to_owned(),
                data: bytes(&case["data"]),
                policy: bytemuck::pod_read_unaligned(&bytes(&case["ring_policy"])),
                accounts: case["accounts"]
                    .as_array()
                    .expect("accounts")
                    .iter()
                    .map(|account| account["address"].as_str().unwrap().parse().unwrap())
                    .collect(),
                windows: case["windows"].clone(),
            })
            .collect()
    }

    fn range(span: &serde_json::Value) -> Range<usize> {
        let bound = |index: usize| span[index].as_u64().expect("bound") as usize;
        bound(0)..bound(1)
    }

    impl LayoutCase {
        fn named(name: &str) -> Self {
            layout_cases()
                .into_iter()
                .find(|case| case.name == name)
                .expect("case")
        }

        fn frame(&self, accounts: Vec<Address>) -> RingFrame<'_> {
            RingFrame {
                tag: self.data[0],
                data: &self.data[1..],
                accounts,
                approvers: Vec::new(),
                funded_outside: false,
            }
        }

        fn parsed(&self) -> custom_ring_interface::ParsedTransact<'_> {
            let rail = InstructionTag::try_from(self.data[0])
                .and_then(|tag| RingRail::of(tag, self.policy.mode()?))
                .expect("rail");
            RingTransactData::parse(&self.data[1..], rail).expect("frame")
        }

        fn layout(&self, accounts: Vec<Address>) -> Result<TransferLayout, RingCosignerError> {
            self.frame(accounts)
                .layout(RING, &self.policy, self.parsed().data())
        }
    }

    #[test]
    fn the_frame_reader_cuts_the_windows_of_the_shared_layout_vector() {
        for case in layout_cases() {
            let frame = case.frame(case.accounts.clone());
            let parsed = case.parsed();
            let transfers = &parsed.data().interface_transfers;
            let layout = frame
                .layout(RING, &case.policy, parsed.data())
                .expect(&case.name);
            let windows = &case.windows;
            assert_eq!(
                layout.co_signers,
                range(&windows["co_signers"]),
                "{}",
                case.name
            );
            assert_eq!(layout.owners, range(&windows["owners"]), "{}", case.name);
            let pinned = windows["legs"].as_array().expect("legs");
            let legs: Vec<_> = layout.legs(transfers).collect();
            assert_eq!(legs.len(), pinned.len(), "{}", case.name);
            let mut withdrawn = Vec::new();
            let mut funding_accounts = BTreeSet::new();
            for (leg, pinned) in legs.iter().zip(pinned) {
                let funder = pinned["funder"].as_u64().map(|funder| funder as usize);
                assert_eq!(leg.accounts, range(&pinned["accounts"]), "{}", case.name);
                assert_eq!(leg.funder, funder, "{}", case.name);
                let user =
                    range(&pinned["accounts"]).start + if leg.transfer.is_spl() { 3 } else { 1 };
                match funder {
                    Some(index) => {
                        funding_accounts.extend([case.accounts[index], case.accounts[user]]);
                    }
                    None => withdrawn.push(case.accounts[user]),
                }
            }
            let accounts = frame
                .settlements(&layout, transfers)
                .expect("settlement accounts");
            assert_eq!(accounts.funding_accounts, funding_accounts, "{}", case.name);
            assert_eq!(accounts.withdrawals, withdrawn, "{}", case.name);
        }
    }

    #[test]
    fn a_second_ring_auth_or_a_stray_prefix_account_refuses_the_layout() {
        let stray = Address::new_from_array([0x77; 32]);
        for case in layout_cases() {
            let spp = case.windows["spp"].as_u64().expect("spp") as usize;
            let ring_auth = case.accounts[case.windows["ring_config"].as_u64().unwrap() as usize];
            let refused = |accounts: Vec<Address>| {
                matches!(
                    case.layout(accounts),
                    Err(RingCosignerError::CoSign(CoSignError::LimitsUnavailable))
                )
            };
            assert!(!refused(case.accounts.clone()), "{}", case.name);
            for copy in [TransferLayout::RING + 1, case.accounts.len()] {
                let mut twice = case.accounts.clone();
                twice.insert(copy, ring_auth);
                assert!(refused(twice), "{}", case.name);
            }
            let mut missing = case.accounts.clone();
            missing.retain(|account| *account != ring_auth);
            assert!(refused(missing), "{}", case.name);
            // A delegate frame reads one more slot as the mint of a permanent delegate.
            if case.data[0] == tag::TRANSFER {
                let mut odd = case.accounts.clone();
                odd.insert(spp, stray);
                assert!(refused(odd), "{}", case.name);
            }
        }
    }

    #[test]
    fn only_a_pair_of_the_co_signer_window_names_a_co_signer() {
        let case = LayoutCase::named("confidential signer with a co-signer");
        let layout = case.layout(case.accounts.clone()).expect("layout");
        let ring = CustomRing::new(RING);
        let record = ring.co_signer_pda(&CO_SIGNER);
        let mut accounts = case.accounts.clone();
        accounts[layout.co_signers.start] = record;
        accounts[layout.co_signers.start + 1] = CO_SIGNER;
        // A matching pair in the owner run is no co-signer of the frame.
        accounts[layout.owners.start] = ring.co_signer_pda(&OTHER_PROGRAM);
        accounts[layout.owners.start + 1] = OTHER_PROGRAM;
        let signed = case.frame(accounts.clone());
        assert_eq!(signed.co_signers(RING, &layout).expect("pair"), [CO_SIGNER]);

        accounts[layout.co_signers.start + 1] = sysvar::instructions::ID;
        let mut called = case.frame(accounts);
        assert!(called.co_signers(RING, &layout).is_err());
        called.approvers.push(Approver {
            record,
            signer: CO_SIGNER,
        });
        assert_eq!(
            called.co_signers(RING, &layout).expect("approver"),
            [CO_SIGNER]
        );

        // The vector's record is no PDA of its signer.
        let foreign = case.frame(case.accounts.clone());
        assert!(foreign.co_signers(RING, &layout).is_err());
    }

    #[test]
    fn a_wallet_deposit_beside_another_instruction_refuses() {
        let case = LayoutCase::named("deposit and withdrawal legs");
        let parsed = case.parsed();
        let transfer = Instruction {
            program_id: RING,
            accounts: case
                .accounts
                .iter()
                .map(|account| AccountMeta::new(*account, false))
                .collect(),
            data: case.data.clone(),
        };
        let funder = case.windows["legs"][0]["funder"].as_u64().expect("funder") as usize;
        let funding = Instruction {
            program_id: OTHER_PROGRAM,
            accounts: vec![
                AccountMeta::new(PAYER, true),
                AccountMeta::new(case.accounts[funder], false),
            ],
            data: vec![2],
        };
        let settled = |sender, instructions: &[Instruction]| {
            let message = message(instructions);
            let source = FrameSource {
                sender,
                ..direct(&message)
            };
            let frame = RingFrame::from_source(&source)?;
            let layout = frame.layout(RING, &case.policy, parsed.data())?;
            frame
                .settlements(&layout, &parsed.data().interface_transfers)
                .map(|accounts| accounts.funding_accounts)
        };
        let wallet = Sender::Wallet {
            last_valid_block_height: 0,
        };
        assert!(settled(wallet, std::slice::from_ref(&transfer)).is_ok());
        for instructions in [
            [funding.clone(), transfer.clone()],
            [transfer.clone(), funding],
        ] {
            assert!(matches!(
                settled(wallet, &instructions),
                Err(RingCosignerError::CoSign(CoSignError::MessageScope))
            ));
            assert!(settled(Sender::Relay, &instructions).is_ok());
        }
    }

    #[test]
    fn a_wallet_approved_deposit_inside_a_wrapper_program_refuses() {
        let case = LayoutCase::named("deposit and withdrawal legs");
        let parsed = case.parsed();
        let funder = case.windows["legs"][0]["funder"].as_u64().expect("funder") as usize;
        let transfer = Instruction {
            program_id: RING,
            accounts: case
                .accounts
                .iter()
                .map(|account| AccountMeta::new(*account, false))
                .collect(),
            data: case.data.clone(),
        };
        let wrapper = Instruction {
            program_id: OTHER_PROGRAM,
            accounts: vec![
                AccountMeta::new(PAYER, true),
                AccountMeta::new(case.accounts[funder], false),
                AccountMeta::new_readonly(RING, false),
            ],
            data: vec![9],
        };
        let call = approved(0, &transfer);
        let wrapped = message(&[wrapper, approval(0, &transfer)]);
        let settle = |sender| {
            let source = FrameSource {
                sender,
                approved_transfer: Some(&call),
                ..direct(&wrapped)
            };
            let frame = RingFrame::from_source(&source)?;
            let layout = frame.layout(RING, &case.policy, parsed.data())?;
            frame.settlements(&layout, &parsed.data().interface_transfers)
        };
        assert!(matches!(
            settle(Sender::Wallet {
                last_valid_block_height: 0,
            }),
            Err(RingCosignerError::CoSign(CoSignError::MessageScope))
        ));
        assert!(settle(Sender::Relay).is_ok());

        let shielded = LayoutCase::named("confidential signer with a co-signer");
        let shielded_parsed = shielded.parsed();
        let shielded_ix = Instruction {
            program_id: RING,
            accounts: shielded
                .accounts
                .iter()
                .map(|account| AccountMeta::new(*account, false))
                .collect(),
            data: shielded.data.clone(),
        };
        let shielded_call = approved(0, &shielded_ix);
        let shielded_msg = message(&[caller(RING), approval(0, &shielded_ix)]);
        let shielded_source = FrameSource {
            approved_transfer: Some(&shielded_call),
            ..direct(&shielded_msg)
        };
        let shielded_frame = RingFrame::from_source(&shielded_source).expect("shielded frame");
        let shielded_layout = shielded_frame
            .layout(RING, &shielded.policy, shielded_parsed.data())
            .expect("layout");
        assert!(shielded_frame
            .settlements(
                &shielded_layout,
                &shielded_parsed.data().interface_transfers
            )
            .is_ok());
    }

    #[tokio::test]
    async fn a_cold_co_signer_resolves_a_newly_registered_spl_mint() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use ring_audit::{shared::SharedInit, wallet_snapshots::WalletSnapshotLimits};
        use ring_service_core::{
            clock::Clock,
            database::ServiceStore,
            keys::KeySource,
            origins::CorsOrigins,
            upstream::{
                MergeAuditRequest, RecordsTip, RingConfiguration, RingFrame as UpstreamRingFrame,
                RingHistoryPage, TransactionPage,
            },
        };
        use ring_writer::record_update::ReaderGrantStore;
        use solana_signature::Signature;
        use spr_client::{ClientError, GetShieldedTransactionsByTagsResponse, ShieldedTransaction};
        use spr_keypair::{ViewingKey, X25519Keypair};
        use spr_transaction::Mint;
        use zolana_ring_client::{
            rpc::RingChainStatus, AuditError, AuditStreamEncryptor, FrameEncode, MergeAuditPage,
            RingError, RingIndexerError, RingOrigin,
        };
        use zolana_ring_indexer::rpc::{
            GetStorageMemberOpeningsRequest, GetStorageMemberOpeningsResponse,
            GetStorageMemberRecordsRequest, GetStorageMemberRecordsResponse,
        };
        use zolana_ring_keys::AuditEvidence;

        struct ColdAssetSource {
            config: RingConfiguration,
            mint: Address,
            asset_reads: AtomicUsize,
        }

        impl TransactionSource for ColdAssetSource {
            async fn transactions_by_tag(
                &self,
                _request: TransactionPage,
            ) -> Result<GetShieldedTransactionsByTagsResponse, ClientError> {
                unreachable!("unused")
            }

            async fn ring_frame(
                &self,
                _frame: UpstreamRingFrame,
            ) -> Result<Vec<ShieldedTransaction>, ClientError> {
                unreachable!("unused")
            }

            async fn ring_history(
                &self,
                _request: RingHistoryPage,
            ) -> Result<GetShieldedTransactionsByTagsResponse, ClientError> {
                unreachable!("unused")
            }

            async fn merge_audit_page<'a>(
                &'a self,
                _request: MergeAuditRequest<'a>,
            ) -> Result<MergeAuditPage, AuditError> {
                unreachable!("unused")
            }

            async fn transaction_origin(
                &self,
                _signature: Signature,
                _event_index: u16,
                _ring: Address,
            ) -> Result<RingOrigin, AuditError> {
                unreachable!("unused")
            }

            async fn ring_config(
                &self,
                ring: Address,
            ) -> Result<Option<RingConfiguration>, ClientError> {
                Ok((ring == RING).then_some(self.config))
            }

            async fn ring_chain_status(
                &self,
                _ring: Address,
            ) -> Result<RingChainStatus, ClientError> {
                unreachable!("unused")
            }

            async fn slot(&self) -> Result<u64, ClientError> {
                Ok(1)
            }

            async fn records_root(&self, _ring: Address) -> Result<RecordsTip, ClientError> {
                unreachable!("unused")
            }

            async fn storage_member_openings(
                &self,
                _request: GetStorageMemberOpeningsRequest,
            ) -> Result<GetStorageMemberOpeningsResponse, RingIndexerError> {
                unreachable!("unused")
            }

            async fn storage_member_records(
                &self,
                _request: GetStorageMemberRecordsRequest,
            ) -> Result<GetStorageMemberRecordsResponse, RingIndexerError> {
                unreachable!("unused")
            }

            async fn is_mint_delegate(
                &self,
                _mint: Address,
                _signer: Address,
            ) -> Result<bool, ClientError> {
                Ok(false)
            }

            async fn upgrade_authority(
                &self,
                _program: Address,
            ) -> Result<Option<Address>, ClientError> {
                Ok(None)
            }

            async fn health(&self) -> Result<(), ClientError> {
                Ok(())
            }

            async fn genesis_hash(&self) -> Result<[u8; 32], ClientError> {
                Ok([1; 32])
            }

            async fn ring_assets(&self) -> Result<RingAssets, ClientError> {
                self.asset_reads.fetch_add(1, Ordering::Relaxed);
                Ok(RingAssets::new([Mint::new(self.mint, 6)]).expect("assets"))
            }

            async fn tree_id(&self, _tree: Address) -> Result<u16, RingError> {
                Ok(1)
            }
        }

        let case = LayoutCase::named("confidential signer");
        let auditor = X25519Keypair::from_bytes(&[0x41; 32]);
        let mut policy = case.policy;
        policy.auditor_pubkey = *auditor.pubkey().as_bytes();
        let spl_mint = Address::new_from_array([0x77; 32]);
        let spl_field = RingAssets::new([Mint::new(spl_mint, 6)])
            .expect("assets")
            .fields()
            .find(|(_, mint)| mint.asset == spl_mint)
            .expect("spl asset")
            .0;

        let parsed = case.parsed();
        let tx_viewing_key = ViewingKey::new();
        let recipient_keys: Vec<[u8; 32]> = (0..parsed.data().outputs.len())
            .map(|_| ViewingKey::new().pubkey().u())
            .collect();
        let encrypted = AuditStreamEncryptor {
            layout: parsed.audit_stream(),
            tx_viewing_key: &tx_viewing_key,
            salt: parsed.data().salt,
            real_inputs: 0,
            evidence: AuditEvidence::None,
            recipient_keys,
            voucher: None,
        }
        .encrypt(&auditor.pubkey())
        .expect("encrypt audit stream");
        let mut framed = parsed.data().clone();
        framed.tx_viewing_u = &encrypted.eph_u;
        framed.envelope = &encrypted.envelope;
        framed.recipient_keys = &encrypted.keys;
        let mut frame_data = vec![case.data[0]];
        frame_data.extend(framed.encode().expect("encode frame"));

        let shared = Arc::new(
            SharedInit {
                source: ColdAssetSource {
                    config: RingConfiguration {
                        auditor_pubkey: auditor.pubkey(),
                        mode: policy.mode().expect("mode"),
                        policy,
                    },
                    mint: spl_mint,
                    asset_reads: AtomicUsize::new(0),
                },
                genesis_hash: [1; 32],
                service: Address::default(),
                keys: KeySource::Local {
                    ring: RING,
                    auditor,
                },
                clock: Clock::Fixed(1_700_000_000),
                origins: CorsOrigins::default(),
                store: ServiceStore::internal().await.expect("store"),
                snapshot_limits: WalletSnapshotLimits::default(),
                reader_grants: ReaderGrantStore::Tree,
                grant_rows: None,
            }
            .build()
            .await
            .expect("shared"),
        );

        let transfer = Instruction {
            program_id: RING,
            accounts: case
                .accounts
                .iter()
                .map(|account| AccountMeta::new(*account, false))
                .collect(),
            data: frame_data,
        };
        let compiled = message(&[transfer]);
        let source = direct(&compiled);
        let decoded = source
            .decode_frame(&shared)
            .await
            .expect("decoded")
            .expect("transfer frame");

        assert_eq!(shared.source.asset_reads.load(Ordering::Relaxed), 1);
        assert_eq!(
            decoded.frame_flows().mint_of(&spl_field).expect("spl mint"),
            spl_mint
        );
    }

    #[test]
    fn one_transfer_alone_is_the_frame() {
        let transfer = ring_instruction(tag::TRANSFER);
        let unrelated = Instruction {
            program_id: OTHER_PROGRAM,
            accounts: vec![AccountMeta::new(PAYER, true)],
            data: vec![9],
        };
        for instructions in [
            vec![transfer.clone()],
            vec![unrelated.clone(), transfer.clone()],
            vec![transfer.clone(), unrelated],
        ] {
            let message = message(&instructions);
            let frame = RingFrame::from_source(&direct(&message)).expect("one transfer");
            assert_eq!(frame.tag, tag::TRANSFER);
            assert_eq!(frame.data, [1, 2]);
        }
    }

    const CO_SIGNER: Address = Address::new_from_array([0x55; 32]);

    fn record() -> AccountMeta {
        AccountMeta::new_readonly(CustomRing::new(RING).co_signer_pda(&CO_SIGNER), false)
    }

    /// The transfer with `second` after the co-signer's record.
    fn co_signed_transfer(second: AccountMeta) -> Instruction {
        Instruction {
            accounts: vec![AccountMeta::new(PAYER, true), record(), second],
            ..ring_instruction(tag::TRANSFER)
        }
    }

    fn called_transfer() -> Instruction {
        co_signed_transfer(AccountMeta::new_readonly(sysvar::instructions::ID, false))
    }

    fn committing(position: u8, transfer: &Instruction) -> TransferApproval {
        let digest = TransferApproval::digest(
            &RING,
            &transfer.data,
            transfer.accounts.iter().map(|account| &account.pubkey),
        )
        .expect("digest");
        TransferApproval { position, digest }
    }

    fn approved(position: u8, transfer: &Instruction) -> ApprovedCall {
        let named = ApprovedTransfer {
            data: transfer.data.clone().into(),
            accounts: transfer
                .accounts
                .iter()
                .map(|account| account.pubkey.into())
                .collect(),
        };
        ApprovedCall::committed(RING, committing(position, transfer), named).expect("committed")
    }

    fn approval(position: u8, transfer: &Instruction) -> Instruction {
        Instruction {
            program_id: RING,
            accounts: vec![
                AccountMeta::new_readonly(CustomRing::new(RING).policy_pda(), false),
                record(),
                AccountMeta::new_readonly(CO_SIGNER, true),
            ],
            data: committing(position, transfer).encode().to_vec(),
        }
    }

    /// A program able to call `target`.
    fn caller(target: Address) -> Instruction {
        Instruction {
            program_id: OTHER_PROGRAM,
            accounts: vec![
                AccountMeta::new(PAYER, true),
                AccountMeta::new_readonly(target, false),
            ],
            data: vec![9],
        }
    }

    fn approved_frame<'m>(
        message: &'m VersionedMessage,
        approved_transfer: Option<&'m ApprovedCall>,
    ) -> Result<RingFrame<'m>, RingCosignerError> {
        let source = FrameSource {
            approved_transfer,
            ..direct(message)
        };
        RingFrame::from_source(&source)
    }

    #[test]
    fn an_approved_call_reads_as_the_frame_of_its_direct_form() {
        let signed = co_signed_transfer(AccountMeta::new_readonly(CO_SIGNER, true));
        let signed_message = message(std::slice::from_ref(&signed));
        let direct_frame = RingFrame::from_source(&direct(&signed_message)).expect("direct");

        let transfer = called_transfer();
        let call = approved(1, &transfer);
        let second_approval = approval(1, &transfer);
        let wrapped = message(&[approval(1, &transfer), caller(RING), second_approval]);
        let frame = approved_frame(&wrapped, Some(&call)).expect("approved");

        assert_eq!(
            (frame.tag, frame.data),
            (direct_frame.tag, direct_frame.data)
        );
        assert_eq!(frame.accounts[..2], direct_frame.accounts[..2]);
        let approver = || Approver {
            record: record().pubkey,
            signer: CO_SIGNER,
        };
        assert_eq!(frame.approvers, [approver(), approver()]);
        assert!(direct_frame.approvers.is_empty());
    }

    #[test]
    fn an_approval_admits_only_the_call_it_commits_to_at_its_position() {
        let transfer = called_transfer();
        let call = approved(0, &transfer);
        let refused = |instructions: &[Instruction], call: Option<&ApprovedCall>| {
            assert!(matches!(
                approved_frame(&message(instructions), call).err(),
                Some(RingCosignerError::CoSign(CoSignError::MessageScope))
            ));
        };
        let wrapped = [caller(RING), approval(0, &transfer)];
        refused(&wrapped, None);

        let other_transfer = Instruction {
            data: vec![tag::TRANSFER, 3],
            ..transfer.clone()
        };
        let other_digest = approval(0, &other_transfer);
        // A call verified under another approval is not the message's.
        refused(&wrapped, Some(&approved(0, &other_transfer)));
        refused(&wrapped, Some(&approved(1, &transfer)));
        refused(
            &[wrapped[0].clone(), wrapped[1].clone(), other_digest],
            Some(&call),
        );
        // Neither a program without the ring nor the ring's own instruction is the caller.
        refused(
            &[caller(PROGRAM_ID_PUBKEY), approval(0, &transfer)],
            Some(&call),
        );
        refused(&[transfer.clone(), approval(0, &transfer)], Some(&call));
        let unrelated = Instruction {
            accounts: vec![AccountMeta::new(PAYER, true)],
            ..caller(RING)
        };
        refused(
            &[unrelated, caller(RING), approval(0, &transfer)],
            Some(&call),
        );
        refused(
            &[caller(RING), caller(RING), approval(0, &transfer)],
            Some(&call),
        );
        // A message holding its own transfer takes no approved call.
        refused(std::slice::from_ref(&transfer), Some(&call));
    }

    #[test]
    fn a_second_transfer_refuses_in_either_order() {
        let transfer = ring_instruction(tag::TRANSFER);
        let authority = ring_instruction(tag::AUTHORITY_TRANSFER);
        refuses_scope(&[transfer.clone(), transfer.clone()]);
        refuses_scope(&[transfer.clone(), authority.clone()]);
        refuses_scope(&[authority, transfer]);
    }

    #[test]
    fn any_further_ring_or_spp_reach_refuses() {
        let transfer = ring_instruction(tag::TRANSFER);
        let merge = ring_instruction(tag::MERGE);
        refuses_scope(&[transfer.clone(), merge.clone()]);
        refuses_scope(&[merge, transfer.clone()]);
        let direct_spp = Instruction {
            program_id: PROGRAM_ID_PUBKEY,
            accounts: vec![AccountMeta::new(PAYER, true)],
            data: vec![0],
        };
        refuses_scope(&[transfer.clone(), direct_spp.clone()]);
        refuses_scope(&[direct_spp, transfer.clone()]);
        // A wrapper can invoke only what its accounts name.
        let wrapper = |target: Address| Instruction {
            program_id: OTHER_PROGRAM,
            accounts: vec![AccountMeta::new_readonly(target, false)],
            data: vec![],
        };
        refuses_scope(&[transfer.clone(), wrapper(RING)]);
        refuses_scope(&[wrapper(PROGRAM_ID_PUBKEY), transfer]);
    }

    /// A wrapper whose program reaches `hidden` through a lookup table, an index past the static keys.
    fn v0_with_a_table(hidden_slot: u8) -> VersionedMessage {
        use solana_message::{
            compiled_instruction::CompiledInstruction,
            v0::{self, MessageAddressTableLookup},
            MessageHeader,
        };
        let transfer = ring_instruction(tag::TRANSFER);
        VersionedMessage::V0(v0::Message {
            header: MessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 2,
            },
            account_keys: vec![PAYER, RING, OTHER_PROGRAM],
            recent_blockhash: solana_hash::Hash::default(),
            instructions: vec![
                CompiledInstruction {
                    program_id_index: 1,
                    accounts: vec![0],
                    data: transfer.data,
                },
                CompiledInstruction {
                    program_id_index: 2,
                    accounts: vec![3],
                    data: vec![],
                },
            ],
            address_table_lookups: vec![MessageAddressTableLookup {
                account_key: Address::new_from_array([0x44; 32]),
                writable_indexes: vec![],
                readonly_indexes: vec![hidden_slot],
            }],
        })
    }

    #[test]
    fn a_message_that_can_hide_an_account_refuses() {
        for hidden_slot in [0, 1] {
            assert!(matches!(
                RingFrame::from_source(&direct(&v0_with_a_table(hidden_slot))).err(),
                Some(RingCosignerError::CoSign(CoSignError::MessageScope))
            ));
        }
        let legacy = VersionedMessage::Legacy(solana_message::legacy::Message::new(
            &[ring_instruction(tag::TRANSFER)],
            Some(&PAYER),
        ));
        assert!(matches!(
            RingFrame::from_source(&direct(&legacy)).err(),
            Some(RingCosignerError::CoSign(CoSignError::MessageScope))
        ));
    }

    #[test]
    fn an_index_outside_the_account_list_refuses_and_never_reads_unrelated() {
        let unrelated = Instruction {
            program_id: OTHER_PROGRAM,
            accounts: vec![AccountMeta::new(PAYER, true)],
            data: vec![9],
        };
        let mut wrapper_account = message(&[ring_instruction(tag::TRANSFER), unrelated.clone()]);
        let VersionedMessage::V1(held) = &mut wrapper_account else {
            panic!("version 1");
        };
        held.instructions[1].accounts.push(200);
        assert!(matches!(
            RingFrame::from_source(&direct(&wrapper_account)).err(),
            Some(RingCosignerError::CoSign(CoSignError::MessageScope))
        ));
        let mut wrapper_program = message(&[ring_instruction(tag::TRANSFER), unrelated]);
        let VersionedMessage::V1(held) = &mut wrapper_program else {
            panic!("version 1");
        };
        held.instructions[1].program_id_index = 200;
        assert!(matches!(
            RingFrame::from_source(&direct(&wrapper_program)).err(),
            Some(RingCosignerError::CoSign(CoSignError::MessageScope))
        ));
    }

    #[test]
    fn a_message_with_no_transfer_refuses() {
        refuses_scope(&[ring_instruction(tag::MERGE)]);
        let unrelated = Instruction {
            program_id: OTHER_PROGRAM,
            accounts: vec![AccountMeta::new(PAYER, true)],
            data: vec![9],
        };
        refuses_scope(&[unrelated]);
    }

    #[test]
    fn destination_lists_screen_only_withdrawal_recipients_for_sol_and_spl() {
        use std::collections::HashSet;

        use crate::{
            cosign::CoSignRefusal,
            cosigner::{ApprovalDecision, List, ListDecision, ListEntry, Lists, Subject},
        };

        let sol_pool = Address::new_from_array([0x10; 32]);
        let sol_dest = Address::new_from_array([0x11; 32]);
        let spl_interface = Address::new_from_array([0x20; 32]);
        let spl_mint = Address::new_from_array([0x21; 32]);
        let spl_vault = Address::new_from_array([0x22; 32]);
        let spl_dest = Address::new_from_array([0x23; 32]);
        let token_program = Address::new_from_array([0x24; 32]);
        let infra = [sol_pool, spl_interface, spl_mint, spl_vault, token_program];

        let accounts = vec![
            sol_pool,
            sol_dest,
            spl_interface,
            spl_mint,
            spl_vault,
            spl_dest,
            token_program,
        ];
        let transfers = [
            InterfaceTransfer::SolWithdrawal { amount: 50 },
            InterfaceTransfer::SplWithdrawal {
                amount: 75,
                spl_interface_bump: 255,
            },
        ];
        let layout = TransferLayout {
            settlement: 0..accounts.len(),
            ..TransferLayout::default()
        };
        let frame = RingFrame {
            tag: tag::TRANSFER,
            data: &[],
            accounts,
            approvers: Vec::new(),
            funded_outside: false,
        };
        let settled = frame.settlements(&layout, &transfers).expect("settlements");
        assert_eq!(settled.withdrawals, [sol_dest, spl_dest]);
        for account in &infra {
            assert!(!settled.withdrawals.contains(account));
        }

        let parties = Parties {
            destinations: settled.withdrawals,
            ..Parties::default()
        };
        let decide = |entries: &[(List, Address)]| {
            let lists = Lists {
                entries: entries
                    .iter()
                    .map(|(list, address)| ListEntry {
                        list: *list,
                        subject: Subject::destination(*address),
                    })
                    .collect(),
                allowing: entries
                    .iter()
                    .filter(|(list, _)| *list == List::Allow)
                    .map(|_| zolana_ring_client::rpc::CoSignSubjectKind::Destination)
                    .collect::<HashSet<_>>(),
            };
            ListDecision {
                parties: &parties,
                lists: &lists,
            }
            .evaluate()
        };

        assert_eq!(
            decide(&[(List::Allow, sol_dest), (List::Allow, spl_dest)]),
            ApprovalDecision::Allowed
        );
        assert_eq!(
            decide(&[(List::Allow, sol_dest)]),
            ApprovalDecision::Refused(CoSignRefusal::NotAllowed)
        );
        assert_eq!(
            decide(&[(List::Allow, spl_dest)]),
            ApprovalDecision::Refused(CoSignRefusal::NotAllowed)
        );
        assert_eq!(
            decide(&[(List::Block, sol_dest)]),
            ApprovalDecision::Refused(CoSignRefusal::Blocked)
        );
        assert_eq!(
            decide(&[(List::Block, spl_dest)]),
            ApprovalDecision::Refused(CoSignRefusal::Blocked)
        );
        let blocked_infra: Vec<_> = infra
            .iter()
            .map(|account| (List::Block, *account))
            .collect();
        assert_eq!(decide(&blocked_infra), ApprovalDecision::Allowed);
    }
}
