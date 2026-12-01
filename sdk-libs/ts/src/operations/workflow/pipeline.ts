/**
 * One transfer pipeline for every rail, Rust `pipeline`. The rail seals the outputs, the ring proof
 * opens them to the auditor and screens the ring's table, the SPP proof spends.
 */
import {
  downgradeRoleToNonSigner,
  getBase64Decoder,
  isOffCurveAddress,
  type AccountMeta,
  type Instruction,
} from "@solana/kit";

import {
  addressBytes,
  bytesKey,
  compressG2,
  concatBytes,
  encodeBase58,
  equalBytes,
  meta,
  signerAddress,
  solanaOwnerIdentity,
  SYSTEM_PROGRAM,
  treeAddress,
  ZERO_32,
  type SettlementTransfer,
  type SignerAccount,
} from "@heliuslabs/spr/internal";
import { type RingProver } from "../../rpc/ports.js";
import type { ChainReader, ProvenRingTransact, TreeContext } from "@heliuslabs/spr/client";
import {
  ringTransactAccounts,
  SOL_INTERFACE,
  TransactCacheAccounts,
  type Shape,
} from "@heliuslabs/spr/interface";
import type {
  Address,
  Bytes32,
  RequestContext,
  TransactInstructionData,
  TransactWithdrawal,
} from "@heliuslabs/spr/interface";
import type { ProvenAnonymousRingTransact } from "../../rpc/ports.js";
import type { ShieldedAddress } from "@heliuslabs/spr/keypair";
import {
  withdrawalLeg,
  type PublicLeg,
  type RelayFunderTerms,
  type RelayTransferTerms,
  type TokenAccountCreate,
} from "../../rpc/relay-message.js";
import { SppProofInputs, createExternalData } from "@heliuslabs/spr/transaction";
import type { ProofInputUtxo, ProofOutputUtxo } from "@heliuslabs/spr/transaction";
import { CUSTOM_RING_PROOF_LENGTH } from "../../protocol/codec/ring-codecs.js";
import {
  ringApprovedCoSignerMetas,
  ringAuthAddress,
  ringCoSignerMetas,
  ringPolicyAddress,
} from "../../protocol/pda/index.js";
import {
  approvedTransferCall,
  transferApprovals,
} from "../../protocol/transaction/transfer-approval.js";
import { transferLayout } from "../../protocol/transaction/transfer-layout.js";
import type { ApprovedTransfer } from "../../protocol/ring-rpc/ring-rpc-types.js";
import { ringIdField } from "../../crypto/derivation/ring-stream.js";

import { RingInstructionTag, ringComputeUnitLimit } from "../management/admin.js";
import {
  spentNotes,
  isDefaultRingNote,
  ownerRows,
  sealAudit,
  type SealedAudit,
} from "../../proof/audit-proof.js";
import { auditorMessageData } from "../../crypto/audit/audit.js";
import { type RingPolicy } from "../../protocol/codec/ring-codecs.js";
import {
  NO_DEMAND,
  operationDemand,
  publicLegClasses,
  resolveRingCoSigners,
} from "../../proof/cosign.js";
import { RingError } from "../../protocol/error.js";
import {
  policyLegs,
  policyDemand,
  policyRoots,
  publishedNotes,
  readPolicy,
  screened,
  type BoundPolicy,
  type BoundRoot,
  type PolicyInputs,
  type PolicyReadClient,
} from "../../proof/policy-proof.js";
import { type RingListSalt } from "../../protocol/membership/policy.js";
import {
  cacheAccessOf,
  checkOwnerSignerBound,
  transferApprovalOf,
  transferProofRequest,
  type TransferApproval,
} from "../../proof/transfer-proof.js";
import type { ApprovalOpening } from "../../protocol/membership/approval-totals.js";
import type { OwnerDebit } from "../../protocol/membership/owner-debits.js";
import { policyWithdrawalHash } from "../../proof/withdrawals.js";
import { signVouch, type VouchSigner } from "../../proof/vouch.js";
import {
  bodyForm,
  publishedOutputs,
  type PublishedSlot,
  type RingOutputRail,
} from "../payments/output-rail.js";
import {
  ringTransferStatement,
  signerCommitment,
  transferStatementHash,
} from "../../protocol/proof/statement.js";
import {
  ANONYMOUS_PARTIES,
  PLAIN_GROTH16_PROOF_LENGTH,
  RingTransactData,
  isDelegateRail,
  ringStreamLayout,
  ringSppInputs,
  type FrameExtensions,
  type InputTrees,
  type PolicyProof,
  type RingRail,
} from "../../protocol/transaction/transact.js";
import {
  MAX_SPP_CPI_ACCOUNTS,
  publicAmountFields,
  publicGrossFields,
  publicSlots,
  type PublicSlots,
  interfaceTransferOf,
  settlementAccounts,
} from "../../protocol/transaction/spp.js";
import { TransactionFit, type FitBudget, type FitSigners } from "./address-ceiling.js";
import { checkTransferFits } from "./compile.js";
import { ringRegistrySlots, transferRootRead } from "./ring-reads.js";
import {
  NO_RECORD_POOLS,
  planTransfer,
  planTransferAt,
  type CircuitWidth,
  type PlanFrame,
  type PlannedTransfer,
} from "./transfer-plan.js";
import { defined } from "../../protocol/defined.js";
import type { RelayLegAccounts } from "../../protocol/ring-rpc/relay-proof-inputs.js";

/** The client a ring transfer reads the ring and proves with, every rail adds its SPP prover. */
export type RingProvingClient = TreeContext &
  Pick<ChainReader, "getAccount"> &
  PolicyReadClient &
  RingProver;

/** What an anonymous frame adds to a staged transfer, Rust `AnonymousSpend`. */
export interface AnonymousSpendValues {
  readonly tokenOwner?: Address;
  /** Binds the signing co-signers, each of `ANONYMOUS_PARTIES` zero when absent. */
  partyIdentities(coSigners: readonly Address[]): readonly Bytes32[];
}

/** Token 2022 permanent delegate moves only its own mint without a ring delegate. */
export interface DelegateMint {
  readonly address: Address;
  readonly asset: Bytes32;
}

/** How the SPP proof authorizes the spends of one rail, Rust `Spend`. */
export interface RailSpend {
  readonly rail: RingRail;
  /** The rail's SPP proof over the final inputs, the hidden owner signs them inside it. */
  prove(
    proofInputs: SppProofInputs,
    context: RequestContext | undefined,
  ): Promise<ProvenRingTransact | ProvenAnonymousRingTransact>;
  /** Signs the transaction beside the payer on the delegate rails. */
  readonly delegate?: Address;
  readonly delegateMint?: DelegateMint;
  readonly anonymous?: AnonymousSpendValues;
  /** The confidential rail's owner key when it signs inside the SPP proof. */
  readonly inProofOwner?: Bytes32;
  /** The anonymous rail with every live owner a published signer. */
  readonly publicOwners?: true;
}

/** A transfer past its outputs' sealing, ready for its statements, Rust `Staged`. */
export interface StagedTransfer {
  /** Sealed by the rail, before the auditor message joins the external data. */
  readonly proofInputs: SppProofInputs;
  readonly rail: RingOutputRail;
  readonly sender: ShieldedAddress;
  /** SPP's owner signer run, empty on the authority rails. */
  readonly ownerSigners: readonly Address[];
  /** One per deposit leg in leg order, each funder signs. */
  readonly deposits?: readonly TransactDeposit[];
  readonly withdrawal?: TransactWithdrawal;
  /** The owner of the withdrawal's token account, named while the transaction creates it. */
  readonly withdrawalOwner?: Address;
  /** Empty unless the caller sets them. */
  readonly extensions?: FrameExtensions;
  /** The frame discloses its totals under it, the digest waits for the selected key's `N`. */
  readonly approvalBlinder?: Bytes32;
  /** `approval` on a transfer committed to a program. */
  readonly coSignerForm?: CoSignerForm;
  readonly spend: RailSpend;
}

/** What follows the record in each co-signer pair, the signer or the instructions sysvar, Rust `CoSignerForm`. */
export type CoSignerForm = "signature" | "approval";

/** Rust `TransactInterfaceTransferAccounts` of one deposit leg. */
export type TransactDeposit =
  | Readonly<{ kind: "sol"; funder: SignerAccount }>
  | Readonly<{
      kind: "spl";
      mint: Address;
      splTokenInterface: Address;
      funder: SignerAccount;
      sourceTokenAccount: Address;
      tokenProgram: Address;
    }>;

/** The accounts a ring transfer names besides its data, Rust `TransactAccounts`. */
export interface RingTransactAccounts {
  /** SPP's fee payer. */
  readonly payer: Address;
  /** One per tree context, in the data's order. */
  readonly inputTrees: readonly Address[];
  readonly outputTree: Address;
  readonly ownerSigners: readonly Address[];
  readonly deposits?: readonly TransactDeposit[];
  readonly withdrawal?: TransactWithdrawal;
  /** Read only, right after the ring account, tracking last. */
  readonly registries: readonly Address[];
  readonly coSigners: readonly Address[];
  /** `signature` when absent, a top-level `ApproveTransfer` stands for the signature under `approval`. */
  readonly coSignerForm?: CoSignerForm;
  readonly delegate?: Address;
  readonly delegateMint?: Address;
  /** A cached input reads through it, last in SPP's list. */
  readonly cache?: TransactCacheAccounts;
}

/** Every value a transfer's proofs bind that the chain can move before it lands, Rust `BoundState`. */
export interface RingBoundState {
  /** The live roots the proofs bind by revision, the own root first. */
  readonly roots?: readonly BoundRoot[];
  /** Read from the tracking registry, a separate account layout. */
  readonly trackingRoot?: BoundRoot;
  readonly policy?: BoundPolicy;
}

const PROVEN_RING_TRANSFER_TOKEN = Symbol("ProvenRingTransfer");
type ProvenRingTransferFields = Omit<
  ProvenRingTransfer,
  "instruction" | "approveTransfer" | "approvedTransfer"
>;
let createProvenRingTransfer!: (fields: ProvenRingTransferFields) => ProvenRingTransfer;

/** A proven transfer, its compact data, accounts and the chain values its proofs bind, Rust `ProvenRingTransfer`. */
export class ProvenRingTransfer {
  readonly ringProgramId: Address;
  readonly data: RingTransactData;
  readonly accounts: RingTransactAccounts;
  /** Padding included, final slot order. */
  readonly outputs: readonly ProofOutputUtxo[];
  readonly coSigners: readonly Address[];
  /** The live roots the proofs bind, a submission proves again once one leaves its registry. */
  readonly roots: readonly BoundRoot[];
  readonly trackingRoot: BoundRoot;
  readonly policy?: BoundPolicy;
  /** What opens the frame's digest, handed to a co-signer under `CoSignerRule` exact. */
  readonly approvalOpening?: ApprovalOpening;
  /** Per owner and asset, a composed payment can charge an owner whose funds return to it. */
  readonly chargedOutflows: readonly OwnerDebit[];

  private constructor(token: symbol, fields: ProvenRingTransferFields) {
    if (token !== PROVEN_RING_TRANSFER_TOKEN)
      throw new TypeError("ProvenRingTransfer constructor is internal");
    this.ringProgramId = fields.ringProgramId;
    this.data = fields.data;
    this.accounts = fields.accounts;
    this.outputs = fields.outputs;
    this.coSigners = fields.coSigners;
    this.roots = fields.roots;
    this.trackingRoot = fields.trackingRoot;
    if (fields.policy !== undefined) this.policy = fields.policy;
    if (fields.approvalOpening !== undefined) this.approvalOpening = fields.approvalOpening;
    this.chargedOutflows = fields.chargedOutflows;
    Object.freeze(this);
  }

  static {
    createProvenRingTransfer = (fields) =>
      new ProvenRingTransfer(PROVEN_RING_TRANSFER_TOKEN, fields);
  }

  instruction(): Promise<Instruction> {
    return ringTransactInstruction(this.ringProgramId, this.accounts, this.data);
  }

  /** One top-level approval per co-signer of the call `instruction` returns, `position` the calling program's instruction. */
  async approveTransfer(position: number): Promise<readonly Instruction[]> {
    return transferApprovals({
      transfer: await this.#programCall(),
      coSigners: this.accounts.coSigners,
      position,
    });
  }

  /** The `approvedTransfer` of the co-sign request for the call `instruction` returns. */
  async approvedTransfer(): Promise<ApprovedTransfer> {
    const call = approvedTransferCall(await this.#programCall());
    return Object.freeze({
      data: base64.decode(call.data) as ApprovedTransfer["data"],
      accounts: call.accounts,
    });
  }

  #programCall(): Promise<Instruction> {
    if (this.accounts.coSignerForm !== "approval")
      throw new RingError("RING_APPROVAL_OUTSIDE_PROGRAM");
    return this.instruction();
  }
}

/** What a staged transfer's proofs read, valid inside the `assembleStagedTransfer` callback. */
interface AssembledTransfer {
  readonly sealed: SealedAudit;
  readonly published: readonly PublishedSlot[];
  readonly inputs: readonly ProofInputUtxo[];
  readonly proofInputs: SppProofInputs;
  readonly slots: PublicSlots;
  readonly policy: PolicyInputs;
  readonly coSigners: readonly Address[];
  /** Zeros off the anonymous frame. */
  readonly partyIdentities: readonly Bytes32[];
  /** The in-proof owner's identity, zero on every other rail. */
  readonly sender: Bytes32;
  readonly hasDelegate: boolean;
  readonly delegateAsset?: Bytes32;
  /** SPP's owner signer run by owner identity, empty on the authority rails. */
  readonly signers: readonly Bytes32[];
  readonly privateTxHash: Bytes32;
  /** The one ring statement, hashed as the program rebuilds it. */
  readonly publicInputHash: Bytes32;
  readonly accounts: RingTransactAccounts;
  readonly ringId: Bytes32;
  readonly preview: RingTransactData;
  readonly approval?: TransferApproval;
}

export interface RingTransactionFrame {
  readonly priorityFeeLamports?: bigint;
  readonly setupInstructions?: readonly Instruction[];
}

/** The fit's view of a frame, one split for the preproof check and the attempt. */
export function fitSigners(payer: Address, frame: RingTransactionFrame | undefined): FitSigners {
  return frame?.setupInstructions === undefined
    ? { payer }
    : { payer, setupInstructions: frame.setupInstructions };
}

export function fitBudget(
  frame: RingTransactionFrame | undefined,
): Pick<FitBudget, "priorityFeeLamports"> {
  return frame?.priorityFeeLamports === undefined
    ? {}
    : { priorityFeeLamports: frame.priorityFeeLamports };
}

export type StagedTransferInput = Readonly<{
  client: RingProvingClient;
  ringProgramId: Address;
  config: RingPolicy;
  staged: StagedTransfer;
  coSigners?: readonly Address[];
  /** An enrolled subject on a ring reading a salted list needs its salt here. */
  listSalts?: readonly RingListSalt[];
  /** A listed wallet vouching for every sender and payment owner, its salt in `listSalts` once enrolled. */
  voucher?: VouchSigner;
  transaction?: RingTransactionFrame;
  approve?: (coSigners: readonly Address[], proofInputs: SppProofInputs) => Promise<void>;
}>;

/** Rust `Pipeline::assemble` and `Assembled::prove`, neither proof is an input to the other. */
export function proveStagedTransfer(
  input: StagedTransferInput,
  context?: RequestContext,
): Promise<ProvenRingTransfer> {
  return assembleStagedTransfer(input, context, async (assembled) => {
    await input.approve?.(assembled.coSigners, assembled.proofInputs);
    return proveAssembled(input, assembled, context);
  });
}

/** A staged transfer whose external data is final, Rust `Sealed`. */
export interface SealedTransfer {
  readonly sealed: SealedAudit;
  readonly plan: PlannedTransfer;
  readonly published: readonly PublishedSlot[];
  /** The spent notes in SPP order, compact padding left out. */
  readonly inputs: readonly ProofInputUtxo[];
  readonly shape: Shape;
  /** The owner signs its `messageHash`. */
  readonly proofInputs: SppProofInputs;
}

export function sealedRelayTerms(
  input: Readonly<{
    ringProgramId: Address;
    feePayer: Address;
    sealed: SealedTransfer;
    staged: Pick<StagedTransfer, "ownerSigners" | "deposits" | "withdrawal">;
    setup: readonly TokenAccountCreate[];
  }>,
): Readonly<{
  terms: readonly RelayTransferTerms[];
  funders: readonly RelayFunderTerms[];
  interfaceTransferAccounts: readonly RelayLegAccounts[];
}> {
  const { sealed, staged } = input;
  const { proofInputs } = sealed;
  const run = stagedLegs({
    transfers: proofInputs.externalData.interfaceTransfers,
    deposits: staged.deposits ?? [],
    withdrawal: staged.withdrawal,
  });
  const fundingKeys = new Set(run.flatMap(({ funder }) => (funder === undefined ? [] : [funder])));
  if (fundingKeys.has(input.feePayer) || staged.ownerSigners.some((key) => fundingKeys.has(key)))
    throw new RingError("RING_RELAY_FEE_PAYER_FUNDS_DEPOSIT");
  const common = {
    ring: input.ringProgramId,
    feePayer: input.feePayer,
    externalDataHash: proofInputs.externalData.hash(),
    legs: Object.freeze(run.map(({ leg }) => leg)),
    setup: input.setup,
  };
  const slots = sealedSlots(sealed);
  const openings = Object.freeze(slots.map(({ opening }) => opening));
  const commitments = Object.freeze(slots.map(({ published }) => published));
  return {
    terms: Object.freeze(
      staged.ownerSigners.map((signer) =>
        Object.freeze({
          ...common,
          signer,
          slots: openings,
          nullifiers: Object.freeze(
            proofInputs.inputUtxos
              .filter(
                (input) =>
                  !input.isDummy() &&
                  equalBytes(input.utxo.owner.confidentialViewTag(), addressBytes(signer)),
              )
              .map((input) => input.nullifier()),
          ),
        }),
      ),
    ),
    funders: Object.freeze(
      [...fundingKeys].map((signer) => Object.freeze({ ...common, signer, slots: commitments })),
    ),
    interfaceTransferAccounts: run.map(({ settlement }) => settlement),
  };
}

function sealedSlots(sealed: SealedTransfer): readonly Readonly<{
  opening: RelayTransferTerms["slots"][number];
  published: RelayFunderTerms["slots"][number];
}>[] {
  const { proofInputs } = sealed;
  // Every signer reads every published slot, a dummy opens under the zero owner.
  return sealed.published.flatMap(({ output }, slot) => {
    const owner = output.ownerAddress;
    const published = proofInputs.externalData.outputs[slot];
    if (published === undefined) return [];
    const exit = !output.isDummy() && output.ringProgramId === undefined;
    const { ownerTag } = published;
    const tagged = !exit && ownerTag.kind === "inline" ? { tag: ownerTag.value } : {};
    return [
      {
        opening: Object.freeze({
          ...(owner === undefined || output.isDummy()
            ? {
                slot,
                owner: SYSTEM_PROGRAM,
                nullifierPk: ZERO_32,
                mint: SYSTEM_PROGRAM,
                amount: 0n,
                blinding: output.blinding,
                treeId: proofInputs.outputTreeId,
                dataHash: ZERO_32,
                ringDataHash: ZERO_32,
              }
            : {
                slot,
                owner: encodeBase58(owner.signingPublicKey.confidentialViewTag()) as Address,
                nullifierPk: owner.nullifierPublicKey,
                mint: output.asset,
                amount: output.amount,
                blinding: output.blinding,
                treeId: proofInputs.outputTreeId,
                dataHash: output.dataHash ?? ZERO_32,
                ringDataHash: output.ringDataHash ?? ZERO_32,
              }),
          ...tagged,
        }),
        published: Object.freeze({ hash: published.utxoHash, ...tagged }),
      },
    ];
  });
}

/** The legs of the wallet's own staged transfer in frame order, a deposit with its funder. */
export function stagedLegs(
  input: Readonly<{
    transfers: readonly SettlementTransfer[];
    deposits: readonly TransactDeposit[];
    withdrawal: TransactWithdrawal | undefined;
  }>,
): readonly Readonly<{ leg: PublicLeg; settlement: RelayLegAccounts; funder?: Address }>[] {
  const deposits = input.deposits[Symbol.iterator]();
  const legs = input.transfers.map((transfer) => {
    if (!transfer.isDeposit) {
      if (input.withdrawal === undefined) throw new RingError("RING_SETTLEMENT_ACCOUNTS_INVALID");
      return {
        leg: withdrawalLeg(input.withdrawal, transfer.amount),
        settlement: input.withdrawal,
      };
    }
    const { value: deposit } = deposits.next() as IteratorResult<TransactDeposit, undefined>;
    if (deposit === undefined) throw new RingError("RING_SETTLEMENT_ACCOUNTS_INVALID");
    const funder = signerAddress(deposit.funder);
    const settlement: RelayLegAccounts =
      deposit.kind === "sol"
        ? { kind: "sol", recipient: funder }
        : {
            kind: "splDeposit",
            mint: deposit.mint,
            splTokenInterface: deposit.splTokenInterface,
            tokenAuthority: funder,
            userTokenAccount: deposit.sourceTokenAccount,
            tokenProgram: deposit.tokenProgram,
          };
    return {
      leg: Object.freeze({
        direction: "deposit" as const,
        mint: deposit.kind === "sol" ? null : deposit.mint,
        amount: transfer.amount,
        accounts: Object.freeze(depositSettlementAccounts(deposit).map((meta) => meta.address)),
      }),
      funder,
      settlement,
    };
  });
  if (deposits.next().done !== true) throw new RingError("RING_SETTLEMENT_ACCOUNTS_INVALID");
  return legs;
}

/** A missing withdrawal token account reads as the associated account of this owner. */
function tokenOwnerHint(owner: Address | undefined): Readonly<{ tokenOwnerHint?: Address }> {
  return owner === undefined ? {} : { tokenOwnerHint: owner };
}

/** The key a staged transfer selects, every stream counter follows it. */
async function selectStagedKey(input: StagedTransferInput, context: RequestContext | undefined) {
  const { client, config, staged } = input;
  const { spend } = staged;
  const delegate = isDelegateRail(spend.rail);
  const inputs = publishedNotes(staged.proofInputs);
  const transfers = staged.proofInputs.externalData.interfaceTransfers;
  const liveRows = ownerRows({ inputs, delegate });
  const demandInput = {
    client,
    config,
    rail: spend.rail,
    proofInputs: staged.proofInputs,
    publicSlots: publicSlots(transfers),
    listSalts: input.listSalts ?? [],
    ...(input.voucher === undefined
      ? {}
      : { voucher: input.voucher.publicKey().ownerProofInputHash() }),
    ...tokenOwnerHint(spend.anonymous?.tokenOwner ?? staged.withdrawalOwner),
  };
  const demand = await policyDemand({ ...demandInput, rows: liveRows }, context);
  const shape = staged.proofInputs.checkShape();
  const addresses = { nInputs: shape.inputs, legs: transfers.length };
  checkOwnerSignerBound(
    { ...addresses, coSigners: input.coSigners?.length ?? 0 },
    staged.ownerSigners.length,
  );
  const plan = planTransfer(stagedPlanFrame(input), demand.pools);
  return { demandInput, demand, addresses, plan };
}

/** The counts a staged transfer's key is chosen from, Rust `Prepared::planner`. */
function stagedPlanFrame(
  input: Readonly<{
    config: RingPolicy;
    staged: Pick<StagedTransfer, "proofInputs"> &
      Readonly<{ spend: Pick<RailSpend, "rail" | "publicOwners"> }>;
    voucher?: VouchSigner;
  }>,
): PlanFrame {
  const { config, staged } = input;
  const { proofInputs, spend } = staged;
  const inputs = publishedNotes(proofInputs);
  const shape = proofInputs.checkShape();
  const published = publishedOutputs(proofInputs.outputs);
  const entry = spendsDefaultRing(proofInputs);
  const { records } = bodyForm(published);
  return Object.freeze({
    subjects: Object.freeze({
      rail: spend.rail,
      inputs: inputs.length,
      outputs: shape.outputs,
      spendsDefaultRing: entry,
      // The program names the key from the legs its read screens, a ring reading no root
      // screens none and a deposit never counts.
      legs: policyLegs(config, spend.rail, proofInputs.externalData.interfaceTransfers),
      owners: ownerRows({ inputs, delegate: isDelegateRail(spend.rail) }).length,
      pools: NO_RECORD_POOLS,
      wide: false,
    }),
    layoutUnder: (wideOwners: boolean) =>
      ringStreamLayout({
        rail: spend.rail,
        nIn: shape.inputs,
        nOut: shape.outputs,
        inputs: inputs.length,
        outputs: published.length,
        entry,
        publicOwners: spend.publicOwners === true,
        wideOwners,
        vouched: input.voucher !== undefined,
        records,
      }),
  });
}

/** A relayed owner's seal, the caller wipes `sealed.ephemeralSecret`. */
export function sealRelayedTransfer(
  input: Readonly<{
    ringProgramId: Address;
    config: RingPolicy;
    staged: Omit<StagedTransfer, "spend"> &
      Readonly<{ spend: Pick<RailSpend, "rail" | "inProofOwner" | "publicOwners"> }>;
    /** The row a Ring RPC reseal refusal names, the owner then signs the new seal. */
    sealRow?: CircuitWidth;
  }>,
): SealedTransfer {
  const frame = stagedPlanFrame(input);
  // A direct transfer reads before it plans. The relay reads after the seal and keeps it only
  // where the read's key opens the same stream, so the seal takes the key the public counts
  // select and a later read never widens it in silence.
  const plan =
    input.sealRow === undefined
      ? planTransfer(frame, NO_RECORD_POOLS)
      : planTransferAt(frame, input.sealRow);
  return sealStagedTransfer({ ...input, plan });
}

/** The caller wipes `sealed.ephemeralSecret`. */
function sealStagedTransfer(
  input: Readonly<{
    ringProgramId: Address;
    config: RingPolicy;
    plan: PlannedTransfer;
    staged: Omit<StagedTransfer, "spend"> &
      Readonly<{ spend: Pick<RailSpend, "rail" | "inProofOwner" | "publicOwners"> }>;
    voucher?: VouchSigner;
  }>,
): SealedTransfer {
  const { ringProgramId, config, staged, plan } = input;
  const { rail, sender, spend } = staged;
  checkDistinctInputs(staged.proofInputs);
  checkMembership(ringProgramId, staged.proofInputs);
  checkDelegateLegs(spend.rail, staged.proofInputs);
  const shape = staged.proofInputs.checkShape();
  const inputs = publishedNotes(staged.proofInputs);
  const published = rail.publishedSlots(staged.proofInputs, sender, config.auditorPublicKey);
  const auditor = config.auditorPublicKey;
  // The auditor message precedes every hash over the external data.
  const sealed = sealAudit({
    rail,
    layout: plan.layout,
    published,
    inputs,
    auditor,
    ...(input.voucher === undefined ? {} : { voucher: input.voucher.publicKey().ed25519() }),
  });
  try {
    return Object.freeze({
      sealed,
      plan,
      published,
      inputs,
      shape,
      proofInputs: withAuditorMessage(
        staged.proofInputs,
        auditorMessageData(sealed, auditor),
        staged.extensions ?? NO_EXTENSIONS,
      ),
    });
  } catch (cause) {
    sealed.ephemeralSecret.fill(0);
    throw cause;
  }
}

/** Every chain value is read once, the audit secret lives until `use` settles. */
async function assembleStagedTransfer<T>(
  input: StagedTransferInput,
  context: RequestContext | undefined,
  use: (assembled: AssembledTransfer) => Promise<T>,
): Promise<T> {
  const { client, ringProgramId, config, staged } = input;
  const { rail, spend } = staged;
  const ringRail = spend.rail;
  const delegate = isDelegateRail(ringRail);
  const { demandInput, demand, addresses, plan } = await selectStagedKey(input, context);
  const { circuit } = plan;
  const { sealed, published, inputs, shape, proofInputs } = sealStagedTransfer({
    ...input,
    plan,
  });
  const auditor = config.auditorPublicKey;
  try {
    const transfers = proofInputs.externalData.interfaceTransfers;
    const slots = publicSlots(transfers);
    const policy = await readPolicy(
      {
        ...demandInput,
        proofInputs,
        ringProgramId,
        publicOwners: spend.publicOwners === true,
        circuit,
        rows: ownerRows({ inputs, delegate, slots: circuit.owners }),
        demand,
      },
      context,
    );
    const noSpend = spentNotes(inputs).length === 0;
    const coSignDemand = delegate
      ? NO_DEMAND
      : operationDemand({
          spendsNote: !noSpend,
          publicLegs: publicLegClasses(transfers),
          approval: policy.approvalMask,
        });
    const coSigners = (
      await resolveRingCoSigners(
        {
          client,
          ringProgramId,
          config,
          demand: coSignDemand,
          supplied: input.coSigners ?? [],
          ownerSigners:
            spend.inProofOwner === undefined
              ? staged.ownerSigners
              : [...staged.ownerSigners, encodeBase58(spend.inProofOwner)],
        },
        context,
      )
    ).map(({ signer }) => signer);
    // The final co-signer count moves the account bound.
    checkOwnerSignerBound(
      { ...addresses, coSigners: coSigners.length },
      staged.ownerSigners.length,
    );
    const partyIdentities =
      spend.anonymous?.partyIdentities(coSigners) ??
      Array.from({ length: ANONYMOUS_PARTIES }, () => zeroField());
    const privateTxHash = proofInputs.privateTxHash();
    const statementSender =
      spend.inProofOwner === undefined
        ? zeroField()
        : (solanaOwnerIdentity(spend.inProofOwner) as Bytes32);
    const signers = staged.ownerSigners.map(
      (signer) => solanaOwnerIdentity(addressBytes(signer)) as Bytes32,
    );
    const hasDelegate = config.delegate !== undefined;
    const delegateAsset = spend.delegateMint?.asset;
    const accounts: RingTransactAccounts = Object.freeze({
      payer: proofInputs.payer,
      inputTrees: Object.freeze(proofInputs.inputTreeIds().map(treeAddress)),
      outputTree: treeAddress(proofInputs.outputTreeId),
      ownerSigners: staged.ownerSigners,
      ...defined({ deposits: staged.deposits, withdrawal: staged.withdrawal }),
      registries: ringRegistrySlots(config, transferRootRead(config, delegate)),
      coSigners,
      ...defined({
        coSignerForm: staged.coSignerForm,
        delegate: spend.delegate,
        delegateMint: spend.delegateMint?.address,
      }),
      ...(proofInputs.cacheAccounts.read === undefined
        ? {}
        : { cache: TransactCacheAccounts.read(proofInputs.cacheAccounts.read) }),
    });
    const ringId = ringIdField(ringProgramId);
    const approval =
      staged.approvalBlinder === undefined
        ? undefined
        : transferApprovalOf(proofInputs, plan.layout.capacity, staged.approvalBlinder);
    const cache = cacheAccessOf(proofInputs);
    const frameExtensions: FrameExtensions = Object.freeze({
      ...staged.extensions,
      ...(approval === undefined ? {} : { approvalTotals: approval.digest }),
      ...defined({ cache }),
    });
    const preview = previewData({
      rail: ringRail,
      shape,
      proofInputs,
      inputs,
      published,
      sealed,
      txViewingU: rail.txViewingKey.publicKey().u(),
      privateTxHash,
      policy,
      noSpend,
      wideOwners: plan.wideOwners,
      publicOwners: spend.publicOwners === true,
      extensions: frameExtensions,
      ...defined({ inProofOwner: spend.inProofOwner }),
    });
    const publicInputHash = transferStatementHash(
      ringTransferStatement(preview, {
        ringId,
        auditorPubkey: auditor.toBytes(),
        hasDelegate,
        sender: statementSender,
        ...defined({ delegateAsset }),
        partyIdentities,
        signers: signerCommitment(signers, circuit.class),
        roots: policyRoots(policy),
        publicAssets: slots.assets,
        publicAmounts: publicAmountFields(slots),
        publicGross: publicGrossFields(slots),
        withdrawalHash: policyWithdrawalHash(policy.withdrawals),
      }),
    );
    // The program's expansion must reproduce the external data the SPP proof binds.
    if (
      !equalBytes(
        RingTransactData.externalDataHash(
          preview,
          { auditorPubkey: auditor.toBytes() },
          transfers.map(settlementAccounts),
        ),
        proofInputs.externalData.hash(),
      )
    )
      throw new RingError("RING_EXTERNAL_DATA_MISMATCH");
    const inline = await ringTransactInstruction(ringProgramId, accounts, preview);
    const computeUnitLimit = ringComputeUnitLimit(transactTag(ringRail));
    checkTransferFits(shape, {
      ...input.transaction,
      feePayer: proofInputs.payer,
      instructions: [inline],
      computeUnitLimit,
    });
    TransactionFit.of(inline, fitSigners(proofInputs.payer, input.transaction), {
      ...fitBudget(input.transaction),
      computeUnitLimit,
    });
    return await use(
      Object.freeze({
        sealed,
        published,
        inputs,
        proofInputs,
        slots,
        policy,
        coSigners,
        partyIdentities,
        sender: statementSender,
        hasDelegate,
        ...defined({ delegateAsset }),
        signers,
        privateTxHash,
        publicInputHash,
        accounts,
        ringId,
        preview,
        ...defined({ approval }),
      }),
    );
  } finally {
    sealed.ephemeralSecret.fill(0);
  }
}

async function proveAssembled(
  input: StagedTransferInput,
  assembled: AssembledTransfer,
  context: RequestContext | undefined,
): Promise<ProvenRingTransfer> {
  const { client, ringProgramId, config, staged } = input;
  const { rail, spend } = staged;
  const { proofInputs, policy, coSigners, privateTxHash, ringId, preview, inputs } = assembled;
  const request = transferProofRequest({
    rail,
    ringRail: spend.rail,
    sealed: assembled.sealed,
    outputCount: assembled.published.length,
    inputs,
    proofInputs,
    recipientKeys: assembled.published.map((slot) => slot.recipientKey),
    voucher: await signVouch(
      input.voucher,
      { ringId, privateTxHash, withdrawalHash: policyWithdrawalHash(policy.withdrawals) },
      context,
    ),
    auditor: config.auditorPublicKey,
    policy,
    proving: { ringId, publicSlots: assembled.slots },
    publicInputHash: assembled.publicInputHash,
    privateTxHash,
    sender: assembled.sender,
    inProof: spend.inProofOwner !== undefined,
    publicOwners: spend.publicOwners === true,
    hasDelegate: assembled.hasDelegate,
    ...defined({ delegateAsset: assembled.delegateAsset }),
    partyIdentities: assembled.partyIdentities,
    signers: assembled.signers,
    ...defined({ approval: assembled.approval }),
  });
  let proofs: readonly [ProvenRingTransact | ProvenAnonymousRingTransact, Uint8Array];
  try {
    // Each request runs in its own async call, a synchronous throw never strands the other proof.
    proofs = await Promise.all([
      (async () => spend.prove(proofInputs, context))(),
      (async () => client.proveRing(request, context))(),
    ]);
  } finally {
    wipeAuditRequest(request);
  }
  const [spp, proof] = proofs;
  const data = provenData({
    preview,
    spp: spp.data,
    privateTxHash,
    publishedInputs: inputs.length,
    proof,
  });
  return createProvenRingTransfer({
    ringProgramId,
    data,
    accounts: assembled.accounts,
    outputs: proofInputs.outputs,
    coSigners,
    roots: boundRoots(policy),
    trackingRoot: policy.trackingBound,
    ...(screened(policy)
      ? { policy: Object.freeze({ ringProgramId, policyHash: policy.policyHash }) }
      : {}),
    ...(assembled.approval === undefined ? {} : { approvalOpening: assembled.approval.opening }),
    chargedOutflows: policy.chargedOutflows,
  });
}

/** The ring prefix, then SPP's own accounts, the data's tag by its rail, Rust `TransactAccounts::instruction`. */
export async function ringTransactInstruction(
  ringProgramId: Address,
  accounts: RingTransactAccounts,
  data: RingTransactData,
): Promise<Instruction> {
  const spp = ringSppInputs(data);
  const [ring, ringAuth] = await Promise.all([
    ringPolicyAddress(ringProgramId),
    ringAuthAddress(ringProgramId),
  ]);
  const signed = {
    payer: accounts.payer,
    inputTrees: accounts.inputTrees,
    outputTree: accounts.outputTree,
    ringAuth,
    inputs: spp.inputs,
    treeContexts: spp.treeContexts,
    ...(!isDelegateRail(data.rail) && accounts.ownerSigners.length > 0
      ? { ownerSigners: accounts.ownerSigners }
      : {}),
  };
  const prefix: AccountMeta[] = [
    meta(ring, false, false),
    ...accounts.registries.map((registry) => meta(registry, false, false)),
  ];
  const coSignerMetas =
    accounts.coSignerForm === "approval" ? ringApprovedCoSignerMetas : ringCoSignerMetas;
  for (const coSigner of accounts.coSigners)
    prefix.push(...(await coSignerMetas(ringProgramId, coSigner)));
  if (accounts.delegateMint !== undefined && accounts.delegate === undefined)
    throw new RingError("RING_SETTLEMENT_ACCOUNTS_INVALID");
  if (accounts.delegate !== undefined) prefix.push(meta(accounts.delegate, true, false));
  if (accounts.delegateMint !== undefined) prefix.push(meta(accounts.delegateMint, false, false));
  const deposits = (accounts.deposits ?? []).flatMap(depositSettlementAccounts);
  const settled = await ringTransactAccounts({
    ...signed,
    ...defined({ withdrawal: accounts.withdrawal, cache: accounts.cache }),
  });
  const layout = transferLayout(
    data,
    accounts.registries.length,
    prefix.length + settled.length + deposits.length,
    { coSignerPairs: accounts.coSigners.length, delegateMint: accounts.delegateMint !== undefined },
  );
  if (layout.spp !== prefix.length) throw new RingError("RING_SETTLEMENT_ACCOUNTS_INVALID");
  const [run, runEnd] = [layout.owners.start - layout.spp, layout.owners.end - layout.spp];
  // SPP reads the deposit groups after the owner signers and ahead of the withdrawal and cache.
  const sppAccounts = [...settled.slice(0, runEnd), ...deposits, ...settled.slice(runEnd)].map(
    (account, at) =>
      // An owner off the curve signs inside its program's call alone, every other owner signs the transaction.
      accounts.coSignerForm === "approval" &&
      at >= run &&
      at < runEnd &&
      isOffCurveAddress(account.address)
        ? { address: account.address, role: downgradeRoleToNonSigner(account.role) }
        : account,
  );
  if (sppAccounts.length > MAX_SPP_CPI_ACCOUNTS)
    throw new RingError("RING_TOO_MANY_SETTLEMENT_ACCOUNTS", {
      details: { accounts: sppAccounts.length, limit: MAX_SPP_CPI_ACCOUNTS },
    });
  const encoded = RingTransactData.encode(data);
  const bytes = new Uint8Array(1 + encoded.length);
  bytes[0] = transactTag(data.rail);
  bytes.set(encoded, 1);
  return Object.freeze({
    programAddress: ringProgramId,
    accounts: Object.freeze([...prefix, ...sppAccounts]),
    data: bytes,
  });
}

function depositSettlementAccounts(deposit: TransactDeposit): AccountMeta[] {
  if (deposit.kind === "sol")
    return [meta(SOL_INTERFACE, false, true), meta(deposit.funder, true, true)];
  return [
    meta(deposit.mint, false, false),
    meta(deposit.splTokenInterface, false, true),
    meta(deposit.funder, true, false),
    meta(deposit.sourceTokenAccount, false, true),
    meta(deposit.tokenProgram, false, false),
  ];
}

/** The auditor message joins the external data last, the expiry the compact data carries as a u32. */
function withAuditorMessage(
  proofInputs: SppProofInputs,
  message: Readonly<{ viewTag: Bytes32; data: Uint8Array }>,
  extensions: FrameExtensions,
): SppProofInputs {
  const external = proofInputs.externalData;
  return new SppProofInputs({
    payer: proofInputs.payer,
    inputUtxos: proofInputs.inputUtxos,
    outputs: proofInputs.outputs,
    externalData: createExternalData({
      instructionDiscriminator: external.instructionDiscriminator,
      expiryUnixTs: U32_MAX,
      interfaceTransfers: external.interfaceTransfers,
      ...defined({ dataHash: extensions.dataHash, ringDataHash: extensions.ringDataHash }),
      txViewingPublicKey: external.txViewingPublicKey,
      salt: external.salt,
      outputs: external.outputs,
      resolvedOwnerTags: external.resolvedOwnerTags,
      messages: [...external.messages, ...(extensions.messages ?? []), message],
    }),
    blindingSeed: proofInputs.blindingSeed,
    outputTreeId: proofInputs.outputTreeId,
    cacheAccounts: proofInputs.cacheAccounts,
  });
}

/** The compact data before any proof, sized and hashed as the proven one, Rust `preview_parts`. */
function previewData(
  input: Readonly<{
    rail: RingRail;
    shape: Readonly<{ inputs: number; outputs: number }>;
    proofInputs: SppProofInputs;
    inputs: readonly ProofInputUtxo[];
    published: readonly PublishedSlot[];
    sealed: SealedAudit;
    txViewingU: Bytes32;
    privateTxHash: Bytes32;
    policy: PolicyInputs;
    noSpend: boolean;
    wideOwners: boolean;
    publicOwners: boolean;
    extensions: FrameExtensions;
    inProofOwner?: Bytes32;
  }>,
): RingTransactData {
  const { policy, sealed, published } = input;
  const external = input.proofInputs.externalData;
  const zeroContext = { utxoTreeRootIndex: 0, nullifierTreeRootIndex: 0 };
  const trees = input.proofInputs.inputTreeIds().length;
  const inputTrees: InputTrees =
    trees === 1
      ? { kind: "one", context: zeroContext }
      : { kind: "two", first: zeroContext, second: zeroContext, secondInputs: 0n };
  const replies = published.flatMap((slot) => (slot.reply === undefined ? [] : [slot.reply]));
  const policySection: PolicyProof | undefined = screened(policy)
    ? Object.freeze(
        policy.curator === undefined ? {} : { curatorRevision: policy.curator.revision },
      )
    : undefined;
  const { entry } = sealed.audit;
  return Object.freeze({
    rail: input.rail,
    nIn: input.shape.inputs,
    nOut: input.shape.outputs,
    proof: new Uint8Array(CUSTOM_RING_PROOF_LENGTH),
    trackingRevision: policy.trackingBound.revision,
    ...(policy.own === undefined ? {} : { ownRevision: policy.own.revision }),
    ...(policySection === undefined ? {} : { policy: policySection }),
    splWithdrawalOwners: policy.own === undefined ? [] : policy.splWithdrawalOwners,
    approval: policy.approvalMask,
    noSpend: input.noSpend,
    publicOwners: input.publicOwners,
    expiryUnixTs: Number(U32_MAX),
    txViewingU: input.txViewingU,
    salt: external.salt,
    extensions: input.extensions,
    interfaceTransfers: external.interfaceTransfers.map(interfaceTransferOf),
    hasData: sealed.layout.records.data,
    ringData: sealed.layout.records.ringData,
    entry,
    wideOwners: input.wideOwners,
    vouched: sealed.audit.vouched,
    outputs: Object.freeze(published.map((slot) => slot.wire)),
    ...(replies[0] === undefined
      ? {}
      : {
          replies: Object.freeze({
            length: replies[0].length,
            region: concatBytes(...replies),
          }),
        }),
    envelope: sealed.envelope,
    recipientKeys: concatBytes(
      ...sealed.recipientKeys,
      ...(sealed.voucher === undefined ? [] : [sealed.voucher]),
    ),
    privateTxHash: input.privateTxHash,
    ...(input.rail === "anonymous" && !input.publicOwners
      ? {
          anonymous: {
            commitment: zeroField(),
            commitmentPok: zeroField(),
            // SPP names the hidden owner's key exactly when a default-ring note is spent.
            ...(entry ? { defaultOwnerTag: zeroField() } : {}),
          },
        }
      : {}),
    ...(input.inProofOwner === undefined
      ? {}
      : {
          inProofOwner: {
            owner: input.inProofOwner,
            commitment: zeroField(),
            commitmentPok: zeroField(),
          },
        }),
    sppProof: new Uint8Array(PLAIN_GROTH16_PROOF_LENGTH),
    nullifiers: Object.freeze(input.inputs.map((spent) => spent.nullifier())),
    inputTrees,
  });
}

/** The preview with every proof in place, refused unless SPP published the preview's values. */
function provenData(
  input: Readonly<{
    preview: RingTransactData;
    spp: TransactInstructionData;
    privateTxHash: Bytes32;
    publishedInputs: number;
    proof: Uint8Array;
  }>,
): RingTransactData {
  const { preview, spp } = input;
  // SPP publishes the nullifier of every input slot but compact padding.
  const inputs = spp.inputs.slice(0, input.publishedInputs);
  const nullifiers = inputs.map((spent) => spent.nullifierHash);
  if (
    inputs.length !== input.publishedInputs ||
    !equalBytes(spp.privateTxHash, input.privateTxHash) ||
    nullifiers.some(
      (nullifier, index) => !equalBytes(nullifier, preview.nullifiers[index] ?? zeroField()),
    )
  )
    throw new RingError("RING_SPP_PROOF_MISMATCH");
  const [first, second, ...rest] = spp.treeContexts;
  if (first === undefined || rest.length > 0) throw new RingError("RING_SPP_PROOF_MISMATCH");
  const inputTrees: InputTrees =
    second === undefined
      ? { kind: "one", context: first }
      : {
          kind: "two",
          first,
          second,
          secondInputs: inputs.reduce(
            (bits, spent, index) => (spent.treeIndex === 1 ? bits | (1n << BigInt(index)) : bits),
            0n,
          ),
        };
  const circuit = spp.circuit;
  // The anonymous ring's hidden owner and a confidential ring's in-proof owner both prove on SPP's anonymous rail.
  const proofData =
    circuit.kind === "anonymousRingEddsa" || circuit.kind === "anonymousRingEddsaCached"
      ? circuit.proofData
      : undefined;
  const commitment =
    proofData === undefined
      ? undefined
      : {
          commitment: proofData.bsb22Commitment.commitment,
          commitmentPok: proofData.bsb22Commitment.commitmentPok,
        };
  const anonymous =
    commitment !== undefined && preview.anonymous !== undefined
      ? {
          ...commitment,
          ...(proofData?.defaultOwnerTag === undefined
            ? {}
            : { defaultOwnerTag: proofData.defaultOwnerTag }),
        }
      : undefined;
  const inProofOwner =
    commitment !== undefined && preview.inProofOwner !== undefined
      ? { owner: preview.inProofOwner.owner, ...commitment }
      : undefined;
  if (
    (commitment !== undefined) !==
      (preview.anonymous !== undefined || preview.inProofOwner !== undefined) ||
    // A default owner tag would publish the in-proof owner SPP hides.
    (inProofOwner !== undefined && proofData?.defaultOwnerTag !== undefined)
  )
    throw new RingError("RING_SPP_PROOF_MISMATCH");
  const sppProof = new Uint8Array(PLAIN_GROTH16_PROOF_LENGTH);
  sppProof.set(spp.proof.a, 0);
  sppProof.set(compressG2(spp.proof.b), 32);
  sppProof.set(spp.proof.c, 96);
  return Object.freeze({
    ...preview,
    proof: input.proof,
    ...defined({ anonymous, inProofOwner }),
    sppProof,
    nullifiers: Object.freeze(nullifiers),
    inputTrees,
  });
}

function spendsDefaultRing(proofInputs: SppProofInputs): boolean {
  return proofInputs.inputUtxos.some(isDefaultRingNote);
}

/** A deposit leg would bring an unlisted asset in, a delegate withdraws alone. */
function checkDelegateLegs(rail: RingRail, proofInputs: SppProofInputs): void {
  if (
    isDelegateRail(rail) &&
    proofInputs.externalData.interfaceTransfers.some((transfer) => transfer.isDeposit)
  )
    throw new RingError("RING_DELEGATE_DEPOSIT_LEG");
}

/** Each real input spends once, a repeated nullifier fails on chain after proving. */
function checkDistinctInputs(proofInputs: SppProofInputs): void {
  const seen = new Set<string>();
  proofInputs.inputUtxos.forEach((spent, index) => {
    if (spent.isDummy()) return;
    const key = bytesKey(spent.nullifier());
    if (seen.has(key)) throw new RingError("RING_DUPLICATE_INPUT", { details: { index } });
    seen.add(key);
  });
}

/** Every ring field names the transfer's ring, and only a ring note carries ring data. */
function checkMembership(ringProgramId: Address, proofInputs: SppProofInputs): void {
  const slots = [
    ...proofInputs.inputUtxos.map((spent) => ({
      ring: spent.utxo.ringProgramId,
      data: spent.ringDataHash,
    })),
    ...proofInputs.outputs.map((output) => ({
      ring: output.ringProgramId,
      data: output.ringDataHash,
    })),
  ];
  for (const { ring, data } of slots) {
    if (ring !== undefined && ring !== ringProgramId)
      throw new RingError("RING_FOREIGN_RING", { details: { ring } });
    if (ring === undefined && data !== undefined) throw new RingError("RING_DATA_OUTSIDE_RING");
  }
}

/** @internal What a submission attempt of `proven` checks before it proves again. */
export function boundState(proven: ProvenRingTransfer): RingBoundState {
  return Object.freeze({
    ...(proven.roots.length === 0 ? {} : { roots: proven.roots }),
    trackingRoot: proven.trackingRoot,
    ...defined({ policy: proven.policy }),
  });
}

function boundRoots(policy: PolicyInputs): readonly BoundRoot[] {
  return Object.freeze(
    [policy.own, policy.curator].filter((root): root is BoundRoot => root !== undefined),
  );
}

export function transactTag(rail: RingRail): RingInstructionTag {
  return isDelegateRail(rail) ? RingInstructionTag.authorityTransfer : RingInstructionTag.transfer;
}

function wipeAuditRequest(request: Readonly<{ txViewingSk: Bytes32 }>): void {
  request.txViewingSk.fill(0);
}

function zeroField(): Bytes32 {
  return new Uint8Array(32) as Bytes32;
}

const U32_MAX = 0xffff_ffffn;
const base64 = getBase64Decoder();
const NO_EXTENSIONS: FrameExtensions = Object.freeze({});
