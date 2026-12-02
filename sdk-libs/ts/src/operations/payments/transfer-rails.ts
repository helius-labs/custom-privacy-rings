/** The rails of a ring transfer, Rust `RingTransfer<Owner>`, `<Anonymous>`, `<PublicOwners>` and `<Delegated>`. */

import { getMintDecoder, getMintSize, getMultisigSize, getTokenSize } from "@solana-program/token";

import {
  encodeBase58,
  equalBytes,
  isZero,
  prepareRingAuthorityTransfer,
  addressBytes,
} from "@heliuslabs/spr/internal";
import type { AnonymousRingTransactProver } from "../../rpc/ports.js";
import type { ProofAuthority, Prover, RpcAccount, WalletKeys } from "@heliuslabs/spr/client";
import { SPL_TOKEN_2022_PROGRAM_ID, type Shape, InstructionTag } from "@heliuslabs/spr/interface";
import type {
  Address,
  Bytes32,
  RequestContext,
  TransactWithdrawal,
} from "@heliuslabs/spr/interface";
import type { NullifierKey, ShieldedAddress, ViewTag } from "@heliuslabs/spr/keypair";
import type { ExpectedSealed } from "../../rpc/relay-message.js";
import { randomSalt, ViewingKey } from "@heliuslabs/spr/keypair";
import type {
  AssetRegistry,
  ProofInputUtxo,
  ProofOutputUtxo,
  SettlementTransfer,
  WalletUtxo,
} from "@heliuslabs/spr/transaction";
import {
  assetField,
  createProofOutput,
  SOL_MINT,
  SppProofInputs,
  type ConfidentialTransfer,
  type PreparedTransfer,
  type WithdrawalTarget,
} from "@heliuslabs/spr/transaction";
import type { RingPolicy } from "../../protocol/codec/ring-codecs.js";
import { type RelayLeg } from "../../protocol/ring-rpc/relay-proof-inputs.js";
import type { RelayQuote, TokenAccountSetup } from "../../protocol/ring-rpc/ring-rpc-types.js";
import { UnsignedRelay } from "../../rpc/relay.js";

import {
  type AnonymousPayment,
  type OwnerExposure,
  type AnonymousSpendSigner,
} from "./anonymous.js";
import type { VouchSigner } from "../../proof/vouch.js";
import { RingInstructionTag } from "../../protocol/transaction/instruction-tag.js";
import {
  isAnonymousFrame,
  ringRail,
  type FrameExtensions,
} from "../../protocol/transaction/transact.js";
import { RingError } from "../../protocol/error.js";
import { saltsByOwner } from "../../proof/policy-proof.js";
import { type RingListSalt } from "../../protocol/membership/policy.js";
import { anonymousPartyIdentities } from "../../protocol/membership/parties.js";
import {
  type DelegateMint,
  type ProvenRingTransfer,
  type RingProvingClient,
  type RingTransactionFrame,
  type TransactDeposit,
} from "../workflow/pipeline.js";

export type { DelegateMint };
import { ProgramPlan, type ProgramCommitment } from "../workflow/program-commitment.js";
import type { CircuitWidth } from "../workflow/transfer-plan.js";
import { declarePayment } from "./output-rail.js";
import { AnonymousPlan } from "../../protocol/transaction/anonymous-plan.js";
import {
  activeConfig,
  approvedStage,
  baseOutputCount,
  checkWithdrawalAccounts,
  inProofSpend,
  programPlan,
  proveRail,
  proveSealed,
  relayDeposit,
  relaySpend,
  sealOutputs,
  signedSpend,
  stageTransfer,
  type AnonymousRail,
  type ConfidentialRail,
  type Owned,
  type RailTransfer,
  type TransferSteps,
} from "./rail-staging.js";
import { checkCoOwnerKeys, placeholderInput, ringSpendAuthority } from "./ring-spend.js";
import { type CoOwner } from "../../protocol/ring-rpc/relay-proof-inputs.js";
import { bootstrapSlotTag, slotTag } from "../../crypto/derivation/ring-stream.js";
import { isSmallOrder } from "../../crypto/keys/x25519.js";
import { defined } from "../../protocol/defined.js";
import type { TransferTags } from "../../state/viewing-history.js";

/** Notes SPP reads from a cache account instead of proving their inclusion, Rust `ReadCache`. */
export interface ReadCache {
  readonly cache: Address;
  readonly notes: readonly Readonly<{ nullifier: Bytes32; slot: number }>[];
}

/** @internal */
export interface RingTransferApproval {
  readonly transaction: RingTransactionFrame;
  /** Runs once the transfer fits its transaction, before any proof. */
  approve(
    transfer: Readonly<{
      prepared: PreparedTransfer;
      proofInputs: SppProofInputs;
      coSigners: readonly Address[];
    }>,
  ): Promise<void>;
}

export type CustomRingTransferClient = RingProvingClient &
  Pick<Prover, "proveRingTransact"> &
  AnonymousRingTransactProver;

export type AnonymousTransferClient = RingProvingClient & AnonymousRingTransactProver;

export type DelegateTransferClient = RingProvingClient & Pick<Prover, "proveRingAuthorityTransact">;

/** Public owners settle on SPP's confidential rail on either ring mode. */
export type PublicOwnerTransferClient = RingProvingClient & Pick<Prover, "proveRingTransact">;

export type RingTransferMode = "confidential" | "anonymous" | "publicOwners" | "delegate";

export interface RingTransferClients {
  readonly confidential: CustomRingTransferClient;
  readonly anonymous: AnonymousTransferClient;
  readonly publicOwners: PublicOwnerTransferClient;
  readonly delegate: DelegateTransferClient;
}

export type RelayResult<M extends "confidential" | "anonymous"> = M extends "anonymous"
  ? PreparedRingRelay
  : UnsignedRelay;

/** Rust `CustomRingTransferInput`. */
export interface CustomRingTransferInput {
  readonly ringProgramId: Address;
  /** Reads the sender's address and transaction keys and completes its inputs, no secret leaves it. */
  readonly keys: WalletKeys;
  /** Prepared by the rail, every output it already holds keeps its slot. */
  readonly transfer: ConfidentialTransfer;
  readonly assets: AssetRegistry;
  /** Read in order while a demanded class stays uncovered. */
  readonly coSigners?: readonly Address[];
  /** Every enrolled owner a salted list reads, the sender and the recipients alike. */
  readonly listSalts?: readonly RingListSalt[];
  /** SPP's optional fields the frame carries through, the proof's own digests are set per attempt. */
  readonly extensions?: Omit<FrameExtensions, "approvalTotals" | "cache">;
  /** The frame carries a digest of its totals, Rust `with_exact_approval`. */
  readonly exactApproval?: boolean;
  /** The owner of the withdrawal's token account, the policy read names it while the transaction creates that account. */
  readonly withdrawalOwner?: Address;
  /** The settlement accounts of each deposit leg `transfer` names, in leg order. */
  readonly deposits?: readonly TransactDeposit[];
  /** A listed wallet vouching for the transfer. */
  readonly voucher?: VouchSigner;
  /** The commitment of the program calling the transfer, Rust `with_program`. */
  readonly program?: ProgramCommitment;
}

/** One output of a delegate move. */
export interface DelegateOutput {
  readonly recipient: ShieldedAddress;
  readonly asset: Address;
  readonly amount: bigint;
  /** The authority proof requires every output to stay on the ring. */
  readonly exit?: boolean;
  /** Unset on an exit and on a co-source's change, the note that source spent finds the change. */
  readonly tag?: ViewTag;
}

/** A delegate's public withdrawal, its settlement accounts named. */
export interface DelegateWithdrawal {
  readonly asset: Address;
  readonly amount: bigint;
  readonly target: WithdrawalTarget;
  readonly accounts: TransactWithdrawal;
}

/** Rust `DelegateTransferInput`. */
export interface DelegateTransferInput {
  readonly ringProgramId: Address;
  /** Signs the transaction beside the payer. */
  readonly delegate: Address;
  readonly payer: Address;
  /** The member whose notes move, its change returns to it. */
  readonly source: ShieldedAddress;
  /** Completes the source's inputs with the key the delegate recovered. */
  readonly sourceProofs: ProofAuthority;
  readonly inputs: readonly ProofInputUtxo[];
  /** Owners of the inputs `source` does not own. */
  readonly coSources?: readonly CoOwner[];
  /** The key the signed request names, fresh unless named. */
  readonly txViewingKey?: Bytes32;
  readonly outputs: readonly DelegateOutput[];
  readonly withdrawal?: DelegateWithdrawal;
  readonly assets: AssetRegistry;
  /** The outputs land in the first input's tree unless named. */
  readonly outputTreeId?: number;
}

export interface RingRelayInput {
  /** Names the fee payer the transfer pays from. */
  readonly quote: RelayQuote;
  /** Ring RPC proves with it and so links every spend of the owner. */
  readonly nullifierKey: NullifierKey;
  /** The wallet notes the transfer spends, each names its leaf. */
  readonly notes: readonly WalletUtxo[];
  /** Ring RPC creates each account before the withdrawal pays it. */
  readonly tokenAccountSetup?: readonly TokenAccountSetup[];
  /** The row a Ring RPC reseal refusal names, unset seals under the public counts' row. */
  readonly sealRow?: CircuitWidth;
}

/** Rust `deposit_relay`'s inputs, the frame's sender proves nothing. */
export interface DepositRelayInput {
  readonly quote: RelayQuote;
  readonly nullifierKey: NullifierKey;
}

/** A sealed deposit frame, the caller wipes `payload`. */
export interface DepositRelayFrame {
  readonly payload: Uint8Array;
  readonly legs: readonly RelayLeg[];
  readonly expected: ExpectedSealed;
}

export interface PreparedRingRelay {
  readonly relay: UnsignedRelay;
}

type DelegateState = Readonly<{ kind: "delegate"; input: DelegateTransferInput }>;
type TransferState = Readonly<{ kind: "owner"; transfer: RailTransfer }> | DelegateState;

const EMPTY_STEPS: TransferSteps = Object.freeze({ outputs: Object.freeze([]) });
const RING_TRANSFER_TOKEN = Symbol("RingTransfer");

/** @internal */
export interface RingTransferInternal {
  withOutputTree(
    transfer: RingTransfer<"confidential">,
    outputTreeId: number,
  ): RingTransfer<"confidential">;
  withOutput(
    transfer: RingTransfer<"confidential">,
    output: Readonly<{ recipient: ShieldedAddress; asset: Address; amount: bigint }>,
  ): RingTransfer<"confidential">;
  proveApproved<M extends RingTransferMode>(
    transfer: RingTransfer<M>,
    client: RingTransferClients[M],
    approval: RingTransferApproval,
    context?: RequestContext,
  ): Promise<ProvenRingTransfer>;
  prepareRelayApproved<Self extends "confidential" | "anonymous">(
    transfer: RingTransfer<Self>,
    client: Pick<RingProvingClient, "getAccount">,
    input: RingRelayInput,
    approval: RingTransferApproval,
    context?: RequestContext,
  ): Promise<RelayResult<Self>>;
  depositRelay<Self extends "confidential" | "publicOwners">(
    transfer: RingTransfer<Self>,
    client: Pick<RingProvingClient, "getAccount">,
    input: DepositRelayInput,
    context?: RequestContext,
  ): Promise<DepositRelayFrame>;
}

let ringTransferOps!: RingTransferInternal;

export class RingTransfer<M extends RingTransferMode = RingTransferMode> {
  readonly mode: M;
  readonly #state: TransferState;

  private constructor(token: symbol, mode: M, state: TransferState) {
    if (token !== RING_TRANSFER_TOKEN) throw new TypeError("RingTransfer constructor is internal");
    this.mode = mode;
    this.#state = state;
    Object.freeze(this);
  }

  static {
    ringTransferOps = Object.freeze<RingTransferInternal>({
      withOutputTree: (transfer, outputTreeId) => transfer.#withOutputTree(outputTreeId),
      withOutput: (transfer, output) => transfer.#withOutput(output),
      proveApproved: (transfer, client, approval, context) =>
        transfer.#prove(client, approval, context),
      prepareRelayApproved: (transfer, client, input, approval, context) =>
        transfer.#prepareRelay(client, input, approval, context),
      depositRelay: (transfer, client, input, context) =>
        transfer.#depositRelay(client, input, context),
    });
  }

  static confidential(input: CustomRingTransferInput): RingTransfer<"confidential"> {
    return new RingTransfer(RING_TRANSFER_TOKEN, "confidential", {
      kind: "owner",
      transfer: {
        owner: { ...input, steps: EMPTY_STEPS },
        withdrawal: undefined,
        coOwners: [],
        rail: { kind: "confidential", inProofOwner: undefined },
      },
    });
  }

  static anonymous(
    input: CustomRingTransferInput,
    signer: AnonymousSpendSigner,
  ): RingTransfer<"anonymous"> {
    return RingTransfer.confidential(input).withAnonymousSigner(signer);
  }

  static publicOwner(
    input: CustomRingTransferInput,
    wallet: Address,
  ): RingTransfer<"publicOwners"> {
    return RingTransfer.confidential(input).spendPublic(wallet);
  }

  static delegate(input: DelegateTransferInput): RingTransfer<"delegate"> {
    return new RingTransfer(RING_TRANSFER_TOKEN, "delegate", { kind: "delegate", input });
  }

  #withOutputTree(
    this: RingTransfer<"confidential">,
    outputTreeId: number,
  ): RingTransfer<"confidential"> {
    return this.#withOwner((owner) => ({ ...owner, steps: { ...owner.steps, outputTreeId } }));
  }

  #withOutput(
    this: RingTransfer<"confidential">,
    output: Readonly<{ recipient: ShieldedAddress; asset: Address; amount: bigint }>,
  ): RingTransfer<"confidential"> {
    return this.#withOwner((owner) => {
      const afterBaseOutputs = baseOutputCount(owner.transfer);
      return {
        ...owner,
        steps: {
          ...owner.steps,
          outputs: [
            ...owner.steps.outputs,
            { kind: "send", ...output, ...defined({ afterBaseOutputs }) },
          ],
        },
      };
    });
  }

  withExactApproval<Self extends "confidential" | "anonymous" | "publicOwners">(
    this: RingTransfer<Self>,
  ): RingTransfer<Self> {
    return this.#withOwner((owner) => ({ ...owner, exactApproval: true }));
  }

  withVoucher<Self extends "confidential" | "anonymous" | "publicOwners">(
    this: RingTransfer<Self>,
    voucher: VouchSigner,
  ): RingTransfer<Self> {
    return this.#withOwner((owner) => ({ ...owner, voucher }));
  }

  withProgram<Self extends "confidential" | "publicOwners">(
    this: RingTransfer<Self>,
    commitment: ProgramCommitment,
  ): RingTransfer<Self> {
    return this.#withOwner((owner) => ({ ...owner, program: commitment }));
  }

  async planForProgram<Self extends "confidential" | "publicOwners">(
    this: RingTransfer<Self>,
    client: Pick<RingProvingClient, "getAccount">,
    context?: RequestContext,
  ): Promise<ProgramPlan> {
    return programPlan(await stageTransfer(this.#ownerTransfer(), client, context, randomSalt()));
  }

  withWithdrawalAccounts(
    this: RingTransfer<"confidential">,
    withdrawal: TransactWithdrawal,
    owner?: Address,
  ): RingTransfer<"confidential"> {
    const current = this.#ownerTransfer();
    const updated =
      owner === undefined ? current.owner : { ...current.owner, withdrawalOwner: owner };
    return new RingTransfer(RING_TRANSFER_TOKEN, "confidential", {
      kind: "owner",
      transfer: { ...current, owner: updated, withdrawal },
    });
  }

  withInProofOwner(
    this: RingTransfer<"confidential">,
    signer: AnonymousSpendSigner,
  ): RingTransfer<"confidential"> {
    const current = this.#ownerTransfer();
    return new RingTransfer(RING_TRANSFER_TOKEN, "confidential", {
      kind: "owner",
      transfer: { ...current, rail: { kind: "confidential", inProofOwner: signer } },
    });
  }

  withCoOwner<Self extends "confidential" | "anonymous">(
    this: RingTransfer<Self>,
    coOwner: CoOwner,
  ): RingTransfer<Self> {
    const current = this.#ownerTransfer();
    return new RingTransfer(RING_TRANSFER_TOKEN, this.mode, {
      kind: "owner",
      transfer: { ...current, coOwners: [...current.coOwners, Object.freeze({ ...coOwner })] },
    });
  }

  spendPublic(this: RingTransfer<"confidential">, wallet: Address): RingTransfer<"publicOwners"> {
    const current = this.#ownerTransfer();
    const inProofOwner =
      current.rail.kind === "confidential" && current.rail.inProofOwner !== undefined;
    return new RingTransfer(RING_TRANSFER_TOKEN, "publicOwners", {
      kind: "owner",
      transfer: {
        ...current,
        rail: {
          kind: "publicOwners",
          wallet,
          inProofOwner,
          payments: [],
          tags: undefined,
        },
      },
    });
  }

  withAnonymousSigner(
    this: RingTransfer<"confidential">,
    signer: AnonymousSpendSigner,
  ): RingTransfer<"anonymous"> {
    const current = this.#ownerTransfer();
    return new RingTransfer(RING_TRANSFER_TOKEN, "anonymous", {
      kind: "owner",
      transfer: {
        ...current,
        rail: {
          kind: "anonymous",
          signer,
          payments: [],
          tags: undefined,
          exitTokenOwner: undefined,
          readCache: undefined,
          exposure: "refused",
        },
      },
    });
  }

  withPayment<Self extends "anonymous" | "publicOwners">(
    this: RingTransfer<Self>,
    payment: AnonymousPayment,
  ): RingTransfer<Self> {
    const current = this.#ownerTransfer();
    if (current.rail.kind === "confidential") throw new RingError("RING_PROGRAM_RAIL_UNSUPPORTED");
    checkPaymentRing(payment, current.owner.ringProgramId);
    const salted = withPaymentSalt(current.owner, payment);
    const declared = declarePayment(payment);
    const afterBaseOutputs = baseOutputCount(salted.transfer);
    const owner: Owned = {
      ...salted,
      steps: {
        ...salted.steps,
        outputs: [
          ...salted.steps.outputs,
          { kind: "payment", payment: declared, ...defined({ afterBaseOutputs }) },
        ],
      },
    };
    return new RingTransfer(RING_TRANSFER_TOKEN, this.mode, {
      kind: "owner",
      transfer: {
        ...current,
        owner,
        rail: { ...current.rail, payments: [...current.rail.payments, declared] },
      },
    });
  }

  withTags<Self extends "anonymous" | "publicOwners">(
    this: RingTransfer<Self>,
    tags: TransferTags,
  ): RingTransfer<Self> {
    const current = this.#ownerTransfer();
    if (current.rail.kind === "confidential") throw new RingError("RING_PROGRAM_RAIL_UNSUPPORTED");
    return new RingTransfer(RING_TRANSFER_TOKEN, this.mode, {
      kind: "owner",
      transfer: { ...current, rail: { ...current.rail, tags } },
    });
  }

  withReadCache(this: RingTransfer<"anonymous">, readCache: ReadCache): RingTransfer<"anonymous"> {
    return this.#withAnonymous({ readCache });
  }

  withShape(this: RingTransfer<"anonymous">, shape: Shape): RingTransfer<"anonymous"> {
    return this.#withOwner((owner) => ({ ...owner, steps: { ...owner.steps, shape } }));
  }

  withExitTokenOwner(this: RingTransfer<"anonymous">, owner: Address): RingTransfer<"anonymous"> {
    return this.#withAnonymous({ exitTokenOwner: owner });
  }

  withOwnerExposure(
    this: RingTransfer<"anonymous">,
    exposure: OwnerExposure,
  ): RingTransfer<"anonymous"> {
    return this.#withAnonymous({ exposure });
  }

  withTxViewingKey(
    this: RingTransfer<"delegate">,
    txViewingKey: Bytes32,
  ): RingTransfer<"delegate"> {
    return new RingTransfer(RING_TRANSFER_TOKEN, "delegate", {
      kind: "delegate",
      input: { ...this.#delegateInput(), txViewingKey },
    });
  }

  withCoSource(this: RingTransfer<"delegate">, coSource: CoOwner): RingTransfer<"delegate"> {
    const input = this.#delegateInput();
    return new RingTransfer(RING_TRANSFER_TOKEN, "delegate", {
      kind: "delegate",
      input: { ...input, coSources: [...(input.coSources ?? []), Object.freeze({ ...coSource })] },
    });
  }

  prove(client: RingTransferClients[M], context?: RequestContext): Promise<ProvenRingTransfer> {
    return this.#prove(client, undefined, context);
  }

  prepareRelay<Self extends "confidential" | "anonymous">(
    this: RingTransfer<Self>,
    client: Pick<RingProvingClient, "getAccount">,
    input: RingRelayInput,
    context?: RequestContext,
  ): Promise<RelayResult<Self>> {
    return this.#prepareRelay(client, input, undefined, context);
  }

  async #depositRelay<Self extends "confidential" | "publicOwners">(
    this: RingTransfer<Self>,
    client: Pick<RingProvingClient, "getAccount">,
    input: DepositRelayInput,
    context?: RequestContext,
  ): Promise<DepositRelayFrame> {
    return relayDeposit({ transfer: this.#ownerTransfer(), client, relay: input }, context);
  }

  async #prove(
    client: RingTransferClients[M],
    approval: RingTransferApproval | undefined,
    context: RequestContext | undefined,
  ): Promise<ProvenRingTransfer> {
    if (this.#state.kind === "delegate") {
      return proveDelegate(this.#state.input, client as DelegateTransferClient, approval, context);
    }
    const { transfer } = this.#state;
    const prover =
      transfer.rail.kind === "anonymous"
        ? inProofSpend({
            transfer,
            client: client as AnonymousTransferClient,
            signer: transfer.rail.signer,
          })
        : transfer.rail.kind === "confidential" && transfer.rail.inProofOwner !== undefined
          ? inProofSpend({
              transfer,
              client: client as CustomRingTransferClient,
              signer: transfer.rail.inProofOwner,
            })
          : signedSpend(transfer, client as PublicOwnerTransferClient);
    return proveRail({ transfer, client, prover, approval }, context);
  }

  async #prepareRelay<Self extends "confidential" | "anonymous">(
    this: RingTransfer<Self>,
    client: Pick<RingProvingClient, "getAccount">,
    input: RingRelayInput,
    approval: RingTransferApproval | undefined,
    context: RequestContext | undefined,
  ): Promise<RelayResult<Self>> {
    const transfer = this.#ownerTransfer();
    if (transfer.rail.kind === "publicOwners") throw new RingError("RING_PROGRAM_RAIL_UNSUPPORTED");
    const relay = await relaySpend(
      {
        transfer: transfer as RailTransfer<ConfidentialRail | AnonymousRail>,
        client,
        relay: input,
        approval,
      },
      context,
    );
    return (
      transfer.rail.kind === "anonymous" ? Object.freeze({ relay }) : relay
    ) as RelayResult<Self>;
  }

  #withOwner<Self extends "confidential" | "anonymous" | "publicOwners">(
    this: RingTransfer<Self>,
    update: (owner: Owned) => Owned,
  ): RingTransfer<Self> {
    const current = this.#ownerTransfer();
    return new RingTransfer(RING_TRANSFER_TOKEN, this.mode, {
      kind: "owner",
      transfer: { ...current, owner: update(current.owner) },
    });
  }

  #withAnonymous(
    this: RingTransfer<"anonymous">,
    changed: Partial<AnonymousRail>,
  ): RingTransfer<"anonymous"> {
    const current = this.#ownerTransfer();
    if (current.rail.kind !== "anonymous") throw new RingError("RING_PROGRAM_RAIL_UNSUPPORTED");
    return new RingTransfer(RING_TRANSFER_TOKEN, "anonymous", {
      kind: "owner",
      transfer: { ...current, rail: { ...current.rail, ...changed } },
    });
  }

  #ownerTransfer(): RailTransfer {
    if (this.#state.kind !== "owner") throw new RingError("RING_PROGRAM_RAIL_UNSUPPORTED");
    return this.#state.transfer;
  }

  #delegateInput(): DelegateTransferInput {
    if (this.#state.kind !== "delegate") throw new RingError("RING_PROGRAM_RAIL_UNSUPPORTED");
    return this.#state.input;
  }
}

/** @internal */
export const ringTransferInternal: RingTransferInternal = ringTransferOps;

function withPaymentSalt(owner: Owned, payment: AnonymousPayment): Owned {
  if (payment.listSalt === undefined) return owner;
  const salt = {
    owner: payment.to.recipient.signingPublicKey.ownerProofInputHash(),
    salt: payment.listSalt,
  };
  const listSalts = [...(owner.listSalts ?? []), salt];
  saltsByOwner(listSalts);
  return { ...owner, listSalts };
}

function checkPaymentRing(payment: AnonymousPayment, ringProgramId: Address): void {
  if (payment.to.ringProgramId !== ringProgramId)
    throw new RingError("RING_FOREIGN_RING", {
      details: { address: payment.to.ringProgramId, ring: ringProgramId },
    });
}

const ACCOUNT_TYPE_MINT = 1;
const EXTENSION_PERMANENT_DELEGATE = 12;

/** Token 2022 permanent delegate moves only its own mint without a ring delegate. */
export function mintPermanentDelegate(account: RpcAccount): Address | undefined {
  if (account.owner !== SPL_TOKEN_2022_PROGRAM_ID) return undefined;
  const { data } = account;
  const mintSize = getMintSize();
  const base = getTokenSize();
  if (data.length < mintSize || data.length === getMultisigSize()) return undefined;
  try {
    if (!getMintDecoder().decode(data.subarray(0, mintSize)).isInitialized) return undefined;
  } catch {
    return undefined;
  }
  if (data.length <= base || data[base] !== ACCOUNT_TYPE_MINT) return undefined;
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let offset = base + 1;
  while (offset + 4 <= data.length) {
    const extension = view.getUint16(offset, true);
    if (extension === 0) break;
    const length = view.getUint16(offset + 2, true);
    const start = offset + 4;
    const end = start + length;
    if (end > data.length) return undefined;
    if (extension === EXTENSION_PERMANENT_DELEGATE) {
      if (length !== 32) return undefined;
      const delegate = data.subarray(start, end);
      return isZero(delegate) ? undefined : (encodeBase58(delegate) as Address);
    }
    offset = end;
  }
  return undefined;
}

function soleMint(inputs: readonly ProofInputUtxo[]): Address | undefined {
  let mint: Address | undefined;
  for (const spent of inputs) {
    if (spent.isDummy()) continue;
    const asset = spent.utxo.asset;
    if (asset === SOL_MINT) return undefined;
    if (mint === undefined) mint = asset;
    else if (mint !== asset) return undefined;
  }
  return mint;
}

async function resolveDelegateMint(
  input: Readonly<{
    client: Pick<DelegateTransferClient, "getAccount">;
    config: RingPolicy;
    delegate: Address;
    inputs: readonly ProofInputUtxo[];
  }>,
  context: RequestContext | undefined,
): Promise<DelegateMint | undefined> {
  if (input.config.delegate === input.delegate) return undefined;
  const refused = () =>
    new RingError("RING_DELEGATE_INVALID", {
      details: { reason: input.config.delegate === undefined ? "missing" : "unauthorized" },
    });
  const address = soleMint(input.inputs);
  if (address === undefined) throw refused();
  const account = await input.client.getAccount(address, context);
  if (account === undefined || mintPermanentDelegate(account) !== input.delegate) throw refused();
  return Object.freeze({ address, asset: assetField(address) });
}

async function proveDelegate(
  input: DelegateTransferInput,
  client: DelegateTransferClient,
  approval: RingTransferApproval | undefined,
  context: RequestContext | undefined,
): Promise<ProvenRingTransfer> {
  // The pinned core holds no exit key.
  if (input.outputs.some((output) => output.exit === true))
    throw new RingError("RING_EXIT_PROOF_UNAVAILABLE");
  const { ringProgramId } = input;
  const config = await activeConfig(client, ringProgramId, context);
  const delegateMint = await resolveDelegateMint(
    { client, config, delegate: input.delegate, inputs: input.inputs },
    context,
  );
  const railKind = ringRail(RingInstructionTag.authorityTransfer, config);
  const coSources = input.coSources ?? [];
  if (
    input.inputs.some(
      (spent) =>
        !spent.utxo.owner.equals(input.source.signingPublicKey) &&
        !coSources.some((coSource) => ownedBy(spent, coSource.owner)),
    )
  )
    throw new RingError("RING_DELEGATE_INVALID", { details: { reason: "mixedOwners" } });
  const first = input.inputs[0];
  if (first === undefined)
    throw new RingError("RING_DELEGATE_INVALID", { details: { reason: "inputs" } });
  if (
    isSmallOrder(input.source.viewingPublicKey) ||
    input.outputs.some((output) => isSmallOrder(output.recipient.viewingPublicKey))
  )
    throw new RingError("RING_RECIPIENT_KEY_NOT_CONTRIBUTORY");
  const prepared = prepareDelegateTransfer({
    input,
    outputTreeId: input.outputTreeId ?? first.treeId,
  });
  checkWithdrawalAccounts(prepared, input.withdrawal?.accounts);
  const anonymous = isAnonymousFrame(railKind);
  // The confidential rail publishes each recipient's bootstrap tag and no other.
  if (
    !anonymous &&
    input.outputs.some(
      ({ tag, recipient }) =>
        tag !== undefined &&
        !equalBytes(slotTag(tag), bootstrapSlotTag(recipient.viewingPublicKey.u())),
    )
  )
    throw new RingError("RING_REQUESTED_TAG_UNPUBLISHED");
  // The member never signs, the transaction key seals the move to the auditor.
  const sealed = sealOutputs(
    {
      key:
        input.txViewingKey === undefined
          ? ViewingKey.generate()
          : ViewingKey.fromBytes(input.txViewingKey.slice() as Bytes32),
      prepared,
      delivery: () =>
        anonymous ? { kind: "anonymous", plan: delegatePlan(input) } : { kind: "delivered" },
      payments: [],
      salt: undefined,
      sender: input.source,
      assets: input.assets,
      auditor: config.auditorPublicKey,
      instructionDiscriminator: InstructionTag.ringAuthorityTransact,
      zeroChangeAsset: undefined,
    },
    (rail, proofInputs) => {
      checkCoOwnerKeys(proofInputs, input.source, coSources);
      return { rail, proofInputs };
    },
  );
  return proveSealed(
    sealed.rail,
    () => ({
      client,
      ringProgramId,
      config,
      staged: {
        proofInputs: sealed.proofInputs,
        rail: sealed.rail,
        sender: input.source,
        ownerSigners: [],
        ...(input.withdrawal === undefined ? {} : { withdrawal: input.withdrawal.accounts }),
        spend: {
          rail: railKind,
          delegate: input.delegate,
          ...defined({ delegateMint }),
          ...(anonymous
            ? {
                anonymous: {
                  partyIdentities: (coSigners: readonly Address[]) =>
                    anonymousPartyIdentities(coSigners),
                },
              }
            : {}),
          prove: (inputs, proveContext) =>
            client.proveRingAuthorityTransact(
              inputs,
              ringProgramId,
              ringSpendAuthority({
                keys: input.sourceProofs,
                coOwners: coSources,
                proofInputs: inputs,
                sender: input.source,
              }),
              proveContext,
              client,
            ),
        },
      },
      ...approvedStage(approval, prepared),
    }),
    context,
  );
}

/** An output back to the source reads as change, its tag goes to the next change slot. */
function delegatePlan(input: DelegateTransferInput): AnonymousPlan {
  const source = input.source.toBytes();
  return input.outputs
    .filter((output) => output.exit !== true)
    .reduce((planned, output) => {
      if (equalBytes(output.recipient.toBytes(), source))
        return output.tag === undefined ? planned : planned.withSenderTag(output.tag);
      const paid = planned.withPayment({
        recipient: output.recipient.viewingPublicKey,
        reply: null,
      });
      return output.tag === undefined ? paid.withRandomTag() : paid.withTag(output.tag);
    }, AnonymousPlan.create());
}

/** SPP's authority builder takes no leg, the withdrawal holds a slot through its change sum and leaves padding. */
function prepareDelegateTransfer(
  params: Readonly<{ input: DelegateTransferInput; outputTreeId: number }>,
): PreparedTransfer {
  const { input, outputTreeId } = params;
  const { withdrawal } = input;
  const planned = {
    owner: input.source,
    inputs: input.inputs.map((spent) => placeholderInput(spent, input.source)),
    payer: input.payer,
    ringProgramId: input.ringProgramId,
    outputTreeId,
  };
  const spendingReal = (prepared: PreparedTransfer): PreparedTransfer =>
    Object.freeze({ ...prepared, inputs: Object.freeze([...input.inputs]) });
  if (withdrawal === undefined)
    return spendingReal(prepareRingAuthorityTransfer({ ...planned, outputs: input.outputs }));
  const prepared = prepareRingAuthorityTransfer({
    ...planned,
    outputs: [
      ...input.outputs,
      { recipient: input.source, asset: withdrawal.asset, amount: withdrawal.amount },
    ],
  });
  const leg = prepared.outputs.length - 1;
  return spendingReal({
    ...prepared,
    interfaceTransfers: Object.freeze([settlementLeg(withdrawal)]),
    outputs: Object.freeze(prepared.outputs.slice(0, leg)),
    proofOutputs: () =>
      Object.freeze(
        prepared
          .proofOutputs()
          .map((output, slot) =>
            slot === leg ? delegatePadding(input.ringProgramId, output.blinding) : output,
          ),
      ),
  });
}

function delegatePadding(ringProgramId: Address, blinding: Bytes32): ProofOutputUtxo {
  return createProofOutput({ asset: SOL_MINT, amount: 0n, blinding, ringProgramId });
}

function settlementLeg(withdrawal: DelegateWithdrawal): SettlementTransfer {
  const { target, amount, asset } = withdrawal;
  return target.kind === "sol"
    ? { kind: "sol", isDeposit: false, amount, userSolAccount: target.recipient }
    : {
        kind: "spl",
        mint: asset,
        isDeposit: false,
        amount,
        tokenAccount: target.recipientTokenAccount,
        splInterfaceBump: target.splInterfaceBump,
      };
}

/** A Solana address names a wallet or a PDA alike, a key rebuilt as Ed25519 never equals a PDA owner. */
function ownedBy(spent: ProofInputUtxo, owner: Address): boolean {
  return equalBytes(spent.utxo.owner.confidentialViewTag(), addressBytes(owner));
}
