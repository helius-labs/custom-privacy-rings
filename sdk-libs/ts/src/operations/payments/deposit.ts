/**
 * A ring deposit is a ring transfer that spends no note, one public leg funds its one ring output.
 * The frame's sender is a fresh zero-key address per attempt, the recipient finds the note as any payment.
 */
import {
  getBase58Decoder,
  getBase64Decoder,
  type Instruction,
  type MessagePartialSigner,
  type Signature,
} from "@solana/kit";

import { initializePoseidon } from "@heliuslabs/spr";
import type { ProofDataSourceContext, ProofService } from "@heliuslabs/spr/client";
import { LocalKeys } from "@heliuslabs/spr/client";
import {
  resolveDepositSettlement,
  resolveShieldedRecipient,
  signerAddress,
  splAssetRegistryAddress,
  splInterfaceWithBump,
  type SignerAccount,
} from "@heliuslabs/spr/internal";
import { decodeSplAssetRegistry, SHIELDED_POOL_PROGRAM_ID } from "@heliuslabs/spr/interface";
import type { Address, Bytes32, RequestContext, Transaction } from "@heliuslabs/spr/interface";
import { ShieldedAddress, SigningKey, ViewingKey } from "@heliuslabs/spr/keypair";
import {
  AssetRegistry,
  ConfidentialTransfer,
  Data,
  SOL_MINT,
  Utxo,
  type DepositSource,
  type ProofOutputUtxo,
} from "@heliuslabs/spr/transaction";

import { RingAddress, type RingPaymentRequest } from "../../crypto/keys/ring-address.js";
import { RingError, wrapRingError } from "../../protocol/error.js";
import { fetchRingPolicy } from "../../protocol/membership/config.js";
import { resolveRingOutputTree } from "../../protocol/membership/trees.js";
import { RingInstructionTag } from "../../protocol/transaction/instruction-tag.js";
import {
  approveRingUnattended,
  checkRingIntentApproval,
  ringIntentHash,
  type RingApprovalHandler,
  type RingTransactionIntent,
} from "../../protocol/transaction/intent.js";
import { depositRequestDigest } from "../../protocol/ring-rpc/relay-proof-inputs.js";
import type { RelayIntent, RelayQuote } from "../../protocol/ring-rpc/ring-rpc-types.js";
import type { RingListSalt } from "../../protocol/membership/policy.js";
import { saltsByOwner } from "../../proof/policy-proof.js";
import { createPreparedRelay, type PreparedRelay } from "../../rpc/relay.js";
import { mismatch } from "../../rpc/relay-message.js";
import {
  relayRequestAttestation,
  signMessage,
  type RingServiceTarget,
} from "../../rpc/ring-rpc.js";
import { zeroNullifierKey } from "../../state/exposed-notes.js";
import type { RingKeys } from "../../state/ring-keys.js";
import type { TransferTags } from "../../state/viewing-history.js";
import { ringComputeUnitLimit } from "../management/admin.js";
import {
  boundState,
  type ProvenRingTransfer,
  type RingBoundState,
  type TransactDeposit,
} from "../workflow/pipeline.js";
import { ringIntentMismatch } from "../workflow/selection.js";
import {
  provenRingAttempt,
  RingTransactionSubmission,
  type RingSubmissionAttempt,
} from "../workflow/submission.js";
import {
  RingTransfer,
  ringTransferInternal,
  type CustomRingTransferInput,
} from "./transfer-rails.js";
import { checkHiddenParties, depositPaymentTag, payeeOf, type PaymentPayee } from "./anonymous.js";
import { assetLabel, MAX_RING_TRANSFER_PAYMENTS, type RingTransferClient } from "./transfer.js";
import { defined } from "../../protocol/defined.js";

const base58 = getBase58Decoder();
const base64 = getBase64Decoder();

/** The transfer limit, a deposit lands through `TRANSFER`. */
export const RING_DEPOSIT_COMPUTE_UNIT_LIMIT = ringComputeUnitLimit(RingInstructionTag.transfer);

/** Who a deposit pays. */
export type RingDepositRecipient =
  /** A confidential ring member, found under its viewing key's tag. */
  | Readonly<{ kind: "confidential"; address: Address | ShieldedAddress; listSalt?: Bytes32 }>
  /** The depositor's own hidden identity on an anonymous ring. */
  | Readonly<{ kind: "anonymous"; keys: RingKeys; listSalt?: Bytes32 }>
  /** Another member of an anonymous ring. */
  | Readonly<{
      kind: "anonymousPayment";
      to: RingAddress | RingPaymentRequest;
      listSalt?: Bytes32;
    }>;

/** The frame's fresh sender proves through `proofService`. */
export type RingDepositClient = RingTransferClient &
  ProofDataSourceContext &
  Readonly<{ proofService: ProofService }>;

export interface RingDepositEntry {
  readonly recipient: RingDepositRecipient;
  readonly amount: bigint;
}

export interface RingDepositParams {
  readonly client: RingDepositClient;
  readonly ringProgramId: Address;
  readonly feePayer: Address;
  /** Funds the deposit, the fee payer when absent. */
  readonly depositor?: SignerAccount;
  /** The output tree, the client's when absent. */
  readonly tree?: Address;
  readonly recipient?: RingDepositRecipient | undefined;
  readonly asset?: Address;
  readonly amount?: bigint | undefined;
  readonly recipients?: readonly RingDepositEntry[] | undefined;
  readonly splTokenAccount?: Address;
  readonly splTokenProgram?: Address | null;
  /** Signs when a record covers deposits, the record must be its own. */
  readonly cosigner?: SignerAccount;
  /** The depositor wallet's sender tag, a deposit to its own address with no request is refused without it. */
  readonly tags?: TransferTags;
}

/** Rust `RingDeposit::prepare_relay`. */
export interface RingDepositRelayParams extends Omit<
  RingDepositParams,
  "feePayer" | "depositor" | "cosigner"
> {
  /** Funds the deposit and signs its request and message. */
  readonly depositor: SignerAccount;
  readonly depositorSigner: MessagePartialSigner;
  /** The Ring RPC the depositor's request text names, its service key pinned by the caller. */
  readonly ringRpc: RingServiceTarget;
  readonly quote: RelayQuote;
  readonly approve?: RingApprovalHandler;
}

export interface PreparedRingDepositRelay {
  readonly relay: PreparedRelay;
}

/** A proven deposit and the chain values its proofs bind. */
export interface ProvenRingDeposit extends RingBoundState {
  readonly instruction: Instruction;
  /** The note the deposit creates, as SPP appends it. */
  readonly utxo: Utxo;
  readonly utxos: readonly Utxo[];
}

type DepositRail = RingTransfer<"confidential"> | RingTransfer<"publicOwners">;

type DepositState =
  | Readonly<{ kind: "prepared"; sender: DepositSender }>
  | Readonly<{ kind: "consumed" }>;

const CONSUMED: DepositState = Object.freeze({ kind: "consumed" });

type ResolvedAllocation = Readonly<{
  recipient: ShieldedAddress;
  amount: bigint;
}>;

const PREPARED_RING_DEPOSIT_TOKEN = Symbol("PreparedRingDeposit");
let proveDepositTransfer!: (
  prepared: PreparedRingDeposit,
  client: RingDepositClient,
  context?: RequestContext,
) => Promise<ProvenRingTransfer>;
let depositIntent!: (prepared: PreparedRingDeposit) => RingTransactionIntent;

/** One attempt's frame, its sender drawn fresh. */
export class PreparedRingDeposit {
  readonly #ringProgramId: Address;
  readonly #allocations: readonly ResolvedAllocation[];
  readonly #asset: Address;
  readonly #amount: bigint;
  readonly #rail: DepositRail;
  #state: DepositState;

  private constructor(
    token: symbol,
    fields: Readonly<{
      ringProgramId: Address;
      allocations: readonly ResolvedAllocation[];
      asset: Address;
      amount: bigint;
      rail: DepositRail;
      sender: DepositSender;
    }>,
  ) {
    if (token !== PREPARED_RING_DEPOSIT_TOKEN)
      throw new TypeError("PreparedRingDeposit constructor is internal");
    this.#ringProgramId = fields.ringProgramId;
    this.#allocations = Object.freeze([...fields.allocations]);
    this.#asset = fields.asset;
    this.#amount = fields.amount;
    this.#rail = fields.rail;
    this.#state = { kind: "prepared", sender: fields.sender };
  }

  static {
    proveDepositTransfer = (prepared, client, context) => prepared.#proveTransfer(client, context);
    depositIntent = (prepared) => prepared.#intent();
  }

  /** Builds the frame against the ring's mode, nothing is proven. */
  static async prepare(
    params: RingDepositParams,
    context?: RequestContext,
  ): Promise<PreparedRingDeposit> {
    try {
      // Zolana assembles an all-dummy frame on the prover route alone.
      if (params.client.proofDataSource !== "prover")
        throw new RingError("RING_DEPOSIT_PROOF_DATA_SOURCE", {
          details: { proofDataSource: params.client.proofDataSource },
        });
      return await PreparedRingDeposit.#frame(
        {
          ...params,
          depositor: params.depositor ?? params.feePayer,
          ...(params.cosigner === undefined ? {} : { coSigners: [signerAddress(params.cosigner)] }),
        },
        context,
      );
    } catch (cause) {
      throw wrapRingError("RING_BUILD_DEPOSIT", cause);
    }
  }

  /** Ring RPC proves and pays, the depositor signs the request now and the returned frame later. */
  static async prepareRelay(
    params: RingDepositRelayParams,
    context?: RequestContext,
  ): Promise<PreparedRingDepositRelay> {
    let payload: Uint8Array | undefined;
    let sender: DepositSender | undefined;
    try {
      if (params.depositorSigner.address !== signerAddress(params.depositor))
        throw mismatch("Signer");
      const { quote } = params;
      const prepared = await PreparedRingDeposit.#frame(
        { ...params, feePayer: quote.feePayer },
        context,
      );
      sender = prepared.#takeSender();
      const intent = prepared.#intent();
      const summary =
        prepared.#allocations.length === 1
          ? `ring deposit of ${String(prepared.#amount)} ${assetLabel(prepared.#asset)} into ring ${params.ringProgramId}`
          : `ring deposit of ${String(prepared.#amount)} ${assetLabel(prepared.#asset)} into ring ${params.ringProgramId} to ${String(prepared.#allocations.length)} recipients`;
      const approval = await (params.approve ?? approveRingUnattended)({
        solanaPublicKey: signerAddress(params.depositor),
        intent,
        summary,
      });
      checkRingIntentApproval(approval, intent, ringIntentMismatch);
      const frame = await ringTransferInternal.depositRelay(
        prepared.#rail,
        params.client,
        { quote, nullifierKey: sender.nullifierKey },
        context,
      );
      payload = frame.payload;
      const request = relayRequestAttestation({
        target: { ...params.ringRpc, ringProgramId: params.ringProgramId },
        signer: params.depositorSigner.address,
        request: { kind: "deposit", digest: depositRequestDigest(payload), legs: frame.legs },
      });
      const depositorSignature = base58.decode(
        await signMessage(params.depositorSigner, request),
      ) as Signature;
      return Object.freeze({
        relay: createPreparedRelay(
          {
            ring: params.ringProgramId,
            quote,
            intent: {
              operation: "deposit",
              proofInputs: base64.decode(payload) as RelayIntent["proofInputs"],
              depositorSignature,
            },
          },
          frame.expected,
        ),
      });
    } catch (cause) {
      throw wrapRingError("RING_BUILD_DEPOSIT", cause);
    } finally {
      sender?.destroy();
      payload?.fill(0);
    }
  }

  async prove(client: RingDepositClient, context?: RequestContext): Promise<ProvenRingDeposit> {
    try {
      const proven = await this.#proveTransfer(client, context);
      const live = proven.outputs.filter((slot) => !slot.isDummy() && !slot.isCompact());
      const funded = live.filter((slot) => slot.amount > 0n);
      const utxos = (funded.length > 0 ? funded : live).map((slot) =>
        outputUtxo(slot, this.#ringProgramId),
      );
      const [first] = utxos;
      if (first === undefined) throw new RingError("RING_BUILD_DEPOSIT");
      return Object.freeze({
        instruction: await proven.instruction(),
        utxo: first,
        utxos: Object.freeze(utxos),
        ...boundState(proven),
      });
    } catch (cause) {
      throw wrapRingError("RING_BUILD_DEPOSIT", cause);
    }
  }

  #proveTransfer(client: RingDepositClient, context?: RequestContext): Promise<ProvenRingTransfer> {
    const sender = this.#takeSender();
    return this.#rail.prove(client, context).finally(sender.destroy);
  }

  destroy(): void {
    if (this.#state.kind === "prepared") {
      this.#state.sender.destroy();
      this.#state = CONSUMED;
    }
  }

  #takeSender(): DepositSender {
    if (this.#state.kind !== "prepared") throw new RingError("RING_DEPOSIT_FRAME_REUSED");
    const { sender } = this.#state;
    this.#state = CONSUMED;
    return sender;
  }

  #intent(): RingTransactionIntent {
    const [first] = this.#allocations;
    if (first === undefined) throw new RingError("RING_BUILD_DEPOSIT");
    if (this.#allocations.length === 1) {
      return {
        kind: "ringDeposit",
        ringProgramId: this.#ringProgramId,
        asset: this.#asset,
        amount: this.#amount,
        recipient: first.recipient,
      };
    }
    return {
      kind: "ringMultiTransfer",
      ringProgramId: this.#ringProgramId,
      asset: this.#asset,
      payments: this.#allocations,
      defaultFunding: 0n,
    };
  }

  static async #frame(
    params: Omit<RingDepositParams, "depositor" | "cosigner"> &
      Readonly<{ depositor: SignerAccount; coSigners?: readonly Address[] }>,
    context: RequestContext | undefined,
  ): Promise<PreparedRingDeposit> {
    await initializePoseidon();
    const { entries, totalAmount } = depositEntries(params);
    const { client, ringProgramId } = params;
    const asset = params.asset ?? SOL_MINT;
    const funder = signerAddress(params.depositor);
    const [config, outputTree, settlement] = await Promise.all([
      fetchRingPolicy(client, ringProgramId, context),
      resolveRingOutputTree(client, params.tree, context),
      resolveDepositSettlement(
        {
          asset,
          depositor: funder,
          ...defined({
            splTokenAccount: params.splTokenAccount,
            splTokenProgram: params.splTokenProgram,
          }),
        },
        () => new RingError("RING_BUILD_DEPOSIT", { details: { reason: "missing token account" } }),
      ),
    ]);
    const anonymous = config.mode === "anonymous";
    const resolved = await Promise.all(
      entries.map(async (entry) => ({
        entry,
        paid: await depositPayee(
          { client, ringProgramId, recipient: entry.recipient },
          anonymous,
          context,
        ),
      })),
    );
    if (anonymous) {
      const publicParties = [params.feePayer, funder, ...(params.coSigners ?? [])];
      for (const { paid } of resolved)
        checkHiddenParties(paid.address.signingPublicKey.ed25519(), publicParties);
    }
    const listSalts = resolved.flatMap(({ paid }) => paid.listSalts);
    saltsByOwner(listSalts);
    // 2. One public leg funds the outputs, the funder signs the leg's accounts.
    let deposit: TransactDeposit;
    let source: DepositSource;
    if (settlement.kind === "sol") {
      source = { kind: "sol", funder };
      deposit = { kind: "sol", funder: params.depositor };
    } else {
      const { mint, sourceTokenAccount, tokenProgram } = settlement.accounts;
      const [splTokenInterface, splInterfaceBump] = await splInterfaceWithBump(mint);
      source = { kind: "spl", sourceTokenAccount, splInterfaceBump };
      deposit = {
        kind: "spl",
        mint,
        splTokenInterface,
        funder: params.depositor,
        sourceTokenAccount,
        tokenProgram,
      };
    }
    const assets = await depositAssets(client, asset, context);
    const sender = depositSender(client.proofService);
    try {
      const address = sender.keys.address();
      const transfer = ConfidentialTransfer.newDeposit(
        address,
        outputTree.treeId,
        params.feePayer,
      ).withRingProgramId(ringProgramId);
      transfer.deposit(asset, totalAmount, source);
      const input: CustomRingTransferInput = {
        ringProgramId,
        keys: sender.keys,
        transfer,
        assets,
        deposits: [deposit],
        listSalts,
        ...defined({ coSigners: params.coSigners }),
      };
      // 3. A confidential ring delivers to each recipient's tag, an anonymous ring pays plan slots on
      //    the public owner rail, whose empty owner run the payer authorizes.
      let rail: DepositRail;
      if (!anonymous) {
        for (const { entry, paid } of resolved) transfer.send(paid.address, asset, entry.amount);
        rail = RingTransfer.confidential(input);
      } else {
        const { tags } = params;
        let named = RingTransfer.publicOwner(input, address.solanaAddress());
        if (tags !== undefined) named = named.withTags(tags);
        for (const { entry, paid } of resolved) {
          if (paid.payee === undefined) throw new RingError("RING_BUILD_DEPOSIT");
          const payment = { ...paid.payee, asset, amount: entry.amount, reply: null };
          named = named.withPayment(payment);
          depositPaymentTag(payment, tags);
        }
        rail = named;
      }
      return new PreparedRingDeposit(PREPARED_RING_DEPOSIT_TOKEN, {
        ringProgramId,
        allocations: resolved.map(({ entry, paid }) =>
          Object.freeze({ recipient: paid.address, amount: entry.amount }),
        ),
        asset,
        amount: totalAmount,
        rail,
        sender,
      });
    } catch (cause) {
      sender.destroy();
      throw cause;
    }
  }
}

function depositEntries(
  params: Pick<RingDepositParams, "recipient" | "amount" | "recipients">,
): Readonly<{ entries: readonly RingDepositEntry[]; totalAmount: bigint }> {
  if (params.recipients !== undefined) {
    if (params.recipient !== undefined)
      throw new RingError("RING_BUILD_DEPOSIT", {
        details: { reason: "recipient and recipients" },
      });
    if (params.recipients.length === 0 || params.recipients.length > MAX_RING_TRANSFER_PAYMENTS)
      throw new RingError("RING_BUILD_DEPOSIT", { details: { reason: "recipients" } });
    if (params.recipients.some((entry) => entry.amount <= 0n))
      throw new RingError("RING_ZERO_AMOUNT");
    const totalAmount = params.recipients.reduce((sum, entry) => sum + entry.amount, 0n);
    if (params.amount !== undefined && params.amount !== totalAmount)
      throw new RingError("RING_BUILD_DEPOSIT", { details: { reason: "amount mismatch" } });
    return { entries: params.recipients, totalAmount };
  }
  if (params.recipient === undefined || params.amount === undefined)
    throw new RingError("RING_BUILD_DEPOSIT", { details: { reason: "recipient" } });
  return {
    entries: [{ recipient: params.recipient, amount: params.amount }],
    totalAmount: params.amount,
  };
}

type DepositSender = ReturnType<typeof depositSender>;

function depositSender(proofs: ProofService) {
  const nullifierKey = zeroNullifierKey();
  const signing = SigningKey.generate();
  let viewing: ViewingKey | undefined;
  try {
    viewing = ViewingKey.generate();
    const address = ShieldedAddress.fromPublicKeys(
      signing.publicKey(),
      nullifierKey.publicKey(),
      viewing.publicKey(),
    );
    const keys = LocalKeys.fromKeys({ address, viewingKeys: [viewing], nullifierKey }, proofs);
    return {
      keys,
      nullifierKey,
      destroy: () => {
        keys.destroy();
        nullifierKey.destroy();
      },
    };
  } catch (cause) {
    nullifierKey.destroy();
    throw cause;
  } finally {
    viewing?.destroy();
    signing.destroy();
  }
}

/** Prepares, proves and compiles one deposit. */
export async function buildRingDepositTransaction(
  params: RingDepositParams,
  context?: RequestContext,
): Promise<Transaction> {
  try {
    return (await depositAttempt(params, context)).transaction;
  } catch (cause) {
    throw wrapRingError("RING_BUILD_DEPOSIT", cause);
  }
}

/** Each attempt proves a fresh frame. */
export async function createRingDepositSubmission(
  params: RingDepositParams,
  context?: RequestContext,
): Promise<RingTransactionSubmission> {
  const build = async (attemptContext?: RequestContext): Promise<RingSubmissionAttempt> => {
    try {
      return await depositAttempt(params, attemptContext);
    } catch (cause) {
      throw wrapRingError("RING_BUILD_DEPOSIT", cause);
    }
  };
  return new RingTransactionSubmission({
    first: await build(context),
    build,
    registry: params.client,
  });
}

async function depositAttempt(
  params: RingDepositParams,
  context: RequestContext | undefined,
): Promise<RingSubmissionAttempt> {
  const prepared = await PreparedRingDeposit.prepare(params, context);
  return provenRingAttempt(
    {
      proven: await proveDepositTransfer(prepared, params.client, context),
      feePayer: params.feePayer,
      chain: params.client,
      transaction: {},
      intentHash: ringIntentHash(depositIntent(prepared)),
    },
    context,
  );
}

/** The paid address, the plan slot on an anonymous ring and the salted reads it needs. */
async function depositPayee(
  params: Readonly<{
    client: RingDepositClient;
    ringProgramId: Address;
    recipient: RingDepositRecipient;
  }>,
  anonymous: boolean,
  context: RequestContext | undefined,
): Promise<
  Readonly<{ address: ShieldedAddress; payee?: PaymentPayee; listSalts: readonly RingListSalt[] }>
> {
  const { recipient, ringProgramId } = params;
  const salted = (address: ShieldedAddress, salt: Bytes32 | undefined): RingListSalt[] =>
    salt === undefined ? [] : [{ owner: address.signingPublicKey.ownerProofInputHash(), salt }];
  if (recipient.kind === "confidential") {
    if (anonymous)
      throw new RingError("RING_ANONYMOUS_REFUSED", { details: { operation: "deposit" } });
    const address = await resolveShieldedRecipient(
      { rpc: params.client, recipient: recipient.address },
      (unregistered) =>
        new RingError("RING_BUILD_DEPOSIT", {
          details: { reason: "recipient not registered", recipient: unregistered },
        }),
      context,
    );
    return { address, listSalts: salted(address, recipient.listSalt) };
  }
  if (!anonymous) throw new RingError("RING_NOT_ANONYMOUS", { details: { operation: "deposit" } });
  const payee = payeeOf(
    recipient.kind === "anonymous"
      ? new RingAddress({
          recipient: recipient.keys.address(),
          ringProgramId,
        })
      : recipient.to,
  );
  const { to } = payee;
  return {
    address: to.recipient,
    payee,
    listSalts: [
      ...salted(to.recipient, payee.listSalt),
      ...salted(to.recipient, recipient.listSalt),
    ],
  };
}

/** SOL needs no registry entry, an SPL mint takes its on-chain asset id. */
async function depositAssets(
  client: RingDepositClient,
  asset: Address,
  context: RequestContext | undefined,
): Promise<AssetRegistry> {
  if (asset === SOL_MINT) return new AssetRegistry();
  const account = await client.getAccount(await splAssetRegistryAddress(asset), context);
  const registry =
    account === undefined || account.owner !== SHIELDED_POOL_PROGRAM_ID
      ? undefined
      : decodeSplAssetRegistry(account.data);
  if (registry?.mint !== asset)
    throw new RingError("RING_BUILD_DEPOSIT", { details: { reason: "unregistered mint", asset } });
  return new AssetRegistry([[registry.assetId, asset]]);
}

function outputUtxo(output: ProofOutputUtxo, ringProgramId: Address): Utxo {
  const owner = output.ownerAddress;
  if (owner === undefined) throw new RingError("RING_BUILD_DEPOSIT");
  return new Utxo({
    owner: owner.signingPublicKey,
    asset: output.asset,
    amount: output.amount,
    blinding: output.blinding,
    data: new Data(),
    ringProgramId,
  });
}
