import { bytesKey } from "@heliuslabs/spr/internal";
import {
  assertIsFullySignedTransaction,
  assertIsTransactionWithinSizeLimit,
  getSignatureFromTransaction,
  isSolanaError,
  partiallySignTransactionWithSigners,
  sendTransactionWithoutConfirmingFactory,
  signTransactionWithSigners,
  SOLANA_ERROR__INSTRUCTION_ERROR__CUSTOM,
  SOLANA_ERROR__JSON_RPC__SERVER_ERROR_SEND_TRANSACTION_PREFLIGHT_FAILURE,
  SOLANA_ERROR__TRANSACTION_ERROR__ALREADY_PROCESSED,
  SOLANA_ERROR__TRANSACTION_ERROR__BLOCKHASH_NOT_FOUND,
  type Address,
  type Signature,
  type TransactionPartialSigner,
} from "@solana/kit";
import {
  isClientError,
  runKitRpc,
  type UtxoReservation,
  equalBytes,
  assertVersion1Transaction,
  compileUnsignedTransaction,
} from "@heliuslabs/spr/internal";
import type { BlockhashProvider, ChainReader, KitRpcAccess } from "@heliuslabs/spr/client";
import { savePersistedWallet, type WalletPersistence } from "@heliuslabs/spr/wallet";
import type { Bytes32, RequestContext, Transaction } from "@heliuslabs/spr/interface";
import {
  type Wallet,
  type WalletUtxo,
  type PendingWalletSubmission,
} from "@heliuslabs/spr/transaction";
import type {
  RingSubmissionPending,
  RingSubmissionStatus,
  RingSubmissionTransport,
} from "../../rpc/ports.js";
import { fetchRingPolicy, fetchStorageRegistry } from "../../protocol/membership/config.js";
import { RingError, RingProgramError } from "../../protocol/error.js";
import { signsLast } from "../../rpc/ring-rpc-co-signer.js";
import { readTrackingRegistry } from "../../rpc/tracking-resolver.js";
import { ringComputeUnitLimit } from "../management/admin.js";
import type { OwnerDebit } from "../../protocol/membership/owner-debits.js";
import { checkSpendCoverage } from "./selection.js";
import { TransactionFit } from "./address-ceiling.js";
import {
  boundState,
  fitBudget,
  fitSigners,
  transactTag,
  type ProvenRingTransfer,
  type RingBoundState,
  type RingTransactionFrame,
} from "./pipeline.js";
import { defined } from "../../protocol/defined.js";
import { randomBytes } from "../../crypto/random.js";

/** @internal Keeps the signed intent and validity bounds of one transaction attempt. */
export interface RingSubmissionAttempt extends RingBoundState {
  readonly transaction: Transaction;
  readonly lastValidBlockHeight: bigint;
  readonly intentHash: Bytes32;
  readonly ringInstructionIndex: number;
  /** Absent off a transfer. */
  readonly chargedOutflows?: readonly OwnerDebit[];
}

export type RingSubmissionResult =
  | Readonly<{
      kind: "confirmed";
      signature: Signature;
      slot: bigint;
      attempts: number;
    }>
  | Readonly<{ kind: "unknown"; signature: Signature; attempts: number }>
  | Readonly<{
      kind: "failed";
      signature: Signature;
      attempts: number;
      instructionIndex?: number;
      customCode?: number;
    }>;

/** @internal Retains the same notes and intent across proof rebuilds. */
export interface RingSubmissionBuildState {
  lifetime?: "submission";
  entries?: readonly WalletUtxo[];
  reservation?: UtxoReservation;
  intent?: Bytes32;
}

/** @internal Keeps selected notes unavailable until submission resolves. */
export interface ReservationHold {
  release(): void;
  extend(): void;
}

/** @internal */
export type RingSubmissionBuild = (context?: RequestContext) => Promise<RingSubmissionAttempt>;

const MAX_ATTEMPTS = 3;

/** @internal Rust `REPROOF`, pinned row for row by the parity test. */
export const REPROOF: ReadonlyMap<number, "fixes" | "ifMoved"> = new Map([
  [RingProgramError.rootNotServed, "fixes"],
  [RingProgramError.trackingRootBelowFloor, "fixes"],
  [RingProgramError.unboundRegistry, "fixes"],
  [RingProgramError.proofVerificationFailed, "ifMoved"],
]);
const NO_RESERVATION: ReservationHold = Object.freeze({ release() {}, extend() {} });

/** @internal */
export function provenComputeUnitLimit(proven: ProvenRingTransfer): number {
  return ringComputeUnitLimit(transactTag(proven.data.rail));
}

/** @internal One proven transfer as an attempt, the fit refuses it over the complete transaction, setup included. */
export async function provenRingAttempt(
  input: Readonly<{
    proven: ProvenRingTransfer;
    feePayer: Address;
    chain: BlockhashProvider;
    transaction: RingTransactionFrame;
    intentHash: Bytes32;
  }>,
  context?: RequestContext,
): Promise<RingSubmissionAttempt> {
  const { proven, feePayer, chain, transaction: frame } = input;
  const [instruction, lifetime] = await Promise.all([
    proven.instruction(),
    chain.getLatestBlockhash(context),
  ]);
  const computeUnitLimit = provenComputeUnitLimit(proven);
  TransactionFit.of(instruction, fitSigners(feePayer, frame), {
    ...fitBudget(frame),
    computeUnitLimit,
  });
  return Object.freeze({
    transaction: compileUnsignedTransaction({
      ...frame,
      feePayer,
      lifetime,
      computeUnitLimit,
      instructions: [instruction],
    }),
    lastValidBlockHeight: lifetime.lastValidBlockHeight,
    intentHash: input.intentHash,
    ringInstructionIndex: frame.setupInstructions?.length ?? 0,
    chargedOutflows: proven.chargedOutflows,
    ...boundState(proven),
  });
}

interface PendingRecord extends RingSubmissionPending {
  /** Cleared ahead of broadcast to avoid duplicate sends. */
  unsent: Transaction | undefined;
  saved: boolean;
  /** Cleared by `reconcileRingSubmissions` outside the submission. */
  held: boolean;
}

type SubmissionState =
  | Readonly<{ kind: "unreviewed"; attempt: RingSubmissionAttempt }>
  | Readonly<{ kind: "ready"; attempt: RingSubmissionAttempt }>
  | Readonly<{ kind: "pending"; attempt: RingSubmissionAttempt; pending: PendingRecord }>
  | Readonly<{ kind: "sending"; attempt: RingSubmissionAttempt; pending?: PendingRecord }>
  | Readonly<{ kind: "terminal"; attempt: RingSubmissionAttempt }>;

/** @internal */
export interface RingSubmissionParams {
  readonly first: RingSubmissionAttempt;
  readonly build: RingSubmissionBuild;
  readonly reservation?: ReservationHold;
  readonly registry?: Pick<ChainReader, "getAccount">;
  readonly wallet?: Wallet;
  readonly reservationId?: string;
  readonly utxoHashes?: readonly Bytes32[];
}

const RING_TRANSACTION_SUBMISSION_TOKEN = Symbol("RingTransactionSubmission");
let buildRingTransactionSubmission!: (input: RingSubmissionParams) => RingTransactionSubmission;

/** Resolves each broadcast before retrying an unchanged payment intent. */
export class RingTransactionSubmission {
  readonly #intent: Bytes32;
  readonly #build: RingSubmissionBuild;
  readonly #reservation: ReservationHold;
  readonly #registry: Pick<ChainReader, "getAccount"> | undefined;
  readonly #wallet: Wallet | undefined;
  readonly #id: string;
  readonly #utxoHashes: readonly Bytes32[];
  #persistence: WalletPersistence | undefined;
  #state: SubmissionState;
  #attempts = 0;

  private constructor(token: symbol, input: RingSubmissionParams) {
    if (token !== RING_TRANSACTION_SUBMISSION_TOKEN)
      throw new TypeError("RingTransactionSubmission constructor is internal");
    this.#state = { kind: "unreviewed", attempt: input.first };
    this.#intent = new Uint8Array(input.first.intentHash) as Bytes32;
    this.#build = input.build;
    this.#reservation = input.reservation ?? NO_RESERVATION;
    this.#registry = input.registry;
    this.#wallet = input.wallet;
    this.#id = input.reservationId ?? bytesKey(randomBytes(16));
    this.#utxoHashes = (input.utxoHashes ?? []).map((hash) => new Uint8Array(hash) as Bytes32);
  }

  static {
    buildRingTransactionSubmission = (input) =>
      new RingTransactionSubmission(RING_TRANSACTION_SUBMISSION_TOKEN, input);
  }

  async sendPersisted(
    input: WalletPersistence & Readonly<{ transport: RingSubmissionTransport }>,
    context?: RequestContext,
  ): Promise<RingSubmissionResult> {
    if (
      this.#state.kind === "sending" ||
      (this.#wallet !== undefined && this.#wallet !== input.wallet) ||
      (this.#persistence !== undefined &&
        (this.#persistence.wallet !== input.wallet ||
          this.#persistence.store !== input.store ||
          this.#persistence.cipher !== input.cipher))
    )
      throw new RingError("RING_SUBMISSION_PENDING");
    this.#persistence = input;
    return this.send(input.transport, context);
  }

  chargedOutflows(): readonly OwnerDebit[] {
    if (this.#state.kind === "unreviewed") {
      this.#state = { kind: "ready", attempt: this.#state.attempt };
    }
    return this.#state.attempt.chargedOutflows ?? [];
  }

  /** Rust `RingSubmission::prove`, `send` signs only after the charges were read here. */
  prove(): readonly OwnerDebit[] {
    return this.chargedOutflows();
  }

  cancel(): void {
    if (this.#state.kind === "sending" || this.#state.kind === "pending")
      throw new RingError("RING_SUBMISSION_PENDING");
    this.#state = { kind: "terminal", attempt: this.#state.attempt };
    this.#reservation.release();
  }

  /** Unknown submissions must resolve before another broadcast. */
  async send(
    transport: RingSubmissionTransport,
    context?: RequestContext,
  ): Promise<RingSubmissionResult> {
    if (this.#state.kind === "sending" || this.#state.kind === "terminal")
      throw new RingError("RING_SUBMISSION_PENDING");
    // A reproof keeps the operation's amounts, so its charges are the ones `prove` showed.
    if (this.#state.kind === "unreviewed") throw new RingError("RING_SUBMISSION_UNPROVED");
    let attempt = this.#state.attempt;
    let pending: PendingRecord | undefined =
      this.#state.kind === "pending" ? this.#state.pending : undefined;
    this.#state = { kind: "sending", attempt, ...defined({ pending }) };
    try {
      if (pending !== undefined) await this.#savePending(pending, attempt);
      for (;;) {
        // 1. The transaction signs and its record saves ahead of the broadcast. The record holds the notes until the
        // signature resolves.
        if (pending === undefined) {
          pending = await this.#signAndSave(attempt, transport, context);
          this.#state = { kind: "sending", attempt, pending };
        }
        // 2. One broadcast per signature, a later call only reads its status.
        const { signature } = pending;
        const status: RingSubmissionStatus = this.#withheld(pending)
          ? { kind: "expired" }
          : await land(pending, transport, context);
        if (status.kind === "unknown") {
          this.#state = { kind: "pending", attempt, pending };
          return { kind: "unknown", signature, attempts: this.#attempts };
        }
        if (status.kind === "confirmed") {
          this.#state = { kind: "terminal", attempt };
          return { kind: "confirmed", signature, slot: status.slot, attempts: this.#attempts };
        }
        // 3. The retry decision reads the bound registries, a failed read throws with the signature held to read again.
        const retry = await this.#retries(attempt, status, context);
        // 4. The record leaves before any rebuild. A record reconcile already settled released its notes, so no
        // rebuild follows.
        const reconciled = this.#reconciled(pending);
        pending = undefined;
        this.#state = { kind: "sending", attempt };
        await this.#dropRecord();
        if (reconciled || !retry || this.#attempts >= MAX_ATTEMPTS) {
          this.#state = { kind: "terminal", attempt };
          this.#reservation.release();
          return failedSubmission({ signature, attempts: this.#attempts }, status);
        }
        attempt = await this.#build(context);
        this.#state = { kind: "sending", attempt };
      }
    } catch (cause) {
      if (pending === undefined) {
        this.#holder()?._removePendingSubmission(this.#id);
        this.#state = { kind: "terminal", attempt };
        this.#reservation.release();
      } else if (this.#state.kind !== "terminal") {
        this.#state = { kind: "pending", attempt, pending };
      }
      throw cause;
    }
  }

  async #signAndSave(
    attempt: RingSubmissionAttempt,
    transport: RingSubmissionTransport,
    context: RequestContext | undefined,
  ): Promise<PendingRecord> {
    if (!equalBytes(this.#intent, attempt.intentHash)) throw new RingError("RING_INTENT_MISMATCH");
    this.#reservation.extend();
    const { signed, signature } = await signUnchanged(transport, attempt.transaction, context);
    this.#attempts += 1;
    const candidate: PendingRecord = {
      signature,
      lastValidBlockHeight: attempt.lastValidBlockHeight,
      unsent: signed,
      saved: false,
      held: false,
    };
    await this.#savePending(candidate, attempt);
    return candidate;
  }

  async #retries(
    attempt: RingSubmissionAttempt,
    status: Extract<RingSubmissionStatus, { kind: "failed" | "expired" }>,
    context: RequestContext | undefined,
  ): Promise<boolean> {
    if (status.kind === "expired") return true;
    const ringCode =
      status.instructionIndex === attempt.ringInstructionIndex ? status.customCode : undefined;
    const reproof = ringCode === undefined ? undefined : REPROOF.get(ringCode);
    return reproof === "fixes" || (reproof === "ifMoved" && (await this.#moved(attempt, context)));
  }

  #holder(): Wallet | undefined {
    return this.#wallet ?? this.#persistence?.wallet;
  }

  /** A transaction never sent stays unsent once reconcile freed its notes. */
  #withheld(pending: PendingRecord): boolean {
    if (pending.unsent === undefined || !this.#reconciled(pending)) return false;
    pending.unsent = undefined;
    return true;
  }

  #reconciled(pending: PendingRecord): boolean {
    const holder = this.#holder();
    return (
      pending.held &&
      holder !== undefined &&
      !holder.pendingSubmissions().some((entry) => entry.id === this.#id)
    );
  }

  async #savePending(pending: PendingRecord, attempt: RingSubmissionAttempt): Promise<void> {
    if (pending.saved) return;
    // A record written back after its reservation was released leaves a snapshot that no longer loads.
    if (this.#reconciled(pending)) {
      this.#state = { kind: "terminal", attempt };
      throw new RingError("RING_SUBMISSION_PENDING", { details: { reason: "reconciled" } });
    }
    const holder = this.#holder();
    if (holder !== undefined) {
      holder._setPendingSubmission({
        id: this.#id,
        intentHash: this.#intent,
        utxoHashes: this.#utxoHashes,
        attempts: this.#attempts,
        signature: pending.signature,
        lastValidBlockHeight: pending.lastValidBlockHeight,
      });
      pending.held = true;
    }
    if (this.#persistence === undefined) return;
    await savePersistedWallet(this.#persistence);
    pending.saved = true;
  }

  async #dropRecord(): Promise<void> {
    this.#holder()?._removePendingSubmission(this.#id);
    if (this.#persistence !== undefined) await savePersistedWallet(this.#persistence);
  }

  /** Rust `BoundState::moved`. */
  async #moved(attempt: RingSubmissionAttempt, context?: RequestContext): Promise<boolean> {
    const { roots = [], trackingRoot, policy } = attempt;
    const chain = this.#registry;
    if (chain === undefined) return false;
    if (trackingRoot !== undefined) {
      const { account: tracking } = await readTrackingRegistry(chain, trackingRoot, context);
      const held = tracking.roots.some(
        (root) =>
          root?.revision === trackingRoot.revision && equalBytes(root.hash, trackingRoot.root),
      );
      if (!held) return true;
    }
    for (const bound of roots) {
      // Expiry is not checked here, an expired root fails on chain as `rootNotServed` and a reproof follows.
      const registry = await fetchStorageRegistry(chain, bound.registry, context);
      const held = registry.roots.some(
        (root) => root?.revision === bound.revision && equalBytes(root.hash, bound.root),
      );
      if (!held) return true;
    }
    if (policy === undefined) return false;
    const ringPolicy = await fetchRingPolicy(chain, policy.ringProgramId, context);
    return !equalBytes(ringPolicy.policyHash, policy.policyHash);
  }
}

/** Settles each record whose signature resolved, an unknown signature or a confirmed record with unspent notes stays held. */
export async function reconcileRingSubmissions(
  input: WalletPersistence & Readonly<{ transport: Pick<RingSubmissionTransport, "status"> }>,
  context?: RequestContext,
): Promise<readonly RingSubmissionResult[]> {
  const results: RingSubmissionResult[] = [];
  for (const pending of input.wallet.pendingSubmissions()) {
    const status = await input.transport.status(pending, context);
    const current = input.wallet.pendingSubmissions().find((entry) => entry.id === pending.id);
    if (current?.signature !== pending.signature) continue;
    if (status.kind === "unknown") {
      results.push({ kind: "unknown", signature: pending.signature, attempts: pending.attempts });
      continue;
    }
    if (status.kind === "confirmed") {
      const unspent = new Set(
        input.wallet
          .utxos()
          .filter((entry) => !entry.spent)
          .map((entry) => bytesKey(entry.outputContext.hash)),
      );
      if (!pending.utxoHashes.some((hash) => unspent.has(bytesKey(hash)))) {
        input.wallet._releaseReservation(pending.id);
        input.wallet._removePendingSubmission(pending.id);
      }
      results.push({
        kind: "confirmed",
        signature: pending.signature,
        attempts: pending.attempts,
        slot: status.slot,
      });
    } else {
      input.wallet._releaseReservation(pending.id);
      input.wallet._removePendingSubmission(pending.id);
      results.push(failedSubmission(pending, status));
    }
  }
  await savePersistedWallet(input);
  return results;
}

/** @internal */
export function createRingTransactionSubmission(
  input: RingSubmissionParams,
): RingTransactionSubmission {
  return buildRingTransactionSubmission(input);
}

/** @internal */
export async function createSubmissionFromBuilder(
  input: Readonly<{
    wallet: Wallet;
    build: (
      retry: RingSubmissionBuildState,
      context?: RequestContext,
    ) => Promise<RingSubmissionAttempt>;
    registry?: Pick<ChainReader, "getAccount">;
  }>,
  context?: RequestContext,
): Promise<RingTransactionSubmission> {
  const retry: RingSubmissionBuildState = { lifetime: "submission" };
  const build: RingSubmissionBuild = (context) => input.build(retry, context);
  let first: RingSubmissionAttempt;
  try {
    first = await build(context);
  } catch (cause) {
    if (retry.reservation !== undefined) input.wallet._releaseReservation(retry.reservation.id);
    throw cause;
  }
  return buildRingTransactionSubmission({
    first,
    build,
    wallet: input.wallet,
    ...defined({ registry: input.registry }),
    ...(retry.reservation === undefined
      ? {}
      : {
          reservationId: retry.reservation.id,
          utxoHashes: retry.reservation.utxoHashes,
        }),
    reservation: {
      release: () => {
        if (retry.reservation !== undefined) {
          input.wallet._releaseReservation(retry.reservation.id);
        }
      },
      extend: () => {
        if (retry.entries !== undefined) checkRetainedEntries(input.wallet, retry.entries);
      },
    },
  });
}

/** A signer that changes the message would sign a transaction the wallet never approved. */
async function signUnchanged(
  transport: RingSubmissionTransport,
  transaction: Transaction,
  context: RequestContext | undefined,
): Promise<Readonly<{ signed: Transaction; signature: Signature }>> {
  const approvedMessage = new Uint8Array(transaction.messageBytes);
  const signed = await transport.sign(transaction, context);
  if (!equalBytes(new Uint8Array(signed.messageBytes), approvedMessage))
    throw new RingError("RING_INTENT_MISMATCH");
  assertIsFullySignedTransaction(signed);
  return { signed, signature: getSignatureFromTransaction(signed) };
}

async function broadcast(
  transport: RingSubmissionTransport,
  signed: Transaction,
  context: RequestContext | undefined,
): Promise<RingSubmissionStatus | undefined> {
  try {
    return await transport.send(signed, context);
  } catch (cause) {
    // A send error leaves the signature pending.
    if (isClientError(cause) && cause.code === "CLIENT_ABORTED") throw cause;
    return undefined;
  }
}

async function land(
  held: PendingRecord,
  transport: RingSubmissionTransport,
  context: RequestContext | undefined,
): Promise<RingSubmissionStatus> {
  const { signature, lastValidBlockHeight, unsent } = held;
  // Cleared first, an aborted broadcast stays held and never sends again.
  held.unsent = undefined;
  const status = unsent === undefined ? undefined : await broadcast(transport, unsent, context);
  return status ?? (await readStatus(transport, { signature, lastValidBlockHeight }, context));
}

async function readStatus(
  transport: RingSubmissionTransport,
  pending: RingSubmissionPending,
  context: RequestContext | undefined,
): Promise<RingSubmissionStatus> {
  try {
    return await transport.status(pending, context);
  } catch {
    return { kind: "unknown" };
  }
}

function failedSubmission(
  pending: Pick<PendingWalletSubmission, "signature" | "attempts">,
  status: Extract<RingSubmissionStatus, { kind: "failed" | "expired" }>,
): RingSubmissionResult {
  return {
    kind: "failed",
    signature: pending.signature,
    attempts: pending.attempts,
    ...(status.kind !== "failed" || status.instructionIndex === undefined
      ? {}
      : { instructionIndex: status.instructionIndex }),
    ...(status.kind !== "failed" || status.customCode === undefined
      ? {}
      : { customCode: status.customCode }),
  };
}

/** @internal */
export function checkRetainedEntries(wallet: Wallet, entries: readonly WalletUtxo[]): void {
  const current = wallet.utxos();
  for (const entry of entries) {
    const unspent = current.some(
      (known) => !known.spent && equalBytes(known.outputContext.hash, entry.outputContext.hash),
    );
    if (!unspent) {
      throw new RingError("RING_RESERVED_INPUT_SPENT", {
        details: { utxoHash: bytesKey(entry.outputContext.hash) },
      });
    }
  }
  checkSpendCoverage(wallet, entries);
}

export function createKitRingSubmissionTransport(
  client: KitRpcAccess,
  signers: readonly TransactionPartialSigner[],
): RingSubmissionTransport {
  const heldSigners = [...signers];
  const send = sendTransactionWithoutConfirmingFactory({ rpc: client.solanaRpc });
  return {
    // The kit refuses a signer the message does not name.
    sign: async (transaction, context) =>
      runKitRpc("signTransaction", context, async (abortSignal) => {
        const named = heldSigners.filter((signer) => signer.address in transaction.signatures);
        const signed = await partiallySignTransactionWithSigners(
          named.filter((signer) => !signsLast(signer)),
          transaction,
          { abortSignal },
        );
        return signTransactionWithSigners(named.filter(signsLast), signed, { abortSignal });
      }),
    send: async (transaction, context) => {
      assertIsFullySignedTransaction(transaction);
      assertIsTransactionWithinSizeLimit(transaction);
      assertVersion1Transaction(transaction);
      return runKitRpc("sendTransaction", context, async (abortSignal) => {
        try {
          await send(transaction, { commitment: client.commitment, abortSignal });
          return undefined;
        } catch (cause) {
          const refusal = preflightRefusal(cause);
          if (refusal === undefined) throw cause;
          return refusal;
        }
      });
    },
    status: async (pending, context) => {
      const status = await readSignatureStatus(client, pending.signature, context);
      if (status !== null) return status;
      const height = await runKitRpc("getBlockHeight", context, (abortSignal) =>
        client.solanaRpc.getBlockHeight({ commitment: client.commitment }).send({ abortSignal }),
      );
      if (height <= pending.lastValidBlockHeight) return { kind: "unknown" };
      // Expiry cannot settle an absence observed before the last valid block.
      return (
        (await readSignatureStatus(client, pending.signature, context)) ?? {
          kind: "expired",
        }
      );
    },
  };
}

async function readSignatureStatus(
  client: KitRpcAccess,
  signature: Signature,
  context?: RequestContext,
): Promise<RingSubmissionStatus | null> {
  const response = await runKitRpc("getSignatureStatuses", context, (abortSignal) =>
    client.solanaRpc
      .getSignatureStatuses([signature], { searchTransactionHistory: true })
      .send({ abortSignal }),
  );
  if (response.value.length !== 1) return { kind: "unknown" };
  const status = response.value[0];
  if (status === undefined) return { kind: "unknown" };
  if (status === null) return null;
  if (status.confirmationStatus !== "confirmed" && status.confirmationStatus !== "finalized")
    return { kind: "unknown" };
  if (status.err === null) return { kind: "confirmed", slot: status.slot };
  return failedStatus(status.err);
}

/** The node's simulation refused the transaction, nothing was broadcast. */
function preflightRefusal(cause: unknown): RingSubmissionStatus | undefined {
  if (
    !isSolanaError(cause, SOLANA_ERROR__JSON_RPC__SERVER_ERROR_SEND_TRANSACTION_PREFLIGHT_FAILURE)
  )
    return undefined;
  const refusal: unknown = cause.cause;
  // The transaction can have landed, its status read settles it.
  if (
    refusal === undefined ||
    isSolanaError(refusal, SOLANA_ERROR__TRANSACTION_ERROR__ALREADY_PROCESSED)
  )
    return undefined;
  // A blockhash past its window rebuilds as Rust `reproof_fixes` does.
  if (isSolanaError(refusal, SOLANA_ERROR__TRANSACTION_ERROR__BLOCKHASH_NOT_FOUND))
    return { kind: "expired" };
  if (isSolanaError(refusal, SOLANA_ERROR__INSTRUCTION_ERROR__CUSTOM)) {
    return {
      kind: "failed",
      instructionIndex: refusal.context.index,
      customCode: refusal.context.code,
    };
  }
  return { kind: "failed" };
}

/** Only `InstructionError: [index, { Custom }]` carries a program code. */
function failedStatus(error: unknown): RingSubmissionStatus {
  if (
    typeof error !== "object" ||
    error === null ||
    !("InstructionError" in error) ||
    !Array.isArray(error.InstructionError)
  )
    return { kind: "failed" };
  const [index, detail] = error.InstructionError;
  if (
    typeof index !== "number" ||
    !Number.isSafeInteger(index) ||
    index < 0 ||
    typeof detail !== "object" ||
    detail === null ||
    !("Custom" in detail) ||
    typeof detail.Custom !== "number" ||
    !Number.isSafeInteger(detail.Custom)
  )
    return { kind: "failed" };
  return { kind: "failed", instructionIndex: index, customCode: detail.Custom };
}
