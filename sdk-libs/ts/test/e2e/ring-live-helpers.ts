// Shared by the ring live suites, the harness ring pins the released rows.
import { readFile } from "node:fs/promises";

import { ed25519 } from "@noble/curves/ed25519.js";
import {
  address,
  createKeyPairSignerFromBytes,
  createSolanaRpc,
  generateKeyPairSigner,
  getBase58Encoder,
  lamports,
  type Address,
  type Instruction,
  type Lamports,
  type MessagePartialSigner,
  type TransactionPartialSigner,
} from "@solana/kit";

import type { CustomRingClient } from "../../src/rpc/client.js";
import {
  compileUnsignedTransaction,
  isRetryable,
  setRingActivationInstruction,
} from "@heliuslabs/spr/internal";
import type { X25519PublicKey } from "@heliuslabs/spr/keypair";
import {
  LocalKeys,
  ShieldedKeypair,
  SigningKey,
  Wallet,
  type Bytes32,
  type ClientError,
} from "@heliuslabs/spr";
import {
  RingProgramBinary,
  enrollmentIntentInstruction,
  enrollmentRequest,
  initializeRingInstruction,
  ringAuthAddress,
  type RuleTable,
} from "../../src/ring/advanced.js";
import {
  RingError,
  RingReaderGrantRequest,
  RingRpc,
  deployRingProgram,
  enrollmentNotifyRequest,
  enrollmentState,
  fetchRingPolicy,
  proveEnrollment,
  LocalRingKeys,
  messageSignerReader,
  ringWalletKeys,
  AnonymousWallet,
  ViewingHistory,
  syncRingWallet,
  createKitRingSubmissionTransport,
  type RingReadTarget,
  type RingTransactionSubmission,
} from "../../src/ring/index.js";
import type { RingSubmissionTransport } from "../../src/rpc/ports.js";
import {
  currentSlot,
  liveClient,
  requiredEnv,
  signSendAndConfirm,
  waitForSignature,
  type Actor,
} from "./live-helpers.js";

import { authoritySigner, reservedProgram, type LocalnetSigner } from "./localnet-kms.js";

const SETTLE_MS = 180_000;

export async function freshActor(client: CustomRingClient): Promise<Actor> {
  const seed = new Uint8Array(32);
  globalThis.crypto.getRandomValues(seed);
  const signer = await createKeyPairSignerFromBytes(
    Uint8Array.of(...seed, ...ed25519.getPublicKey(seed)),
  );
  const keypair = ShieldedKeypair.fromKeypair(SigningKey.fromEd25519Bytes(seed as Bytes32));
  return {
    signer,
    keypair,
    wallet: new Wallet({ identity: keypair.shieldedAddress() }),
    keys: LocalKeys.fromKeypair(keypair, client.proofService),
  };
}

export async function airdrop(
  client: CustomRingClient,
  recipient: Address,
  amount: Lamports = lamports(5_000_000_000n),
): Promise<void> {
  const signature = await client.solanaRpc.requestAirdrop(recipient, amount).send();
  await waitForSignature(client.solanaRpc, signature);
}

/** A proof-carrying ring instruction declares its tag's budget, any other the default, the first signer pays. */
export async function sendInstruction(
  client: CustomRingClient,
  instruction: Instruction,
  signer:
    | TransactionPartialSigner
    | readonly [TransactionPartialSigner, ...TransactionPartialSigner[]],
  computeUnitLimit = 200_000,
): Promise<void> {
  const signers = "address" in signer ? [signer] : signer;
  const lifetime = await client.getLatestBlockhash();
  const transaction = compileUnsignedTransaction({
    feePayer: signers[0].address,
    lifetime,
    computeUnitLimit,
    instructions: [instruction],
  });
  await signSendAndConfirm(client, transaction, signers);
}

/** A ring deployed from `RING_PROGRAM_SO`, only a policy kind pins a table. */
export type FreshRing = Readonly<{
  program: TransactionPartialSigner;
  authority: LocalnetSigner;
  /** A derived-mode ring rpc releases the key once the program exists. */
  auditor: X25519PublicKey | Readonly<{ releasedBy: RingRpc }>;
  /** Lets the delegate rail transact. */
  authorityTransact: boolean;
  enrollmentWriter: Address;
}> &
  (
    | Readonly<{ kind: "auditOnly" | "anonymous" }>
    | Readonly<{ kind: "policy" | "anonymousPolicy"; table: RuleTable }>
  );

/** Deploys, configures, registers with the pool and activates `ring` in the order the program demands. */
export async function createRing(client: CustomRingClient, ring: FreshRing): Promise<void> {
  const { program, authority } = ring;
  const ringProgramId = program.address;
  const table = "table" in ring ? ring.table : undefined;
  await deployRingProgram({
    client,
    ringProgramId,
    program,
    payer: authority,
    authority,
    binary: RingProgramBinary.parse(new Uint8Array(await readFile(requiredEnv("RING_PROGRAM_SO")))),
  });
  const { auditor } = ring;
  const released = async (ringRpc: RingRpc): Promise<X25519PublicKey> => {
    // The local service's own health answer is the key this test pins.
    const target = await ringReadTarget(ringRpc, ringProgramId);
    const key = await ringRpc.createAuditorKey({
      ringProgramId,
      genesisHash: target.cluster,
      authority,
      servicePublicKey: target.service,
    });
    return key.auditorPublicKey;
  };
  const auditorPublicKey = "releasedBy" in auditor ? await released(auditor.releasedBy) : auditor;
  const fresh = async () => (await generateKeyPairSigner()).address;
  // A policy binds a records registry the storage program created beforehand.
  await sendInstruction(
    client,
    await initializeRingInstruction({
      ringProgramId,
      payer: authority,
      authority,
      auditorPublicKey,
      kind: ring.kind,
      // The upgrade authority keeps the policy role, Ring RPC takes its ring-wide grants.
      roles: {
        admin: await fresh(),
        policy: authority.address,
        pauser: await fresh(),
        cosignAdmin: await fresh(),
        enrollmentWriter: ring.enrollmentWriter,
      },
      ...(table === undefined
        ? {}
        : {
            policy: {
              records: address(requiredEnv("RING_RECORDS_REGISTRY")),
              table,
            },
          }),
    }),
    authority,
  );
  // Localnet snapshots require the fixed public governance seed.
  const governanceSeed = new TextEncoder().encode("zolana localnet snapshot authori");
  const governance = await createKeyPairSignerFromBytes(
    Uint8Array.of(...governanceSeed, ...ed25519.getPublicKey(governanceSeed)),
  );
  await airdrop(client, governance.address);
  await sendInstruction(
    client,
    await setRingActivationInstruction({
      authority: governance,
      ringConfig: await ringAuthAddress(ringProgramId),
      activated: true,
      ringAuthorityTransactIsEnabled: ring.authorityTransact,
    }),
    governance,
  );
}

export interface ReadableRing {
  readonly client: CustomRingClient;
  readonly ringProgramId: Address;
  readonly authority: LocalnetSigner;
  readonly ringRpc: RingRpc;
  readonly target: RingReadTarget;
}

export async function readableRing(
  kind:
    | Readonly<{ kind: "auditOnly" | "anonymous" }>
    | Readonly<{ kind: "anonymousPolicy"; table: RuleTable }>,
): Promise<ReadableRing> {
  // Ring deposits need the prover route.
  const client = await liveClient("prover");
  const ringRpc = new RingRpc(requiredEnv("RING_RPC_URL"), { allowInsecureHttp: true });
  if ((await ringRpc.health()).mode !== "derived")
    throw new Error("the ring suites need a ring rpc that derives each ring's auditor key");
  const authority = authoritySigner();
  const program = await reservedProgram(client);
  const ringProgramId = program.address;
  await airdrop(client, authority.address, lamports(30_000_000_000n));
  await createRing(client, {
    program,
    authority,
    auditor: { releasedBy: ringRpc },
    authorityTransact: false,
    enrollmentWriter: address(requiredEnv("RING_ENROLLMENT_WRITER")),
    ...kind,
  });
  const target = await ringReadTarget(ringRpc, ringProgramId);
  await ringRpc.setReaderGrant(
    await RingReaderGrantRequest.forGrant(target, {
      reader: authority.address,
      action: "grant",
    }).sign(authority),
  );
  return { client, ringProgramId, authority, ringRpc, target };
}

/** A ring note spends only under an applied tracking row. */
export async function enroll(input: Readonly<{ ring: ReadableRing; owner: Actor }>): Promise<void> {
  const { ring, owner } = input;
  const { client, ringProgramId } = ring;
  const { tracking: trackingRegistry } = await fetchRingPolicy(client, ringProgramId);
  const { seal, proof } = await proveEnrollment({
    holder: owner.keypair,
    owner: owner.signer.address,
    trackingRegistry,
    listSalt: await ringKeys(owner).listSalt(ringProgramId),
    client,
    prover: client,
  });
  const prepared = await enrollmentRequest(
    {
      ringProgramId,
      owner: owner.signer.address,
      seal,
      viewingU: owner.keypair.shieldedAddress().viewingPublicKey.u(),
      proof,
    },
    client,
  );
  const intent = await enrollmentIntentInstruction({
    payer: ring.authority,
    owner: owner.signer,
    enrollment: prepared,
  });
  await sendInstruction(client, intent, [ring.authority, owner.signer], 1_400_000);
  await ring.ringRpc.submitEnrollment(enrollmentNotifyRequest(prepared));
  await poll(() => enrollmentState({ trackingRegistry, owner: owner.signer.address }, client), {
    timeoutMs: SETTLE_MS,
    intervalMs: 200,
    timedOut: `no root holds the enrollment of ${owner.signer.address}`,
  });
}

export function ringHoldings(actor: Actor, ringProgramId: Address): bigint {
  return actor.wallet
    .utxos()
    .filter((entry) => !entry.spent && entry.utxo.ringProgramId === ringProgramId)
    .reduce((total, entry) => total + entry.utxo.amount, 0n);
}

export function auditedRingAmounts(
  item: Awaited<ReturnType<typeof waitForAudited>>,
): readonly bigint[] {
  return item.outputs
    .flatMap(({ opening }) => (opening.kind === "ring" ? [opening.utxo.amount] : []))
    .sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
}

export function ringKeys(actor: Actor) {
  return ringWalletKeys(actor.keys, LocalRingKeys.fromKeypair(actor.keypair));
}

/** One ledger per actor wallet across its syncs. */
const ringWallets = new WeakMap<Wallet, AnonymousWallet>();

export async function sync(client: CustomRingClient, actor: Actor): Promise<void> {
  let wallet = ringWallets.get(actor.wallet);
  if (wallet === undefined) {
    const history = ViewingHistory.create(actor.wallet.identity.viewingPublicKey, 0n);
    wallet = AnonymousWallet.create(actor.wallet, history);
    ringWallets.set(actor.wallet, wallet);
  }
  await syncRingWallet({
    client,
    wallet,
    keys: ringKeys(actor),
    config: { requireSlot: await finalizedCurrentSlot(client) },
  });
}

/** A ring wallet sync reads finalized slots only. */
export async function finalizedCurrentSlot(client: CustomRingClient): Promise<bigint> {
  const slot = await currentSlot(client);
  return poll(
    async () =>
      (await client.solanaRpc.getSlot({ commitment: "finalized" }).send()) >= slot
        ? slot
        : undefined,
    { timeoutMs: 60_000, intervalMs: 250, timedOut: `slot ${slot} did not finalize` },
  );
}

/** The harness ring rpc beside the localnet, its health names the key the harness started it with. */
export async function ringReadTarget(
  ringRpc: RingRpc,
  ringProgramId: Address,
): Promise<RingReadTarget> {
  const genesis = await createSolanaRpc(requiredEnv("ZOLANA_LOCALNET_URL")).getGenesisHash().send();
  return {
    cluster: getBase58Encoder().encode(genesis) as Bytes32,
    service: (await ringRpc.health()).servicePublicKey,
    ringProgramId,
  };
}

/** The indexer and the ring RPC lag behind confirmation, so the view is polled. */
export async function waitForAudited(
  ringRpc: RingRpc,
  target: RingReadTarget,
  signer: MessagePartialSigner,
  signature: string,
) {
  return poll(
    async () => {
      const view = await ringRpc.getDecryptedTransactions({
        target,
        signer: messageSignerReader(signer),
      });
      return view.items.find((entry) => entry.signature === signature);
    },
    {
      timeoutMs: 60_000,
      // Ring RPC refills one signed read per interval.
      intervalMs: 500,
      timedOut: `transaction ${signature} did not reach the ring view`,
    },
  );
}

export async function settle(
  submission: RingTransactionSubmission,
  client: CustomRingClient,
  signers: readonly TransactionPartialSigner[],
) {
  return settleWithTransport(submission, createKitRingSubmissionTransport(client, signers));
}

export async function settleWithTransport(
  submission: RingTransactionSubmission,
  transport: RingSubmissionTransport,
) {
  const deadline = Date.now() + SETTLE_MS;
  submission.prove();
  for (;;) {
    const result = await submission.send(transport);
    if (result.kind === "confirmed") return result;
    if (result.kind === "failed") throw new Error(`ring transaction failed (${result.signature})`);
    if (Date.now() > deadline) throw new Error(`ring transaction unresolved (${result.signature})`);
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
}

/** A read that got no answer polls on, any other error ends the wait. */
export async function poll<T>(
  read: () => Promise<T | undefined>,
  wait: Readonly<{ timeoutMs: number; intervalMs: number; timedOut: string }>,
): Promise<T> {
  const deadline = Date.now() + wait.timeoutMs;
  for (;;) {
    let unanswered: RingError | ClientError | undefined;
    try {
      const value = await read();
      if (value !== undefined) return value;
    } catch (error) {
      if (!isUnanswered(error)) throw error;
      unanswered = error;
    }
    if (Date.now() > deadline)
      throw unanswered === undefined
        ? new Error(wait.timedOut)
        : new Error(`${wait.timedOut}, the last read got no answer (${unanswered.code})`, {
            cause: unanswered,
          });
    await new Promise((resolve) => setTimeout(resolve, wait.intervalMs));
  }
}

function isUnanswered(error: unknown): error is RingError | ClientError {
  if (error instanceof RingError)
    return error.code === "RING_RPC_TRANSPORT" || error.code === "RING_RPC_RATE_LIMITED";
  return isRetryable(error);
}
