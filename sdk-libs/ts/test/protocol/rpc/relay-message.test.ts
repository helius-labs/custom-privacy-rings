/** Refuses a relay message that moves more than the request, against the Rust check's vectors. */
import { TRANSACTION_SIZE_LIMIT } from "@heliuslabs/spr/interface";
import {
  AccountRole,
  type AccountMeta,
  decompileTransactionMessage,
  getCompiledTransactionMessageDecoder,
  getCompiledTransactionMessageEncoder,
} from "@solana/kit";
import type { Instruction } from "@heliuslabs/spr/interface";
import { getCreateAssociatedTokenAccountInstructionAsync } from "@heliuslabs/spr/instructions";
import { SYSTEM_PROGRAM, encodeBase58, equalBytes } from "@heliuslabs/spr/internal";
import {
  canonicalViewingKey,
  decryptOutputSlot,
  encryptOutputSlot,
  encryptRingDisclosure,
  openSealedDisclosure,
  type RingDisclosure,
} from "../../../src/crypto/audit/ring-disclosure.js";
import { txKeySlotSecret } from "../../../src/crypto/derivation/ring-stream.js";
import { x25519FromU } from "../../../src/crypto/keys/x25519.js";
import {
  RecordKind,
  carriedRecordKey,
  type OutputRecord,
} from "../../../src/protocol/codec/audit-stream.js";
import { CONFIDENTIAL_DATA_FREE_BODY_LEN } from "../../../src/protocol/transaction/output.js";
import {
  PAYLOAD_LENGTH_LEN,
  RECIPIENT_KEY_LEN,
  publishedRecordLen,
} from "../../../src/protocol/codec/ring-disclosure-layout.js";
import {
  RingTransactData,
  ringRailOf,
  type Replies,
} from "../../../src/protocol/transaction/transact.js";
import { replyLength, sealReply } from "../../../src/protocol/codec/anonymous-delivery.js";
import { ringInstructionData } from "../../helpers/ring-frame.js";
import { compileUnsignedTransaction } from "@heliuslabs/spr/internal";
import { ringComputeUnitLimit } from "../../../src/operations/management/admin.js";
import { SIZE_PROBE_LIFETIME } from "../../../src/operations/workflow/compile.js";
import { RingInstructionTag } from "../../../src/protocol/transaction/instruction-tag.js";
import { RingRpc } from "../../../src/rpc/ring-rpc.js";
import { readFileSync } from "node:fs";
import { decodeRelayStep } from "../../../src/protocol/ring-rpc/ring-rpc-codec.js";

import {
  getBase58Encoder,
  getBase64Encoder,
  type Address,
  type TransactionPartialSigner,
} from "@solana/kit";
import { describe, expect, it, vi } from "vitest";

import { initializePoseidon } from "@heliuslabs/spr";
import type { Bytes32, Bytes33 } from "@heliuslabs/spr/interface";
import type { indexerTypes } from "@heliuslabs/spr/internal";
import {
  ShieldedAddress,
  ShieldedKeypair,
  ViewingKey,
  X25519PublicKey,
} from "@heliuslabs/spr/keypair";
import { Data } from "@heliuslabs/spr/transaction";

import {
  type AllowedNullifiers,
  checkRelayMessage,
  decodeRelayTransferTerms,
  expectedCoSigner,
  expectedDelegate,
  expectedFunder,
  expectedPublicOwner,
  mismatch,
  openingHash,
  type ExpectedRelayMessage,
  type PublicLeg,
} from "../../../src/rpc/relay-message.js";
import { sourceSpendsInternal } from "../../../src/rpc/relay-message/expected.js";
import { decodeRingPolicy } from "../../../src/protocol/codec/ring-codecs.js";
import { ringPolicyData } from "../../helpers/ring-accounts.js";
import { knownVerdict, vectorRingPolicy } from "../../helpers/relay-vectors.js";
import { ringFrame } from "../../helpers/ring-frame.js";
import {
  ringAuthAddress,
  ringCoSignerAddress,
  ringPolicyAddress,
} from "../../../src/protocol/pda/index.js";
import {
  PendingRelaySignature,
  createPendingRelaySignature,
  createUnsignedRelay,
  PreparedAuthorityTransfer,
  type RingRelayClient,
} from "../../../src/rpc/relay.js";
import type {
  PrepareAuthorityTransferRequest,
  RelayStatus,
} from "../../../src/protocol/ring-rpc/ring-rpc-types.js";

await initializePoseidon();

const base58 = getBase58Encoder();
const base64 = getBase64Encoder();

interface MessageCase {
  readonly name: string;
  readonly message: string;
  readonly verdict: string;
}

interface Vector<R> {
  readonly ringPolicy: string;
  readonly request: R;
  readonly cases: readonly MessageCase[];
}

interface DelegateRequest {
  readonly auditor: string;
  readonly prepare: {
    readonly ring: Address;
    readonly delegate: Address;
    readonly txViewingKey: string;
    readonly timestamp: number;
    readonly transfer: {
      readonly sources: readonly string[];
      readonly payments: readonly {
        readonly recipient: string;
        readonly mint: Address;
        readonly amount: number;
      }[];
      readonly exits: readonly { recipient: string; mint: Address; amount: number }[];
      readonly withdrawals: readonly {
        recipient: Address;
        mint: Address;
        amount: number;
        tokenProgram?: Address;
      }[];
    };
  };
  readonly feePayer: Address;
}

interface OwnerCase extends MessageCase {
  readonly terms: { readonly signer: Address };
  readonly knownNullifiers: readonly string[];
}

function fixture<V>(name: string): V {
  return JSON.parse(
    readFileSync(new URL(`../../../../../test-vectors/rpc/${name}`, import.meta.url), "utf8"),
  ) as V;
}

function vector<R>(name: string): Vector<R> {
  return fixture<Vector<R>>(name);
}

function auditorOf(request: DelegateRequest): X25519PublicKey {
  return X25519PublicKey.fromBytes(new Uint8Array(base64.encode(request.auditor)) as Bytes33);
}

function delegateTerms(request: DelegateRequest, pinned: Readonly<{ ringPolicy: string }>) {
  const shielded = (text: string) => ShieldedAddress.fromBytes(new Uint8Array(base58.encode(text)));
  const { prepare } = request;
  return {
    request: {
      ...prepare,
      timestamp: BigInt(prepare.timestamp),
      delegate: prepare.delegate,
      txViewingKey: new Uint8Array(base64.encode(prepare.txViewingKey)),
      transfer: {
        sources: prepare.transfer.sources.map(shielded),
        exits: prepare.transfer.exits.map((exit) => ({
          recipient: shielded(exit.recipient),
          mint: exit.mint,
          amount: BigInt(exit.amount),
        })),
        withdrawals: prepare.transfer.withdrawals.map((withdrawal) => ({
          ...withdrawal,
          amount: BigInt(withdrawal.amount),
        })),
        payments: prepare.transfer.payments.map((payment) => ({
          recipient: shielded(payment.recipient),
          mint: payment.mint,
          amount: BigInt(payment.amount),
        })),
      },
    } as unknown as PrepareAuthorityTransferRequest,
    quote: { feePayer: request.feePayer, validUntilSlot: 0n },
    config: vectorRingPolicy(pinned),
    outputTreeId: 0,
  };
}

function delegate(
  request: DelegateRequest,
  pinned: Vector<DelegateRequest> = delegates,
): Promise<ExpectedRelayMessage> {
  return expectedDelegate({ ...delegateTerms(request, pinned), allowed: pinnedAllowed(pinned) });
}

/** The vector holds no openings, the honest frame's spent notes stand in as in Rust. */
function pinnedAllowed({ request, cases }: Vector<DelegateRequest>): AllowedNullifiers {
  const compiled = getCompiledTransactionMessageDecoder().decode(message(cases, "honest"));
  const { instructions } = decompileTransactionMessage(
    compiled as Parameters<typeof decompileTransactionMessage>[0] & { version: 1 },
  );
  const rail = ringRailOf(RingInstructionTag.authorityTransfer, "confidential");
  const honest = new Set(
    (instructions as readonly Instruction[])
      .map((instruction) => Uint8Array.from(instruction.data ?? []))
      .filter((data) => data[0] === RingInstructionTag.authorityTransfer)
      .flatMap((data) => {
        const frame = RingTransactData.parse(data.subarray(1), rail);
        // The authority rail publishes its notes ahead of the padding.
        const spent = openedStream(request, frame).envelope.realInputs;
        return frame.nullifiers.slice(0, spent).map(encodeBase58);
      }),
  );
  return {
    checkSources: () => undefined,
    // The vector holds no amounts, every change of a counted spend passes.
    checkSpends: (spent: number, published: Iterable<Bytes32>) => {
      if (
        [...published].filter((nullifier) => honest.has(encodeBase58(nullifier))).length !== spent
      )
        throw mismatch("SpendsUnrequestedNote");
      return sourceSpendsInternal.create(
        new (class extends Map<string, bigint> {
          override get(): bigint {
            return 1n << 64n;
          }
          override set(): this {
            return this;
          }
        })(),
      );
    },
  } as unknown as AllowedNullifiers;
}

function openedStream(request: DelegateRequest, frame: RingTransactData): RingDisclosure {
  return openSealedDisclosure(txViewingSecretOf(request), auditorOf(request), {
    layout: RingTransactData.streamLayout(frame),
    salt: frame.salt,
    message: {
      ephemeralPublicKey: x25519FromU(frame.txViewingU),
      envelope: frame.envelope,
      recipientKeys: frame.outputs.map((_, slot) =>
        frame.recipientKeys.subarray(slot * RECIPIENT_KEY_LEN, (slot + 1) * RECIPIENT_KEY_LEN),
      ),
    },
  });
}

function txViewingSecretOf(request: DelegateRequest): Bytes32 {
  return Uint8Array.from(Buffer.from(request.prepare.txViewingKey, "base64")) as Bytes32;
}

function verdict(
  expected: ExpectedRelayMessage,
  message: string,
  by: Address = expected.kind === "delegate" ? expected.delegate : ("" as Address),
): string {
  try {
    checkRelayMessage(expected, new Uint8Array(base64.encode(message)), by);
    return "Accepted";
  } catch (error) {
    return String((error as { details?: { mismatch?: unknown } }).details?.mismatch);
  }
}

function message(cases: readonly MessageCase[], name: string): Uint8Array {
  const found = cases.find((entry) => entry.name === name);
  if (found === undefined) throw new Error(`no case ${name}`);
  return new Uint8Array(base64.encode(found.message));
}

/** The signature bytes are the relay's to verify, the check runs before any signer. */
function signer(address: Address): TransactionPartialSigner & { calls: number } {
  const fake = {
    address,
    calls: 0,
    signTransactions: async () => {
      fake.calls += 1;
      return [{ [address]: new Uint8Array(64) }];
    },
  };
  return fake as unknown as TransactionPartialSigner & { calls: number };
}

function recording(address: Address): TransactionPartialSigner & { signed: Uint8Array[] } {
  const fake = {
    address,
    signed: [] as Uint8Array[],
    signTransactions: async (transactions: readonly { messageBytes: Uint8Array }[]) => {
      fake.signed.push(...transactions.map(({ messageBytes }) => Uint8Array.from(messageBytes)));
      return [{ [address]: new Uint8Array(64) }];
    },
  };
  return fake as unknown as TransactionPartialSigner & { signed: Uint8Array[] };
}

function relay(): RingRelayClient & { submitRelay: ReturnType<typeof vi.fn> } {
  return {
    getRelayQuote: vi.fn(),
    prepareRelay: vi.fn(),
    getRelayStatus: vi.fn(),
    submitRelay: vi.fn(async (): Promise<RelayStatus> => ({ status: "awaitingSignature" })),
  } as unknown as RingRelayClient & { submitRelay: ReturnType<typeof vi.fn> };
}

const RELAY_ID = "11111111111111111111111111111111" as indexerTypes.Hash;
const delegates = vector<DelegateRequest>("relay_delegate_messages.json");
const settlements = vector<DelegateRequest>("relay_delegate_settlement_messages.json");
const DELEGATE = delegates.request.prepare.delegate;
const owners = fixture<{ readonly ringPolicy: string; readonly cases: readonly OwnerCase[] }>(
  "relay_transfer_messages.json",
);

describe("relay message check", () => {
  it.each(delegates.cases)("reaches the Rust verdict on delegate message $name", async (entry) => {
    expect(verdict(await delegate(delegates.request), entry.message)).toBe(
      knownVerdict(entry.verdict),
    );
  });

  it.each(settlements.cases)("binds every hosted settlement field for $name", async (entry) => {
    expect(verdict(await delegate(settlements.request, settlements), entry.message)).toBe(
      knownVerdict(entry.verdict),
    );
  });

  it("refuses a shielded exit before an authority request leaves the wallet", async () => {
    const terms = delegateTerms(delegates.request, delegates);
    const request = {
      ...terms.request,
      transfer: {
        ...terms.request.transfer,
        exits: terms.request.transfer.payments,
      },
    };
    const refusal = { code: "RING_EXIT_PROOF_UNAVAILABLE" };
    expect(
      () => new PreparedAuthorityTransfer({ ...terms, request, allowed: pinnedAllowed(delegates) }),
    ).toThrow(expect.objectContaining(refusal));
    const fetch = vi.fn();
    const rpc = new RingRpc("https://ring.example", { fetch });
    await expect(rpc.prepareAuthorityTransfer(request)).rejects.toMatchObject(refusal);
    expect(fetch).not.toHaveBeenCalled();
  });

  it("PreparedAuthorityTransfer.destroy wipes txViewingKey and refuses later relayId or send", async () => {
    const terms = delegateTerms(delegates.request, delegates);
    const request = {
      ...terms.request,
      txViewingKey: Uint8Array.from(terms.request.txViewingKey) as Bytes32,
    };
    const prepared = new PreparedAuthorityTransfer({
      ...terms,
      request,
      allowed: pinnedAllowed(delegates),
    });
    expect(request.txViewingKey.some((byte) => byte !== 0)).toBe(true);
    prepared.destroy();
    expect(request.txViewingKey.every((byte) => byte === 0)).toBe(true);
    expect(() => prepared.relayId()).toThrow(
      expect.objectContaining({ code: "RING_DELEGATE_INVALID", details: { reason: "destroyed" } }),
    );
    await expect(
      prepared.send({
        prepareAuthorityTransfer: vi.fn(),
        submitRelay: vi.fn(),
      }),
    ).rejects.toMatchObject({ code: "RING_DELEGATE_INVALID", details: { reason: "destroyed" } });
  });

  it.each(owners.cases)("reaches the Rust verdict on owner message $name", async (entry) => {
    const expected = await expectedPublicOwner({
      terms: decodeRelayTransferTerms(JSON.stringify(entry.terms)),
      config: vectorRingPolicy(owners),
      knownNotes: entry.knownNullifiers.map((nullifier) => ({
        nullifier: new Uint8Array(base58.encode(nullifier)) as Bytes32,
      })),
    });
    expect(verdict(expected, entry.message, entry.terms.signer)).toBe(knownVerdict(entry.verdict));
  });

  it("refuses a delegate message for a foreign signer", async () => {
    const expected = await delegate(delegates.request);
    const foreign = encodeBase58(new Uint8Array(32).fill(77));
    expect(
      verdict(
        expected,
        Buffer.from(message(delegates.cases, "honest")).toString("base64"),
        foreign,
      ),
    ).toBe("Unrequested");
  });

  it("refuses a delegate message with a swapped recipient before signing", async () => {
    const expected = await delegate(delegates.request);
    const delegateSigner = signer(delegates.request.prepare.delegate);
    const ringRpc = relay();
    const pending = createPendingRelaySignature(
      RELAY_ID,
      message(delegates.cases, "swappedRecipient"),
      expected,
    );
    await expect(pending.sign(ringRpc, delegateSigner)).rejects.toMatchObject({
      details: { mismatch: "Recipients" },
    });
    expect(delegateSigner.calls).toBe(0);
  });

  describe("the records a delegate frame proves", () => {
    const honestInstruction = (): Instruction => {
      const compiled = getCompiledTransactionMessageDecoder().decode(
        message(delegates.cases, "honest"),
      );
      const [instruction] = decompileTransactionMessage(
        compiled as Parameters<typeof decompileTransactionMessage>[0] & { version: 1 },
      ).instructions;
      if (instruction === undefined) throw new Error("no instruction");
      return instruction as Instruction;
    };
    const honestFrame = (): RingTransactData =>
      RingTransactData.parse(
        Uint8Array.from(honestInstruction().data ?? []).subarray(1),
        "delegate",
      );
    const verdictOf = async (
      frame: RingTransactData,
      extraAccounts: readonly AccountMeta[] = [],
    ): Promise<string> => {
      const base = honestInstruction();
      const { messageBytes } = compileUnsignedTransaction({
        feePayer: delegates.request.feePayer,
        lifetime: SIZE_PROBE_LIFETIME,
        instructions: [
          {
            ...base,
            accounts: [...(base.accounts ?? []), ...extraAccounts],
            data: ringInstructionData(frame),
          },
        ],
        computeUnitLimit: ringComputeUnitLimit(RingInstructionTag.authorityTransfer),
      });
      return verdict(
        await delegate(delegates.request),
        Buffer.from(new Uint8Array(messageBytes)).toString("base64"),
      );
    };
    /** Reseals the payment's record to its slot key under the frame's own transaction key. */
    const rewritten = (change: (record: OutputRecord) => OutputRecord): RingTransactData => {
      const frame = honestFrame();
      const txViewingSecret = txViewingSecretOf(delegates.request);
      const { recipientKeys } = openedStream(delegates.request, frame);
      const payee = new Uint8Array(
        base58.encode(delegates.request.prepare.transfer.payments[0]!.recipient),
      );
      const paid = ShieldedAddress.fromBytes(payee).signingPublicKey.confidentialViewTag();
      const txKey = ViewingKey.fromBytes(txViewingSecret);
      const outputs = frame.outputs.map((output, slot) => {
        const secret = txKeySlotSecret({
          txViewingKey: txKey,
          recipientViewingKey: x25519FromU(recipientKeys[slot] as Bytes32),
          salt: frame.salt,
          outputIndex: slot,
          firstNullifier: RingTransactData.firstNullifier(frame),
        });
        const form = RingTransactData.recordForm(frame);
        const { record } = decryptOutputSlot(secret, output.record, form);
        if (!equalBytes(record.ownerKey, paid)) return output;
        const changed = change(record);
        const resealed = {
          ...output,
          record: encryptOutputSlot(secret, { record: changed, form }),
        };
        // An exit publishes its full record under its owner's tag and a scheme 3 body.
        return changed.kind === RecordKind.exit
          ? {
              ...resealed,
              ownerTag: changed.ownerKey,
              body: {
                kind: "exit" as const,
                payload: new Uint8Array(CONFIDENTIAL_DATA_FREE_BODY_LEN),
              },
            }
          : resealed;
      });
      txKey.destroy();
      return { ...frame, outputs };
    };

    it("passes the honest frame rebuilt from its parts", async () => {
      expect(await verdictOf(rewritten((record) => record))).toBe("Accepted");
    });

    it("refuses a frame under another transaction key and a key off its clamp", async () => {
      for (const key of [new Uint8Array(32).fill(0x48), new Uint8Array(32).fill(0xff)]) {
        const expected = await delegate({
          ...delegates.request,
          prepare: {
            ...delegates.request.prepare,
            txViewingKey: Buffer.from(key).toString("base64"),
          },
        });
        expect(
          verdict(expected, Buffer.from(message(delegates.cases, "honest")).toString("base64")),
        ).toBe("TransactionKey");
      }
    });

    it("refuses a clamped twin scalar sealed inside the audit envelope", async () => {
      const curveOrder = 2n ** 252n + 27742317777372353535851937790883648493n;
      const toLe32 = (value: bigint): Bytes32 => {
        const out = new Uint8Array(32);
        let remaining = value;
        for (let i = 0; i < 32; i += 1) {
          out[i] = Number(remaining & 0xffn);
          remaining >>= 8n;
        }
        return out as Bytes32;
      };
      const scalar = (1n << 254n) + 8n;
      const expectedSecret = toLe32(scalar);
      const twinSecret = toLe32(8n * curveOrder - scalar);
      expect(equalBytes(expectedSecret, twinSecret)).toBe(false);
      const expectedKey = canonicalViewingKey(expectedSecret.slice() as Bytes32);
      const twinKey = canonicalViewingKey(twinSecret.slice() as Bytes32);
      const oldKey = ViewingKey.fromBytes(txViewingSecretOf(delegates.request));
      try {
        expect(equalBytes(expectedKey.publicKey().u(), twinKey.publicKey().u())).toBe(true);
        const frame = honestFrame();
        const opened = openedStream(delegates.request, frame);
        const form = RingTransactData.recordForm(frame);
        const firstNullifier = RingTransactData.firstNullifier(frame);
        const outputs = frame.outputs.map((output, slot) => {
          const recipientViewingKey = x25519FromU(opened.recipientKeys[slot] as Bytes32);
          const oldSlot = txKeySlotSecret({
            txViewingKey: oldKey,
            recipientViewingKey,
            salt: frame.salt,
            outputIndex: slot,
            firstNullifier,
          });
          const newSlot = txKeySlotSecret({
            txViewingKey: expectedKey,
            recipientViewingKey,
            salt: frame.salt,
            outputIndex: slot,
            firstNullifier,
          });
          const { record } = decryptOutputSlot(oldSlot, output.record, form);
          return { ...output, record: encryptOutputSlot(newSlot, { record, form }) };
        });
        const expected = await delegate({
          ...delegates.request,
          prepare: {
            ...delegates.request.prepare,
            txViewingKey: Buffer.from(expectedSecret).toString("base64"),
          },
        });
        const checkWith = (envelopeSecret: Bytes32): string => {
          const sealed = encryptRingDisclosure({
            layout: RingTransactData.streamLayout(frame),
            auditorPublicKey: auditorOf(delegates.request),
            salt: frame.salt,
            disclosure: {
              ...opened,
              envelope: { ...opened.envelope, txViewingSecret: envelopeSecret },
            },
          });
          const base = honestInstruction();
          const { messageBytes } = compileUnsignedTransaction({
            feePayer: delegates.request.feePayer,
            lifetime: SIZE_PROBE_LIFETIME,
            instructions: [
              {
                ...base,
                data: ringInstructionData({
                  ...frame,
                  txViewingU: expectedKey.publicKey().u(),
                  envelope: sealed.envelope,
                  recipientKeys: Uint8Array.from(sealed.recipientKeys.flatMap((key) => [...key])),
                  outputs,
                }),
              },
            ],
            computeUnitLimit: ringComputeUnitLimit(RingInstructionTag.authorityTransfer),
          });
          return verdict(expected, Buffer.from(new Uint8Array(messageBytes)).toString("base64"));
        };
        expect(checkWith(expectedSecret)).toBe("Accepted");
        expect(checkWith(twinSecret)).toBe("TransactionKey");
      } finally {
        expectedKey.destroy();
        twinKey.destroy();
        oldKey.destroy();
      }
    });

    it("checks the mint issuer's input openings against the signed SPP frame", async () => {
      const vector = fixture<{ ringPolicy: string; request: DelegateRequest; step: unknown }>(
        "relay_mint_message.json",
      );
      const terms = delegateTerms(vector.request, vector);
      const [payment] = terms.request.transfer.payments;
      if (payment === undefined) throw new Error("missing payment");
      const issuer = new PreparedAuthorityTransfer({ ...terms, mint: payment.mint });
      const step = decodeRelayStep(vector.step);
      if (step.step !== "signMintTransfer") throw new Error("missing openings");
      for (const inputOpenings of [
        step.inputOpenings,
        [],
        [...step.inputOpenings].reverse(),
        step.inputOpenings.map((opening) => ({ ...opening, sourceIndex: 1 })),
        step.inputOpenings.map((opening) => ({ ...opening, amount: opening.amount + 1n })),
        step.inputOpenings.map(({ ringDataHash: _hash, ...opening }) => opening),
      ]) {
        const sent = await issuer.send({
          prepareAuthorityTransfer: async () => ({ ...step, inputOpenings }),
          submitRelay: async () => {
            throw new Error("unexpected submission");
          },
        });
        if (!(sent instanceof PendingRelaySignature)) throw new Error("missing message");
        const verify = () => sent.verify(terms.request.delegate);
        if (inputOpenings === step.inputOpenings)
          expect(verify().signer).toBe(terms.request.delegate);
        else
          expect(verify).toThrow(
            expect.objectContaining({ details: { mismatch: "SpendsUnrequestedNote" } }),
          );
      }
    });

    it("refuses a record of another mint", async () => {
      const mint = encodeBase58(new Uint8Array(32).fill(9));
      expect(await verdictOf(rewritten((record) => ({ ...record, mint })))).toBe("Recipients");
    });

    it("refuses an exit in place of a payment", async () => {
      const payee = ShieldedAddress.fromBytes(
        new Uint8Array(base58.encode(delegates.request.prepare.transfer.payments[0]!.recipient)),
      );
      const exit = rewritten((record) => ({
        ...record,
        kind: RecordKind.exit,
        key: carriedRecordKey(payee.nullifierPublicKey),
      }));
      expect(await verdictOf(exit)).toBe("Recipients");
    });

    it("refuses an interface transfer the request does not name", async () => {
      const leg = {
        kind: "solWithdrawal" as const,
        amount: 1n,
      };
      const withdrawalAccounts: readonly AccountMeta[] = [
        { address: encodeBase58(new Uint8Array(32).fill(51)), role: AccountRole.WRITABLE },
        { address: encodeBase58(new Uint8Array(32).fill(52)), role: AccountRole.WRITABLE },
      ];
      expect(await verdictOf({ ...honestFrame(), interfaceTransfers: [leg] })).toBe("Accounts");
      expect(
        await verdictOf({ ...honestFrame(), interfaceTransfers: [leg] }, withdrawalAccounts),
      ).toBe("Legs");
    });

    it("refuses a delegate moved into forwarded accounts or a writable prefix account", async () => {
      const base = honestInstruction();
      const baseAccounts = base.accounts ?? [];
      const expected = await delegate(delegates.request);
      const checkAccounts = (accounts: readonly AccountMeta[]): string => {
        const { messageBytes } = compileUnsignedTransaction({
          feePayer: delegates.request.feePayer,
          lifetime: SIZE_PROBE_LIFETIME,
          instructions: [{ ...base, accounts }],
          computeUnitLimit: ringComputeUnitLimit(RingInstructionTag.authorityTransfer),
        });
        return verdict(expected, Buffer.from(new Uint8Array(messageBytes)).toString("base64"));
      };
      const forwardedDelegate: readonly AccountMeta[] = [
        ...baseAccounts.filter((meta) => meta.address !== DELEGATE),
        { address: DELEGATE, role: AccountRole.READONLY_SIGNER },
      ];
      expect(checkAccounts(forwardedDelegate)).toBe("Accounts");
      const writablePrefix: readonly AccountMeta[] = [
        baseAccounts[0]!,
        { address: encodeBase58(new Uint8Array(32).fill(73)), role: AccountRole.WRITABLE },
        ...baseAccounts.slice(1),
      ];
      expect(checkAccounts(writablePrefix)).toBe("Accounts");
    });

    it("reports an unrequested spend ahead of malformed slot records", async () => {
      const frame = honestFrame();
      const brokenOutputs = frame.outputs.map((output) => ({
        ...output,
        record: new Uint8Array(output.record.length),
      }));
      const base = honestInstruction();
      const { messageBytes } = compileUnsignedTransaction({
        feePayer: delegates.request.feePayer,
        lifetime: SIZE_PROBE_LIFETIME,
        instructions: [
          { ...base, data: ringInstructionData({ ...frame, outputs: brokenOutputs }) },
        ],
        computeUnitLimit: ringComputeUnitLimit(RingInstructionTag.authorityTransfer),
      });
      const expected = await expectedDelegate({
        request: {
          ring: delegates.request.prepare.ring,
          delegate: delegates.request.prepare.delegate,
          txViewingKey: new Uint8Array(base64.encode(delegates.request.prepare.txViewingKey)),
          transfer: {
            sources: delegates.request.prepare.transfer.sources.map((text) =>
              ShieldedAddress.fromBytes(new Uint8Array(base58.encode(text))),
            ),
            exits: [],
            withdrawals: [],
            payments: delegates.request.prepare.transfer.payments.map((payment) => ({
              recipient: ShieldedAddress.fromBytes(
                new Uint8Array(base58.encode(payment.recipient)),
              ),
              mint: payment.mint,
              amount: BigInt(payment.amount),
            })),
          },
        } as unknown as PrepareAuthorityTransferRequest,
        quote: { feePayer: delegates.request.feePayer, validUntilSlot: 0n },
        config: vectorRingPolicy(delegates),
        allowed: {
          checkSources: () => undefined,
          checkSpends: () => {
            throw mismatch("SpendsUnrequestedNote");
          },
        } as unknown as AllowedNullifiers,
        outputTreeId: 0,
      });
      expect(verdict(expected, Buffer.from(new Uint8Array(messageBytes)).toString("base64"))).toBe(
        "SpendsUnrequestedNote",
      );
    });

    it("refuses a data commitment the request does not name", async () => {
      const frame = honestFrame();
      expect(
        await verdictOf({
          ...frame,
          hasData: true,
          // Every record of a data frame publishes a data hash.
          outputs: frame.outputs.map((output) => {
            const record = Uint8Array.of(...output.record, ...new Uint8Array(32));
            return output.body.kind === "recipient"
              ? {
                  ...output,
                  record,
                  body: { kind: "recipient" as const, payload: new Uint8Array(PAYLOAD_LENGTH_LEN) },
                }
              : { ...output, record };
          }),
        }),
      ).toBe("Data");
    });
  });

  describe("the slots a public owner opens before it signs", async () => {
    const entry = owners.cases.find((owner) => owner.verdict === "Accepted");
    if (entry === undefined) throw new Error("no accepted owner case");
    const terms = decodeRelayTransferTerms(JSON.stringify(entry.terms));
    const [first] = terms.slots;
    if (first === undefined) throw new Error("no opening");
    const dataOpening = { ...first, dataHash: new Uint8Array(32).fill(9) as Bytes32 };
    const instruction = (): Instruction => {
      const compiled = getCompiledTransactionMessageDecoder().decode(
        new Uint8Array(base64.encode(entry.message)),
      );
      const found = decompileTransactionMessage(
        compiled as Parameters<typeof decompileTransactionMessage>[0] & { version: 1 },
      ).instructions.at(-1);
      if (found === undefined) throw new Error("no instruction");
      return found as Instruction;
    };
    /** The frame's commitments rebuilt from `published`, the terms naming `named`. */
    const verdictWith = async (
      named: typeof terms,
      published: readonly (typeof first)[] = [dataOpening],
      replies?: Replies,
    ): Promise<string> => {
      const frame = RingTransactData.parse(
        Uint8Array.from(instruction().data ?? []).subarray(1),
        "anonymous",
      );
      const publishedFrame = {
        ...frame,
        outputs: frame.outputs.map((output, slot) => {
          const opening = published.find((open) => open.slot === slot);
          return opening === undefined
            ? output
            : { ...output, hash: openingHash(opening, terms.ring) };
        }),
      };
      const config = vectorRingPolicy(owners);
      const externalDataHash = RingTransactData.externalDataHash(
        publishedFrame,
        { auditorPubkey: config.auditorPublicKey.toBytes() },
        [],
      );
      const { messageBytes } = compileUnsignedTransaction({
        feePayer: terms.feePayer,
        lifetime: SIZE_PROBE_LIFETIME,
        instructions: [
          {
            ...instruction(),
            data: ringInstructionData({
              ...publishedFrame,
              ...(replies === undefined ? {} : { replies }),
            }),
          },
        ],
        computeUnitLimit: ringComputeUnitLimit(RingInstructionTag.transfer),
      });
      return verdict(
        await expectedPublicOwner({
          terms: { ...named, externalDataHash },
          config,
          knownNotes: entry.knownNullifiers.map((nullifier) => ({
            nullifier: new Uint8Array(base58.encode(nullifier)) as Bytes32,
          })),
        }),
        Buffer.from(new Uint8Array(messageBytes)).toString("base64"),
        terms.signer,
      );
    };
    const opened = { ...terms, slots: [dataOpening, ...terms.slots.slice(1)] };
    const ordinary = { ...terms, slots: [first, ...terms.slots.slice(1)] };

    it("passes one opening per published slot in slot order", async () => {
      expect(terms.slots.map((opening) => opening.slot)).toEqual(
        terms.slots.map((_, slot) => slot),
      );
      expect(await verdictWith(opened)).toBe("Accepted");
    });

    it("refuses a reply outside the sealed delivery", async () => {
      const frame = RingTransactData.parse(
        Uint8Array.from(instruction().data ?? []).subarray(1),
        "anonymous",
      );
      const thief = ShieldedKeypair.generate().shieldedAddress();
      const forged = {
        viewingKey: thief.viewingPublicKey,
        ownerKey: thief.signingPublicKey.ed25519(),
        nullifierPk: thief.nullifierPublicKey,
        data: new Data(),
      };
      const length = replyLength([forged]);
      const bodies = frame.outputs.filter((output) => output.body.kind === "recipient");
      const replies = {
        length,
        region: Uint8Array.from(
          bodies.flatMap(() => [
            ...sealReply(new Uint8Array(32).fill(7) as Bytes32, forged, length),
          ]),
        ),
      };
      const carried = RingTransactData.parse(
        ringInstructionData({ ...frame, replies }).subarray(1),
        "anonymous",
      );
      expect(bodies.length).toBeGreaterThan(0);
      expect(carried.replies?.region).toEqual(replies.region);
      expect(await verdictWith(opened, [dataOpening], replies)).toBe("Data");
      expect(await verdictWith(ordinary, [dataOpening], replies)).toBe("Recipients");
    });

    it("refuses terms that leave a published slot unopened", async () => {
      expect(await verdictWith({ ...opened, slots: opened.slots.slice(1) })).toBe("UnopenedOutput");
      expect(await verdictWith({ ...opened, slots: opened.slots.slice(0, -1) })).toBe(
        "UnopenedOutput",
      );
    });

    it("refuses a repeated opening and openings out of slot order", async () => {
      expect(await verdictWith({ ...opened, slots: [dataOpening, ...opened.slots] })).toBe(
        "UnopenedOutput",
      );
      if (opened.slots.length > 1)
        expect(await verdictWith({ ...opened, slots: opened.slots.toReversed() })).toBe(
          "UnopenedOutput",
        );
    });

    it("refuses an ordinary output standing in for a data output", async () => {
      expect(await verdictWith(ordinary)).toBe("Recipients");
    });

    it("refuses a dummy opening that carries a value", async () => {
      const dummy = {
        ...first,
        owner: SYSTEM_PROGRAM,
        mint: SYSTEM_PROGRAM,
        nullifierPk: new Uint8Array(32) as Bytes32,
        dataHash: new Uint8Array(32) as Bytes32,
        ringDataHash: new Uint8Array(32) as Bytes32,
        amount: 0n,
      };
      expect(
        await verdictWith({ ...terms, slots: [dummy, ...terms.slots.slice(1)] }, [dummy]),
      ).toBe("Accepted");
      const valued = { ...dummy, amount: 1n };
      expect(
        await verdictWith({ ...terms, slots: [valued, ...terms.slots.slice(1)] }, [dummy]),
      ).toBe("Recipients");
    });

    it("derives ring versus exit from SlotOpening tag and refuses in-ring-to-exit confusion", async () => {
      const frame = RingTransactData.parse(
        Uint8Array.from(instruction().data ?? []).subarray(1),
        "anonymous",
      );
      const { tag: _omitted, ...untaggedFirst } = first;
      const exitRecordLen = publishedRecordLen(RingTransactData.recordForm(frame), RecordKind.exit);
      const exitFrame = {
        ...frame,
        outputs: frame.outputs.map((output, slot) =>
          slot === 0
            ? {
                ...output,
                hash: openingHash(untaggedFirst, undefined),
                record: new Uint8Array(exitRecordLen),
                body: {
                  kind: "exit" as const,
                  payload: new Uint8Array(CONFIDENTIAL_DATA_FREE_BODY_LEN),
                },
              }
            : output,
        ),
      };
      const config = vectorRingPolicy(owners);
      const exitExternalDataHash = RingTransactData.externalDataHash(
        exitFrame,
        { auditorPubkey: config.auditorPublicKey.toBytes() },
        [],
      );
      const { messageBytes: exitBytes } = compileUnsignedTransaction({
        feePayer: terms.feePayer,
        lifetime: SIZE_PROBE_LIFETIME,
        instructions: [{ ...instruction(), data: ringInstructionData(exitFrame) }],
        computeUnitLimit: ringComputeUnitLimit(RingInstructionTag.transfer),
      });
      const exitBase64 = Buffer.from(new Uint8Array(exitBytes)).toString("base64");
      const knownNotes = entry.knownNullifiers.map((nullifier) => ({
        nullifier: new Uint8Array(base58.encode(nullifier)) as Bytes32,
      }));

      const taggedExpected = await expectedPublicOwner({
        terms: { ...terms, externalDataHash: exitExternalDataHash },
        config,
        knownNotes,
      });
      expect(verdict(taggedExpected, exitBase64, terms.signer)).toBe("Recipients");

      const untaggedExpected = await expectedPublicOwner({
        terms: {
          ...terms,
          slots: [untaggedFirst, ...terms.slots.slice(1)],
          externalDataHash: exitExternalDataHash,
        },
        config,
        knownNotes,
      });
      expect(verdict(untaggedExpected, exitBase64, terms.signer)).toBe("Accepted");

      expect(
        await verdictWith({ ...opened, slots: [untaggedFirst, ...opened.slots.slice(1)] }, [
          dataOpening,
        ]),
      ).toBe("Recipients");

      const dummyExit = {
        ...untaggedFirst,
        owner: SYSTEM_PROGRAM,
        mint: SYSTEM_PROGRAM,
        nullifierPk: new Uint8Array(32) as Bytes32,
        dataHash: new Uint8Array(32) as Bytes32,
        ringDataHash: new Uint8Array(32) as Bytes32,
        amount: 0n,
      };
      const dummyExitExpected = await expectedPublicOwner({
        terms: {
          ...terms,
          slots: [dummyExit, ...terms.slots.slice(1)],
          externalDataHash: exitExternalDataHash,
        },
        config,
        knownNotes,
      });
      expect(verdict(dummyExitExpected, exitBase64, terms.signer)).toBe("Recipients");
    });
    it("refuses a public owner placed in an SPL deposit authority slot or a leg its terms do not name", async () => {
      const baseIx = instruction();
      const baseFrame = RingTransactData.parse(
        Uint8Array.from(baseIx.data ?? []).subarray(1),
        "anonymous",
      );
      const baseAccounts = baseIx.accounts ?? [];
      const signerMeta = baseAccounts.find((meta) => meta.address === terms.signer);
      if (signerMeta === undefined) throw new Error("missing signer");

      const withoutOwner = baseAccounts.filter((meta) => meta.address !== terms.signer);
      const splDepositAccounts = [
        { address: encodeBase58(new Uint8Array(32).fill(91)), role: AccountRole.READONLY },
        { address: encodeBase58(new Uint8Array(32).fill(92)), role: AccountRole.WRITABLE },
        { address: terms.signer, role: AccountRole.READONLY_SIGNER },
        { address: encodeBase58(new Uint8Array(32).fill(93)), role: AccountRole.WRITABLE },
        { address: encodeBase58(new Uint8Array(32).fill(94)), role: AccountRole.READONLY },
      ];
      const confusedFrame = {
        ...baseFrame,
        interfaceTransfers: [{ kind: "splDeposit" as const, amount: 500n, splInterfaceBump: 255 }],
      };
      const confused = compileUnsignedTransaction({
        feePayer: terms.feePayer,
        lifetime: SIZE_PROBE_LIFETIME,
        instructions: [
          {
            ...baseIx,
            accounts: [...withoutOwner, ...splDepositAccounts],
            data: ringInstructionData(confusedFrame),
          },
        ],
        computeUnitLimit: ringComputeUnitLimit(RingInstructionTag.transfer),
      });
      const naming = (legs: readonly PublicLeg[], externalDataHash = terms.externalDataHash) =>
        expectedPublicOwner({
          terms: { ...terms, legs, externalDataHash },
          config: vectorRingPolicy(owners),
          knownNotes: entry.knownNullifiers.map((nullifier) => ({
            nullifier: new Uint8Array(base58.encode(nullifier)) as Bytes32,
          })),
        });
      const groupOf = (metas: readonly AccountMeta[]) => metas.map((meta) => meta.address);
      const expected = await naming(terms.legs);
      const confusedMessage = Buffer.from(new Uint8Array(confused.messageBytes)).toString("base64");
      const deposit: PublicLeg = {
        direction: "deposit",
        mint: splDepositAccounts[0]?.address ?? null,
        amount: 500n,
        accounts: groupOf(splDepositAccounts),
      };
      expect(verdict(expected, confusedMessage, terms.signer)).toBe("Legs");
      expect(verdict(await naming([deposit]), confusedMessage, terms.signer)).toBe("Accounts");

      for (const leg of [
        { kind: "solWithdrawal" as const, amount: 10n },
        { kind: "splWithdrawal" as const, amount: 10n, splInterfaceBump: 255 },
      ]) {
        const extra =
          leg.kind === "solWithdrawal"
            ? [
                { address: encodeBase58(new Uint8Array(32).fill(51)), role: AccountRole.WRITABLE },
                { address: encodeBase58(new Uint8Array(32).fill(52)), role: AccountRole.WRITABLE },
              ]
            : [
                { address: encodeBase58(new Uint8Array(32).fill(53)), role: AccountRole.READONLY },
                { address: encodeBase58(new Uint8Array(32).fill(54)), role: AccountRole.READONLY },
                { address: encodeBase58(new Uint8Array(32).fill(55)), role: AccountRole.WRITABLE },
                { address: encodeBase58(new Uint8Array(32).fill(56)), role: AccountRole.WRITABLE },
                { address: encodeBase58(new Uint8Array(32).fill(57)), role: AccountRole.READONLY },
              ];
        const withdrawnFrame = {
          ...baseFrame,
          interfaceTransfers: [leg],
          splWithdrawalOwners:
            leg.kind === "splWithdrawal" && baseFrame.ownRevision !== undefined
              ? [new Uint8Array(32).fill(58) as Bytes32]
              : [],
        };
        const withdrawn = compileUnsignedTransaction({
          feePayer: terms.feePayer,
          lifetime: SIZE_PROBE_LIFETIME,
          instructions: [
            {
              ...baseIx,
              accounts: [...baseAccounts, ...extra],
              data: ringInstructionData(withdrawnFrame),
            },
          ],
          computeUnitLimit: ringComputeUnitLimit(RingInstructionTag.transfer),
        });
        const withdrawnMessage = Buffer.from(new Uint8Array(withdrawn.messageBytes)).toString(
          "base64",
        );
        const withdrawal: PublicLeg = {
          direction: "withdrawal",
          mint: leg.kind === "solWithdrawal" ? null : (extra[1]?.address ?? null),
          amount: 10n,
          accounts: groupOf(extra),
        };
        expect(verdict(expected, withdrawnMessage, terms.signer)).toBe("Legs");
        for (const changed of [
          { amount: 11n },
          { direction: "deposit" as const },
          { mint: leg.kind === "solWithdrawal" ? (extra[0]?.address ?? null) : null },
          { accounts: groupOf(extra).toReversed() },
          { accounts: groupOf(extra).slice(1) },
        ])
          expect(
            verdict(await naming([{ ...withdrawal, ...changed }]), withdrawnMessage, terms.signer),
          ).toBe("Legs");
        expect(
          verdict(await naming([withdrawal, withdrawal]), withdrawnMessage, terms.signer),
        ).toBe("Legs");
        const externalDataHash = RingTransactData.externalDataHash(
          withdrawnFrame,
          { auditorPubkey: vectorRingPolicy(owners).auditorPublicKey.toBytes() },
          [
            {
              asset: extra[leg.kind === "solWithdrawal" ? 0 : 1]!.address,
              user: extra[leg.kind === "solWithdrawal" ? 1 : 3]!.address,
            },
          ],
        );
        expect(
          verdict(await naming([withdrawal], externalDataHash), withdrawnMessage, terms.signer),
        ).toBe("Accepted");
      }

      const writablePrefix = compileUnsignedTransaction({
        feePayer: terms.feePayer,
        lifetime: SIZE_PROBE_LIFETIME,
        instructions: [
          {
            ...baseIx,
            accounts: [
              baseAccounts[0]!,
              { address: encodeBase58(new Uint8Array(32).fill(61)), role: AccountRole.WRITABLE },
              ...baseAccounts.slice(1),
            ],
          },
        ],
        computeUnitLimit: ringComputeUnitLimit(RingInstructionTag.transfer),
      });
      expect(
        verdict(
          expected,
          Buffer.from(new Uint8Array(writablePrefix.messageBytes)).toString("base64"),
          terms.signer,
        ),
      ).toBe("Accounts");

      const ownerTwiceInRun = compileUnsignedTransaction({
        feePayer: terms.feePayer,
        lifetime: SIZE_PROBE_LIFETIME,
        instructions: [{ ...baseIx, accounts: [...baseAccounts, signerMeta] }],
        computeUnitLimit: ringComputeUnitLimit(RingInstructionTag.transfer),
      });
      expect(
        verdict(
          expected,
          Buffer.from(new Uint8Array(ownerTwiceInRun.messageBytes)).toString("base64"),
          terms.signer,
        ),
      ).toBe("Accounts");

      const ownerAlsoInPrefix = compileUnsignedTransaction({
        feePayer: terms.feePayer,
        lifetime: SIZE_PROBE_LIFETIME,
        instructions: [
          {
            ...baseIx,
            accounts: [
              baseAccounts[0]!,
              { address: terms.signer, role: AccountRole.READONLY_SIGNER },
              ...baseAccounts.slice(1),
            ],
          },
        ],
        computeUnitLimit: ringComputeUnitLimit(RingInstructionTag.transfer),
      });
      expect(
        verdict(
          expected,
          Buffer.from(new Uint8Array(ownerAlsoInPrefix.messageBytes)).toString("base64"),
          terms.signer,
        ),
      ).toBe("Accounts");

      expect(
        verdict(expected, Buffer.from(new Uint8Array(4097)).toString("base64"), terms.signer),
      ).toBe("Undecodable");

      const decoded = getCompiledTransactionMessageDecoder().decode(
        new Uint8Array(base64.encode(entry.message)),
      );
      if (decoded.version !== 1) throw new Error("expected v1 compiled message");
      const extraAccounts = 65 - decoded.staticAccounts.length;
      const tooManyAccounts = getCompiledTransactionMessageEncoder().encode({
        ...decoded,
        numStaticAccounts: 65,
        header: {
          ...decoded.header,
          numReadonlyNonSignerAccounts: decoded.header.numReadonlyNonSignerAccounts + extraAccounts,
        },
        staticAccounts: [
          ...decoded.staticAccounts,
          ...Array.from({ length: extraAccounts }, (_, i) =>
            encodeBase58(new Uint8Array(32).fill(100 + i)),
          ),
        ],
      });
      expect(verdict(expected, Buffer.from(tooManyAccounts).toString("base64"), terms.signer)).toBe(
        "Undecodable",
      );
    });

    it("refuses non-64-byte signatures from relay owner and transaction signers", async () => {
      const hash = Buffer.alloc(32, 7);
      const digests: Uint8Array[] = [];
      const unsigned = createUnsignedRelay({
        signer: {
          sign: async (message) => {
            digests.push(new Uint8Array(message));
            message.fill(0);
            return new Uint8Array(63);
          },
        },
        messageHash: hash,
        request: {
          ring: terms.ring,
          quote: { feePayer: terms.feePayer, validUntilSlot: 1n },
          intent: { operation: "anonymous", proofInputs: "AA==" as indexerTypes.Base64String },
        },
        expected: { kind: "sealed", terms: [], chargedOutflows: [] },
      });
      hash.fill(0);
      for (let attempt = 0; attempt < 2; attempt++)
        await expect(unsigned.sign()).rejects.toMatchObject({ code: "RING_RELAY_OWNER_SIGNATURE" });
      expect(digests).toEqual([new Uint8Array(32).fill(7), new Uint8Array(32).fill(7)]);

      const expected = await delegate(delegates.request);
      const verified = checkRelayMessage(expected, message(delegates.cases, "honest"), DELEGATE);
      const shortSigner = {
        address: DELEGATE,
        signTransactions: async () => [{ [DELEGATE]: new Uint8Array(63) }],
      } as unknown as TransactionPartialSigner;
      await expect(verified.sign(shortSigner)).rejects.toMatchObject({
        details: { mismatch: "Signer" },
      });
    });

    it("reports an unopened output ahead of a withdrawal leg", async () => {
      const baseIx = instruction();
      const baseFrame = RingTransactData.parse(
        Uint8Array.from(baseIx.data ?? []).subarray(1),
        "anonymous",
      );
      const baseAccounts = baseIx.accounts ?? [];
      const withdrawn = compileUnsignedTransaction({
        feePayer: terms.feePayer,
        lifetime: SIZE_PROBE_LIFETIME,
        instructions: [
          {
            ...baseIx,
            accounts: [
              ...baseAccounts,
              { address: encodeBase58(new Uint8Array(32).fill(51)), role: AccountRole.WRITABLE },
              { address: encodeBase58(new Uint8Array(32).fill(52)), role: AccountRole.WRITABLE },
            ],
            data: ringInstructionData({
              ...baseFrame,
              interfaceTransfers: [{ kind: "solWithdrawal" as const, amount: 10n }],
            }),
          },
        ],
        computeUnitLimit: ringComputeUnitLimit(RingInstructionTag.transfer),
      });
      const unopenedExpected = await expectedPublicOwner({
        terms: { ...terms, slots: terms.slots.slice(1) },
        config: vectorRingPolicy(owners),
        knownNotes: entry.knownNullifiers.map((nullifier) => ({
          nullifier: new Uint8Array(base58.encode(nullifier)) as Bytes32,
        })),
      });
      expect(
        verdict(
          unopenedExpected,
          Buffer.from(new Uint8Array(withdrawn.messageBytes)).toString("base64"),
          terms.signer,
        ),
      ).toBe("UnopenedOutput");
    });
  });

  describe("setup account role merging in compiled v1 messages", () => {
    const key = (byte: number): Address => encodeBase58(new Uint8Array(32).fill(byte));
    const RING = key(1);
    const PAYER = key(2);
    const SIGNER = key(3);
    const MINT = key(4);
    const TOKEN_PROGRAM = key(5);
    const OTHER_OWNER = key(6);
    const POLICY = decodeRingPolicy(ringPolicyData({ bump: 255, tracking: key(40) }));
    const coSignerPair = async (): Promise<readonly AccountMeta[]> => [
      { address: await ringCoSignerAddress(RING, SIGNER), role: AccountRole.READONLY },
      { address: SIGNER, role: AccountRole.READONLY_SIGNER },
    ];

    const buildRingAccounts = async (
      prefixTail: readonly AccountMeta[],
      frame: RingTransactData,
      settlement: readonly AccountMeta[],
    ): Promise<readonly AccountMeta[]> => {
      const spp = (at: number, role: AccountRole): AccountMeta => ({ address: key(at), role });
      return [
        { address: await ringPolicyAddress(RING), role: AccountRole.READONLY },
        { address: POLICY.tracking, role: AccountRole.READONLY },
        ...prefixTail,
        { address: PAYER, role: AccountRole.WRITABLE_SIGNER },
        spp(10, AccountRole.WRITABLE),
        spp(11, AccountRole.READONLY),
        spp(12, AccountRole.READONLY),
        { address: await ringAuthAddress(RING), role: AccountRole.READONLY },
        spp(13, AccountRole.WRITABLE),
        ...frame.nullifiers.map((_, at) => spp(20 + at, AccountRole.WRITABLE)),
        ...settlement,
      ];
    };

    it("accepts a setup ATA create whose owner also signs as co-signer or funder", async () => {
      const setup = { owner: SIGNER, mint: MINT, tokenProgram: TOKEN_PROGRAM };
      const create = await getCreateAssociatedTokenAccountInstructionAsync({
        payer: PAYER,
        ...setup,
      });

      const coFrame = ringFrame({ rail: "confidential", inputs: 1, outputs: 2 });
      const coAccounts = await buildRingAccounts(await coSignerPair(), coFrame, []);
      const coCompiled = compileUnsignedTransaction({
        feePayer: PAYER,
        lifetime: SIZE_PROBE_LIFETIME,
        instructions: [
          create,
          { programAddress: RING, accounts: coAccounts, data: ringInstructionData(coFrame) },
        ],
        computeUnitLimit: ringComputeUnitLimit(RingInstructionTag.transfer),
      });
      const coExpected = await expectedCoSigner({
        ring: RING,
        feePayer: PAYER,
        signer: SIGNER,
        config: POLICY,
        setup: [setup],
        rule: { kind: "threshold", accepts: coFrame.approval },
      });
      expect(
        verdict(
          coExpected,
          Buffer.from(new Uint8Array(coCompiled.messageBytes)).toString("base64"),
          SIGNER,
        ),
      ).toBe("Accepted");

      const funderFrame: RingTransactData = {
        ...coFrame,
        interfaceTransfers: [{ kind: "solDeposit" as const, amount: 5n }],
      };
      const funderAccounts = await buildRingAccounts([], funderFrame, [
        { address: key(30), role: AccountRole.WRITABLE },
        { address: SIGNER, role: AccountRole.WRITABLE_SIGNER },
      ]);
      const funderCompiled = compileUnsignedTransaction({
        feePayer: PAYER,
        lifetime: SIZE_PROBE_LIFETIME,
        instructions: [
          create,
          {
            programAddress: RING,
            accounts: funderAccounts,
            data: ringInstructionData(funderFrame),
          },
        ],
        computeUnitLimit: ringComputeUnitLimit(RingInstructionTag.transfer),
      });
      const funderExpected = await expectedFunder({
        terms: {
          ring: RING,
          feePayer: PAYER,
          signer: SIGNER,
          externalDataHash: RingTransactData.externalDataHash(
            funderFrame,
            { auditorPubkey: POLICY.auditorPublicKey.toBytes() },
            [{ asset: key(30), user: SIGNER }],
          ),
          slots: funderFrame.outputs.map(({ hash, ownerTag }) => ({ hash, tag: ownerTag })),
          legs: [{ direction: "deposit", mint: null, amount: 5n, accounts: [key(30), SIGNER] }],
          setup: [setup],
        },
        config: POLICY,
      });
      expect(
        verdict(
          funderExpected,
          Buffer.from(new Uint8Array(funderCompiled.messageBytes)).toString("base64"),
          SIGNER,
        ),
      ).toBe("Accepted");
    });

    const coSignerMessage = async (
      prefixTail: readonly AccountMeta[],
      run: readonly AccountMeta[] = [],
    ): Promise<Uint8Array> => {
      const frame = ringFrame({ rail: "confidential", inputs: 1, outputs: 2 });
      const { messageBytes } = compileUnsignedTransaction({
        feePayer: PAYER,
        lifetime: SIZE_PROBE_LIFETIME,
        instructions: [
          {
            programAddress: RING,
            accounts: await buildRingAccounts(prefixTail, frame, run),
            data: ringInstructionData(frame),
          },
        ],
        computeUnitLimit: ringComputeUnitLimit(RingInstructionTag.transfer),
      });
      return new Uint8Array(messageBytes);
    };
    const coSignerVerdict = async (bytes: Uint8Array): Promise<string> => {
      const expected = await expectedCoSigner({
        ring: RING,
        feePayer: PAYER,
        signer: SIGNER,
        config: POLICY,
        setup: [],
        rule: { kind: "threshold", accepts: 0 },
      });
      return verdict(expected, Buffer.from(bytes).toString("base64"), SIGNER);
    };

    it("holds a co-signer to the signer slot of its own pair, read-only", async () => {
      const [record, signer] = await coSignerPair();
      if (record === undefined || signer === undefined) throw new Error("no pair");
      const read = (byte: number): AccountMeta => ({
        address: key(byte),
        role: AccountRole.READONLY,
      });
      for (const prefixTail of [
        [record, signer],
        [read(50), read(51), record, signer],
      ])
        expect(await coSignerVerdict(await coSignerMessage(prefixTail))).toBe("Accepted");

      for (const [prefixTail, run] of [
        [[read(50), signer]],
        [[signer, record]],
        [[signer]],
        [[{ ...record, role: AccountRole.WRITABLE }, signer]],
        [[record, { ...signer, role: AccountRole.WRITABLE_SIGNER }]],
        [[record, { ...signer, role: AccountRole.READONLY }]],
        [[record, signer], [signer]],
        [[record, signer, record, signer]],
        [[read(50), read(51)], [signer]],
      ] as const)
        expect(await coSignerVerdict(await coSignerMessage(prefixTail, run))).toBe("Accounts");
    });

    it("accepts 64 account addresses and refuses 65", async () => {
      const pair = await coSignerPair();
      const fixed = getCompiledTransactionMessageDecoder().decode(await coSignerMessage(pair));
      const full = await coSignerMessage(
        pair,
        Array.from({ length: 64 - fixed.staticAccounts.length }, (_, at) => ({
          address: key(100 + at),
          role: AccountRole.READONLY,
        })),
      );
      const decoded = getCompiledTransactionMessageDecoder().decode(full);
      if (decoded.version !== 1) throw new Error("expected v1 compiled message");
      expect(decoded.staticAccounts).toHaveLength(64);
      expect(await coSignerVerdict(full)).toBe("Accepted");
      // One more read-only account, named last in the ring instruction's owner run.
      const over = getCompiledTransactionMessageEncoder().encode({
        ...decoded,
        header: {
          ...decoded.header,
          numReadonlyNonSignerAccounts: decoded.header.numReadonlyNonSignerAccounts + 1,
        },
        numStaticAccounts: 65,
        staticAccounts: [...decoded.staticAccounts, key(99)],
        instructionHeaders: decoded.instructionHeaders.map((header) => ({
          ...header,
          numInstructionAccounts: header.numInstructionAccounts + 1,
        })),
        instructionPayloads: decoded.instructionPayloads.map((payload) => ({
          ...payload,
          instructionAccountIndices: [...payload.instructionAccountIndices, 64],
        })),
      });
      expect(await coSignerVerdict(new Uint8Array(over))).toBe("Undecodable");
    });

    it("reads a message of 4,096 bytes and refuses one byte more", async () => {
      const decoded = getCompiledTransactionMessageDecoder().decode(
        await coSignerMessage(await coSignerPair()),
      );
      if (decoded.version !== 1) throw new Error("expected v1 compiled message");
      const padded = (length: number): Uint8Array => {
        const fill = length - getCompiledTransactionMessageEncoder().encode(decoded).length;
        return new Uint8Array(
          getCompiledTransactionMessageEncoder().encode({
            ...decoded,
            instructionHeaders: decoded.instructionHeaders.map((header) => ({
              ...header,
              numInstructionDataBytes: header.numInstructionDataBytes + fill,
            })),
            instructionPayloads: decoded.instructionPayloads.map((payload) => ({
              ...payload,
              instructionData: Uint8Array.from([
                ...payload.instructionData,
                ...new Uint8Array(fill),
              ]),
            })),
          }),
        );
      };
      expect(padded(TRANSACTION_SIZE_LIMIT)).toHaveLength(TRANSACTION_SIZE_LIMIT);
      // The padded frame fails its own parse, past the size and canonical form checks.
      expect(await coSignerVerdict(padded(TRANSACTION_SIZE_LIMIT))).toBe("Data");
      expect(await coSignerVerdict(padded(TRANSACTION_SIZE_LIMIT + 1))).toBe("Undecodable");
    });

    it("rejects setup-only accounts escalated to writable or signer and smuggled omitted ATAs", async () => {
      const firstSetup = { owner: OTHER_OWNER, mint: MINT, tokenProgram: TOKEN_PROGRAM };
      const secondSetup = { owner: key(7), mint: MINT, tokenProgram: TOKEN_PROGRAM };
      const createFirst = await getCreateAssociatedTokenAccountInstructionAsync({
        payer: PAYER,
        ...firstSetup,
      });
      const createSecond = await getCreateAssociatedTokenAccountInstructionAsync({
        payer: PAYER,
        ...secondSetup,
      });
      const coFrame = ringFrame({ rail: "confidential", inputs: 1, outputs: 2 });
      const coAccounts = await buildRingAccounts(await coSignerPair(), coFrame, []);
      const ringIx: Instruction = {
        programAddress: RING,
        accounts: coAccounts,
        data: ringInstructionData(coFrame),
      };
      const expected = await expectedCoSigner({
        ring: RING,
        feePayer: PAYER,
        signer: SIGNER,
        config: POLICY,
        setup: [firstSetup, secondSetup],
        rule: { kind: "threshold", accepts: coFrame.approval },
      });
      const checkSetup = (setupIx: Instruction): string => {
        const { messageBytes } = compileUnsignedTransaction({
          feePayer: PAYER,
          lifetime: SIZE_PROBE_LIFETIME,
          instructions: [setupIx, ringIx],
          computeUnitLimit: ringComputeUnitLimit(RingInstructionTag.transfer),
        });
        return verdict(
          expected,
          Buffer.from(new Uint8Array(messageBytes)).toString("base64"),
          SIGNER,
        );
      };

      expect(checkSetup(createFirst)).toBe("Accepted");

      const writableOwner: Instruction = {
        ...createFirst,
        accounts: (createFirst.accounts ?? []).map((meta) =>
          meta.address === OTHER_OWNER ? { ...meta, role: AccountRole.WRITABLE } : meta,
        ),
      };
      expect(checkSetup(writableOwner)).toBe("Accounts");

      const signerOwner: Instruction = {
        ...createFirst,
        accounts: (createFirst.accounts ?? []).map((meta) =>
          meta.address === OTHER_OWNER ? { ...meta, role: AccountRole.READONLY_SIGNER } : meta,
        ),
      };
      expect(checkSetup(signerOwner)).toBe("Accounts");

      const ataAddress = createFirst.accounts?.[1]?.address;
      if (ataAddress === undefined) throw new Error("missing ata");
      const signerAta: Instruction = {
        ...createFirst,
        accounts: (createFirst.accounts ?? []).map((meta) =>
          meta.address === ataAddress ? { ...meta, role: AccountRole.WRITABLE_SIGNER } : meta,
        ),
      };
      expect(checkSetup(signerAta)).toBe("Accounts");

      const omittedBase = compileUnsignedTransaction({
        feePayer: PAYER,
        lifetime: SIZE_PROBE_LIFETIME,
        instructions: [createSecond, ringIx],
        computeUnitLimit: ringComputeUnitLimit(RingInstructionTag.transfer),
      });
      const decoded = getCompiledTransactionMessageDecoder().decode(
        new Uint8Array(omittedBase.messageBytes),
      );
      if (decoded.version !== 1) throw new Error("expected v1 compiled message");
      const insertAt = decoded.header.numSignerAccounts;
      const shift = (index: number): number => (index >= insertAt ? index + 1 : index);
      const smuggled = getCompiledTransactionMessageEncoder().encode({
        ...decoded,
        numStaticAccounts: decoded.staticAccounts.length + 1,
        staticAccounts: [
          ...decoded.staticAccounts.slice(0, insertAt),
          ataAddress,
          ...decoded.staticAccounts.slice(insertAt),
        ],
        instructionHeaders: decoded.instructionHeaders.map((header) => ({
          ...header,
          programAccountIndex: shift(header.programAccountIndex),
        })),
        instructionPayloads: decoded.instructionPayloads.map((payload) => ({
          ...payload,
          instructionAccountIndices: payload.instructionAccountIndices.map(shift),
        })),
      });
      expect(verdict(expected, Buffer.from(smuggled).toString("base64"), SIGNER)).toBe("Accounts");
    });
  });

  it("signs the checked inline bytes after the caller overwrites its array", async () => {
    const expected = await delegate(delegates.request);
    const original = message(delegates.cases, "honest");
    const caller = Buffer.from(original);
    const verified = checkRelayMessage(expected, caller, DELEGATE);
    const pending = createPendingRelaySignature(RELAY_ID, caller, expected);
    caller.fill(0);
    pending.message().fill(0);
    const recorder = recording(DELEGATE);
    await verified.sign(recorder);
    await pending.sign(relay(), recorder);
    expect(recorder.signed).toEqual([original, original]);
  });

  it("signs the honest messages the relay builds", async () => {
    for (const [expected, cases, address] of [
      [await delegate(delegates.request), delegates.cases, delegates.request.prepare.delegate],
    ] as const) {
      const ringRpc = relay();
      await createPendingRelaySignature(RELAY_ID, message(cases, "honest"), expected).sign(
        ringRpc,
        signer(address),
      );
      expect(ringRpc.submitRelay).toHaveBeenCalledWith(
        expect.objectContaining({ relayId: RELAY_ID, signer: address }),
        undefined,
      );
    }
  });
});
