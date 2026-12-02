import { address, createKeyPairSignerFromPrivateKeyBytes } from "@solana/kit";
import { beforeAll, describe, expect, it, vi } from "vitest";

import { initializePoseidon } from "@heliuslabs/spr";
import type { Bytes16, Bytes32 } from "@heliuslabs/spr/interface";
import { ShieldedKeypair, ViewingKey } from "@heliuslabs/spr/keypair";
import {
  AssetRegistry,
  Data,
  LocalShieldedKeys,
  ProofInputUtxo,
  SOL_MINT,
  Utxo,
  createExternalData,
  createProofOutput,
} from "@heliuslabs/spr/transaction";

import { openRecipientBody } from "../../src/crypto/derivation/blinding.js";
import { txKeySlotSecret } from "../../src/crypto/derivation/ring-stream.js";
import { encryptOutputSlot } from "../../src/crypto/audit/ring-disclosure.js";
import { bodyForm } from "../../src/operations/payments/output-rail.js";
import { openReply, sealReply } from "../../src/protocol/codec/anonymous-delivery.js";
import {
  RecordKind,
  UNPUBLISHED_RECORD_KEY,
  type OutputRecord,
} from "../../src/protocol/codec/audit-stream.js";
import { SecretReader } from "../../src/protocol/codec/secret-reader.js";
import { encodeRelayProofInputs } from "../../src/protocol/ring-rpc/relay-proof-inputs.js";
import { RingAuthorityTransferRequest } from "../../src/rpc/ring-rpc/authority-requests.js";
import { BodyRead, ownTransactionKeys } from "../../src/state/anonymous-sync/body-read.js";
import { LocalRingKeys } from "../../src/state/ring-keys.js";
import {
  batchRingDeliverySecrets,
  type RingDeliveryContext,
} from "../../src/state/shared-output-decrypt.js";
import { ASSETS, RING, ScanIndexer, ScanWallet } from "../helpers/ring-scan.js";

const SALT = new Uint8Array(16).fill(0x33) as Bytes16;
const FIRST_NULLIFIER = new Uint8Array(32).fill(0x11) as Bytes32;
FIRST_NULLIFIER[0] = 0;

beforeAll(initializePoseidon);

describe("H-6 non-copying secret reader and encodeData wiping", () => {
  it("SecretReader validates bounds without aliasing Buffer or copying unread bytes", () => {
    const raw = Buffer.from([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    const reader = new SecretReader(raw);
    const taken = reader.bytes(4, "head");
    taken.fill(0);
    expect([...raw.subarray(0, 4)]).toEqual([1, 2, 3, 4]);
    expect(reader.u16("u16")).toBe(5 | (6 << 8));
    expect(() => reader.done()).toThrow();
    expect([...reader.remaining()]).toEqual([7, 8, 9, 10]);

    const notBytes: unknown = "bad";
    expect(() => new SecretReader(notBytes as Uint8Array)).toThrow();
    expect(() => new SecretReader(new Uint8Array(1)).bytes(-1, "neg")).toThrow();
    expect(() => new SecretReader(new Uint8Array(1)).bytes(2, "over")).toThrow();
    expect(() => new SecretReader(Uint8Array.of(1, 99, 0, 0)).readData("badTag")).toThrow();

    const slotSecret = new Uint8Array(32).fill(0x2a) as Bytes32;
    const owner = ShieldedKeypair.generate().shieldedAddress();
    const reply = {
      viewingKey: owner.viewingPublicKey,
      ownerKey: owner.signingPublicKey.ed25519(),
      nullifierPk: owner.nullifierPublicKey,
      data: new Data([{ kind: "memo", bytes: new TextEncoder().encode("hi") }]),
    };
    const sealed = sealReply(slotSecret, reply, 128);
    const opened = openReply(slotSecret, Buffer.from(sealed));
    expect(opened?.claimed.data.memo()).toEqual(new TextEncoder().encode("hi"));
    const tampered = sealed.slice();
    const lastIndex = tampered.length - 1;
    tampered[lastIndex] = (tampered[lastIndex] ?? 0) ^ 1;
    expect(openReply(slotSecret, tampered)).toBeUndefined();
  });

  it("encodeRelayProofInputs wipes temporary encodeData buffers in writeSpend and writeOutput", () => {
    const sender = ShieldedKeypair.generate();
    const txViewingKey = ViewingKey.generate();
    const inputSecret = new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x51, 0x52]);
    const outputSecret = new Uint8Array([0xca, 0xfe, 0xba, 0xbe, 0x61, 0x62]);
    const inputUtxo = new Utxo({
      owner: sender.signingPublicKey(),
      asset: SOL_MINT,
      amount: 100n,
      blinding: new Uint8Array(32).fill(0x05) as Bytes32,
      data: new Data([{ kind: "utxoData", bytes: inputSecret }]),
      ringProgramId: RING,
    });
    const spent = ProofInputUtxo.fromKeypair(inputUtxo, sender, {}, 0);
    const output = createProofOutput({
      ownerAddress: sender.shieldedAddress(),
      asset: SOL_MINT,
      amount: 100n,
      blinding: new Uint8Array(32).fill(0x06) as Bytes32,
      data: new Data([{ kind: "utxoData", bytes: outputSecret }]),
      ringProgramId: RING,
    });
    const wipedPayloads: Uint8Array[] = [];
    const originalFill = Uint8Array.prototype.fill;
    const fillSpy = vi.spyOn(Uint8Array.prototype, "fill").mockImplementation(function (
      this: Uint8Array,
      value: number,
      start?: number,
      end?: number,
    ) {
      if (value === 0 && start === undefined && end === undefined) {
        const snapshot = Uint8Array.from(this);
        if (containsSubarray(snapshot, inputSecret) || containsSubarray(snapshot, outputSecret))
          wipedPayloads.push(snapshot);
      }
      return originalFill.call(this, value, start, end);
    });
    let encoded: Uint8Array | undefined;
    try {
      encoded = encodeRelayProofInputs({
        rail: { kind: "confidential" },
        ringProgramId: RING,
        sender: sender.shieldedAddress(),
        nullifierKey: sender.nullifierKey(),
        txViewingKey,
        inputs: [spent],
        leafIndexes: [0n],
        outputs: [output],
        externalData: createExternalData({
          instructionDiscriminator: 1,
          expiryUnixTs: 0n,
          interfaceTransfers: [],
          txViewingPublicKey: txViewingKey.publicKey(),
          salt: SALT,
          outputs: [],
          resolvedOwnerTags: [],
          messages: [],
        }),
        interfaceTransferAccounts: [],
        blindingSeed: new Uint8Array(32).fill(0x07) as Bytes32,
        outputTreeId: 0,
        wideOwners: false,
        assets: new AssetRegistry(),
        listSalts: [],
        coOwners: [],
      });
    } finally {
      fillSpy.mockRestore();
      encoded?.fill(0);
      txViewingKey.destroy();
    }
    expect(wipedPayloads.some((buf) => containsSubarray(buf, inputSecret))).toBe(true);
    expect(wipedPayloads.some((buf) => containsSubarray(buf, outputSecret))).toBe(true);
  });
});

describe("M-7 secret zeroization on error and discard paths", () => {
  it("zeroes secrets in batchRingDeliverySecrets when answered() throws", async () => {
    const alice = new ScanWallet(1);
    const leaked = [new Uint8Array(32).fill(0x77) as Bytes32];
    const context: RingDeliveryContext = {
      ring: RING,
      txViewingPublicKey: ViewingKey.generate().publicKey(),
      salt: SALT,
      firstNullifier: FIRST_NULLIFIER,
    };
    const brokenKeys = {
      ...alice.keys,
      address: () => alice.keys.address(),
      viewingPublicKeys: () => alice.keys.viewingPublicKeys(),
      decrypt: alice.keys.decrypt.bind(alice.keys),
      derive: alice.keys.derive.bind(alice.keys),
      transactionKeys: alice.keys.transactionKeys.bind(alice.keys),
      listSalt: alice.keys.listSalt.bind(alice.keys),
      viewTags: alice.keys.viewTags.bind(alice.keys),
      ringDeliverySecrets: async () => leaked,
    };
    await expect(
      batchRingDeliverySecrets(
        brokenKeys,
        [alice.viewingKey],
        [
          { context, slotIndex: 0 },
          { context, slotIndex: 1 },
        ],
        undefined,
      ),
    ).rejects.toThrow();
    expect(leaked[0]!.every((byte) => byte === 0)).toBe(true);
  });

  it("destroys returned ViewingKeys in ownTransactionKeys when answered() or publicKey() throws", async () => {
    const indexer = new ScanIndexer();
    const alice = new ScanWallet(1);
    const bob = new ScanWallet(2);
    await alice.pay(indexer, [{ to: bob.address, amount: 10n }]);
    await alice.pay(indexer, [{ to: bob.address, amount: 20n }]);
    const rows = indexer.transactions;
    const txKey1 = ViewingKey.generate();
    const shortKeys = {
      address: () => alice.address,
      viewingPublicKeys: () => [alice.viewingKey],
      decrypt: alice.keys.decrypt.bind(alice.keys),
      derive: alice.keys.derive.bind(alice.keys),
      transactionKeys: async () => [txKey1],
    };
    await expect(
      ownTransactionKeys(shortKeys, alice.viewingKey, rows, undefined),
    ).rejects.toThrow();
    expect(() => txKey1.secretBytes()).toThrow();

    const goodKey = ViewingKey.generate();
    const destroyedKey = ViewingKey.generate();
    destroyedKey.destroy();
    const throwingKeys = {
      ...shortKeys,
      transactionKeys: async () => [goodKey, destroyedKey],
    };
    await expect(
      ownTransactionKeys(throwingKeys, alice.viewingKey, rows, undefined),
    ).rejects.toThrow();
    expect(() => goodKey.secretBytes()).toThrow();
  });

  it("wipes discarded record blinding, payload data, and rebuilt utxo blinding in sentPayments and openRecipientBody", async () => {
    const indexer = new ScanIndexer();
    const alice = new ScanWallet(1);
    const bob = new ScanWallet(2);
    const secretPayload = new Uint8Array([0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    await alice.pay(indexer, [{ to: bob.address, amount: 50n }]);

    const txKey = ViewingKey.generate();
    const slotSecret = txKeySlotSecret({
      txViewingKey: txKey,
      recipientViewingKey: bob.viewingKey,
      salt: SALT,
      outputIndex: 0,
      firstNullifier: FIRST_NULLIFIER,
    });
    const blinding = new Uint8Array(32).fill(0x55) as Bytes32;
    blinding[0] = 0;
    const record: OutputRecord = {
      kind: RecordKind.ring,
      amount: 50n,
      ownerKey: bob.address.signingPublicKey.confidentialViewTag() as Bytes32,
      mint: SOL_MINT,
      blinding,
      key: UNPUBLISHED_RECORD_KEY,
      dataHash: new Uint8Array(32).fill(0x09) as Bytes32,
      ringDataHash: new Uint8Array(32) as Bytes32,
    };
    const sealed = encryptOutputSlot(slotSecret, {
      record,
      form: { data: true, ringData: false },
      payload: { data: secretPayload },
      payloadLength: 16,
    });
    const wiped: Uint8Array[] = [];
    const originalFill = Uint8Array.prototype.fill;
    const fillSpy = vi.spyOn(Uint8Array.prototype, "fill").mockImplementation(function (
      this: Uint8Array,
      value: number,
      start?: number,
      end?: number,
    ) {
      if (value === 0 && start === undefined && end === undefined)
        wiped.push(Uint8Array.from(this));
      return originalFill.call(this, value, start, end);
    });
    try {
      const opened = openRecipientBody(
        {
          owner: bob.address,
          ring: RING,
          treeId: 0,
          commitment: new Uint8Array(32).fill(0x77) as Bytes32,
          assets: ASSETS,
        },
        slotSecret,
        sealed,
      );
      expect(opened).toBeUndefined();
      expect(wiped.some((buf) => containsSubarray(buf, blinding))).toBe(true);
      expect(wiped.some((buf) => containsSubarray(buf, secretPayload))).toBe(true);

      const tx = indexer.transactions[0]!;
      const bobReceived = await bob.sync(indexer, bob.fresh());
      const paidBlinding = Uint8Array.from(
        bobReceived.utxos.find((note) => note.utxo.amount === 50n)!.utxo.blinding,
      );
      const bodyRead = new BodyRead({
        keys: alice.keys,
        assets: ASSETS,
        recipients: [bob.address],
      });
      const deliveryContext: RingDeliveryContext = {
        ring: RING,
        txViewingPublicKey: tx.txViewingPublicKey!,
        salt: tx.salt!,
        firstNullifier: tx.nullifiers[0]!,
      };
      const [senderTxKey] = await alice.keys.transactionKeys([
        { viewingPublicKey: alice.viewingKey, firstNullifier: tx.nullifiers[0]! },
      ]);
      wiped.length = 0;
      try {
        bodyRead.sentPayments(tx, deliveryContext, senderTxKey!);
      } finally {
        senderTxKey!.destroy();
      }
      expect(bodyRead.sent).toHaveLength(1);
      expect(bodyRead.sent[0]!.check.kind).toBe("verified");
      expect(
        wiped.filter((buf) => containsSubarray(buf, paidBlinding)).length,
      ).toBeGreaterThanOrEqual(2);
    } finally {
      fillSpy.mockRestore();
      slotSecret.fill(0);
      txKey.destroy();
    }
  });

  it("destroys already-cloned keys in LocalRingKeys.fromKeys and fromKeypair when a later clone fails", () => {
    const keypair = ShieldedKeypair.generate();
    const extra = ViewingKey.generate();
    const destroyedRoot = ViewingKey.generate();
    destroyedRoot.destroy();

    const destroyViewing = vi.spyOn(ViewingKey.prototype, "destroy");
    const destroyShielded = vi.spyOn(LocalShieldedKeys.prototype, "destroy");
    try {
      expect(() =>
        LocalRingKeys.fromKeys({
          address: keypair.shieldedAddress(),
          viewingKeys: [keypair.viewingKey(), extra],
          listRoot: destroyedRoot,
          nullifierKey: keypair.nullifierKey(),
        }),
      ).toThrow();
      expect(destroyShielded).toHaveBeenCalledTimes(1);
      expect(destroyViewing.mock.calls.length).toBeGreaterThanOrEqual(2);
    } finally {
      destroyViewing.mockRestore();
      destroyShielded.mockRestore();
      extra.destroy();
    }

    let nullifierCalls = 0;
    const failingKeypair = Object.create(Object.getPrototypeOf(keypair)) as ShieldedKeypair;
    Object.defineProperties(failingKeypair, {
      shieldedAddress: { value: () => keypair.shieldedAddress() },
      viewingKey: { value: () => keypair.viewingKey() },
      viewingPublicKey: { value: () => keypair.viewingPublicKey() },
      nullifierKey: {
        value: () => {
          nullifierCalls += 1;
          if (nullifierCalls === 2) throw new Error("nullifier clone failed");
          return keypair.nullifierKey();
        },
      },
    });
    const viewingSpy = vi.spyOn(ViewingKey.prototype, "destroy");
    const shieldedSpy = vi.spyOn(LocalShieldedKeys.prototype, "destroy");
    try {
      expect(() => LocalRingKeys.fromKeypair(failingKeypair)).toThrow("nullifier clone failed");
      expect(shieldedSpy).toHaveBeenCalledTimes(1);
      expect(viewingSpy.mock.calls.length).toBeGreaterThanOrEqual(2);
    } finally {
      viewingSpy.mockRestore();
      shieldedSpy.mockRestore();
    }
  });

  it("RingAuthorityTransferRequest.destroy wipes #txViewingKey and refuses post-destroy use", async () => {
    const delegate = await createKeyPairSignerFromPrivateKeyBytes(new Uint8Array(32).fill(9));
    const txKey = ViewingKey.generate();
    const txSecret = txKey.secretBytes();
    const target = {
      cluster: new Uint8Array(32).fill(1) as Bytes32,
      service: address("9EwHno8C1T1vVGjasGnDH1GubiEu8qbgLX9qDjBshFhz"),
      ringProgramId: RING,
    };
    const request = RingAuthorityTransferRequest.forTransfer(target, {
      sources: [],
      payments: [],
      exits: [],
      withdrawals: [],
    }).withTxViewingKey(txSecret);

    const wiped: Uint8Array[] = [];
    const originalFill = Uint8Array.prototype.fill;
    const fillSpy = vi.spyOn(Uint8Array.prototype, "fill").mockImplementation(function (
      this: Uint8Array,
      value: number,
      start?: number,
      end?: number,
    ) {
      if (value === 0 && start === undefined && end === undefined)
        wiped.push(Uint8Array.from(this));
      return originalFill.call(this, value, start, end);
    });
    try {
      request.destroy();
    } finally {
      fillSpy.mockRestore();
    }
    expect(wiped.some((buf) => containsSubarray(buf, txSecret))).toBe(true);
    expect(() => request.at(100n)).toThrow(expect.objectContaining({ code: "RING_RPC" }));
    expect(() => request.withTxViewingKey(txSecret)).toThrow(
      expect.objectContaining({ code: "RING_RPC" }),
    );
    await expect(request.sign(delegate)).rejects.toMatchObject({ code: "RING_RPC" });
    txSecret.fill(0);
    txKey.destroy();
  });

  it("bodyForm computes payloadLength and wipes temporary utxoData buffers", () => {
    const owner = ShieldedKeypair.generate().shieldedAddress();
    const payloadBytes = new Uint8Array([0x13, 0x37, 0x42, 0x99, 0xaa]);
    const output = createProofOutput({
      ownerAddress: owner,
      asset: SOL_MINT,
      amount: 10n,
      blinding: new Uint8Array(32).fill(0x04) as Bytes32,
      data: new Data([{ kind: "utxoData", bytes: payloadBytes }]),
      dataHash: new Uint8Array(32).fill(0x08) as Bytes32,
      ringProgramId: RING,
    });
    const wiped: Uint8Array[] = [];
    const originalFill = Uint8Array.prototype.fill;
    const fillSpy = vi.spyOn(Uint8Array.prototype, "fill").mockImplementation(function (
      this: Uint8Array,
      value: number,
      start?: number,
      end?: number,
    ) {
      if (value === 0 && start === undefined && end === undefined)
        wiped.push(Uint8Array.from(this));
      return originalFill.call(this, value, start, end);
    });
    try {
      const form = bodyForm([output]);
      expect(form.records.data).toBe(true);
      expect(form.payloadLength).toBe(2 + payloadBytes.length);
    } finally {
      fillSpy.mockRestore();
    }
    expect(wiped.some((buf) => containsSubarray(buf, payloadBytes))).toBe(true);
  });
});

function containsSubarray(haystack: Uint8Array, needle: Uint8Array): boolean {
  if (needle.length === 0 || haystack.length < needle.length) return false;
  for (let start = 0; start <= haystack.length - needle.length; start += 1) {
    let matched = true;
    for (let index = 0; index < needle.length; index += 1) {
      if (haystack[start + index] !== needle[index]) {
        matched = false;
        break;
      }
    }
    if (matched) return true;
  }
  return false;
}
