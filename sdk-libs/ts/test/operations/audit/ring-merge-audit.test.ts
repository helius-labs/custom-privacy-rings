import { hexToBytes } from "@noble/hashes/utils.js";
import { describe, expect, it, vi } from "vitest";

import mergeVector from "../../../../../test-vectors/merge/merge.json" with { type: "json" };
import {
  treeAddress,
  encodeMergeOutputData,
  encodeBase58,
  addressBytes,
  equalBytes,
  hashBytes,
  ZERO_32,
  ZERO_NULLIFIER_PK,
} from "@heliuslabs/spr/internal";
import {
  seededMergeDummyNullifier,
  seededMergeOutputBlinding,
} from "../../../src/crypto/derivation/merge-seed.js";
import { initializePoseidon } from "@heliuslabs/spr";
import type { Bytes16, Bytes32, Signature } from "@heliuslabs/spr/interface";
import { ViewingKey, X25519Keypair } from "@heliuslabs/spr/keypair";
import type { IndexedShieldedTransaction } from "@heliuslabs/spr/transaction";
import {
  auditRingMerges,
  classifyMergeNullifier,
  decryptRingMerge,
} from "../../../src/operations/audit/audit-merge.js";
import { knownUtxoHash, type KnownUtxos } from "../../../src/operations/audit/audit.js";
import {
  encryptMergeRecord,
  type SealedMergeRecord,
} from "../../../src/crypto/audit/merge-disclosure.js";
import { ringIdField } from "../../../src/crypto/derivation/ring-stream.js";
import {
  RecordKind,
  carriedRecordKey,
  type OutputRecord,
} from "../../../src/protocol/codec/audit-stream.js";
import {
  kitReads,
  solanaRpcReads,
  transactionsPage,
} from "../../../../../zolana/sdk-libs/ts/test/helpers/clients.js";
import { transactionItems } from "../../../../../zolana/sdk-libs/ts/test/helpers/pages.js";

/** The commitment of a test opening, every fixture carries its data hashes. */
function rebuiltHash(utxo: Parameters<typeof knownUtxoHash>[0], ringId: Bytes32): Bytes32 {
  const hash = knownUtxoHash(utxo, ringId);
  if (hash === undefined) throw new Error("no data hashes");
  return hash;
}

await initializePoseidon();

const SIGNATURE = "5".repeat(87) as Signature;

function memberOf(index: number): Bytes32 {
  const value = new Uint8Array(32);
  value[30] = index >> 8;
  value[31] = index & 0xff;
  return value as Bytes32;
}

function scanClient(input: Readonly<{ transactions: readonly IndexedShieldedTransaction[][] }>) {
  const transactionPages = vi.fn(async (request: { paginationToken?: string }) => {
    const at = request.paginationToken === undefined ? 0 : Number(request.paginationToken);
    const last = at + 1 === input.transactions.length;
    return transactionsPage({
      data: transactionItems(input.transactions[at] ?? []),
      paginationToken: last ? null : String(at + 1),
    });
  });
  return {
    client: {
      ...kitReads({ solanaRpc: solanaRpcReads({}) }),
      getShieldedTransactionsByTags: transactionPages,
    },
    transactionPages,
  };
}

describe("the tag 57 reader", () => {
  const hex = (value: string): Uint8Array => hexToBytes(value.replace(/^0x/u, ""));
  const vectorAuditor = (): X25519Keypair =>
    X25519Keypair.fromBytes(hex(mergeVector.auditor_sk) as Bytes32);
  const vectorRing = encodeBase58(new Uint8Array(32).fill(0x90));
  const TREE = 9;
  const REAL = memberOf(0x77);
  type Case = (typeof mergeVector.cases)[number];

  /** The vector's record over `vectorRing`, position 2 real and every other past the first padding. */
  function row(
    entry: Case,
    overrides: Readonly<{ hash?: Bytes32; sealed?: SealedRecord; nullifierPk?: Bytes32 }> = {},
  ) {
    const { request } = entry;
    const seed = hex(request.seed) as Bytes32;
    const firstNullifier = hex(request.firstNullifier) as Bytes32;
    const ringDataHash = hex(request.outputRingDataHash) as Bytes32;
    const record = hex(entry.record);
    const mint = encodeBase58(record.subarray(41, 73));
    const hash =
      overrides.hash ??
      rebuiltHash(
        {
          ownerKey: record.slice(9, 41) as Bytes32,
          owner: {
            kind: "keyed",
            nullifierPk: overrides.nullifierPk ?? (hex(request.nullifierPk) as Bytes32),
          },
          asset: hashBytes(addressBytes(mint)) as Bytes32,
          amount: BigInt(request.amount),
          blinding: seededMergeOutputBlinding(seed, firstNullifier),
          dataHash: ZERO_32,
          ringDataHash,
          treeId: TREE,
        },
        ringIdField(vectorRing),
      );
    const transaction: IndexedShieldedTransaction = {
      slot: 7n,
      txSignature: SIGNATURE,
      eventIndex: 0,
      proofless: false,
      ringProgramId: vectorRing,
      nullifiers: [
        firstNullifier,
        seededMergeDummyNullifier(seed, firstNullifier, 1),
        REAL,
        ...Array.from({ length: 5 }, (_, slot) =>
          seededMergeDummyNullifier(seed, firstNullifier, slot + 3),
        ),
      ],
      messages: [],
      outputSlots: [
        {
          viewTag: new Uint8Array(32) as Bytes32,
          payload: encodeMergeOutputData({
            ringDataHash,
            salt: new Uint8Array(16) as Bytes16,
            ciphertext: [ZERO_32, ZERO_32, ZERO_32],
          }),
          outputContext: { hash, tree: treeAddress(TREE), treeId: TREE, leafIndex: 0n },
        },
      ],
    };
    return {
      kind: "merge" as const,
      transaction,
      sealedRecord: overrides.sealed ?? sealedFor(entry),
    };
  }

  type SealedRecord = Pick<SealedMergeRecord, "ephemeralPublicKey" | "envelope" | "record">;

  /** The case's opening with `edit` applied, its blinding off `seed` unless edited, sealed to the vector's auditor. */
  function sealedFor(
    entry: Case,
    edit: Partial<OutputRecord> = {},
    seed = hex(entry.request.seed) as Bytes32,
  ): SealedRecord {
    const record = hex(entry.record);
    const firstNullifier = hex(entry.request.firstNullifier) as Bytes32;
    const owner = ViewingKey.generate();
    try {
      return encryptMergeRecord({
        merge: {
          record: {
            kind: RecordKind.ring,
            amount: 12n,
            ownerKey: record.slice(9, 41) as Bytes32,
            mint: encodeBase58(record.subarray(41, 73)),
            key: carriedRecordKey(hex(entry.request.nullifierPk) as Bytes32),
            ...edit,
            blinding: edit.blinding ?? seededMergeOutputBlinding(seed, firstNullifier),
          },
          seed,
        },
        recipient: owner.publicKey(),
        auditorPublicKey: vectorAuditor().publicKey(),
        firstNullifier,
      }).sealed;
    } finally {
      owner.destroy();
    }
  }

  const resealed = (edit: Partial<OutputRecord>, seed?: Bytes32): SealedRecord =>
    sealedFor(mergeVector.cases[0]!, edit, seed);

  it.each(mergeVector.cases)("rebuilds the $name output from its record alone", (entry) => {
    const opened = decryptRingMerge({
      confirmed: row(entry),
      eventIndex: 0,
      auditor: vectorAuditor(),
    });
    const record = hex(entry.record);
    expect(opened.utxo).toEqual({
      ownerKey: record.slice(9, 41),
      nullifierPk: hex(entry.request.nullifierPk),
      asset: hashBytes(record.subarray(41, 73)),
      mint: encodeBase58(record.subarray(41, 73)),
      amount: 12n,
      blinding: hex(entry.output_blinding),
      dataHash: ZERO_32,
      ringDataHash: hex(entry.request.outputRingDataHash),
    });
    expect(opened.nullifiers.map(({ state }) => state.kind)).toEqual([
      "unresolvedReal",
      "padding",
      "unresolvedReal",
      "padding",
      "padding",
      "padding",
      "padding",
      "padding",
    ]);
  });

  it("identifies the zero key and the enrolled key from each record", () => {
    const enrolled = mergeVector.cases[0]!;
    const keyOf = (confirmed: ReturnType<typeof row>) =>
      decryptRingMerge({ confirmed, eventIndex: 0, auditor: vectorAuditor() }).utxo.nullifierPk;
    const zero = row(enrolled, {
      nullifierPk: ZERO_NULLIFIER_PK as Bytes32,
      sealed: sealedFor(enrolled, { key: carriedRecordKey(ZERO_NULLIFIER_PK as Bytes32) }),
    });
    expect(keyOf(zero)).toEqual(ZERO_NULLIFIER_PK);
    expect(keyOf(row(enrolled))).toEqual(hex(enrolled.request.nullifierPk));
    expect(hex(enrolled.request.nullifierPk)).not.toEqual(ZERO_NULLIFIER_PK);
  });

  it("resolves a nullifier through the known notes and never a padding position", () => {
    const entry = mergeVector.cases[0]!;
    const commitment = memberOf(0x33);
    const utxo = {
      ownerKey: memberOf(1),
      owner: { kind: "keyed" as const, nullifierPk: memberOf(2) },
      asset: memberOf(3),
      amount: 1n,
      blinding: memberOf(4),
      dataHash: ZERO_32,
      ringDataHash: ZERO_32,
      treeId: TREE,
    };
    const known: KnownUtxos = {
      utxo: () => undefined,
      byNullifier: (nullifier) => (equalBytes(nullifier, REAL) ? { commitment, utxo } : undefined),
    };
    const opened = decryptRingMerge({
      confirmed: row(entry),
      eventIndex: 0,
      auditor: vectorAuditor(),
      known,
    });
    expect(opened.nullifiers[2]?.state).toEqual({
      kind: "resolved",
      note: { commitment, utxo },
    });
    expect(opened.nullifiers[1]?.state).toEqual({ kind: "padding" });
  });

  it.each(mergeVector.cases)(
    "classifies the $name padding from its seed at its position",
    (entry) => {
      const seed = hex(entry.request.seed) as Bytes32;
      const firstNullifier = hex(entry.request.firstNullifier) as Bytes32;
      const nullifier = seededMergeDummyNullifier(seed, firstNullifier, 3);
      const kindOf = (fields: Readonly<{ seed: Bytes32; position: number }>) =>
        classifyMergeNullifier({ firstNullifier, nullifier, ...fields }).kind;
      expect(kindOf({ seed, position: 3 })).toBe("padding");
      expect(kindOf({ seed, position: 4 })).toBe("unresolvedReal");
      expect(kindOf({ seed: memberOf(0x99), position: 3 })).toBe("unresolvedReal");
    },
  );

  it("refuses a record off the commitment, a blinding off the seed, a dummy kind and a noncanonical key or seed", () => {
    const entry = mergeVector.cases[0]!;
    const open = (confirmed: ReturnType<typeof row>) => () =>
      decryptRingMerge({ confirmed, eventIndex: 0, auditor: vectorAuditor() });
    expect(open(row(entry, { hash: memberOf(1) }))).toThrow(
      expect.objectContaining({ code: "RING_AUDIT_OUTPUT_MISMATCH" }),
    );
    expect(open(row(entry, { sealed: resealed({ amount: 13n }) }))).toThrow(
      expect.objectContaining({ code: "RING_AUDIT_OUTPUT_MISMATCH" }),
    );
    // The proof holds the blinding to the seed, a record off it rebuilds no note the seed spends.
    expect(open(row(entry, { sealed: resealed({ blinding: memberOf(0x44) }) }))).toThrow(
      expect.objectContaining({ code: "RING_AUDIT_MESSAGE", details: { reason: "merge record" } }),
    );
    // The merge reader admits a ring note alone.
    expect(open(row(entry, { sealed: resealed({ kind: RecordKind.exit }) }))).toThrow(
      expect.objectContaining({ code: "RING_AUDIT_MESSAGE", details: { reason: "merge record" } }),
    );
    const noncanonical = new Uint8Array(32).fill(0xff) as Bytes32;
    expect(
      open(
        row(entry, {
          sealed: resealed({ key: { kind: "carried", nullifierPk: noncanonical } }),
        }),
      ),
    ).toThrow(
      expect.objectContaining({ code: "RING_AUDIT_MESSAGE", details: { reason: "merge record" } }),
    );
    expect(
      open(row(entry, { sealed: resealed({ blinding: memberOf(0x45) }, noncanonical) })),
    ).toThrow(
      expect.objectContaining({ code: "RING_AUDIT_MESSAGE", details: { reason: "merge record" } }),
    );
  });

  it("refuses a row of two outputs, a count off every width and no ring", () => {
    const confirmed = row(mergeVector.cases[0]!);
    const { transaction } = confirmed;
    const open = (edited: IndexedShieldedTransaction) => () =>
      decryptRingMerge({
        confirmed: { ...confirmed, transaction: edited },
        eventIndex: 0,
        auditor: vectorAuditor(),
      });
    const { ringProgramId: _ring, ...ringless } = transaction;
    for (const edited of [
      { ...transaction, outputSlots: [...transaction.outputSlots, ...transaction.outputSlots] },
      { ...transaction, nullifiers: [] },
      ringless,
    ])
      expect(open(edited)).toThrow(expect.objectContaining({ code: "RING_ORIGIN_DECODE" }));
  });

  it("lists a record of another auditor and a tampered record, and reads a good row", async () => {
    const entry = mergeVector.cases[0]!;
    const good = row(entry);
    const bad = {
      ...row(entry),
      transaction: { ...good.transaction, txSignature: "6".repeat(87) as Signature },
    };
    const tampered = bad.sealedRecord.record.slice();
    tampered[8] = (tampered[8] ?? 0) ^ 1;
    const { client } = scanClient({ transactions: [[good.transaction, bad.transaction]] });
    const page = await auditRingMerges({
      client,
      ringProgramId: vectorRing,
      auditor: vectorAuditor(),
      origin: {
        confirmedTransaction: async (transaction) =>
          transaction === good.transaction
            ? good
            : {
                ...bad,
                transaction,
                sealedRecord: { ...bad.sealedRecord, record: tampered },
              },
      },
    });
    expect(page.merges.map(({ signature }) => signature)).toEqual([SIGNATURE]);
    expect(page.skipped.map(({ signature }) => signature)).toEqual([bad.transaction.txSignature]);
    const { client: other } = scanClient({ transactions: [[good.transaction]] });
    const foreign = await auditRingMerges({
      client: other,
      ringProgramId: vectorRing,
      auditor: X25519Keypair.generate(),
      origin: { confirmedTransaction: async () => good },
    });
    expect(foreign.merges).toEqual([]);
    expect(foreign.skipped).toHaveLength(1);
  });

  it("refuses a tag 57 row read twice", async () => {
    const good = row(mergeVector.cases[0]!);
    const { client } = scanClient({ transactions: [[good.transaction], [good.transaction]] });
    await expect(
      auditRingMerges({
        client,
        ringProgramId: vectorRing,
        auditor: vectorAuditor(),
        origin: { confirmedTransaction: async () => good },
      }),
    ).rejects.toMatchObject({ code: "RING_RPC", details: { reason: "duplicate merge" } });
  });
});
