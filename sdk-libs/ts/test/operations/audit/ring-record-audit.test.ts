import { getBase58Decoder, type Signature } from "@solana/kit";
import { hexToBytes } from "@noble/hashes/utils.js";
import { beforeAll, describe, expect, it, vi } from "vitest";

import auditVector from "../../../../../test-vectors/audit/audit-stream.json" with { type: "json" };
import mergeVector from "../../../../../test-vectors/merge/merge.json" with { type: "json" };
import { initializePoseidon, SHIELDED_POOL_PROGRAM_ID } from "@heliuslabs/spr";
import {
  Writer,
  ZERO_32,
  ZERO_NULLIFIER_PK,
  addressBytes,
  concatBytes,
  encodeBase58,
  encodeMergeOutputData,
  equalBytes,
  hashBytes,
  poseidon,
  treeAddress,
} from "@heliuslabs/spr/internal";
import {
  seededMergeDummyNullifier,
  seededMergeOutputBlinding,
} from "../../../src/crypto/derivation/merge-seed.js";
import { InstructionTag } from "@heliuslabs/spr/interface";
import type { Bytes16, Bytes32, Bytes33 } from "@heliuslabs/spr/interface";
import { ViewingKey, X25519Keypair } from "@heliuslabs/spr/keypair";
import type { IndexedShieldedTransaction } from "@heliuslabs/spr/transaction";

import { readFileSync } from "node:fs";

import { AuditSchedule, saltedAuditorSchedule } from "../../../src/crypto/audit/audit.js";
import {
  decodeRingMergeRequest,
  decryptMergeRecord,
  encryptMergeRecord,
  forwardedMergeData,
  sppMergeBody,
} from "../../../src/crypto/audit/merge-disclosure.js";
import { encryptOutputSlot } from "../../../src/crypto/audit/ring-disclosure.js";
import { ringIdField, txKeySlotSecret } from "../../../src/crypto/derivation/ring-stream.js";
import { x25519FromU } from "../../../src/crypto/keys/x25519.js";
import {
  classifyMergeNullifier,
  decryptRingMerge,
} from "../../../src/operations/audit/audit-merge.js";
import {
  KnownUtxoIndex,
  knownUtxoHash,
  decryptRingTransfer,
  type KnownUtxo,
  type TransactionAuditInput,
} from "../../../src/operations/audit/audit.js";
import {
  decodeAuditEnvelope,
  EMPTY_ENTRY_RECORD,
  encodeAuditEnvelope,
  namedNullifierPk,
  RecordKind,
  ZERO_RECORD_KEY,
} from "../../../src/protocol/codec/audit-stream.js";
import { vectorLayout, vectorRecord } from "../../helpers/vector-records.js";
import { clampedSecret } from "../../helpers/ring-frame.js";
import {
  EXIT_RECORD_LEN,
  RING_RECORD_LEN,
  recipientKeyRegion,
  type AuditStreamLayout,
} from "../../../src/protocol/codec/ring-disclosure-layout.js";
import {
  CONFIDENTIAL_DATA_FREE_BODY_LEN,
  encodeRingBodyOutput,
  encodeRingOutput,
  RingScheme,
} from "../../../src/protocol/transaction/output.js";
import { RpcTransactionOrigin } from "../../../src/protocol/transaction/origin.js";
import { RingInstructionTag } from "../../../src/protocol/transaction/instruction-tag.js";

/** The commitment of a test opening, every fixture carries its data hashes. */
function rebuiltHash(utxo: Parameters<typeof knownUtxoHash>[0], ringId: Bytes32): Bytes32 {
  const hash = knownUtxoHash(utxo, ringId);
  if (hash === undefined) throw new Error("no data hashes");
  return hash;
}

const hex = (value: string): Uint8Array => hexToBytes(value.replace(/^0x/u, ""));
const field = (value: string): Bytes32 => hex(value) as Bytes32;
const ring = encodeBase58(new Uint8Array(32).fill(0x90));
const auditor = (): X25519Keypair => X25519Keypair.fromBytes(field(auditVector.auditor_sk));
const SIGNATURE = "5".repeat(87) as Signature;
const SALT = hex(auditVector.salt) as Bytes16;
const TREE_ID = auditVector.output_tree_id;
const SECOND_NULLIFIER = field(`${"00".repeat(31)}77`);

/** The fields the regenerated stream vector carries, read loosely until the coordinator regenerates it. */
type Case = (typeof auditVector.cases)[number] & {
  readonly recipient_keys?: readonly string[];
  readonly recipient_keys_ciphertext?: string;
};
const cases = auditVector.cases as readonly Case[];
const caseNamed = (name: string): Case => {
  const found = cases.find((entry) => entry.name === name);
  if (found === undefined) throw new Error(name);
  return found;
};

function layoutOf(entry: Case): AuditStreamLayout {
  const { entry: entryKey, vouched, records } = vectorLayout(entry.layout);
  return {
    key: { class: entry.input_class, entry: entryKey },
    inputs: entry.input_count,
    outputs: entry.output_count,
    capacity: entry.outputs,
    vouched,
    records,
  };
}

interface StreamEdits {
  readonly header?: Uint8Array;
  readonly envelope?: Uint8Array;
  /** Record plaintext by slot, resealed under the slot's own secret. */
  readonly records?: ReadonlyMap<number, Uint8Array>;
  /** A recipient key by slot the stream names in place of the true one. */
  readonly keys?: ReadonlyMap<number, Bytes32>;
}

/** The vector's frame, each record in its slot data and each exit's in the auditor message. */
function audited(entry: Case, edits: StreamEdits = {}, rest: Partial<TransactionAuditInput> = {}) {
  const layout = layoutOf(entry);
  const txKey = ViewingKey.fromBytes(field(auditVector.tx_viewing_sk));
  const txViewingKey = txKey.publicKey();
  const schedule = saltedAuditorSchedule(auditor(), txViewingKey, SALT);
  const firstNullifier = field(auditVector.first_nullifier);
  const envelope =
    edits.envelope === undefined
      ? hex(entry.envelope_ciphertext)
      : schedule.apply(2, edits.envelope);
  const recipientKeys = (entry.recipient_keys ?? []).map((key) => field(key));
  const keysCt = hex(entry.recipient_keys_ciphertext ?? "");
  const keys = concatBytes(
    ...recipientKeys.map((key, slot) => {
      const named = edits.keys?.get(slot);
      return named === undefined
        ? keysCt.subarray(slot * 32, (slot + 1) * 32)
        : schedule.apply(recipientKeyRegion(layout, slot).startCounter, named);
    }),
    keysCt.subarray(recipientKeys.length * 32),
  );
  const records = entry.record_ciphertexts.map((record, slot) => {
    const edited = edits.records?.get(slot);
    const key = recipientKeys[slot];
    if (edited === undefined || key === undefined) return hex(record);
    return encryptOutputSlot(
      txKeySlotSecret({
        txViewingKey: txKey,
        recipientViewingKey: x25519FromU(key),
        salt: SALT,
        outputIndex: slot,
        firstNullifier,
      }),
      { record: vectorRecord(edited, layout.records).record, form: layout.records },
    );
  });
  const exit = entry.records.map(
    (record) => vectorRecord(hex(record), layout.records).record.kind === RecordKind.exit,
  );
  const message = concatBytes(
    edits.header ?? txViewingKey.toBytes(),
    envelope,
    keys,
    ...records.filter((_, slot) => exit[slot]),
  );
  const transaction: IndexedShieldedTransaction = {
    slot: 7n,
    txSignature: SIGNATURE,
    eventIndex: 0,
    proofless: false,
    ringProgramId: ring,
    txViewingPublicKey: txViewingKey,
    salt: SALT,
    // Only the first nullifier seeds the stream, the rest fill the published count.
    nullifiers: [
      firstNullifier,
      ...Array.from({ length: entry.input_count - 1 }, (_, slot) =>
        slot === 0 ? SECOND_NULLIFIER : field(`${"00".repeat(31)}${(0x78 + slot).toString(16)}`),
      ),
    ],
    messages: [{ viewTag: auditor().publicKey().u(), data: message }],
    outputSlots: entry.output_hashes.map((hash, index) => ({
      viewTag: new Uint8Array(32).fill(index + 1) as Bytes32,
      payload: exit[index]
        ? encodeRingOutput(RingScheme.confidential, new Uint8Array(CONFIDENTIAL_DATA_FREE_BODY_LEN))
        : encodeRingBodyOutput(records[index]!, new Uint8Array()),
      outputContext: {
        hash: field(hash),
        tree: treeAddress(TREE_ID),
        treeId: TREE_ID,
        leafIndex: BigInt(index),
      },
    })),
  };
  txKey.destroy();
  return decryptRingTransfer({
    auditor: auditor(),
    transaction,
    layout,
    rail: "confidential",
    noSpend:
      rest.noSpend ?? decodeAuditEnvelope(hex(entry.envelope_plaintext), layout).realInputs === 0,
    ...rest,
  });
}

function envelopeOf(entry: Case, edit: (bytes: Uint8Array) => void): Uint8Array {
  const bytes = hex(entry.envelope_plaintext);
  edit(bytes);
  return bytes;
}

/** `R` sits past the 32-byte key, the default note bits close at byte 40 on an entry key. */
const REAL_INPUTS_AT = 32;
const DEFAULT_BITS_LOW_BYTE = 40;
const ENTRIES_AT = 41;

beforeAll(async () => {
  await initializePoseidon();
});

describe("the transfer reader", () => {
  it("rebuilds every slot of every vector from its record with no registry", () => {
    expect(equalBytes(ringIdField(ring), field(auditVector.ring_id))).toBe(true);
    for (const entry of cases) {
      const { audited: row } = audited(entry);
      expect(row.payloadErrors).toEqual([]);
      expect(row.outputs).toHaveLength(entry.output_count);
      row.outputs.forEach((output, slot) => {
        const { record } = vectorRecord(
          hex(entry.records[slot] as string),
          layoutOf(entry).records,
        );
        expect(output.opening.kind).toBe(["dummy", "ring", "exit"][record.kind]);
        if (output.opening.kind === "ring" || output.opening.kind === "exit") {
          expect(output.opening.utxo.mint).toBe(record.mint);
          expect(output.opening.utxo.blinding).toEqual(record.blinding);
          expect(output.opening.utxo.dataHash).toEqual(record.dataHash);
          expect(output.opening.utxo.ringDataHash).toEqual(record.ringDataHash);
        }
      });
    }
  });

  it("rebuilds a data note and a data exit from the hashes their records publish", () => {
    const { audited: row } = audited(caseNamed("data"));
    const hashed = row.outputs.flatMap(({ opening }) =>
      (opening.kind === "ring" || opening.kind === "exit") &&
      !equalBytes(opening.utxo.dataHash ?? ZERO_32, ZERO_32)
        ? [opening.kind]
        : [],
    );
    expect(hashed).toContain("ring");
    expect(hashed).toContain("exit");
  });

  it("keeps a record at another slot without its data hashes as Rust does", () => {
    const entry = caseNamed("plain_with_exit_and_dummy");
    const { audited: row } = audited(entry, {
      records: new Map([[0, hex(entry.records[1] as string)]]),
    });
    // The ring proof binds the record to its commitment, a mismatch lands on the payload.
    expect(row.payloadErrors).toEqual([{ slotIndex: 0, kind: "commitment" }]);
    const [kept] = row.outputs;
    expect(kept?.slotIndex).toBe(0);
    if (kept?.opening.kind !== "ring" && kept?.opening.kind !== "exit") throw new Error("a record");
    expect(kept.opening.utxo).not.toHaveProperty("dataHash");
    expect(kept.opening.utxo).not.toHaveProperty("ringDataHash");
  });

  it("reads a record under a substituted recipient key as a disclosure or commitment error", () => {
    const entry = caseNamed("plain_with_exit_and_dummy");
    // A fixed key, noise under a random key can decode as a ring record.
    const substitute = ViewingKey.fromBytes(clampedSecret(0x5a)).publicKey().u();
    const { audited: row } = audited(entry, { keys: new Map([[0, substitute]]) });
    expect(row.payloadErrors.map(({ slotIndex }) => slotIndex)).toEqual([0]);
    expect(row.outputs.map(({ slotIndex }) => slotIndex)).not.toContain(0);
  });

  it("refuses a noncanonical blinding in any record or nullifier key on an exit", () => {
    const entry = caseNamed("plain_with_exit_and_dummy");
    const blinding = hex(entry.records[0] as string);
    blinding.fill(0xff, 73, RING_RECORD_LEN);
    const exitSlot = entry.records.findIndex(
      (record) =>
        vectorRecord(hex(record), layoutOf(entry).records).record.kind === RecordKind.exit,
    );
    const exitKey = hex(entry.records[exitSlot] as string);
    exitKey.fill(0xff, RING_RECORD_LEN, EXIT_RECORD_LEN);
    for (const [slot, record] of [
      [0, blinding],
      [exitSlot, exitKey],
    ] as const)
      expect(() => audited(entry, { records: new Map([[slot, record]]) })).toThrow(
        expect.objectContaining({
          code: "RING_AUDIT_MESSAGE",
          details: { reason: "record field" },
        }),
      );
  });

  it("refuses a dummy record on a live slot by its commitment", () => {
    const entry = caseNamed("plain_with_exit_and_dummy");
    const { audited: row } = audited(entry, {
      records: new Map([[0, new Uint8Array(RING_RECORD_LEN)]]),
    });
    expect(row.payloadErrors).toEqual([{ slotIndex: 0, kind: "commitment" }]);
  });

  it("refuses R past the frame, a default bit or record past the notes and a clear noSpend under R zero", () => {
    const entry = caseNamed("entry");
    const refusal = (reason: string) =>
      expect.objectContaining({ code: "RING_AUDIT_MESSAGE", details: { reason } });
    const pastFrame = envelopeOf(entry, (bytes) => {
      bytes[REAL_INPUTS_AT] = entry.input_count + 1;
    });
    expect(() => audited(entry, { envelope: pastFrame })).toThrow(refusal("envelope"));
    const bitPastNotes = envelopeOf(entry, (bytes) => {
      bytes[REAL_INPUTS_AT] = 0;
      bytes.fill(0, REAL_INPUTS_AT + 1);
      bytes[DEFAULT_BITS_LOW_BYTE] = 1;
    });
    expect(() => audited(entry, { envelope: bitPastNotes })).toThrow(refusal("envelope"));
    const recordPastBits = envelopeOf(entry, (bytes) => {
      bytes[REAL_INPUTS_AT] = 1;
      bytes.fill(0, REAL_INPUTS_AT + 1);
      bytes[ENTRIES_AT + 136] = 1;
    });
    expect(() => audited(entry, { envelope: recordPastBits })).toThrow(refusal("envelope"));
    const noReal = envelopeOf(entry, (bytes) => {
      bytes[REAL_INPUTS_AT] = 0;
      bytes.fill(0, REAL_INPUTS_AT + 1);
    });
    expect(() => audited(entry, { envelope: noReal }, { noSpend: false })).toThrow(
      refusal("no spend"),
    );
  });

  it("checks the message header against the transaction before opening the envelope", () => {
    const key = ViewingKey.generate();
    const apply = vi.spyOn(AuditSchedule.prototype, "apply");
    try {
      expect(() => audited(caseNamed("compact"), { header: key.publicKey().toBytes() })).toThrow(
        expect.objectContaining({ code: "RING_AUDIT_KEY_MISMATCH" }),
      );
      expect(apply).not.toHaveBeenCalled();
    } finally {
      key.destroy();
      apply.mockRestore();
    }
  });

  it("destroys the disclosure schedule when the first read fails", () => {
    const failed = new Error("read failed");
    const apply = vi.spyOn(AuditSchedule.prototype, "apply").mockImplementationOnce(() => {
      throw failed;
    });
    const destroy = vi.spyOn(AuditSchedule.prototype, "destroy");
    try {
      expect(() => audited(caseNamed("compact"))).toThrow(failed);
      expect(destroy).toHaveBeenCalledOnce();
    } finally {
      apply.mockRestore();
      destroy.mockRestore();
    }
  });

  it("clears partial openings when a later recipient read fails", () => {
    const failed = new Error("read failed");
    const decrypt = AuditSchedule.prototype.apply;
    const plaintexts: Uint8Array[] = [];
    const apply = vi
      .spyOn(AuditSchedule.prototype, "apply")
      .mockImplementation(function (this: AuditSchedule, counter, bytes) {
        if (plaintexts.length === 2) throw failed;
        const result = decrypt.call(this, counter, bytes);
        plaintexts.push(result);
        return result;
      });
    try {
      expect(() => audited(caseNamed("plain_with_exit_and_dummy"))).toThrow(failed);
      expect(plaintexts).toHaveLength(2);
      for (const plaintext of plaintexts)
        expect(plaintext.every((value) => value === 0)).toBe(true);
    } finally {
      apply.mockRestore();
    }
  });

  it("names the key a forged envelope seals", () => {
    const entry = caseNamed("compact");
    const forged = envelopeOf(entry, (bytes) => {
      bytes.set(ViewingKey.generate().secretBytes(), 0);
    });
    expect(() => audited(entry, { envelope: forged })).toThrow(
      expect.objectContaining({
        code: "RING_AUDIT_KEY_MISMATCH",
        details: { transactionId: expect.any(String) },
      }),
    );
  });

  it("names no published input's class, the stream counts the notes and lists default notes by note order", () => {
    const entry = caseNamed("entry");
    const { audited: row, realInputs } = audited(entry);
    expect(realInputs).toBe(
      decodeAuditEnvelope(hex(entry.envelope_plaintext), layoutOf(entry)).realInputs,
    );
    expect(row.inputs.map((input) => input.opening)).toEqual(
      Array.from({ length: entry.input_count }, () => ({ kind: "unresolved" })),
    );
  });

  describe("an entry record", () => {
    const entry = caseNamed("entry");
    const mint = encodeBase58(new Uint8Array(32).fill(0x44));
    const record = {
      ownerKey: new Uint8Array(32).fill(0x31) as Bytes32,
      nullifierPk: field(`${"00".repeat(31)}05`),
      amount: 9n,
      mint,
      inputCommitment: field(`${"00".repeat(31)}21`),
    };
    const envelope = (first: typeof record): Uint8Array =>
      encodeAuditEnvelope({
        txViewingSecret: field(auditVector.tx_viewing_sk),
        realInputs: 2,
        evidence: {
          kind: "entry",
          defaultNoteBits: 1n,
          inputs: [
            first,
            ...Array.from({ length: entry.input_count - 1 }, () => EMPTY_ENTRY_RECORD),
          ],
        },
      });
    const refusal = (reason: string) =>
      expect.objectContaining({ code: "RING_AUDIT_MESSAGE", details: { reason } });
    const SPENDS = { noSpend: false };

    it("names the sender and the proven commitment of note 0", () => {
      const { audited: row } = audited(entry, { envelope: envelope(record) }, SPENDS);
      expect(row.sender).toEqual({ ownerKey: record.ownerKey, nullifierPk: record.nullifierPk });
      expect(row.entries).toEqual([
        {
          ownerKey: record.ownerKey,
          nullifierPk: record.nullifierPk,
          asset: hashBytes(addressBytes(mint, "mint")),
          mint,
          amount: 9n,
          commitment: record.inputCommitment,
        },
      ]);
      expect(row.inputs[0]?.opening).toEqual({ kind: "unresolved" });
    });

    it("refuses a noncanonical commitment", () => {
      const noncanonical = { ...record, inputCommitment: new Uint8Array(32).fill(0xff) as Bytes32 };
      expect(() => audited(entry, { envelope: envelope(noncanonical) }, SPENDS)).toThrow(
        refusal("entry evidence"),
      );
    });
  });
});

describe("the note index", () => {
  const blinding = field(`${"00".repeat(31)}05`);
  const commitment = field(`${"00".repeat(31)}21`);
  const note = (nullifierPk: Bytes32): KnownUtxo => ({
    ownerKey: new Uint8Array(32).fill(3) as Bytes32,
    owner: { kind: "keyed", nullifierPk },
    asset: ZERO_32,
    amount: 1n,
    blinding,
    dataHash: ZERO_32,
    ringDataHash: ZERO_32,
    treeId: TREE_ID,
  });

  it("resolves a zero key note with no secret", () => {
    const index = new KnownUtxoIndex([{ commitment, utxo: note(ZERO_NULLIFIER_PK as Bytes32) }]);
    const nullifier = poseidon([commitment, blinding, ZERO_32]) as Bytes32;
    expect(index.byNullifier(nullifier)?.commitment).toEqual(commitment);
  });

  it("recomputes an enrolled note once its secret reads", () => {
    const secret = field(`${"00".repeat(31)}09`);
    const key = poseidon([secret]) as Bytes32;
    const readable = { open: false };
    const index = new KnownUtxoIndex([{ commitment, utxo: note(key) }], {
      secrets: { secret: () => (readable.open ? secret : undefined) },
    });
    const nullifier = poseidon([commitment, blinding, secret]) as Bytes32;
    expect(index.byNullifier(nullifier)).toBeUndefined();
    readable.open = true;
    index.reindexSecrets();
    expect(index.byNullifier(nullifier)?.commitment).toEqual(commitment);
  });
});

describe("the merge reader", () => {
  for (const entry of mergeVector.cases) {
    it(`opens the ${entry.name} record and rebuilds its commitment`, () => {
      const { request } = entry;
      const record = decryptMergeRecord(
        X25519Keypair.fromBytes(field(mergeVector.auditor_sk)),
        {
          ephemeralPublicKey: hex(mergeVector.eph_pk) as Bytes33,
          envelope: hex(entry.envelope_ciphertext),
          record: hex(entry.ciphertext),
        },
        field(request.firstNullifier),
      );
      expect(record.seed).toEqual(field(request.seed));
      const blinding = seededMergeOutputBlinding(record.seed, field(request.firstNullifier));
      expect(blinding).toEqual(field(entry.output_blinding));
      expect(record.record.blinding).toEqual(blinding);
      const rebuilt = rebuiltHash(
        {
          ownerKey: record.record.ownerKey,
          owner: { kind: "keyed", nullifierPk: namedNullifierPk(record.record.key)! },
          asset: hashBytes(addressBytes(record.record.mint)) as Bytes32,
          amount: record.record.amount,
          blinding,
          dataHash: ZERO_32,
          ringDataHash: field(request.outputRingDataHash),
          treeId: Number(BigInt(request.outputTreeId)),
        },
        field(request.ringProgramId),
      );
      expect(rebuilt).toEqual(field(request.outputUtxoHash));
    });
  }

  const seed = field(`${"00".repeat(31)}13`);
  const firstNullifier = field(`${"00".repeat(31)}1f`);
  const ownerKey = new Uint8Array(32).fill(9) as Bytes32;
  const mint = encodeBase58(new Uint8Array(32).fill(4));
  const ringDataHash = field(`${"00".repeat(31)}d0`);

  function mergeRow(hash: Bytes32) {
    const { sealed } = encryptMergeRecord({
      merge: {
        record: {
          kind: RecordKind.ring,
          amount: 12n,
          ownerKey,
          mint,
          key: ZERO_RECORD_KEY,
          blinding: seededMergeOutputBlinding(seed, firstNullifier),
        },
        seed,
      },
      recipient: ViewingKey.generate().publicKey(),
      auditorPublicKey: auditor().publicKey(),
      firstNullifier,
    });
    const transaction: IndexedShieldedTransaction = {
      slot: 7n,
      txSignature: SIGNATURE,
      eventIndex: 0,
      proofless: false,
      ringProgramId: ring,
      nullifiers: [
        firstNullifier,
        seededMergeDummyNullifier(seed, firstNullifier, 1),
        SECOND_NULLIFIER,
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
          outputContext: {
            hash,
            tree: treeAddress(TREE_ID),
            treeId: TREE_ID,
            leafIndex: 0n,
          },
        },
      ],
    };
    return {
      kind: "merge" as const,
      transaction,
      sealedRecord: sealed,
    };
  }

  const commitment = (): Bytes32 =>
    rebuiltHash(
      {
        ownerKey,
        owner: { kind: "keyed", nullifierPk: ZERO_NULLIFIER_PK as Bytes32 },
        asset: hashBytes(addressBytes(mint)) as Bytes32,
        amount: 12n,
        blinding: seededMergeOutputBlinding(seed, firstNullifier),
        dataHash: ZERO_32,
        ringDataHash,
        treeId: TREE_ID,
      },
      ringIdField(ring),
    );

  it("names the output and classifies padding from the seed", () => {
    const opened = decryptRingMerge({
      confirmed: mergeRow(commitment()),
      eventIndex: 0,
      auditor: auditor(),
    });
    expect(opened.utxo.mint).toBe(mint);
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

  it("refuses a record off the published commitment", () => {
    expect(() =>
      decryptRingMerge({
        confirmed: mergeRow(field(`${"00".repeat(31)}01`)),
        eventIndex: 0,
        auditor: auditor(),
      }),
    ).toThrow(expect.objectContaining({ code: "RING_AUDIT_OUTPUT_MISMATCH" }));
  });

  it("never reads a real nullifier as padding", () => {
    expect(
      classifyMergeNullifier({ seed, firstNullifier, nullifier: SECOND_NULLIFIER, position: 2 })
        .kind,
    ).toBe("unresolvedReal");
  });
});

describe("the origin", () => {
  it("binds a tag 57 merge to its forwarded data and refuses another record", async () => {
    const frame = hex(
      readFileSync(
        new URL("../../../../../test-vectors/merge/merge_frame.hex", import.meta.url),
        "utf8",
      ).trim(),
    );
    const request = decodeRingMergeRequest(frame);
    const forwarded = forwardedMergeData(
      request,
      sppMergeBody(request.compactBody),
      InstructionTag.ringMergeTransact,
    );
    const tree = new Uint8Array(addressBytes(treeAddress(TREE_ID)));
    const event = new Writer()
      .u32(1, "trees")
      .bytes(tree)
      .u64(0n, "queue")
      .bytes(tree)
      .u64(4n, "leaf")
      .bytes(new Uint8Array(32).fill(6))
      .finish();
    const encode = getBase58Decoder();
    const confirmed = (wrapper: Uint8Array) => ({
      slot: 7,
      transaction: {
        signatures: [SIGNATURE],
        message: {
          accountKeys: [ring, SHIELDED_POOL_PROGRAM_ID],
          instructions: [{ programIdIndex: 0, accounts: [], data: encode.decode(wrapper) }],
        },
      },
      meta: {
        err: null,
        innerInstructions: [
          {
            index: 0,
            instructions: [
              { programIdIndex: 1, accounts: [], data: encode.decode(forwarded), stackHeight: 2 },
              {
                programIdIndex: 1,
                accounts: [],
                data: encode.decode(Uint8Array.of(InstructionTag.emitEvent, 3, ...event)),
                stackHeight: 3,
              },
            ],
          },
        ],
      },
      version: 1,
    });
    const indexed: IndexedShieldedTransaction = {
      slot: 7n,
      txSignature: SIGNATURE,
      eventIndex: 0,
      proofless: false,
      ringProgramId: ring,
      nullifiers: [new Uint8Array(32).fill(5) as Bytes32],
      messages: [],
      outputSlots: [
        {
          viewTag: new Uint8Array(32).fill(6) as Bytes32,
          payload: encodeMergeOutputData({
            ringDataHash: request.outputRingDataHash,
            salt: new Uint8Array(16).fill(2) as Bytes16,
            ciphertext: [
              new Uint8Array(32).fill(3) as Bytes32,
              new Uint8Array(32).fill(3) as Bytes32,
              new Uint8Array(32).fill(3) as Bytes32,
            ],
          }),
          outputContext: {
            hash: new Uint8Array(32).fill(1) as Bytes32,
            tree: treeAddress(TREE_ID),
            treeId: TREE_ID,
            leafIndex: 4n,
          },
        },
      ],
    };
    const originOver = (wrapper: Uint8Array) =>
      new RpcTransactionOrigin({
        getTransaction: () => ({ send: async () => confirmed(wrapper) }),
      } as never);
    const wrapper = Uint8Array.of(RingInstructionTag.merge, ...frame);
    const bound = await originOver(wrapper).confirmedTransaction(indexed, ring);
    if (bound?.kind !== "merge") throw new Error(bound?.kind);
    expect(bound.sealedRecord.record).toEqual(request.sealed.record);
    expect(bound.sealedRecord.envelope).toEqual(request.sealed.envelope);
    const forged = wrapper.slice();
    forged[8 + 1] = (forged[8 + 1] ?? 0) ^ 1;
    await expect(originOver(forged).confirmedTransaction(indexed, ring)).rejects.toMatchObject({
      code: "RING_ORIGIN_DECODE",
    });
  });
});
