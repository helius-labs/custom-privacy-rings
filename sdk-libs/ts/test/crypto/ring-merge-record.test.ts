import { describe, expect, it } from "vitest";
import { hexToBytes, bytesToHex } from "@noble/hashes/utils.js";

import { initializePoseidon } from "@heliuslabs/spr";
import { ViewingKey, X25519Keypair, X25519PublicKey } from "@heliuslabs/spr/keypair";
import { encodeBase58, hashChain } from "@heliuslabs/spr/internal";
import type { Address, Bytes32, Bytes33 } from "@heliuslabs/spr/interface";
import type { Bytes16 } from "@heliuslabs/spr/keypair";

import vector from "../../../../test-vectors/merge/merge.json" with { type: "json" };
import {
  decodeRingMergeRequest,
  encodeRingMergeRequest,
  mergePublicInputElements,
  mergePublicInputHash,
  decryptMergeRecord,
  encryptMergeRecordWith,
  type MergePublicInput,
} from "../../src/crypto/audit/merge-disclosure.js";
import {
  decodeMergeRecord,
  encodeMergeRecord,
  RecordKind,
  type MergeRecord,
} from "../../src/protocol/codec/audit-stream.js";
import {
  MERGE_ENVELOPE_LEN,
  MERGE_RECORD_LEN,
} from "../../src/protocol/codec/ring-disclosure-layout.js";
import { CUSTOM_RING_PROOF_LENGTH } from "../../src/protocol/codec/ring-codecs.js";
import { RingError } from "../../src/protocol/error.js";

const hex = (value: string): Uint8Array => hexToBytes(value.replace(/^0x/, ""));

describe("the merge record vector", () => {
  const auditor = (): X25519Keypair => X25519Keypair.fromBytes(hex(vector.auditor_sk) as Bytes32);

  for (const testCase of vector.cases) {
    const request = testCase.request;

    it(`${testCase.name} seals the record and envelope under its ephemeral and opens for the auditor`, async () => {
      await initializePoseidon();
      const merge = decodeMergeRecord(hex(testCase.record));
      expect(bytesToHex(encodeMergeRecord(merge))).toBe(testCase.record.replace(/^0x/, ""));
      const recipient = X25519PublicKey.fromBytes(Uint8Array.of(4, ...hex(request.recipientKey)));
      const { sealed } = encryptMergeRecordWith({
        merge,
        recipient,
        auditorPublicKey: X25519PublicKey.fromBytes(hex(vector.auditor_pk) as Bytes33),
        firstNullifier: hex(request.firstNullifier) as Bytes32,
        ephemeral: X25519Keypair.fromBytes(hex(request.ephSk) as Bytes32),
      });
      expect(bytesToHex(sealed.record)).toBe(testCase.ciphertext.replace(/^0x/, ""));
      expect(bytesToHex(sealed.envelope)).toBe(testCase.envelope_ciphertext.replace(/^0x/, ""));
      expect(hex(testCase.envelope)).toEqual(
        Uint8Array.of(...hex(request.ephSk), ...hex(request.recipientKey)),
      );
      expect(bytesToHex(sealed.ephemeralPublicKey)).toBe(vector.eph_pk.replace(/^0x/, ""));
      expect(decryptMergeRecord(auditor(), sealed, hex(request.firstNullifier) as Bytes32)).toEqual(
        merge,
      );
    });

    it(`${testCase.name} rebuilds the statement elements and hash`, async () => {
      await initializePoseidon();
      const input: MergePublicInput = {
        outputUtxoHash: hex(request.outputUtxoHash) as Bytes32,
        firstNullifier: hex(request.firstNullifier) as Bytes32,
        ringId: hex(request.ringProgramId) as Bytes32,
        auditorPubkey: hex(vector.auditor_pk) as Bytes33,
        ephemeralPublicKey: hex(vector.eph_pk) as Bytes33,
        envelope: hex(testCase.envelope_ciphertext),
        record: hex(testCase.ciphertext),
        payer: hex(request.payer) as Bytes32,
        trackingRoot: hex(request.trackingRoot) as Bytes32,
        outputEncryption: {
          salt: hex(testCase.output_ciphertext_salt).slice(16) as Bytes16,
          ciphertext: [
            hex(testCase.output_ciphertext[0] ?? "") as Bytes32,
            hex(testCase.output_ciphertext[1] ?? "") as Bytes32,
            hex(testCase.output_ciphertext[2] ?? "") as Bytes32,
          ],
        },
      };
      expect(testCase.output_ciphertext).toHaveLength(3);
      expect(testCase.elements).toHaveLength(16);
      expect(request.outputCiphertextSalt).toBe(testCase.output_ciphertext_salt);
      expect(mergePublicInputElements(input).map((element) => `0x${bytesToHex(element)}`)).toEqual(
        testCase.elements,
      );
      expect(`0x${bytesToHex(mergePublicInputHash(input))}`).toBe(testCase.public_input_hash);
      expect(request.publicInputHash).toBe(testCase.public_input_hash);
      expect(hashChain(testCase.elements.map((element) => hex(element) as Bytes32))).toEqual(
        mergePublicInputHash(input),
      );
    });
  }
});

describe("the merge record seal", () => {
  const firstNullifier = (() => {
    const field = new Uint8Array(32);
    field[31] = 17;
    return field as Bytes32;
  })();
  const merge: MergeRecord = Object.freeze({
    record: Object.freeze({
      kind: RecordKind.ring,
      amount: 21n,
      ownerKey: new Uint8Array(32).fill(5) as Bytes32,
      mint: encodeBase58(new Uint8Array(32).fill(6)) as Address,
      key: Object.freeze({
        kind: "carried" as const,
        nullifierPk: (() => {
          const field = new Uint8Array(32);
          field[31] = 7;
          return field as Bytes32;
        })(),
      }),
      blinding: (() => {
        const field = new Uint8Array(32);
        field[31] = 8;
        return field as Bytes32;
      })(),
    }),
    seed: (() => {
      const field = new Uint8Array(32);
      field[31] = 9;
      return field as Bytes32;
    })(),
  });

  const sealed = () => {
    const auditor = X25519Keypair.fromBytes(new Uint8Array(32).fill(0x21) as Bytes32);
    const owner = ViewingKey.fromBytes(new Uint8Array(32).fill(0x22) as Bytes32);
    const ephemeral = X25519Keypair.fromBytes(new Uint8Array(32).fill(0x23) as Bytes32);
    const { sealed: record } = encryptMergeRecordWith({
      merge,
      recipient: owner.publicKey(),
      auditorPublicKey: auditor.publicKey(),
      firstNullifier,
      ephemeral,
    });
    return { auditor, owner, ephemeral, record };
  };

  it("opens for the auditor through the envelope and for the owner under its viewing key", async () => {
    await initializePoseidon();
    const { auditor, record } = sealed();
    expect(record.envelope).toHaveLength(MERGE_ENVELOPE_LEN);
    expect(record.record).toHaveLength(MERGE_RECORD_LEN);
    expect(decryptMergeRecord(auditor, record, firstNullifier)).toEqual(merge);
  });

  it("refuses an envelope sealing another ephemeral than the published one", async () => {
    await initializePoseidon();
    const { auditor, owner, record } = sealed();
    const other = encryptMergeRecordWith({
      merge,
      recipient: owner.publicKey(),
      auditorPublicKey: auditor.publicKey(),
      firstNullifier,
      ephemeral: X25519Keypair.fromBytes(new Uint8Array(32).fill(0x24) as Bytes32),
    }).sealed;
    expect(() =>
      decryptMergeRecord(auditor, { ...record, envelope: other.envelope }, firstNullifier),
    ).toThrow(RingError);
  });

  it("opens no record under another first nullifier", async () => {
    await initializePoseidon();
    const { auditor, record } = sealed();
    const moved = new Uint8Array(32);
    moved[31] = 18;
    expect(() => decryptMergeRecord(auditor, record, moved as Bytes32)).toThrow(RingError);
  });

  it("refuses an envelope or a record off its length", async () => {
    await initializePoseidon();
    const { auditor, record } = sealed();
    expect(() =>
      decryptMergeRecord(auditor, { ...record, envelope: new Uint8Array(63) }, firstNullifier),
    ).toThrow(RingError);
    expect(() =>
      decryptMergeRecord(auditor, { ...record, record: new Uint8Array(168) }, firstNullifier),
    ).toThrow(RingError);
  });
});

describe("the tag 57 request", () => {
  const request = {
    trackingRevision: 3n,
    outputRingDataHash: new Uint8Array(32).fill(8) as Bytes32,
    sealed: {
      proof: new Uint8Array(CUSTOM_RING_PROOF_LENGTH).fill(9),
      ephemeralPublicKey: new Uint8Array(33).fill(4) as Bytes33,
      envelope: new Uint8Array(MERGE_ENVELOPE_LEN).fill(13),
      record: new Uint8Array(MERGE_RECORD_LEN).fill(14),
    },
    compactBody: new Uint8Array(200).fill(1),
  };

  it("round trips", () => {
    expect(decodeRingMergeRequest(encodeRingMergeRequest(request))).toEqual(request);
  });
});
