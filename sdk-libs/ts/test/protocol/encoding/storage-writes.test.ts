import { address, createKeyPairSignerFromPrivateKeyBytes } from "@solana/kit";
import { beforeAll, describe, expect, it } from "vitest";

import { initializePoseidon } from "@heliuslabs/spr";
import vector from "../../../../../test-vectors/registry/storage_writes.json" with { type: "json" };
import type { Bytes32, Bytes33, Bytes64 } from "@heliuslabs/spr/interface";
import { Writer, addressBytes } from "@heliuslabs/spr/internal";
import {
  APPLY_ENROLLMENTS_IX_DATA_SIZE,
  ENROLLMENT_INTENT_DISCRIMINATOR,
  ENROLLMENT_INTENT_PAYLOAD_LEN,
  ENROLLMENT_INTENT_SIZE,
  decodeApplyEnrollmentsIxData,
  decodeEnrollmentIntent,
  decodeStorageWrites,
  encodeApplyEnrollmentsIxData,
  encodeStorageWrites,
  enrollmentIntentEntry,
  type StorageWrite,
} from "../../../src/protocol/codec/storage-writes.js";
import {
  ENROLLMENT_BATCH,
  EnrollmentKind,
  encodeEnrollmentRecord,
} from "../../../src/protocol/ring-rpc/enrollment-write.js";
import { trackingEntryOf, trackingRotationOf } from "../../../src/protocol/membership/tracking.js";
import { P256ReaderKey, readerKeyMember } from "../../../src/protocol/membership/reader-access.js";
import {
  ListId,
  memberOfTag,
  recordBit,
  walletGrantMember,
} from "../../../src/protocol/membership/policy.js";

beforeAll(initializePoseidon);

describe("RecordWriteData", () => {
  it("writes and reads a wallet update byte for byte as the Rust vector", async () => {
    const wallet = await createKeyPairSignerFromPrivateKeyBytes(new Uint8Array(32).fill(7));
    const identity = memberOfTag(addressBytes(wallet.address));
    const passkey = P256ReaderKey.fromBytes(
      Uint8Array.from(
        Buffer.from("036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", "hex"),
      ) as Bytes33,
    );
    const viewing = recordBit(ListId.ringViewing);
    const reader = recordBit(ListId.reader);
    const writes: readonly StorageWrite[] = [
      {
        member: identity,
        mask: viewing,
        value: viewing,
        mintPolicy: {
          threshold: 1n,
          cap: 2n,
          cosignAbove: 3n,
          withdrawalThreshold: 4n,
          limits: {
            senderCap: 5n,
            senderWindowSlots: 6n,
            volumeCap: 7n,
            volumeWindowSlots: 8n,
            depositCap: 9n,
            depositWindowSlots: 10n,
            withdrawalCap: 11n,
            withdrawalWindowSlots: 12n,
          },
        },
      },
      {
        member: walletGrantMember(identity, readerKeyMember(passkey)),
        mask: reader,
        value: reader,
      },
    ];
    const expected = vector.writes;
    expect(Buffer.from(encodeStorageWrites(writes)).toString("hex")).toBe(expected);
    expect(decodeStorageWrites(Uint8Array.from(Buffer.from(expected, "hex")))).toEqual(writes);
    expect(() => decodeStorageWrites(Uint8Array.of(2))).toThrow(
      expect.objectContaining({ code: "RING_STORAGE_WRITE_INVALID" }),
    );
  });

  it("refuses a value outside its mask and a write keeping both lists and settings", async () => {
    const wallet = await createKeyPairSignerFromPrivateKeyBytes(new Uint8Array(32).fill(7));
    const member = memberOfTag(addressBytes(wallet.address));
    const viewing = recordBit(ListId.ringViewing);
    for (const write of [
      { member, mask: viewing, value: viewing | recordBit(ListId.reader) },
      { member, mask: 0n, value: 0n },
    ])
      expect(() => decodeStorageWrites(encodeStorageWrites([write]))).toThrow(
        expect.objectContaining({ code: "RING_STORAGE_WRITE_INVALID" }),
      );
  });
});

describe("EnrollmentIntent and ApplyEnrollmentsIxData", () => {
  const OWNER = address("Cura111111111111111111111111111111111111111");
  const PAYER = address("29d2S7vB453rNYFdR5Ycwt7y9haRT5fwVwL9zTmBhfV2");
  const filled = (byte: number): Bytes32 => new Uint8Array(32).fill(byte) as Bytes32;

  it("decodes 258-byte EnrollmentIntent accounts for enroll and rotate", () => {
    const record = {
      nullifierPk: filled(0x11),
      listTag: filled(0x12),
      viewingU: filled(0x15),
      ephU: filled(0x13),
      ciphertext: new Uint8Array(64).fill(0x14) as Bytes64,
    };
    const enrollBytes = new Writer()
      .u8(ENROLLMENT_INTENT_DISCRIMINATOR, "discriminator")
      .u8(EnrollmentKind.enroll, "kind")
      .bytes(addressBytes(OWNER, "owner"), 32, "owner")
      .bytes(addressBytes(PAYER, "payer"), 32, "payer")
      .bytes(encodeEnrollmentRecord(record), ENROLLMENT_INTENT_PAYLOAD_LEN, "payload")
      .finish();
    expect(enrollBytes).toHaveLength(ENROLLMENT_INTENT_SIZE);
    const enrolled = decodeEnrollmentIntent(enrollBytes);
    expect(enrolled).toMatchObject({
      kind: "enroll",
      owner: OWNER,
      payer: PAYER,
      body: { kind: "enroll", record },
    });
    const member = memberOfTag(addressBytes(OWNER, "owner"));
    expect(enrollmentIntentEntry(enrolled)).toEqual(trackingEntryOf({ member, ...record }));

    const rotatePayload = new Uint8Array(ENROLLMENT_INTENT_PAYLOAD_LEN);
    rotatePayload.set(filled(0x21), 0);
    rotatePayload.set(filled(0x22), 32);
    new DataView(rotatePayload.buffer).setBigUint64(64, 3n, true);
    const rotateBytes = new Writer()
      .u8(ENROLLMENT_INTENT_DISCRIMINATOR, "discriminator")
      .u8(EnrollmentKind.rotate, "kind")
      .bytes(addressBytes(OWNER, "owner"), 32, "owner")
      .bytes(addressBytes(PAYER, "payer"), 32, "payer")
      .bytes(rotatePayload, ENROLLMENT_INTENT_PAYLOAD_LEN, "payload")
      .finish();
    const rotated = decodeEnrollmentIntent(rotateBytes);
    expect(rotated).toMatchObject({
      kind: "rotate",
      owner: OWNER,
      payer: PAYER,
      body: {
        kind: "rotate",
        viewingU: filled(0x21),
        priorViewingU: filled(0x22),
        priorSeq: 3n,
      },
    });
    expect(enrollmentIntentEntry(rotated)).toEqual(
      trackingRotationOf({
        member,
        viewingU: filled(0x21),
        priorViewingU: filled(0x22),
        priorSeq: 3n,
      }),
    );

    const badDisc = enrollBytes.slice();
    badDisc[0] = 5;
    expect(() => decodeEnrollmentIntent(badDisc)).toThrow("RING_TRACKING_INVALID");
    expect(() => decodeEnrollmentIntent(enrollBytes.subarray(0, 257))).toThrow(
      "RING_TRACKING_INVALID",
    );
    const dirtyTail = rotateBytes.slice();
    dirtyTail[257] = 1;
    expect(() => decodeEnrollmentIntent(dirtyTail)).toThrow("RING_TRACKING_INVALID");
  });

  it("round-trips 241-byte ApplyEnrollmentsIxData and bounds count to ENROLLMENT_BATCH", () => {
    const ix = {
      revision: 9n,
      newRoot: filled(0x31),
      newNextIndex: 42n,
      count: ENROLLMENT_BATCH,
      proof: new Uint8Array(192).fill(7),
    };
    const encoded = encodeApplyEnrollmentsIxData(ix);
    expect(encoded).toHaveLength(APPLY_ENROLLMENTS_IX_DATA_SIZE);
    expect(decodeApplyEnrollmentsIxData(encoded)).toEqual(ix);
    expect(() => encodeApplyEnrollmentsIxData({ ...ix, count: 0 })).toThrow(
      "RING_STORAGE_WRITE_INVALID",
    );
    expect(() => encodeApplyEnrollmentsIxData({ ...ix, count: ENROLLMENT_BATCH + 1 })).toThrow(
      "RING_STORAGE_WRITE_INVALID",
    );
  });
});
