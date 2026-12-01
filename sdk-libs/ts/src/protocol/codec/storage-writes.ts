import { addressBytes, encodeBase58, Reader, Writer } from "@heliuslabs/spr/internal";
import type { Address, Bytes32, Bytes64 } from "@heliuslabs/spr/interface";

import { checkedViewingU } from "../../crypto/keys/x25519.js";
import { checkedCustomRingProof, CUSTOM_RING_PROOF_LENGTH } from "./ring-codecs.js";
import { RingError } from "../error.js";
import {
  checkAssetLimits,
  MINT_POLICY_LEN,
  mintPolicyFromBytes,
  mintPolicyWrite,
  type MintPolicy,
} from "../membership/mint-policy.js";
import { memberOfIdentity, memberOfTag, type Member } from "../membership/policy.js";
import { trackingEntryOf, trackingRotationOf, type TrackingEntry } from "../membership/tracking.js";
import {
  ENROLLMENT_BATCH,
  EnrollmentKind,
  type EnrollmentRecord,
} from "../ring-rpc/enrollment-write.js";
import { defined } from "../defined.js";

/** Rust `RecordWriteData::SIZE`. */
const RECORD_LENGTH = 145;

export const ENROLLMENT_INTENT_DISCRIMINATOR = 6;
export const ENROLLMENT_INTENT_PAYLOAD_LEN = 192;
export const ENROLLMENT_INTENT_SIZE = 258;
export const APPLY_ENROLLMENTS_IX_DATA_SIZE = 241;

const ROTATE_PAYLOAD_LEN = 72;

export type EnrollmentIntentKind = "enroll" | "rotate";

export type EnrollmentIntentBody =
  | Readonly<{ kind: "enroll"; record: EnrollmentRecord }>
  | Readonly<{ kind: "rotate"; viewingU: Bytes32; priorViewingU: Bytes32; priorSeq: bigint }>;

/** Rust `EnrollmentIntent`. */
export interface EnrollmentIntent {
  readonly kind: EnrollmentIntentKind;
  readonly owner: Address;
  readonly payer: Address;
  readonly payload: Uint8Array;
  readonly body: EnrollmentIntentBody;
}

/** Rust `ApplyEnrollmentsIxData`. */
export interface ApplyEnrollmentsIxData {
  readonly revision: bigint;
  readonly proof: Uint8Array;
  readonly newRoot: Bytes32;
  readonly newNextIndex: bigint;
  readonly count: number;
}

/** Rust `RecordWriteData`. */
export interface StorageWrite {
  readonly member: Member;
  readonly mask: bigint;
  readonly value: bigint;
  /** Absent keeps the record's mint settings. */
  readonly mintPolicy?: MintPolicy;
}

export function decodeEnrollmentIntent(data: Uint8Array): EnrollmentIntent {
  if (data.length !== ENROLLMENT_INTENT_SIZE || data[0] !== ENROLLMENT_INTENT_DISCRIMINATOR)
    throw new RingError("RING_TRACKING_INVALID", {
      details: { length: data.length, discriminator: data[0] },
    });
  const reader = new Reader(data);
  reader.u8("discriminator");
  const kindByte = reader.u8("kind");
  const owner = encodeBase58(reader.bytes(32, "owner"));
  const payer = encodeBase58(reader.bytes(32, "payer"));
  const payload = reader.bytes(ENROLLMENT_INTENT_PAYLOAD_LEN, "payload");
  reader.done();
  const body = decodeEnrollmentIntentBody(kindByte, payload);
  return Object.freeze({
    kind: body.kind,
    owner,
    payer,
    payload: new Uint8Array(payload),
    body,
  });
}

export function enrollmentIntentEntry(intent: EnrollmentIntent): TrackingEntry {
  const member = memberOfTag(addressBytes(intent.owner, "owner"));
  const { body } = intent;
  return body.kind === "rotate"
    ? trackingRotationOf({
        member,
        viewingU: checkedViewingU(body.viewingU),
        priorViewingU: body.priorViewingU,
        priorSeq: body.priorSeq,
      })
    : trackingEntryOf({ member, ...body.record });
}

export function encodeApplyEnrollmentsIxData(data: ApplyEnrollmentsIxData): Uint8Array {
  checkApplyEnrollmentsCount(data.count);
  return new Writer()
    .u64(data.revision, "revision")
    .bytes(checkedCustomRingProof(data.proof), CUSTOM_RING_PROOF_LENGTH, "proof")
    .bytes(data.newRoot, 32, "newRoot")
    .u64(data.newNextIndex, "newNextIndex")
    .u8(data.count, "count")
    .finish();
}

export function decodeApplyEnrollmentsIxData(data: Uint8Array): ApplyEnrollmentsIxData {
  if (data.length !== APPLY_ENROLLMENTS_IX_DATA_SIZE) throw invalid(data.length);
  const reader = new Reader(data);
  const revision = reader.u64("revision");
  const proof = reader.bytes(CUSTOM_RING_PROOF_LENGTH, "proof");
  const newRoot = reader.bytes(32, "newRoot") as Bytes32;
  const newNextIndex = reader.u64("newNextIndex");
  const count = reader.u8("count");
  reader.done();
  checkApplyEnrollmentsCount(count);
  return Object.freeze({
    revision,
    proof: new Uint8Array(proof),
    newRoot,
    newNextIndex,
    count,
  });
}

function decodeEnrollmentIntentBody(kindByte: number, payload: Uint8Array): EnrollmentIntentBody {
  const reader = new Reader(payload);
  if (kindByte === EnrollmentKind.enroll) {
    const record: EnrollmentRecord = Object.freeze({
      nullifierPk: reader.bytes(32, "nullifierPk") as Bytes32,
      listTag: reader.bytes(32, "listTag") as Bytes32,
      viewingU: checkedViewingU(reader.bytes(32, "viewingU") as Bytes32),
      ephU: reader.bytes(32, "ephU") as Bytes32,
      ciphertext: reader.bytes(64, "ciphertext") as Bytes64,
    });
    reader.done();
    return Object.freeze({ kind: "enroll", record });
  }
  if (kindByte === EnrollmentKind.rotate) {
    const viewingU = checkedViewingU(reader.bytes(32, "viewingU") as Bytes32);
    const priorViewingU = checkedViewingU(reader.bytes(32, "priorViewingU") as Bytes32);
    const priorSeq = reader.u64("priorSeq");
    const padding = reader.bytes(ENROLLMENT_INTENT_PAYLOAD_LEN - ROTATE_PAYLOAD_LEN, "padding");
    reader.done();
    if (!padding.every((byte) => byte === 0))
      throw new RingError("RING_TRACKING_INVALID", { details: { reason: "padding" } });
    return Object.freeze({ kind: "rotate", viewingU, priorViewingU, priorSeq });
  }
  throw new RingError("RING_TRACKING_INVALID", { details: { kind: kindByte } });
}

function checkApplyEnrollmentsCount(count: number): void {
  if (!Number.isInteger(count) || count < 1 || count > ENROLLMENT_BATCH)
    throw new RingError("RING_STORAGE_WRITE_INVALID", { details: { field: "count", count } });
}

export function encodeStorageWrites(writes: readonly StorageWrite[]): Uint8Array {
  const writer = new Writer();
  for (const write of writes)
    writer
      .bytes(write.member, 32, "member")
      .u64(write.mask, "mask")
      .u64(write.value, "value")
      .bytes(mintPolicyWrite(write.mintPolicy));
  return writer.finish();
}

/** Rust `RecordWriteData::entry`, refusals beyond the writer's lists aside. */
export function decodeStorageWrites(data: Uint8Array): readonly StorageWrite[] {
  if (data.length % RECORD_LENGTH !== 0) throw invalid(data.length);
  const writes: StorageWrite[] = [];
  for (let offset = 0; offset < data.length; offset += RECORD_LENGTH) {
    try {
      writes.push(recordWrite(new Reader(data.subarray(offset, offset + RECORD_LENGTH))));
    } catch (cause) {
      throw invalid(offset, cause);
    }
  }
  return Object.freeze(writes);
}

function recordWrite(reader: Reader): StorageWrite {
  const member = memberOfIdentity(reader.bytes(32, "member") as Bytes32);
  const mask = reader.u64("mask");
  const value = reader.u64("value");
  const tag = reader.u8("mintPolicy.tag");
  const policy = reader.bytes(MINT_POLICY_LEN, "mintPolicy");
  reader.done();
  if ((value & ~mask) !== 0n)
    throw new RingError("RING_STORAGE_WRITE_INVALID", { details: { field: "value" } });
  if (tag === 1) {
    const mintPolicy = mintPolicyFromBytes(policy);
    checkAssetLimits(mintPolicy.limits);
    return Object.freeze({ member, mask, value, mintPolicy });
  }
  // A write keeping both the lists and the mint settings changes nothing.
  if (tag !== 0 || mask === 0n || !policy.every((byte) => byte === 0))
    throw new RingError("RING_STORAGE_WRITE_INVALID", { details: { field: "mintPolicy" } });
  return Object.freeze({ member, mask, value });
}

function invalid(offset: number, cause?: unknown): RingError {
  return new RingError("RING_STORAGE_WRITE_INVALID", {
    details: { offset },
    ...defined({ cause }),
  });
}
