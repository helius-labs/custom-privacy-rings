import { U64_MAX, Writer } from "@heliuslabs/spr/internal";
import type { Address, Bytes32, Bytes64 } from "@heliuslabs/spr/interface";

import { checkedCustomRingProof } from "../codec/ring-codecs.js";
import { RingError } from "../error.js";
import { checkedPriorViewingU, checkedViewingU } from "../../crypto/keys/x25519.js";

/** Rust `ENROLLMENT_BATCH`, the most intents one `EnrollBatch` applies. */
export const ENROLLMENT_BATCH = 8;

/** Rust `enrollment_kind`. */
export const EnrollmentKind = Object.freeze({ enroll: 0, rotate: 1 } as const);

/** Rust `EnrollIxData`. */
export interface EnrollmentRecord {
  readonly nullifierPk: Bytes32;
  readonly listTag: Bytes32;
  readonly viewingU: Bytes32;
  readonly ephU: Bytes32;
  readonly ciphertext: Bytes64;
}

/** Rust `EnrollmentChange`. */
export type EnrollmentChange =
  | Readonly<{ kind: "enroll"; record: EnrollmentRecord; proof: Uint8Array }>
  | Readonly<{ kind: "rotate"; viewingU: Bytes32; priorViewingU: Bytes32; priorSeq: bigint }>;

export interface PreparedEnrollment {
  readonly ring: Address;
  readonly registry: Address;
  readonly owner: Address;
  readonly change: EnrollmentChange;
}

/** Rust `SubmitEnrollmentIntentRequest::encode`, `kind || body`. */
export function encodeEnrollmentChange(change: EnrollmentChange): Uint8Array {
  const writer = new Writer();
  if (change.kind === "rotate") {
    if (change.priorSeq < 0n || change.priorSeq >= U64_MAX)
      throw new RingError("RING_STORAGE_WRITE_INVALID", { details: { reason: "priorSeq" } });
    return writer
      .u8(EnrollmentKind.rotate, "kind")
      .bytes(checkedViewingU(change.viewingU), 32, "viewingU")
      .bytes(checkedPriorViewingU(change.priorViewingU), 32, "priorViewingU")
      .u64(change.priorSeq, "priorSeq")
      .finish();
  }
  return writer
    .u8(EnrollmentKind.enroll, "kind")
    .bytes(encodeEnrollmentRecord(change.record), 192, "record")
    .bytes(checkedCustomRingProof(change.proof), 192, "proof")
    .finish();
}

/** `nullifier_pk || list_tag || viewing_u || eph_u || ciphertext`, a noncanonical viewing key refused. */
export function encodeEnrollmentRecord(record: EnrollmentRecord): Uint8Array {
  return new Writer()
    .bytes(record.nullifierPk, 32, "nullifierPk")
    .bytes(record.listTag, 32, "listTag")
    .bytes(checkedViewingU(record.viewingU), 32, "viewingU")
    .bytes(checkedViewingU(record.ephU), 32, "ephU")
    .bytes(record.ciphertext, 64, "ciphertext")
    .finish();
}
