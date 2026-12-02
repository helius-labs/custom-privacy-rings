/** The anonymous frame's replies, Rust `zolana_ring_transaction::recipient_delivery`. */
import { encodeData } from "@heliuslabs/spr/internal";
import type { Bytes32 } from "@heliuslabs/spr/interface";
import type { X25519PublicKey } from "@heliuslabs/spr/keypair";
import type { Data } from "@heliuslabs/spr/transaction";

import { REPLY_ENC_INFO, symmetricAuditApply } from "../../crypto/audit/audit.js";
import { borrowedBytes } from "../../crypto/error.js";
import { x25519FromU } from "../../crypto/keys/x25519.js";
import { STREAM_FIRST_COUNTER } from "./ring-disclosure-layout.js";
import { SecretReader } from "./secret-reader.js";
import { RingError } from "../error.js";

const FIELD_LEN = 32;

/** `viewing_u ‖ owner_key ‖ nullifier_pk`, the reply's fields ahead of its data. */
const REPLY_HEAD_LEN = 3 * FIELD_LEN;
/** A reply holding empty data. */
export const MIN_REPLY_LEN = REPLY_HEAD_LEN + 1;

/** Intentionally unauthenticated sender claim bound only as ciphertext bytes. */
export interface ReplyMetadata {
  readonly viewingKey: X25519PublicKey;
  readonly ownerKey: Bytes32;
  readonly nullifierPk: Bytes32;
  readonly data: Data;
}

/** Intentionally unauthenticated decrypted reply never read for authorization. */
export interface ReplyClaim {
  readonly claimed: ReplyMetadata;
}

/** The longest reply `replies` encode to, every body of a frame shares one length. */
export function replyLength(replies: readonly ReplyMetadata[]): number {
  return replies.reduce(
    (longest, reply) => Math.max(longest, REPLY_HEAD_LEN + encodedDataLength(reply.data)),
    MIN_REPLY_LEN,
  );
}

/** Its own label gives the reply its own key and nonce, the body's counter never restarts. */
export function sealReply(slotSecret: Bytes32, reply: ReplyMetadata, length: number): Uint8Array {
  const data = encodeData(reply.data);
  let plaintext: Uint8Array | undefined;
  try {
    if (length < REPLY_HEAD_LEN + data.length) throw replyInvalid("length");
    plaintext = new Uint8Array(length);
    plaintext.set(reply.viewingKey.u(), 0);
    plaintext.set(borrowedBytes(reply.ownerKey, FIELD_LEN, "ownerKey"), FIELD_LEN);
    plaintext.set(borrowedBytes(reply.nullifierPk, FIELD_LEN, "nullifierPk"), 2 * FIELD_LEN);
    plaintext.set(data, REPLY_HEAD_LEN);
    return applyReply(slotSecret, plaintext);
  } finally {
    data.fill(0);
    plaintext?.fill(0);
  }
}

/** The reply bytes of a slot that names no sender, its zero `viewing_u` never decodes, random bytes can decode by chance. */
export function sealNoReply(slotSecret: Bytes32, length: number): Uint8Array {
  return applyReply(slotSecret, new Uint8Array(length));
}

/** The proof binds the bytes alone, `undefined` on a reply that never decodes. */
export function openReply(slotSecret: Bytes32, ciphertext: Uint8Array): ReplyClaim | undefined {
  if (ciphertext.length < MIN_REPLY_LEN) return undefined;
  const plaintext = applyReply(slotSecret, ciphertext);
  try {
    const data = readReplyData(plaintext.subarray(REPLY_HEAD_LEN));
    const viewingKey = replyKey(plaintext.slice(0, FIELD_LEN) as Bytes32);
    if (data === undefined || viewingKey === undefined) return undefined;
    return Object.freeze({
      claimed: Object.freeze({
        viewingKey,
        ownerKey: plaintext.slice(FIELD_LEN, 2 * FIELD_LEN) as Bytes32,
        nullifierPk: plaintext.slice(2 * FIELD_LEN, REPLY_HEAD_LEN) as Bytes32,
        data,
      }),
    });
  } finally {
    plaintext.fill(0);
  }
}

/** One data field then zero padding, `undefined` on any other bytes. */
function readReplyData(bytes: Uint8Array): Data | undefined {
  try {
    const reader = new SecretReader(bytes);
    const data = reader.readData("reply.data");
    return reader.remaining().every((byte) => byte === 0) ? data : undefined;
  } catch {
    return undefined;
  }
}

/** A zero or noncanonical key makes the claim malformed, unauthenticated as it stays. */
function replyKey(u: Bytes32): X25519PublicKey | undefined {
  try {
    return x25519FromU(u);
  } catch {
    return undefined;
  }
}

function encodedDataLength(data: Data): number {
  const bytes = encodeData(data);
  try {
    return bytes.length;
  } finally {
    bytes.fill(0);
  }
}

function applyReply(slotSecret: Bytes32, bytes: Uint8Array): Uint8Array {
  return symmetricAuditApply(
    borrowedBytes(slotSecret, FIELD_LEN, "slot secret"),
    { label: REPLY_ENC_INFO, counter: STREAM_FIRST_COUNTER },
    bytes,
  );
}

function replyInvalid(reason: string): RingError {
  return new RingError("RING_REPLY_INVALID", { details: { reason } });
}
