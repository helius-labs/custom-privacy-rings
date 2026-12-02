import { x25519 } from "@noble/curves/ed25519.js";

import { RingError } from "../../protocol/error.js";
import type { Bytes32 } from "@heliuslabs/spr";
import { ViewingKey, X25519PublicKey } from "@heliuslabs/spr/keypair";

/** The tagged key of a bare u coordinate, the inverse of `X25519PublicKey.u`. */
export function x25519FromU(u: Bytes32): X25519PublicKey {
  return checkedViewingKey(Uint8Array.of(4, ...u));
}

const SMALL_ORDER_PROBE = new Uint8Array(32).fill(1);

/** X25519 maps a small-order key to zero under every clamped scalar. */
export function isSmallOrder(key: X25519PublicKey): boolean {
  try {
    x25519.getSharedSecret(SMALL_ORDER_PROBE, key.u()).fill(0);
    return false;
  } catch {
    return true;
  }
}

export function checkedViewingKey(tagged: Uint8Array): X25519PublicKey {
  return contributoryViewingKey(canonicalPublicKey(tagged));
}

export function contributoryViewingKey(key: X25519PublicKey): X25519PublicKey {
  if (isSmallOrder(key)) throw new RingError("RING_NONCANONICAL_VIEWING_KEY");
  return key;
}

export function checkedViewingU(viewingU: Bytes32): Bytes32 {
  return x25519FromU(viewingU).u();
}

export function checkedPriorViewingU(viewingU: Bytes32): Bytes32 {
  return priorViewingKey(viewingU).u();
}

export function priorViewingKey(viewingU: Bytes32): X25519PublicKey {
  const key = canonicalPublicKey(Uint8Array.of(4, ...viewingU));
  if (viewingU.every((byte) => byte === 0)) throw new RingError("RING_NONCANONICAL_VIEWING_KEY");
  return key;
}

export function checkedViewingSecret(bytes: Bytes32): Bytes32 {
  if (
    !(bytes instanceof Uint8Array) ||
    bytes.length !== 32 ||
    ((bytes[0] ?? 0) & 7) !== 0 ||
    ((bytes[31] ?? 0) & 0xc0) !== 0x40
  )
    throw new RingError("RING_AUDIT_NONCANONICAL_KEY");
  return bytes;
}

export function canonicalViewingKey(recovered: Bytes32): ViewingKey {
  try {
    return ViewingKey.fromBytes(checkedViewingSecret(recovered));
  } finally {
    recovered.fill(0);
  }
}

function canonicalPublicKey(tagged: Uint8Array): X25519PublicKey {
  try {
    return X25519PublicKey.fromBytes(tagged);
  } catch {
    throw new RingError("RING_NONCANONICAL_VIEWING_KEY");
  }
}
