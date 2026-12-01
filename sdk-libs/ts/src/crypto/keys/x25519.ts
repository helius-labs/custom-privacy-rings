import { ed25519, x25519 } from "@noble/curves/ed25519.js";

import { bytesToBigInt, checkedBytes } from "@heliuslabs/spr/internal";
import { RingError } from "../../protocol/error.js";
import type { Bytes32 } from "@heliuslabs/spr";
import { X25519PublicKey } from "@heliuslabs/spr/keypair";

/** The tagged key of a bare u coordinate, the inverse of `X25519PublicKey.u`. */
export function x25519FromU(u: Bytes32): X25519PublicKey {
  return X25519PublicKey.fromBytes(
    new Uint8Array([4, ...u]) as Parameters<typeof X25519PublicKey.fromBytes>[0],
  );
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

export function checkedViewingU(viewingU: Bytes32): Bytes32 {
  const value = bytesToBigInt(
    Uint8Array.from(checkedBytes<Bytes32>(viewingU, 32, "viewing key")).reverse(),
  );
  if (value === 0n || value >= ed25519.Point.Fp.ORDER || isSmallOrder(x25519FromU(viewingU)))
    throw new RingError("RING_NONCANONICAL_VIEWING_KEY");
  return viewingU;
}
