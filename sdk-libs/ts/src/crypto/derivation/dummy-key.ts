/**
 * The recipient key a dummy slot seals its zero record to, Rust `zolana_ring_keys::dummy_recipient_key`.
 * A relay holding the transaction viewing secret rederives every dummy key, no wire carries them. The
 * circuit checks no derivation, the auditor reads each key from the stream.
 */
import { clampViewingSecret } from "@heliuslabs/spr/internal";
import { X25519Keypair, type Bytes32, type X25519PublicKey } from "@heliuslabs/spr/keypair";

import { u32Field } from "../error.js";
import { packBytesBe } from "./hasher.js";
import { RingDomain, domainHash } from "./ring-domain.js";

/** `clamp(Poseidon(CRDK, pack_be(tx_viewing_sk), i))` as an X25519 secret, the public key of dummy slot `slot`. */
export function dummyRecipientKey(txViewingSecret: Bytes32, slot: number): X25519PublicKey {
  const secret = domainHash(RingDomain.dummyKey, [
    ...packBytesBe(txViewingSecret),
    u32Field(slot, "slot"),
  ]);
  const clamped = clampViewingSecret(secret);
  secret.fill(0);
  const keypair = X25519Keypair.fromBytes(clamped);
  try {
    return keypair.publicKey();
  } finally {
    keypair.destroy();
    clamped.fill(0);
  }
}
