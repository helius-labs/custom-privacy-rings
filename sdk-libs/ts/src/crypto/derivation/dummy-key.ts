/**
 * The recipient key a dummy slot seals its zero record to, Rust `zolana_ring_keys::dummy_recipient_key`.
 * A relay holding the transaction viewing secret rederives every dummy key, no wire carries them. The
 * circuit checks no derivation, the auditor reads each key from the stream.
 */
import { X25519Keypair, type Bytes32, type X25519PublicKey } from "@heliuslabs/spr/keypair";

import { u32Field } from "../error.js";
import { packedSecret } from "./ring-stream.js";
import { RingDomain, domainHash } from "./ring-domain.js";

/** `clamp(Poseidon(CRDK, pack_be(tx_viewing_sk), i))` as an X25519 secret, the public key of dummy slot `slot`. */
export function dummyRecipientKey(txViewingSecret: Bytes32, slot: number): X25519PublicKey {
  const index = u32Field(slot, "slot");
  const secret = domainHash(RingDomain.dummyKey, [
    ...packedSecret(txViewingSecret, "transaction viewing secret"),
    index,
  ]);
  let keypair: X25519Keypair | undefined;
  try {
    keypair = X25519Keypair.fromBytes(secret);
    return keypair.publicKey();
  } finally {
    keypair?.destroy();
    secret.fill(0);
  }
}
