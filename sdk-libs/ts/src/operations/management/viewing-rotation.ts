/**
 * A wallet's viewing key rotation through the storage intent PDA and Ring RPC.
 *
 * Read after `operations/management/enrollment.ts`. Read after `LocalRingKeys`
 * and `ViewingHistory`, the two halves of a wallet a rotation moves together.
 *
 * A rotation runs in three steps. `rotateViewingKey` is local, and the wallet
 * stores the new viewing secret and the rotated history before signing and
 * sending the Rotate intent `updateViewingKey` and
 * `buildSubmitEnrollmentIntentTransaction` build. A leaf naming a key the
 * wallet lost routes every later payment to notes nobody opens.
 * `RingRpc.submitEnrollment` sends `enrollmentNotifyRequest` to Ring RPC, and
 * senders read the new key only once an apply moves the owner's leaf to it. `confirmViewingKey` reads that leaf back. The leaf holds only the
 * current key's hash, the history keeps every earlier key, and notes sealed to
 * an earlier key open through it.
 */
import type { Address } from "@solana/kit";

import { equalBytes } from "@heliuslabs/spr/internal";
import type { RequestContext } from "@heliuslabs/spr/interface";
import type { ViewingKey } from "@heliuslabs/spr/keypair";

import { isSmallOrder, priorViewingKey } from "../../crypto/keys/x25519.js";
import { RingError } from "../../protocol/error.js";
import type { PreparedEnrollment } from "../../protocol/ring-rpc/enrollment-write.js";
import type { LocalRingKeys, RingKeys } from "../../state/ring-keys.js";
import type { ViewingHistory } from "../../state/viewing-history.js";
import {
  enrollmentState,
  readEnrollment,
  type EnrollmentReadClient,
  type EnrollmentState,
} from "./enrollment.js";

/** `rotateViewingKey` moves both to one current key. */
export interface ViewingRotation {
  readonly keys: LocalRingKeys;
  readonly history: ViewingHistory;
}

function checkHeldKeysInHistory(keys: RingKeys, history: ViewingHistory): void {
  const held = keys.viewingPublicKeys();
  if (held.length === 0 || held.some((key) => history.entry(key) === undefined))
    throw new RingError("RING_HELD_KEY_NOT_IN_HISTORY");
}

/** `next` becomes current in both, every earlier key stays held and scanned. */
export function rotateViewingKey(
  input: Readonly<ViewingRotation & { next: ViewingKey; rotatedAt: bigint }>,
): ViewingRotation {
  checkHeldKeysInHistory(input.keys, input.history);
  const history = input.history.withRotatedKey(input.next.publicKey(), input.rotatedAt);
  return Object.freeze({ keys: input.keys.rotate(input.next), history });
}

/** The Rotate write of the holder's current key, `undefined` when the leaf already holds it. */
export async function updateViewingKey(
  input: Readonly<{
    client: EnrollmentReadClient;
    ringProgramId: Address;
    owner: Address;
    keys: RingKeys;
    history: ViewingHistory;
  }>,
  context?: RequestContext,
): Promise<PreparedEnrollment | undefined> {
  // 1. No sync reads a key the history lacks. Publishing one routes payments
  // to notes the wallet never finds.
  const viewingU = input.keys.address().viewingPublicKey.u();
  if (!equalBytes(input.history.current().viewingPublicKey.u(), viewingU))
    throw new RingError("RING_VIEWING_HISTORY_NOT_CURRENT");
  checkHeldKeysInHistory(input.keys, input.history);
  // 2. A holder of another nullifier key would publish a viewing key the
  // enrolled leaf does not belong to.
  const { registry, stored } = await readEnrollment(
    { target: { ringProgramId: input.ringProgramId }, owner: input.owner },
    input.client,
    context,
  );
  if (stored === undefined)
    throw new RingError("RING_KEY_NOT_REGISTERED", { details: { owner: input.owner } });
  if (!equalBytes(stored.seal.nullifierPk, input.keys.address().nullifierPublicKey))
    throw new RingError("RING_ENROLLMENT_KEY_MISMATCH");
  if (equalBytes(stored.viewingU, viewingU)) return undefined;
  // 3. A rotation from a key the wallet never held strands payments sent under it.
  const prior = priorViewingKey(stored.viewingU);
  if (!input.keys.viewingPublicKeys().some((key) => key.equals(prior)) && !isSmallOrder(prior))
    throw new RingError("RING_VIEWING_KEY_NOT_HELD");
  // 4. The Rotate binds the leaf's key and counter, so a saved rotation never applies again.
  return Object.freeze({
    ring: input.ringProgramId,
    registry,
    owner: input.owner,
    change: Object.freeze({
      kind: "rotate",
      viewingU,
      priorViewingU: stored.viewingU,
      priorSeq: stored.seq,
    }),
  });
}

/** The owner's leaf under the newest root, refused unless it holds the holder's current key. */
export async function confirmViewingKey(
  input: Readonly<{
    client: EnrollmentReadClient;
    owner: Address;
    trackingRegistry: Address;
    keys: RingKeys;
  }>,
  context?: RequestContext,
): Promise<EnrollmentState> {
  const stored = await enrollmentState(
    { trackingRegistry: input.trackingRegistry, owner: input.owner },
    input.client,
    context,
  );
  if (
    stored === undefined ||
    !equalBytes(stored.viewingU, input.keys.address().viewingPublicKey.u())
  )
    throw new RingError("RING_VIEWING_KEY_NOT_PUBLISHED", { details: { owner: input.owner } });
  return stored;
}
