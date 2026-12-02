import type { Address, Bytes32, RequestContext } from "@heliuslabs/spr/interface";
import { isCanonicalField } from "@heliuslabs/spr/internal";
import {
  bytes16,
  SALT_LENGTH,
  type ShieldedAddress,
  type X25519PublicKey,
} from "@heliuslabs/spr/keypair";
import type {
  AssetRegistry,
  IndexedShieldedTransaction,
  OutputSlot as IndexedOutputSlot,
} from "@heliuslabs/spr/transaction";

export type { IndexedOutputSlot };

import { openRecipientBody } from "../crypto/derivation/blinding.js";
import { isSmallOrder } from "../crypto/keys/x25519.js";
import { openReply, type ReplyClaim } from "../protocol/codec/anonymous-delivery.js";
import { ringBodyOutput } from "../protocol/transaction/output.js";
import { answered, decoded } from "./batch.js";
import type { RingDeliveryRequest, RingKeys } from "./ring-keys.js";

export interface RingDeliveryContext {
  readonly ring: Address;
  readonly txViewingPublicKey: X25519PublicKey;
  readonly salt: RingDeliveryRequest["salt"];
  readonly firstNullifier: Bytes32;
}

export interface OutputSlot {
  readonly context: RingDeliveryContext;
  readonly slotIndex: number;
  readonly slot: IndexedOutputSlot;
  readonly body: Uint8Array;
  readonly reply: Uint8Array;
}

export type RebuiltRingOutput = NonNullable<ReturnType<typeof openRecipientBody>>;

export type DecryptedOutput = Readonly<{
  note: RebuiltRingOutput;
  claim?: ReplyClaim;
}>;

export function ringDeliveryContext(
  tx: IndexedShieldedTransaction,
): RingDeliveryContext | undefined {
  const { ringProgramId: ring, txViewingPublicKey } = tx;
  const firstNullifier = tx.nullifiers[0];
  if (
    ring === undefined ||
    txViewingPublicKey === undefined ||
    firstNullifier === undefined ||
    isSmallOrder(txViewingPublicKey) ||
    !isCanonicalField(firstNullifier)
  )
    return undefined;
  return {
    ring,
    txViewingPublicKey,
    firstNullifier,
    salt: tx.salt ?? bytes16(new Uint8Array(SALT_LENGTH)),
  };
}

export function extractOutputSlots(tx: IndexedShieldedTransaction): readonly OutputSlot[] {
  const context = ringDeliveryContext(tx);
  if (context === undefined) return [];
  return tx.outputSlots.flatMap((slot, slotIndex) => {
    const parts = ringBodyOutput(slot.payload);
    return parts === undefined ? [] : [{ context, slotIndex, slot, ...parts }];
  });
}

function decryptReplyClaim(reply: Uint8Array, secret: Bytes32): ReplyClaim | undefined {
  return reply.length === 0 ? undefined : decoded(() => openReply(secret, reply));
}

export function decryptSlotBody(
  input: Readonly<{
    owner: ShieldedAddress;
    ring: Address;
    slot: IndexedOutputSlot;
    assets: AssetRegistry;
  }>,
  secret: Bytes32,
  ciphertext: Uint8Array,
): RebuiltRingOutput | undefined {
  const { hash, treeId } = input.slot.outputContext;
  if (treeId === undefined) return undefined;
  return decoded(() =>
    openRecipientBody(
      {
        owner: input.owner,
        ring: input.ring,
        treeId,
        commitment: hash,
        assets: input.assets,
      },
      secret,
      ciphertext,
    ),
  );
}

export function decryptRingOutputSlot(
  input: Readonly<{
    owner: ShieldedAddress;
    assets: AssetRegistry;
    output: OutputSlot;
  }>,
  secret: Bytes32,
): DecryptedOutput | undefined {
  const { output } = input;
  const note = decryptSlotBody(
    { owner: input.owner, ring: output.context.ring, slot: output.slot, assets: input.assets },
    secret,
    output.body,
  );
  if (note === undefined) return undefined;
  const claim = decryptReplyClaim(output.reply, secret);
  return claim === undefined ? { note } : { note, claim };
}

/** Groups requests by viewing key for one ECDH per key and transaction. */
export async function batchRingDeliverySecrets<
  T extends Readonly<{ context: RingDeliveryContext; slotIndex: number }>,
>(
  keys: RingKeys,
  viewingPublicKeys: readonly X25519PublicKey[],
  items: readonly T[],
  context: RequestContext | undefined,
): Promise<
  readonly (readonly [Readonly<{ item: T; viewingPublicKey: X25519PublicKey }>, Bytes32])[]
> {
  if (viewingPublicKeys.length === 0 || items.length === 0) return [];
  const tagged = viewingPublicKeys.flatMap((viewingPublicKey) =>
    items.map((item) => ({
      entry: { item, viewingPublicKey } as const,
      request: {
        viewingPublicKey,
        txViewingPublicKey: item.context.txViewingPublicKey,
        salt: item.context.salt,
        outputIndex: item.slotIndex,
        firstNullifier: item.context.firstNullifier,
      },
    })),
  );
  const secrets = await keys.ringDeliverySecrets(
    tagged.map(({ request }) => request),
    context,
  );
  try {
    return answered(
      tagged.map(({ entry }) => entry),
      secrets,
    );
  } catch (error) {
    if (Array.isArray(secrets))
      for (const secret of secrets) if (secret instanceof Uint8Array) secret.fill(0);
    throw error;
  }
}

export async function withZeroizedSecrets<T, R>(
  pairs: readonly (readonly [T, Bytes32])[],
  run: (pairs: readonly (readonly [T, Bytes32])[]) => Promise<R> | R,
): Promise<R> {
  try {
    return await run(pairs);
  } finally {
    for (const [, secret] of pairs) secret.fill(0);
  }
}
