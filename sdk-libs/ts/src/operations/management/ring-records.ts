import {
  getBase58Encoder,
  getSignatureFromTransaction,
  sendTransactionWithoutConfirmingFactory,
  signTransactionWithSigners,
  type MessagePartialSigner,
  type SignatureBytes,
  type TransactionPartialSigner,
} from "@solana/kit";
import type {
  BlockhashProvider,
  ChainReader,
  KitRpcAccess,
  TransactionConfirmer,
} from "@heliuslabs/spr/client";
import type { Address, RequestContext } from "@heliuslabs/spr/interface";
import { initializePoseidon } from "@heliuslabs/spr";
import { equalBytes, runKitRpc } from "@heliuslabs/spr/internal";

import { GRACE_SLOTS } from "../../protocol/codec/ring-codecs.js";
import { ringIdField } from "../../crypto/derivation/ring-stream.js";
import { findStorageRegistry } from "../../protocol/membership/config.js";
import { RingError } from "../../protocol/error.js";
import { ringRecordsAddress, trackingRegistryPda } from "../../protocol/pda/index.js";
import type { RingRpc } from "../../rpc/ring-rpc/client.js";
import { signCreateRecordsRegistryRequest } from "../../rpc/ring-rpc/policy-authority.js";
import type { RingReadTarget } from "../../rpc/ring-rpc/signed-request.js";
import { recordsCreationTransaction } from "./admin.js";

const base58Encoder = getBase58Encoder();

export type RingRecordsClient = BlockhashProvider &
  KitRpcAccess &
  Pick<TransactionConfirmer, "confirmTransaction"> &
  Pick<ChainReader, "getAccount">;

export async function createRingRecords(
  input: Readonly<{
    client: RingRecordsClient;
    ringRpc: Pick<RingRpc, "createRecordsRegistry">;
    storageAuthority: Address;
    target: RingReadTarget;
    authority: TransactionPartialSigner & MessagePartialSigner;
  }>,
  context?: RequestContext,
): Promise<Address> {
  const { client, ringRpc, target, authority, storageAuthority } = input;
  await initializePoseidon();
  const [registry, [tracking]] = await Promise.all([
    ringRecordsAddress(target.ringProgramId, storageAuthority),
    trackingRegistryPda(target.ringProgramId),
  ]);
  const exists = async () => {
    const state = await findStorageRegistry(client, registry, context);
    if (state === undefined) return false;
    if (
      state.authority !== storageAuthority ||
      state.graceSlots !== GRACE_SLOTS ||
      state.trackingRegistry !== tracking ||
      !equalBytes(state.ringId, ringIdField(target.ringProgramId))
    )
      throw new RingError("RING_MEMBER_REGISTRY_INVALID", { details: { registry } });
    return true;
  };
  if (await exists()) return registry;
  const transaction = await recordsCreationTransaction({
    ringProgramId: target.ringProgramId,
    payer: authority.address,
    storageAuthority,
    lifetime: await client.getLatestBlockhash(context),
  });
  const created = await ringRpc.createRecordsRegistry(
    await signCreateRecordsRegistryRequest(
      target,
      authority,
      new Uint8Array(transaction.messageBytes),
    ),
    context,
  );
  if (created.signature === undefined) {
    if (!(await exists()))
      throw new RingError("RING_MEMBER_REGISTRY_MISSING", { details: { registry } });
    return registry;
  }
  const signed = await signTransactionWithSigners(
    [authority],
    {
      ...transaction,
      signatures: {
        ...transaction.signatures,
        [storageAuthority]: base58Encoder.encode(created.signature) as SignatureBytes,
      },
    },
    context?.signal === undefined ? {} : { abortSignal: context.signal },
  );
  const send = sendTransactionWithoutConfirmingFactory({ rpc: client.solanaRpc });
  await runKitRpc("sendTransaction", context, (abortSignal) =>
    send(signed, { commitment: client.commitment, abortSignal }),
  );
  await client.confirmTransaction(getSignatureFromTransaction(signed), undefined, context);
  return registry;
}
