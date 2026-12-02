import { encodeBase58 } from "@heliuslabs/spr/internal";
import { createKeyPairSignerFromPrivateKeyBytes, type Address } from "@solana/kit";
import { beforeAll, describe, expect, it } from "vitest";

import { initializePoseidon } from "@heliuslabs/spr";

import {
  buildCancelEnrollmentIntentTransaction,
  buildSubmitEnrollmentIntentTransaction,
  enrollmentIntentInstruction,
  enrollmentNotifyRequest,
} from "../../../src/operations/management/enrollment-submit.js";
import {
  CANCEL_ENROLLMENT_INTENT_TAG,
  SUBMIT_ENROLLMENT_INTENT_TAG,
} from "../../../src/operations/management/enrollment.js";
import { encodeSubmitEnrollmentRequest } from "../../../src/protocol/ring-rpc/ring-rpc-codec.js";
import { RingRpc } from "../../../src/rpc/ring-rpc/client.js";
import {
  encodeEnrollmentChange,
  EnrollmentKind,
  type PreparedEnrollment,
} from "../../../src/protocol/ring-rpc/enrollment-write.js";
import { enrollmentIntentAddress, STORAGE_PROGRAM_ID } from "../../../src/protocol/pda/index.js";
import { filled } from "../../helpers/ring-pipeline.js";

const address = (byte: number): Address => encodeBase58(new Uint8Array(32).fill(byte)) as Address;
const RING = address(0x90);
const REGISTRY = address(0x55);
const PAYER = address(0x22);
const ownerSigner = () => createKeyPairSignerFromPrivateKeyBytes(new Uint8Array(32).fill(1));
const BLOCKHASH = {
  blockhash: encodeBase58(new Uint8Array(32).fill(0x77)) as never,
  lastValidBlockHeight: 100n,
};

function rotationOf(owner: Address): PreparedEnrollment {
  return {
    ring: RING,
    registry: REGISTRY,
    owner,
    change: { kind: "rotate", viewingU: filled(5), priorViewingU: filled(6), priorSeq: 1n },
  };
}

beforeAll(initializePoseidon);

describe("enrollment intent submission", () => {
  it("can replace a historical low-order key only with a contributory key", () => {
    const historical = filled(0);
    historical[0] = 1;
    const rotation = {
      kind: "rotate",
      viewingU: filled(5),
      priorViewingU: historical,
      priorSeq: 0n,
    } as const;
    expect(encodeEnrollmentChange(rotation).subarray(33, 65)).toEqual(historical);
    expect(() => encodeEnrollmentChange({ ...rotation, viewingU: historical })).toThrow();
    expect(() => encodeEnrollmentChange({ ...rotation, priorViewingU: filled(0) })).toThrow();
  });

  it("builds SubmitEnrollmentIntent instruction, notify request, and unsigned transactions", async () => {
    const owner = await ownerSigner();
    const prepared = rotationOf(owner.address);
    const notify = enrollmentNotifyRequest(prepared);
    expect(notify).toEqual({ ring: RING, owner: owner.address });
    expect(encodeSubmitEnrollmentRequest(notify)).toEqual({ ring: RING, owner: owner.address });
    const ix = await enrollmentIntentInstruction({ payer: PAYER, owner, enrollment: prepared });
    const intent = await enrollmentIntentAddress(REGISTRY, owner.address);
    expect(ix.programAddress).toBe(STORAGE_PROGRAM_ID);
    expect(ix.data).toHaveLength(74);
    expect(ix.data?.[0]).toBe(SUBMIT_ENROLLMENT_INTENT_TAG);
    expect(ix.data?.[1]).toBe(EnrollmentKind.rotate);
    expect(ix.accounts?.[3]?.address).toBe(intent);

    const client = { getLatestBlockhash: async () => BLOCKHASH };
    const submitTx = await buildSubmitEnrollmentIntentTransaction({
      client,
      payer: PAYER,
      owner: owner.address,
      enrollment: prepared,
    });
    expect(submitTx.messageBytes.length).toBeGreaterThan(0);

    const cancelTx = await buildCancelEnrollmentIntentTransaction({
      client,
      owner: owner.address,
      payer: PAYER,
      trackingRegistry: REGISTRY,
    });
    expect(cancelTx.messageBytes.length).toBeGreaterThan(0);
    expect(CANCEL_ENROLLMENT_INTENT_TAG).toBe(12);
  });

  it("refuses a signer other than the write's owner", async () => {
    const owner = await ownerSigner();
    await expect(
      enrollmentIntentInstruction({ payer: PAYER, owner, enrollment: rotationOf(address(9)) }),
    ).rejects.toMatchObject({
      code: "RING_RELAY_MESSAGE_INVALID",
      details: { mismatch: "Signer" },
    });
  });

  it("sends submitEnrollment with ring and owner and surfaces invalidEnrollmentIntent", async () => {
    const owner = await ownerSigner();
    const sent: unknown[] = [];
    const rpc = new RingRpc("https://ring.example", {
      fetch: async (_url, init) => {
        const body = JSON.parse(String(init?.body)) as { id: string };
        sent.push(body);
        return Response.json({ jsonrpc: "2.0", id: body.id, result: {} });
      },
    });
    const request = enrollmentNotifyRequest(rotationOf(owner.address));
    await rpc.submitEnrollment(request);
    expect(sent).toEqual([
      expect.objectContaining({
        method: "submitEnrollment",
        params: { ring: RING, owner: owner.address },
      }),
    ]);

    const refusing = new RingRpc("https://ring.example", {
      fetch: async (_url, init) => {
        const body = JSON.parse(String(init?.body)) as { id: string };
        return Response.json({
          jsonrpc: "2.0",
          id: body.id,
          error: { code: -32182, message: "enrollment intent account is missing or invalid" },
        });
      },
    });
    await expect(refusing.submitEnrollment(request)).rejects.toMatchObject({
      code: "RING_RPC_REFUSED",
      details: { method: "submitEnrollment", refusal: "invalidEnrollmentIntent" },
    });
  });
});
