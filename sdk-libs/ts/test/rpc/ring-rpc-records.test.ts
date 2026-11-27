import { readFileSync } from "node:fs";

import { ed25519 } from "@noble/curves/ed25519.js";
import {
  createKeyPairSignerFromPrivateKeyBytes,
  getBase58Decoder,
  getBase58Encoder,
  getBase64Encoder,
  getTransactionDecoder,
  type Blockhash,
} from "@solana/kit";
import { describe, expect, it, vi } from "vitest";

import { SYSTEM_PROGRAM } from "@heliuslabs/spr/internal";
import type { Address, Bytes32, Signature } from "@heliuslabs/spr/interface";
import { recordsCreationTransaction } from "../../src/operations/management/admin.js";
import { createRingRecords } from "../../src/operations/management/ring-records.js";
import { ownedAccount, storageRegistryAccount } from "../helpers/ring-accounts.js";
import { GRACE_SLOTS } from "../../src/protocol/codec/ring-codecs.js";
import { ringIdField } from "../../src/crypto/derivation/ring-stream.js";
import { ringRecordsAddress, trackingRegistryPda } from "../../src/protocol/pda/index.js";
import {
  RingRpc,
  signCreateRecordsRegistryRequest,
  signRegisterEnrollmentRingRequest,
} from "../../src/rpc/ring-rpc.js";

const RING = "US517G5965aydkZ46HS38QLi7UQiSojurfbQfKCELFx" as Address;
const STORAGE_AUTHORITY = "8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR" as Address;
// `solana find-program-derived-address` over the storage program seeds of RING under STORAGE_AUTHORITY.
const RECORDS = "6e8wKXGefEfFUE4JbZXFeVZEasRKUU5Ag4a9mq919Er8" as Address;

const vector = JSON.parse(
  readFileSync(
    new URL("../../../../test-vectors/rpc/records_creation_message.json", import.meta.url),
    "utf8",
  ),
) as Readonly<{
  ring: Address;
  payer: Address;
  storageAuthority: Address;
  blockhash: Blockhash;
  message: string;
}>;

function answering(result: unknown): RingRpc {
  const fetch: typeof globalThis.fetch = () =>
    Promise.resolve(
      new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), {
        headers: { "content-type": "application/json" },
      }),
    );
  return new RingRpc("http://ring.example", { fetch, allowInsecureHttp: true });
}

describe("createRecordsRegistry", () => {
  it("builds the creation message byte for byte as the Rust vector", async () => {
    const transaction = await recordsCreationTransaction({
      ringProgramId: vector.ring,
      payer: vector.payer,
      storageAuthority: vector.storageAuthority,
      lifetime: { blockhash: vector.blockhash, lastValidBlockHeight: 1n },
    });
    expect(Buffer.from(transaction.messageBytes).toString("hex")).toBe(vector.message);
    expect(Object.keys(transaction.signatures)).toEqual([vector.payer, vector.storageAuthority]);
  });

  it("accepts only the ring's records and a creation the storage authority signed", async () => {
    const authority = await createKeyPairSignerFromPrivateKeyBytes(new Uint8Array(32).fill(8));
    const storageSecret = new Uint8Array(32).fill(5);
    const storageAuthority = getBase58Decoder().decode(
      ed25519.getPublicKey(storageSecret),
    ) as Address;
    const transaction = await recordsCreationTransaction({
      ringProgramId: RING,
      payer: authority.address,
      storageAuthority,
      lifetime: { blockhash: vector.blockhash, lastValidBlockHeight: 1n },
    });
    const message = new Uint8Array(transaction.messageBytes);
    const request = await signCreateRecordsRegistryRequest(
      {
        cluster: new Uint8Array(32).fill(1) as Bytes32,
        service: STORAGE_AUTHORITY,
        ringProgramId: RING,
      },
      authority,
      message,
    );
    const registry = await ringRecordsAddress(RING, storageAuthority);
    const signed = (secret: Uint8Array) =>
      getBase58Decoder().decode(ed25519.sign(message, secret)) as Signature;
    const signature = signed(storageSecret);
    await expect(
      answering({ registry, storageAuthority, signature }).createRecordsRegistry(request),
    ).resolves.toEqual({ registry, storageAuthority, signature });
    await expect(
      answering({ registry, storageAuthority }).createRecordsRegistry(request),
    ).resolves.toEqual({ registry, storageAuthority });
    await expect(
      answering({
        registry,
        storageAuthority,
        signature: signed(new Uint8Array(32).fill(6)),
      }).createRecordsRegistry(request),
    ).rejects.toMatchObject({
      code: "RING_RPC",
      details: { method: "createRecordsRegistry", reason: "invalid storage authority signature" },
    });
    // The service names the creator the message holds, another key's records are another registry.
    await expect(
      answering({ registry: RECORDS, storageAuthority: STORAGE_AUTHORITY }).createRecordsRegistry(
        request,
      ),
    ).rejects.toMatchObject({
      code: "RING_RPC",
      details: { method: "createRecordsRegistry", reason: "storageAuthority does not create" },
    });
    await expect(
      answering({ registry: STORAGE_AUTHORITY, storageAuthority }).createRecordsRegistry(request),
    ).rejects.toMatchObject({ code: "RING_RPC" });
  });
});

describe("createRingRecords", () => {
  it("signs for the pinned storage authority and confirms an unsigned response on chain", async () => {
    const authority = await createKeyPairSignerFromPrivateKeyBytes(new Uint8Array(32).fill(8));
    const storageSecret = new Uint8Array(32).fill(5);
    const storageAuthority = getBase58Decoder().decode(
      ed25519.getPublicKey(storageSecret),
    ) as Address;
    const registry = await ringRecordsAddress(RING, storageAuthority);
    const [trackingRegistry] = await trackingRegistryPda(RING);
    const source = { ringId: ringIdField(RING), trackingRegistry, graceSlots: GRACE_SLOTS };
    const account = storageRegistryAccount([], storageAuthority, source);
    const sent: Uint8Array[] = [];
    const asked: unknown[] = [];
    const flow = (
      existing: boolean,
      creation: "signed" | "unsigned" = "signed",
    ): Parameters<typeof createRingRecords>[0] => ({
      client: {
        solanaRpc: {
          sendTransaction: (wire: string) => ({
            send: async () => {
              sent.push(new Uint8Array(getBase64Encoder().encode(wire)));
              return "1".repeat(64);
            },
          }),
        } as never,
        commitment: "confirmed",
        getLatestBlockhash: async () => ({ blockhash: vector.blockhash, lastValidBlockHeight: 1n }),
        getAccount: async (key: Address) => (existing && key === registry ? account : undefined),
        confirmTransaction: async () => 1n,
      },
      ringRpc: {
        createRecordsRegistry: async (request) => {
          asked.push(request);
          const message = new Uint8Array(getBase64Encoder().encode(request.message));
          return {
            registry,
            storageAuthority,
            ...(creation === "signed"
              ? {
                  signature: getBase58Decoder().decode(
                    ed25519.sign(message, storageSecret),
                  ) as Signature,
                }
              : {}),
          };
        },
      },
      target: {
        cluster: new Uint8Array(32).fill(1) as Bytes32,
        service: STORAGE_AUTHORITY,
        ringProgramId: RING,
      },
      authority,
      storageAuthority,
    });

    await expect(createRingRecords(flow(false))).resolves.toBe(registry);
    const [wire] = sent;
    if (wire === undefined) throw new Error("nothing sent");
    const { messageBytes, signatures } = getTransactionDecoder().decode(wire);
    for (const [signer, signature] of Object.entries(signatures)) {
      if (signature === null) throw new Error(`${signer} did not sign`);
      expect(
        ed25519.verify(
          signature,
          new Uint8Array(messageBytes),
          new Uint8Array(getBase58Encoder().encode(signer)),
        ),
      ).toBe(true);
    }
    expect(Object.keys(signatures)).toEqual([authority.address, storageAuthority]);

    await expect(createRingRecords(flow(true))).resolves.toBe(registry);
    await expect(createRingRecords(flow(false, "unsigned"))).rejects.toMatchObject({
      code: "RING_MEMBER_REGISTRY_MISSING",
    });
    const raced = flow(false, "unsigned");
    const getAccount = vi.fn().mockResolvedValueOnce(undefined).mockResolvedValueOnce(account);
    await expect(
      createRingRecords({ ...raced, client: { ...raced.client, getAccount } }),
    ).resolves.toBe(registry);
    for (const state of [
      storageRegistryAccount([], STORAGE_AUTHORITY, source),
      storageRegistryAccount([], storageAuthority, {
        ...source,
        ringId: new Uint8Array(32) as Bytes32,
      }),
      storageRegistryAccount([], storageAuthority, {
        ...source,
        trackingRegistry: STORAGE_AUTHORITY,
      }),
      storageRegistryAccount([], storageAuthority, { ...source, graceSlots: 0n }),
    ]) {
      const existing = flow(true);
      await expect(
        createRingRecords({
          ...existing,
          client: { ...existing.client, getAccount: async () => state },
        }),
      ).rejects.toMatchObject({ code: "RING_MEMBER_REGISTRY_INVALID" });
    }
    const funded = flow(false);
    await expect(
      createRingRecords({
        ...funded,
        client: {
          ...funded.client,
          getAccount: async () => ownedAccount(SYSTEM_PROGRAM, new Uint8Array()),
        },
      }),
    ).resolves.toBe(registry);
    expect([asked.length, sent.length]).toEqual([4, 2]);
  });
});

describe("registerEnrollmentRing", () => {
  it("posts the policy authority's request and accepts only an empty answer", async () => {
    const authority = await createKeyPairSignerFromPrivateKeyBytes(new Uint8Array(32).fill(8));
    const request = await signRegisterEnrollmentRingRequest(
      {
        cluster: new Uint8Array(32).fill(1) as Bytes32,
        service: STORAGE_AUTHORITY,
        ringProgramId: RING,
      },
      authority,
      RECORDS,
    );
    const answer = (result: unknown) =>
      vi.fn(async (_url: string, init: RequestInit) => {
        const body = JSON.parse(String(init.body)) as {
          id: unknown;
          method: string;
          params: { ring: Address; auth: { authority: Address } };
        };
        expect(body.method).toBe("registerEnrollmentRing");
        expect(Object.keys(body.params)).toEqual(["ring", "auth"]);
        expect(body.params.auth.authority).toBe(authority.address);
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }), {
          headers: { "content-type": "application/json" },
        });
      });
    const ok = new RingRpc("https://ring-rpc.test", { fetch: answer({}) as never });
    await expect(ok.registerEnrollmentRing(request)).resolves.toBeUndefined();
    const extra = new RingRpc("https://ring-rpc.test", { fetch: answer({ rings: 1 }) as never });
    await expect(extra.registerEnrollmentRing(request)).rejects.toThrow();
  });
});
