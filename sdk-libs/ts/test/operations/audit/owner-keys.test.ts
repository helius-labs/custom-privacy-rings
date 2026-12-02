import { address } from "@solana/kit";
import { beforeAll, describe, expect, it } from "vitest";

import { initializePoseidon } from "@heliuslabs/spr";
import type { Bytes32 } from "@heliuslabs/spr/interface";
import { ShieldedKeypair, SigningKey } from "@heliuslabs/spr/keypair";

import { readRegisteredKeys } from "../../../src/operations/audit/owner-keys.js";
import { MAX_RING_MEMBER_BATCH } from "../../../src/protocol/indexer/indexer-codec.js";
import { enrolledEntry } from "../../helpers/member-registry.js";
import { ringTrackingClient } from "../../helpers/tracking-client.js";

const RING = address("9vyTbYGyh3cwxkAQpjjFQGXmdJP6p9B6YcQ5pNuXPNbh");
const REGISTRY = address("9EwHno8C1T1vVGjasGnDH1GubiEu8qbgLX9qDjBshFhz");

const wallet = (seed: number) =>
  ShieldedKeypair.fromKeypair(
    SigningKey.fromEd25519Bytes(new Uint8Array(32).fill(seed) as Bytes32),
  );

beforeAll(initializePoseidon);

describe("readRegisteredKeys", () => {
  it("binds verified nullifier keys to pre-await owner snapshots across mutations and pages", async () => {
    const first = wallet(1).shieldedAddress();
    const last = wallet(2).shieldedAddress();
    const baseClient = await ringTrackingClient(RING, REGISTRY, [
      enrolledEntry(first),
      enrolledEntry(last),
    ]);

    const firstOwner = Uint8Array.from(first.signingPublicKey.ed25519()) as Bytes32;
    const firstOriginal = Uint8Array.from(firstOwner) as Bytes32;
    const lastOwner = Uint8Array.from(last.signingPublicKey.ed25519()) as Bytes32;
    const lastOriginal = Uint8Array.from(lastOwner) as Bytes32;
    const fillers = Array.from({ length: MAX_RING_MEMBER_BATCH }, (_, index) => {
      const bytes = new Uint8Array(32) as Bytes32;
      bytes[0] = 0x50;
      bytes[31] = index + 1;
      return bytes;
    });

    const mutated = Uint8Array.from(firstOriginal) as Bytes32;
    mutated[0] = (mutated[0] ?? 0) ^ 0xff;
    let calls = 0;
    const client = {
      ...baseClient,
      getTrackingOpenings: async (
        request: Parameters<typeof baseClient.getTrackingOpenings>[0],
      ) => {
        calls += 1;
        const result = await baseClient.getTrackingOpenings(request);
        firstOwner.set(mutated);
        lastOwner.fill(0xee);
        return result;
      },
    };

    const lookup = await readRegisteredKeys({
      client,
      ringProgramId: RING,
      owners: [firstOwner, ...fillers, lastOwner],
    });

    expect(calls).toBe(2);
    expect(lookup(firstOriginal)).toEqual(first.nullifierPublicKey);
    expect(lookup(mutated)).toBeUndefined();
    expect(lookup(lastOriginal)).toEqual(last.nullifierPublicKey);
    expect(lookup(new Uint8Array(32).fill(0xee) as Bytes32)).toBeUndefined();
  });
});
