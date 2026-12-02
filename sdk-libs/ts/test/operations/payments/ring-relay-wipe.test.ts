import { getBase58Decoder, type Address } from "@solana/kit";
import { expect, it, vi } from "vitest";

import { initializePoseidon } from "@heliuslabs/spr";
import type { Bytes32 } from "@heliuslabs/spr/interface";
import { ShieldedKeypair, SigningKey } from "@heliuslabs/spr/keypair";

import { PreparedRingDeposit } from "../../../src/operations/payments/deposit.js";
import { BLOCKHASH } from "../../../../../zolana/sdk-libs/ts/test/helpers/clients.js";
import {
  PROOF_SERVICE,
  freshWalletTags,
  ringFixture,
  walletKeys,
} from "../../helpers/ring-pipeline.js";

const seen = vi.hoisted(() => [] as { payload: Uint8Array; seed: Bytes32 }[]);

vi.mock("../../../src/protocol/ring-rpc/relay-proof-inputs.js", async (original) => {
  const actual =
    await original<typeof import("../../../src/protocol/ring-rpc/relay-proof-inputs.js")>();
  return {
    ...actual,
    encodeRelayProofInputs: (value: Parameters<typeof actual.encodeRelayProofInputs>[0]) => {
      expect(value.blindingSeed.some(Boolean)).toBe(true);
      const payload = actual.encodeRelayProofInputs(value);
      seen.push({ payload, seed: value.blindingSeed });
      return payload;
    },
  };
});

vi.mock("../../../src/proof/policy-proof.js", async (original) => ({
  ...(await original<typeof import("../../../src/proof/policy-proof.js")>()),
  chargedOutflowsOf: () => {
    throw new Error("outflows");
  },
}));

it("wipes the relay payload and blinding seed when the deposit fails after encoding", async () => {
  await initializePoseidon();
  const fixture = await ringFixture({ mode: "anonymous" });
  const owner = ShieldedKeypair.generate();
  fixture.enroll(owner.shieldedAddress());
  const signing = SigningKey.generate();
  const funder = getBase58Decoder().decode(signing.publicKey().ed25519()) as Address;
  await expect(
    PreparedRingDeposit.prepareRelay({
      client: {
        ...fixture.client,
        proofDataSource: "prover",
        proofService: PROOF_SERVICE,
        getLatestBlockhash: async () => BLOCKHASH,
      },
      ringProgramId: fixture.ringProgramId,
      depositor: funder,
      depositorSigner: { address: funder } as never,
      recipient: {
        kind: "anonymous",
        keys: walletKeys(owner),
        listSalt: new Uint8Array(32).fill(1) as Bytes32,
      },
      tags: await freshWalletTags(owner),
      amount: 9n,
      ringRpc: {
        cluster: new Uint8Array(32).fill(1) as Bytes32,
        service: getBase58Decoder().decode(new Uint8Array(32).fill(2)) as Address,
      },
      quote: { feePayer: fixture.authority, validUntilSlot: 100n },
    }),
  ).rejects.toMatchObject({ code: "RING_BUILD_DEPOSIT" });
  expect(seen).toHaveLength(1);
  const [frame] = seen;
  expect(frame?.payload.length).toBeGreaterThan(0);
  expect(frame?.payload.some(Boolean)).toBe(false);
  expect(frame?.seed.some(Boolean)).toBe(false);
});
