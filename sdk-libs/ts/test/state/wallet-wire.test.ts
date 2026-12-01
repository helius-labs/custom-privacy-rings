import { initializePoseidon } from "@heliuslabs/spr";
import { Wallet } from "@heliuslabs/spr/transaction";
import { bytesToHex } from "@noble/hashes/utils.js";
import { expect, it } from "vitest";

import { AnonymousWallet } from "../../src/state/anonymous-wallet.js";
import { viewingHistoryInternal } from "../../src/state/viewing-history.js";
import { ASSETS, ScanWallet } from "../helpers/ring-scan.js";

it("requires the claimed viewing key to be a tagged hex string", async () => {
  await initializePoseidon();
  const owner = new ScanWallet(2);
  const wallet = AnonymousWallet.create(
    new Wallet({ identity: owner.address, registry: ASSETS }),
    owner.fresh(),
  );
  const saved = JSON.parse(wallet.toJson()) as Record<string, unknown>;
  const field = "00".repeat(32);
  const key = bytesToHex(owner.viewingKey.toBytes());
  const parse = (claimedViewingKey: unknown) =>
    AnonymousWallet.fromJson(
      JSON.stringify({
        ...saved,
        claims: [
          { utxoHash: field, claimedViewingKey, claimedOwnerKey: field, claimedNullifierPk: field },
        ],
      }),
    );
  expect(parse(key).pendingClaims()).toHaveLength(1);
  expect(() => parse([key])).toThrow(
    expect.objectContaining({
      code: "RING_WALLET_DOCUMENT",
      details: { reason: "a claimed viewing key is not tagged" },
    }),
  );
});

it("requires stored history fields to belong to the record", () => {
  const inherited: unknown = Object.create({ viewingHistory: [] });
  expect(() => viewingHistoryInternal.fromValue(inherited)).toThrow(
    expect.objectContaining({
      code: "RING_VIEWING_HISTORY_INVALID",
      details: { reason: "history names other fields" },
    }),
  );
});
