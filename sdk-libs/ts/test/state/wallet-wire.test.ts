import { initializePoseidon } from "@heliuslabs/spr";
import { X25519PublicKey } from "@heliuslabs/spr/keypair";
import { Wallet } from "@heliuslabs/spr/transaction";
import { bytesToHex } from "@noble/hashes/utils.js";
import { expect, it } from "vitest";

import { AnonymousWallet } from "../../src/state/anonymous-wallet.js";
import { restoreRecoverySession } from "../../src/state/recovery-session.js";
import { ViewingHistory, viewingHistoryInternal } from "../../src/state/viewing-history.js";
import type { Address } from "@solana/kit";
import { ASSETS, RING, ScanWallet } from "../helpers/ring-scan.js";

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

it("validates ring positions before persisting them", () => {
  const history = new ScanWallet(2).fresh();
  const invalid = expect.objectContaining({ code: "RING_VIEWING_HISTORY_INVALID" });
  expect(() => history.withRing('bad"address' as Address)).toThrow(invalid);
  for (const slot of [-1n, 1n << 64n]) {
    expect(() => history.withRing(RING, slot)).toThrow(invalid);
  }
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

it("refuses non-X25519PublicKey and small-order keys in ViewingHistory constructors", () => {
  const valid = new ScanWallet(2);
  const history = ViewingHistory.create(valid.viewingKey, 10n);
  const notAKey: unknown = { toBytes: () => new Uint8Array(33) };
  const lowOrder = X25519PublicKey.fromBytes(Uint8Array.of(4, 1, ...new Uint8Array(31)));

  expect(() => ViewingHistory.create(notAKey as X25519PublicKey, 0n)).toThrow(
    expect.objectContaining({ code: "RING_VIEWING_HISTORY_INVALID" }),
  );
  expect(() => history.withRotatedKey(notAKey as X25519PublicKey, 20n)).toThrow(
    expect.objectContaining({ code: "RING_VIEWING_HISTORY_INVALID" }),
  );
  expect(() => history.withImportedKey(notAKey as X25519PublicKey, 5n)).toThrow(
    expect.objectContaining({ code: "RING_VIEWING_HISTORY_INVALID" }),
  );
  expect(() => ViewingHistory.create(lowOrder, 0n)).toThrow(
    expect.objectContaining({ code: "RING_NONCANONICAL_VIEWING_KEY" }),
  );
  expect(() => history.withRotatedKey(lowOrder, 20n)).toThrow(
    expect.objectContaining({ code: "RING_NONCANONICAL_VIEWING_KEY" }),
  );
  expect(() => history.withImportedKey(lowOrder, 5n)).toThrow(
    expect.objectContaining({ code: "RING_NONCANONICAL_VIEWING_KEY" }),
  );
});

it("refuses extra or missing fields on stored claims and invalid ring addresses in recovery sessions", async () => {
  await initializePoseidon();
  const owner = new ScanWallet(2);
  const wallet = AnonymousWallet.create(
    new Wallet({ identity: owner.address, registry: ASSETS }),
    owner.fresh(),
  );
  const saved = JSON.parse(wallet.toJson()) as Record<string, unknown>;
  const field = "00".repeat(32);
  const key = bytesToHex(owner.viewingKey.toBytes());

  expect(() =>
    AnonymousWallet.fromJson(
      JSON.stringify({
        ...saved,
        claims: [
          {
            utxoHash: field,
            claimedViewingKey: key,
            claimedOwnerKey: field,
            claimedNullifierPk: field,
            extra: 1,
          },
        ],
      }),
    ),
  ).toThrow(expect.objectContaining({ code: "RING_WALLET_DOCUMENT" }));

  const missingWallet = { ...saved };
  delete missingWallet["wallet"];
  expect(() => AnonymousWallet.fromJson(JSON.stringify(missingWallet))).toThrow(
    expect.objectContaining({ code: "RING_WALLET_DOCUMENT" }),
  );

  const baseSession = {
    owner: bytesToHex(owner.address.toBytes()),
    keys: [key],
    rescan: false,
    ring: "not-a-valid-solana-address",
    history: owner.fresh().toJson(),
    targetSlot: "10",
    tasks: [],
    task: 0n,
    queue: [],
    checked: [],
    active: null,
    unopenedCount: "0",
    unopenedSamples: [],
  };
  expect(() => restoreRecoverySession(baseSession)).toThrow(
    expect.objectContaining({ code: "RING_WALLET_DOCUMENT" }),
  );
  expect(() =>
    restoreRecoverySession({
      ...baseSession,
      ring: null,
      tasks: [
        {
          kind: "ring",
          limit: 1n,
          token: null,
          workOffset: 0n,
          ring: "not-a-valid-solana-address",
          keys: [key],
          afterSlot: null,
        },
      ],
    }),
  ).toThrow(expect.objectContaining({ code: "RING_WALLET_DOCUMENT" }));
});
