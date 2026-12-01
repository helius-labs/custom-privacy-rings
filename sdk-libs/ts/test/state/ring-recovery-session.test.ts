import { bytesToHex } from "@noble/hashes/utils.js";
import { describe, expect, it, vi } from "vitest";
import { initializePoseidon } from "@heliuslabs/spr";
import {
  ClientError,
  DEFAULT_INDEXER_POLL_CONFIG,
  type GetByTagsRequest,
  type GetByNullifiersRequest,
} from "@heliuslabs/spr/client";
import type { Bytes32, PageOptions } from "@heliuslabs/spr/interface";
import { SOL_MINT, Wallet, type IndexedShieldedTransaction } from "@heliuslabs/spr/transaction";
import { AnonymousSync, type AnonymousSyncClient } from "../../src/state/anonymous-sync.js";
import { AnonymousWallet, anonymousWalletInternal } from "../../src/state/anonymous-wallet.js";
import { viewingHistoryInternal } from "../../src/state/viewing-history.js";
import { RECOVERY_DIAGNOSTIC_SAMPLES } from "../../src/state/recovery-session.js";
import { extended } from "../../src/operations/workflow/extended.js";
import { selectRingInputs } from "../../src/operations/payments/transfer.js";
import { ASSETS, RING, ScanIndexer, ScanWallet, field, signature } from "../helpers/ring-scan.js";

await initializePoseidon();

class RecoverySource {
  readonly indexer = new ScanIndexer();
  readonly ringQueries: GetByTagsRequest[] = [];
  readonly spendQueries: GetByNullifiersRequest[] = [];
  readonly tagQueries: GetByTagsRequest[] = [];
  contextSlot = 100n;
  /** The finalized slot, the indexer's own slot when unset. */
  finalizedSlot: bigint | undefined;
  /** Rows the indexer serves and the finalized chain lacks. */
  readonly forged = new Set<IndexedShieldedTransaction>();

  client(): AnonymousSyncClient {
    return {
      finalizedHistory: async () => ({
        slot: this.finalizedSlot ?? this.contextSlot,
        verify: async (row) => (this.forged.has(row) ? undefined : row),
      }),
      getEncryptedUtxosByTags: async (request) => {
        this.tagQueries.push(request);
        return { ...this.page([], request), data: [] };
      },
      getShieldedTransactionsByTags: async (request) => {
        this.ringQueries.push(request);
        const rows = this.indexer.transactions.filter(
          (row) => row.ringProgramId === request.ringProgramId,
        );
        return this.transactions(rows, request);
      },
      getShieldedTransactionsByNullifiers: async (request) => {
        this.spendQueries.push(request);
        const wanted = new Set(request.nullifiers.map(bytesToHex));
        return this.transactions(
          this.indexer.transactions.filter((row) =>
            row.nullifiers.some((value) => wanted.has(bytesToHex(value))),
          ),
          request,
        );
      },
    };
  }

  transactions(rows: readonly IndexedShieldedTransaction[], request: PageOptions) {
    const page = this.page(rows, request);
    return {
      ...page,
      data: page.data.map((row) => ({ slot: row.slot, signature: row.txSignature, events: [row] })),
    };
  }

  page<T extends { slot: bigint; txSignature: string }>(rows: readonly T[], request: PageOptions) {
    const lower = request.filters?.slot?.gt;
    const upper = request.filters?.slot?.lte;
    const ordered = rows
      .filter(
        (row) =>
          (lower === undefined || row.slot > lower) && (upper === undefined || row.slot <= upper),
      )
      .toSorted((left, right) =>
        left.slot === right.slot
          ? left.txSignature < right.txSignature
            ? -1
            : left.txSignature > right.txSignature
              ? 1
              : 0
          : left.slot < right.slot
            ? -1
            : 1,
      );
    const offset = Number(request.paginationToken ?? "0");
    const data = ordered.slice(offset, offset + (request.limit ?? 1000));
    return {
      context: { slot: this.contextSlot, blockTime: 0n },
      data,
      paginationToken: offset + data.length < ordered.length ? String(offset + data.length) : null,
    };
  }
}

function wallet(owner: ScanWallet): AnonymousWallet {
  return AnonymousWallet.create(
    new Wallet({ identity: owner.address, registry: ASSETS }),
    owner.fresh(),
  );
}

async function complete(
  sync: AnonymousSync,
  source: RecoverySource,
  original: AnonymousWallet,
  full = false,
): Promise<AnonymousWallet> {
  let held = original;
  for (let attempt = 0; attempt < 100; attempt++) {
    const scan = full
      ? await sync.fullScanWallet(source.client(), held, RING)
      : await sync.fetchWallet(source.client(), held);
    await held.applyScan(scan);
    held = AnonymousWallet.fromJson(held.toJson());
    if (scan.status === "Complete") return held;
  }
  throw new Error("recovery did not complete");
}

describe("durable recovery", () => {
  it("keeps no note and no spend from a row the finalized chain lacks", async () => {
    const source = new RecoverySource();
    const alice = new ScanWallet(1);
    const bob = new ScanWallet(2);
    const paid = await alice.pay(source.indexer, [{ to: bob.address, amount: 10n }], { slot: 10n });
    const sync = AnonymousSync.create(bob.keys, ASSETS);
    const held = await complete(sync, source, wallet(bob));
    const [note] = held.notes();
    if (note === undefined) throw new Error("no note");
    const phantom = await alice.pay(source.indexer, [{ to: bob.address, amount: 7n }], {
      slot: 20n,
    });
    const spend = {
      ...paid,
      slot: 30n,
      txSignature: signature(999n),
      nullifiers: [note.nullifier],
    };
    source.indexer.publish(spend);
    source.forged.add(phantom).add(spend);
    for (const full of [false, true]) {
      const scanned = await complete(sync, source, held, full);
      expect(scanned.notes().map(({ utxo, spent }) => [utxo.amount, spent])).toEqual([
        [10n, false],
      ]);
    }
    const scan = await sync.fullScan(source.client(), bob.fresh(), RING);
    expect(scan.utxos.map((utxo) => utxo.utxo.amount)).toEqual([10n]);
    source.forged.clear();
    const backed = await complete(sync.withFullRescan(), source, held);
    expect(backed.notes().map(({ utxo, spent }) => [utxo.amount, spent])).toEqual([
      [10n, true],
      [7n, false],
    ]);
  });

  it("ignores a spend row without a ring program id", async () => {
    const source = new RecoverySource();
    const alice = new ScanWallet(1);
    const bob = new ScanWallet(2);
    const paid = await alice.pay(source.indexer, [{ to: bob.address, amount: 10n }], { slot: 10n });
    const sync = AnonymousSync.create(bob.keys, ASSETS);
    const held = await complete(sync, source, wallet(bob));
    const [note] = held.notes();
    if (note === undefined) throw new Error("no note");
    const { ringProgramId: _, ...base } = paid;
    const ringlessSpend: IndexedShieldedTransaction = {
      ...base,
      slot: 30n,
      txSignature: signature(998n),
      outputSlots: [],
      messages: [],
      nullifiers: [note.nullifier],
    };
    source.indexer.publish(ringlessSpend);
    for (const full of [false, true]) {
      const scanned = await complete(sync, source, held, full);
      expect(scanned.notes().map(({ utxo, spent }) => [utxo.amount, spent])).toEqual([
        [10n, false],
      ]);
    }
    const fetched = await sync.withHeldNotes(held.notes()).fetch(source.client(), held.history());
    expect(fetched.spentNullifiers).toEqual([]);
    const fullScan = await sync.fullScan(source.client(), bob.fresh(), RING);
    expect(fullScan.spentNullifiers).toEqual([]);
    expect(fullScan.utxos.map((utxo) => utxo.utxo.amount)).toEqual([10n]);
  });

  it("refuses a page whose inner event disagrees with its outer transaction header", async () => {
    const source = new RecoverySource();
    const alice = new ScanWallet(1);
    const bob = new ScanWallet(2);
    const late = await alice.pay(source.indexer, [{ to: bob.address, amount: 20n }], { slot: 90n });
    source.finalizedSlot = 50n;
    const base = source.client();
    const smuggled: AnonymousSyncClient = {
      ...base,
      getShieldedTransactionsByTags: async () => ({
        context: { slot: 50n, blockTime: 0n },
        data: [{ slot: 5n, signature: late.txSignature, events: [late] }],
        paginationToken: null,
      }),
    };
    const sync = AnonymousSync.create(bob.keys, ASSETS);
    await expect(sync.fetch(smuggled, bob.fresh())).rejects.toMatchObject({
      code: "RING_HISTORY_PAGE_INVALID",
    });
    await expect(sync.fetchWallet(smuggled, wallet(bob))).rejects.toMatchObject({
      code: "RING_HISTORY_PAGE_INVALID",
    });
  });

  it("moves no position past the finalized slot and refuses a slot the chain has not finalized", async () => {
    const source = new RecoverySource();
    const alice = new ScanWallet(1);
    const bob = new ScanWallet(2);
    await alice.pay(source.indexer, [{ to: bob.address, amount: 10n }], { slot: 10n });
    await alice.pay(source.indexer, [{ to: bob.address, amount: 20n }], { slot: 90n });
    source.contextSlot = (1n << 64n) - 2n;
    source.finalizedSlot = 50n;
    const sync = AnonymousSync.create(bob.keys, ASSETS);
    const held = await complete(sync, source, wallet(bob));
    expect(held.notes().map((note) => note.utxo.amount)).toEqual([10n]);
    expect(held.history().current().ringPosition(RING)).toBe(50n);
    const scan = await sync.fetch(source.client(), bob.fresh());
    expect(scan.history.current().ringPosition(RING)).toBe(50n);
    expect(scan.utxos.map((note) => note.utxo.amount)).toEqual([10n]);
    for (const query of [...source.ringQueries, ...source.spendQueries])
      expect(query.filters?.slot?.lte).toBeLessThanOrEqual(50n);

    const required = sync.withIndexerConfig({
      poll: DEFAULT_INDEXER_POLL_CONFIG,
      requireSlot: 51n,
    });
    const before = source.ringQueries.length;
    for (const read of [
      () => required.fetchWallet(source.client(), held),
      () => required.fetch(source.client(), bob.fresh()),
      () => required.fullScan(source.client(), bob.fresh(), RING),
    ])
      await expect(read()).rejects.toMatchObject({ code: "RING_FINALITY_BEHIND" });
    expect(source.ringQueries).toHaveLength(before);
    const { finalizedHistory: _, ...unverified } = source.client();
    await expect(sync.fetchWallet(unverified, held)).rejects.toMatchObject({
      code: "RING_ORIGIN_UNAVAILABLE",
    });
  });

  it("reads nothing and keeps the wallet when the finalized slot is below a stored position", async () => {
    const source = new RecoverySource();
    const alice = new ScanWallet(1);
    const bob = new ScanWallet(2);
    await alice.pay(source.indexer, [{ to: bob.address, amount: 10n }], { slot: 10n });
    const sync = AnonymousSync.create(bob.keys, ASSETS);
    const held = await complete(sync, source, wallet(bob));
    expect(held.history().current().ringPosition(RING)).toBe(100n);
    const stored = held.toJson();
    const queries = () =>
      source.ringQueries.length + source.spendQueries.length + source.tagQueries.length;
    const before = queries();
    source.finalizedSlot = 99n;
    for (const read of [
      () => sync.fetchWallet(source.client(), held),
      () => sync.fetch(source.client(), held.history()),
      () => sync.fullScan(source.client(), held.history(), RING),
    ]) {
      const scan = await read();
      expect(scan).toMatchObject({ status: "Complete", targetSlot: null, utxos: [] });
      expect(scan.history).toBe(held.history());
      await held.applyScan(scan);
    }
    expect(queries()).toBe(before);
    expect(held.toJson()).toBe(stored);
    // At the stored position no slot lies above it, the ring read sends no request.
    source.finalizedSlot = 100n;
    const ringQueries = source.ringQueries.length;
    await held.applyScan(await sync.fetch(source.client(), held.history()));
    expect(source.ringQueries).toHaveLength(ringQueries);
    for (const query of [...source.ringQueries, ...source.spendQueries, ...source.tagQueries]) {
      const slot = query.filters?.slot;
      if (slot?.lte !== undefined) expect(slot.gt ?? -1n).toBeLessThan(slot.lte);
    }
    expect(held.history().current().ringPosition(RING)).toBe(100n);
  });

  it("refuses a paused recovery whose target is above the finalized slot", async () => {
    const source = new RecoverySource();
    const alice = new ScanWallet(1);
    const bob = new ScanWallet(2);
    for (const slot of [10n, 20n, 30n])
      await alice.pay(source.indexer, [{ to: bob.address, amount: slot }], { slot });
    const sync = AnonymousSync.create(bob.keys, ASSETS).withScanLimits({
      pageSize: 1,
      maxPages: 1,
    });
    const held = wallet(bob);
    const paused = await sync.fetchWallet(source.client(), held);
    expect(paused).toMatchObject({ status: "Paused", targetSlot: 100n });
    await held.applyScan(paused);
    const stored = held.toJson();
    const before = source.ringQueries.length;
    source.finalizedSlot = 99n;
    await expect(sync.fetchWallet(source.client(), held)).rejects.toMatchObject({
      code: "RING_FINALITY_BEHIND",
      details: { requiredSlot: "100", finalizedSlot: "99" },
    });
    expect(source.ringQueries).toHaveLength(before);
    expect(held.toJson()).toBe(stored);
  });

  it("resumes a capped page after restart and keeps the fixed target", async () => {
    const source = new RecoverySource();
    const alice = new ScanWallet(1);
    const bob = new ScanWallet(2);
    for (const slot of [10n, 20n, 30n])
      await alice.pay(source.indexer, [{ to: bob.address, amount: slot }], { slot });
    const sync = AnonymousSync.create(bob.keys, ASSETS).withScanLimits({
      pageSize: 1,
      maxPages: 1,
    });
    const held = wallet(bob);
    const first = await sync.fetchWallet(source.client(), held);
    expect(first.status).toBe("Paused");
    expect(first.targetSlot).toBe(100n);
    await held.applyScan(first);
    source.contextSlot = 200n;
    await alice.pay(source.indexer, [{ to: bob.address, amount: 40n }], { slot: 150n });
    const restored = await complete(sync, source, AnonymousWallet.fromJson(held.toJson()));
    expect(restored.notes().map((note) => note.utxo.amount)).toEqual([10n, 20n, 30n]);
    expect(restored.history().current().ringPosition(RING)).toBe(100n);
    expect(source.ringQueries.map((query) => query.paginationToken)).toEqual([undefined, "1", "2"]);
    for (const query of [
      ...source.ringQueries,
      ...source.spendQueries,
      ...source.tagQueries.slice(1),
    ]) {
      expect(query.filters?.slot?.lte).toBe(100n);
      expect(query.minContextSlot).toBe(100n);
    }
    expect(restored.recoveryCoverage().status).toBe("Complete");
  });

  it("refuses a scan after a wallet revision changes", async () => {
    const source = new RecoverySource();
    const bob = new ScanWallet(2);
    const held = wallet(bob);
    const sync = AnonymousSync.create(bob.keys, ASSETS).withScanLimits({ maxPages: 1 });
    const scan = await sync.fetchWallet(source.client(), held);
    await held.takeRequestTag(bob.keys);
    await expect(held.applyScan(scan)).rejects.toThrow("RING_SCAN_HISTORY_CHANGED");
    expect(held.recoveryCoverage().status).toBe("Complete");
    expect(held.history().current().request.next).toBe(1n);
  });

  it("refuses a tag take or a history change while a paused recovery owns the history", async () => {
    const source = new RecoverySource();
    const alice = new ScanWallet(1);
    const bob = new ScanWallet(2);
    for (const slot of [10n, 20n])
      await alice.pay(source.indexer, [{ to: bob.address, amount: slot }], { slot });
    const sync = AnonymousSync.create(bob.keys, ASSETS).withScanLimits({
      pageSize: 1,
      maxPages: 1,
    });
    const held = wallet(bob);
    await held.applyScan(await sync.fetchWallet(source.client(), held));
    expect(held.recoveryCoverage().status).toBe("Paused");
    const document = held.toJson();
    await expect(held.takeRequestTag(bob.keys)).rejects.toThrow("RING_SCAN_HISTORY_CHANGED");
    await expect(held.takeTransferTags(bob.keys)).rejects.toThrow("RING_SCAN_HISTORY_CHANGED");
    expect(() =>
      held.updateHistory({
        expected: held.history(),
        updated: held.history().withRequestCount(5n),
      }),
    ).toThrow("RING_SCAN_HISTORY_CHANGED");
    expect(held.toJson()).toBe(document);
    const restored = await complete(sync, source, held);
    await restored.takeRequestTag(bob.keys);
    expect(restored.history().current().request.next).toBe(1n);
  });

  it("refuses a changed recovery scope and another wallet instance", async () => {
    const source = new RecoverySource();
    const bob = new ScanWallet(2);
    const held = wallet(bob);
    const sync = AnonymousSync.create(bob.keys, ASSETS).withScanLimits({ maxPages: 1 });
    const scan = await sync.fetchWallet(source.client(), held);
    await expect(wallet(bob).applyScan(scan)).rejects.toThrow("RING_SCAN_HISTORY_CHANGED");
    await held.applyScan(scan);
    const document = held.toJson();
    await expect(sync.withFullRescan().fetchWallet(source.client(), held)).rejects.toThrow(
      "RING_SCAN_HISTORY_CHANGED",
    );
    await expect(sync.fullScanWallet(source.client(), held, RING)).rejects.toThrow(
      "RING_SCAN_HISTORY_CHANGED",
    );
    expect(held.toJson()).toBe(document);
  });

  it("excludes an unchecked opening from funding and reports incomplete coverage", async () => {
    const source = new RecoverySource();
    const alice = new ScanWallet(1);
    const bob = new ScanWallet(2);
    await alice.pay(source.indexer, [{ to: bob.address, amount: 7n }]);
    const sync = AnonymousSync.create(bob.keys, ASSETS).withScanLimits({
      pageSize: 1,
      maxPages: 1,
    });
    const held = wallet(bob);
    for (let attempt = 0; held.notes().length === 0 && attempt < 10; attempt++)
      await held.applyScan(await sync.fetchWallet(source.client(), held));
    expect(held.notes()).toHaveLength(1);
    const select = (stored: AnonymousWallet) =>
      selectRingInputs({
        wallet: stored.wallet,
        ringProgramId: RING,
        asset: SOL_MINT,
        amount: 1n,
        inputs: "ring",
        maxInputs: 1,
      });
    expect(() => select(held)).toThrow("RING_SYNC_INCOMPLETE");
    const restored = AnonymousWallet.fromJson(held.toJson());
    expect(() => select(restored)).toThrow("RING_SYNC_INCOMPLETE");
    const checked = await complete(sync, source, restored);
    expect(select(checked)).toHaveLength(1);
    expect(source.spendQueries.flatMap((query) => query.nullifiers).map(bytesToHex)).toEqual([
      bytesToHex(checked.notes()[0]!.nullifier),
    ]);
  });

  it("checks an owned nullifier when its spend precedes its creation in the same slot", async () => {
    const source = new RecoverySource();
    const alice = new ScanWallet(1);
    const bob = new ScanWallet(2);
    const paid = await alice.pay(source.indexer, [{ to: bob.address, amount: 7n }], { slot: 10n });
    const initial = await bob.sync(source.indexer, bob.fresh());
    const owned = initial.utxos[0]!;
    const [before, after] = [signature(1n), signature(2n)].sort();
    source.indexer.transactions.splice(0, 1, { ...paid, txSignature: after! });
    source.indexer.publish({
      ...paid,
      txSignature: before!,
      outputSlots: [],
      messages: [],
      nullifiers: [owned.nullifier],
    });
    const sync = AnonymousSync.create(bob.keys, ASSETS).withScanLimits({
      pageSize: 1,
      maxPages: 1,
    });
    const held = await complete(sync, source, wallet(bob), true);
    expect(held.notes()).toHaveLength(1);
    expect(held.notes()[0]?.spent).toBe(true);
    expect(source.spendQueries).toHaveLength(1);
  });

  it("bounds foreign diagnostics and retains no foreign nullifier queue", async () => {
    const source = new RecoverySource();
    const alice = new ScanWallet(1);
    const bob = new ScanWallet(2);
    const carol = new ScanWallet(3);
    const first = await alice.pay(source.indexer, [{ to: carol.address, amount: 1n }]);
    source.indexer.transactions.length = 0;
    for (let at = 0; at < 40; at++)
      source.indexer.publish({
        ...first,
        txSignature: signature(BigInt(at)),
        outputSlots: first.outputSlots.map((slot, position) => ({
          ...slot,
          outputContext: { ...slot.outputContext, hash: field(at, position) },
        })),
        nullifiers: [field(at, 8)],
      });
    const sync = AnonymousSync.create(bob.keys, ASSETS).withScanLimits({
      pageSize: 8,
      maxPages: 1,
    });
    let held = wallet(bob);
    let count = 0n;
    for (let attempt = 0; attempt < 10; attempt++) {
      const scan = await sync.fullScanWallet(source.client(), held, RING);
      count = scan.auditorRecovery.unopenedCount;
      expect(scan.auditorRecovery.unopened.length).toBeLessThanOrEqual(RECOVERY_DIAGNOSTIC_SAMPLES);
      await held.applyScan(scan);
      const session = anonymousWalletInternal.recoveryState(held).session;
      expect(session?.queue ?? []).toEqual([]);
      expect(session?.checked ?? []).toEqual([]);
      expect(session?.active ?? null).toBeNull();
      const stored = JSON.parse(held.toJson());
      if (stored.recovery?.unopenedSamples.length > 0) {
        stored.recovery.unopenedCount = "0";
        expect(() => AnonymousWallet.fromJson(JSON.stringify(stored))).toThrow(
          "RING_WALLET_DOCUMENT",
        );
      }
      held = AnonymousWallet.fromJson(held.toJson());
      if (scan.status === "Complete") break;
    }
    // Each transaction's change and payment both carry a record, neither opens under bob's key.
    expect(count).toBe(80n);
    expect(source.spendQueries).toEqual([]);
  });
  it("wipes every opened recipient secret before it asks for a transaction key, a failure there leaves none", async () => {
    const source = new RecoverySource();
    const alice = new ScanWallet(1);
    const bob = new ScanWallet(2);
    await alice.pay(source.indexer, [{ to: bob.address, amount: 7n }]);
    const retained: Bytes32[] = [];
    const delivery = vi.fn<typeof bob.keys.ringDeliverySecrets>(async (requests, context) => {
      const secrets = await bob.keys.ringDeliverySecrets(requests, context);
      retained.push(...secrets);
      return secrets;
    });
    const transaction = vi.fn<typeof bob.keys.transactionKeys>(async () => {
      expect(retained.length).toBeGreaterThan(0);
      expect(retained.every((secret) => secret.every((byte) => byte === 0))).toBe(true);
      throw new Error("key holder unavailable");
    });
    const keys = extended(bob.keys, {
      ringDeliverySecrets: delivery,
      transactionKeys: transaction,
    });
    await expect(
      AnonymousSync.create(keys, ASSETS).fullScan(source.client(), bob.fresh(), RING),
    ).rejects.toThrow("key holder unavailable");
    expect(delivery).toHaveBeenCalledTimes(1);
    expect(transaction).toHaveBeenCalledTimes(1);
    expect(retained.length).toBeGreaterThan(0);
    expect(retained.every((secret) => secret.every((byte) => byte === 0))).toBe(true);
    expect(source.spendQueries).toEqual([]);
  });

  it("retains a completed target through reload and refuses an older source", async () => {
    const source = new RecoverySource();
    source.contextSlot = 200n;
    const bob = new ScanWallet(2);
    const sync = AnonymousSync.create(bob.keys, ASSETS);
    const held = wallet(bob);
    const scan = await sync.fetchWallet(source.client(), held);
    expect(scan.status).toBe("Complete");
    await held.applyScan(scan);
    const restored = AnonymousWallet.fromJson(held.toJson());
    expect(anonymousWalletInternal.recoveryMinimumSlot(restored)).toBe(200n);
    expect(JSON.parse(restored.toJson()).recoveryFloor).toBe("200");
    const document = restored.toJson();
    source.finalizedSlot = 200n;
    source.contextSlot = 100n;
    await expect(sync.fetchWallet(source.client(), restored)).rejects.toThrow(
      "RING_HISTORY_PAGE_INVALID",
    );
    expect(source.tagQueries.at(-1)?.minContextSlot).toBe(200n);
    expect(restored.toJson()).toBe(document);
    for (const field of ["recoveryFloor", "revision"]) {
      const partial = JSON.parse(document);
      delete partial[field];
      expect(() => AnonymousWallet.fromJson(JSON.stringify(partial))).toThrow(
        "RING_WALLET_DOCUMENT",
      );
    }
  });

  it("uses the highest ring, tag and core checkpoint as the target floor", async () => {
    const source = new RecoverySource();
    const bob = new ScanWallet(2);
    const history = viewingHistoryInternal.withTagPosition(
      viewingHistoryInternal.withRingCheckpoint(bob.fresh(), RING, bob.viewingKey, 200n),
      [bob.viewingKey],
      250n,
    );
    const held = AnonymousWallet.create(
      new Wallet({ identity: bob.address, registry: ASSETS }),
      history,
    );
    held.wallet._setSyncCheckpoint("nullifiers", bytesToHex(field(1, 1)), 300n);
    source.finalizedSlot = 300n;
    await expect(
      AnonymousSync.create(bob.keys, ASSETS).fetchWallet(source.client(), held),
    ).rejects.toThrow("RING_HISTORY_PAGE_INVALID");
    expect(source.tagQueries.at(-1)?.minContextSlot).toBe(300n);
    expect(source.ringQueries).toEqual([]);
  });

  it("rejects unknown keys on recovery session objects and invalid owner hex", async () => {
    const source = new RecoverySource();
    const alice = new ScanWallet(1);
    const bob = new ScanWallet(2);
    await alice.pay(source.indexer, [{ to: bob.address, amount: 7n }], { slot: 10n });
    const sync = AnonymousSync.create(bob.keys, ASSETS).withScanLimits({
      pageSize: 1,
      maxPages: 1,
    });
    const held = wallet(bob);
    await held.applyScan(await sync.fetchWallet(source.client(), held));
    const base = JSON.parse(held.toJson()) as {
      recovery: Record<string, unknown> & {
        tasks: Record<string, unknown>[];
        active: Record<string, unknown> | null;
      };
    };

    const withExtraSession = structuredClone(base);
    withExtraSession.recovery["extra"] = true;
    expect(() => AnonymousWallet.fromJson(JSON.stringify(withExtraSession))).toThrow(
      "RING_WALLET_DOCUMENT",
    );

    const withBadOwner = structuredClone(base);
    withBadOwner.recovery["owner"] = "not-valid-hex";
    expect(() => AnonymousWallet.fromJson(JSON.stringify(withBadOwner))).toThrow(
      "RING_WALLET_DOCUMENT",
    );

    const withShortOwner = structuredClone(base);
    withShortOwner.recovery["owner"] = "00".repeat(32);
    expect(() => AnonymousWallet.fromJson(JSON.stringify(withShortOwner))).toThrow(
      "RING_WALLET_DOCUMENT",
    );

    const withExtraTask = structuredClone(base);
    withExtraTask.recovery.tasks[0]!["extra"] = 1;
    expect(() => AnonymousWallet.fromJson(JSON.stringify(withExtraTask))).toThrow(
      "RING_WALLET_DOCUMENT",
    );

    const withExtraActive = structuredClone(base);
    withExtraActive.recovery.active = {
      limit: 1,
      token: null,
      workOffset: 0,
      nullifiers: ["00".repeat(32)],
      extra: 1,
    };
    expect(() => AnonymousWallet.fromJson(JSON.stringify(withExtraActive))).toThrow(
      "RING_WALLET_DOCUMENT",
    );
  });

  it("enforces maxPages across response-too-large halving retries on discovery and spend pages", async () => {
    const tooLarge = (method: string) =>
      new ClientError("CLIENT_INDEXER_RESPONSE_TOO_LARGE", { details: { method } });

    const discoverySource = new RecoverySource();
    const bob = new ScanWallet(2);
    const discoveryBase = discoverySource.client();
    const discoveryClient: AnonymousSyncClient = {
      ...discoveryBase,
      getShieldedTransactionsByTags: async (request) => {
        discoverySource.ringQueries.push(request);
        throw tooLarge("getShieldedTransactionsByTags");
      },
    };
    const heldDiscovery = wallet(bob);
    const first = await AnonymousSync.create(bob.keys, ASSETS)
      .withScanLimits({ pageSize: 16, maxPages: 3 })
      .fetchWallet(discoveryClient, heldDiscovery);
    expect(first).toMatchObject({ status: "Paused", pauseReason: "pageBudget" });
    expect(discoverySource.tagQueries).toHaveLength(1);
    expect(discoverySource.ringQueries.map((query) => query.limit)).toEqual([16, 8]);
    await heldDiscovery.applyScan(first);
    const reloaded = AnonymousWallet.fromJson(heldDiscovery.toJson());
    expect(anonymousWalletInternal.recoveryState(reloaded).session?.tasks[0]?.limit).toBe(4);

    const second = await AnonymousSync.create(bob.keys, ASSETS)
      .withScanLimits({ pageSize: 16, maxPages: 2 })
      .fetchWallet(discoveryClient, reloaded);
    expect(second).toMatchObject({ status: "Paused", pauseReason: "pageBudget" });
    expect(discoverySource.ringQueries.map((query) => query.limit)).toEqual([16, 8, 4, 2]);
    await reloaded.applyScan(second);
    expect(anonymousWalletInternal.recoveryState(reloaded).session?.tasks[0]?.limit).toBe(1);

    await expect(
      AnonymousSync.create(bob.keys, ASSETS)
        .withScanLimits({ pageSize: 16, maxPages: 2 })
        .fetchWallet(discoveryClient, reloaded),
    ).rejects.toMatchObject({ code: "CLIENT_INDEXER_RESPONSE_TOO_LARGE" });
    expect(discoverySource.ringQueries.map((query) => query.limit)).toEqual([16, 8, 4, 2, 1]);

    const spendSource = new RecoverySource();
    const alice = new ScanWallet(1);
    await alice.pay(spendSource.indexer, [{ to: bob.address, amount: 7n }], { slot: 10n });
    const spendBase = spendSource.client();
    const spendClient: AnonymousSyncClient = {
      ...spendBase,
      getShieldedTransactionsByNullifiers: async (request) => {
        spendSource.spendQueries.push(request);
        throw tooLarge("getShieldedTransactionsByNullifiers");
      },
    };
    const spendSync = AnonymousSync.create(bob.keys, ASSETS).withScanLimits({
      pageSize: 8,
      maxPages: 2,
    });
    const heldSpend = wallet(bob);
    const afterDiscovery = await spendSync.fetchWallet(spendClient, heldSpend);
    expect(afterDiscovery).toMatchObject({ status: "Paused", pauseReason: "pageBudget" });
    expect(spendSource.spendQueries).toEqual([]);
    await heldSpend.applyScan(afterDiscovery);

    const spendPaused = await spendSync.fetchWallet(spendClient, heldSpend);
    expect(spendPaused).toMatchObject({ status: "Paused", pauseReason: "pageBudget" });
    expect(spendSource.spendQueries.map((query) => query.limit)).toEqual([8, 4]);
    await heldSpend.applyScan(spendPaused);
    expect(anonymousWalletInternal.recoveryState(heldSpend).session?.active?.limit).toBe(2);

    await expect(spendSync.fetchWallet(spendClient, heldSpend)).rejects.toMatchObject({
      code: "CLIENT_INDEXER_RESPONSE_TOO_LARGE",
    });
    expect(spendSource.spendQueries.map((query) => query.limit)).toEqual([8, 4, 2, 1]);
  });
});
