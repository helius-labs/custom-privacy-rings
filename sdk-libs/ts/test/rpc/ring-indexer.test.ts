import { address } from "@solana/kit";
import { describe, expect, it } from "vitest";
import type { Bytes32 } from "@heliuslabs/spr";
import { SprApi, indexerScalars } from "@heliuslabs/spr/internal";

import { TRACKING_QUAD_HEIGHT } from "../../src/protocol/membership/tracking.js";
import { QUAD_HEIGHT } from "../../src/protocol/membership/member-registry.js";
import {
  getStorageRecordPoolMethod,
  MAX_RING_MEMBER_BATCH,
} from "../../src/protocol/indexer/indexer-codec.js";
import { TRANSFER_SHAPES } from "../../src/protocol/proof/ring-transfer-shapes.js";
import { RingIndexer } from "../../src/rpc/indexer.js";

const { hash } = indexerScalars;
// base58 of 32 zero bytes.
const TAG = hash("11111111111111111111111111111111");
const REGISTRY = address("8hcir6LNDXjqKSof1KV41SBZxGaEQFB3WTtcoYn3Atpg");

describe("ring member registry wire", () => {
  const MEMBER = hash(new Uint8Array(32).fill(5) as Bytes32);
  const OTHER = hash(new Uint8Array(32).fill(6) as Bytes32);
  const CONTEXT = { slot: 1, blockTime: 2 };
  const level = () => [TAG, TAG, TAG];
  const quadPath = (index: number, levels = QUAD_HEIGHT) => ({
    index,
    siblings: Array.from({ length: levels }, level),
  });
  const record = {
    mintPolicy: {
      threshold: 0,
      cap: 0,
      cosignAbove: 0,
      withdrawalThreshold: 0,
      limits: {
        senderCap: 0,
        senderWindowSlots: 0,
        volumeCap: 0,
        volumeWindowSlots: 0,
        depositCap: 0,
        depositWindowSlots: 0,
        withdrawalCap: 0,
        withdrawalWindowSlots: 0,
      },
    },
    member: MEMBER,
    next: TAG,
    lists: 3,
  };
  const root = { root: TAG, revision: 1, nextIndex: 2 };
  const opening = { present: true, record, path: quadPath(1) };
  const openings = { context: CONTEXT, root, openings: [opening] };
  const indexerFor = (body: Readonly<Record<string, unknown>>) =>
    new RingIndexer(
      new SprApi({
        url: "https://indexer.example",
        fetch: async () => Response.json({ jsonrpc: "2.0", id: "test-account", ...body }),
      }),
    );
  const zero = new Uint8Array(32) as Bytes32;

  it("derives MAX_RING_MEMBER_BATCH from the widest transfer shape pool", () => {
    const widest = Math.max(
      ...TRANSFER_SHAPES.map((shape) =>
        Math.max(shape.pools.own, shape.pools.curator, shape.pools.tracking),
      ),
    );
    expect(MAX_RING_MEMBER_BATCH).toBe(widest);
    expect(MAX_RING_MEMBER_BATCH).toBe(99);
    const wire = getStorageRecordPoolMethod.encodeRequest({
      registry: REGISTRY,
      expectedRoot: zero,
      members: [zero],
      openings: MAX_RING_MEMBER_BATCH,
    });
    expect(wire).toMatchObject({ openings: MAX_RING_MEMBER_BATCH });
    expect(() =>
      getStorageRecordPoolMethod.encodeRequest({
        registry: REGISTRY,
        expectedRoot: zero,
        members: [zero],
        openings: MAX_RING_MEMBER_BATCH + 1,
      }),
    ).toThrow();
  });

  it("checks the tracking pool against the requested root, capacity and members", async () => {
    const request = { registry: REGISTRY, expectedRoot: zero, members: [zero], openings: 1 };
    const record = {
      member: TAG,
      next: TAG,
      nullifierPk: TAG,
      listTag: TAG,
      viewingHash: TAG,
      ctHash: TAG,
    };
    const entry = { record, path: quadPath(0, TRACKING_QUAD_HEIGHT) };
    const pool = { root, context: CONTEXT, canopy: [TAG], subjects: [0], records: [entry] };
    const read = (result: typeof pool) => indexerFor({ result }).getTrackingRecordPool(request);
    expect((await read(pool)).records).toHaveLength(1);
    for (const changed of [
      { root: { ...root, root: OTHER } },
      { records: [] },
      { records: [entry, entry] },
      { records: [{ record, path: quadPath(0, TRACKING_QUAD_HEIGHT - 1) }] },
      { canopy: [] },
      { subjects: [] },
      { subjects: [1] },
    ])
      await expect(read({ ...pool, ...changed })).rejects.toMatchObject({
        code: "CLIENT_INVALID_RPC_RESPONSE",
      });
  });

  it("refuses an opening under another root or with a field a record no longer holds", async () => {
    const request = {
      registry: REGISTRY,
      members: [new Uint8Array(32).fill(5) as Bytes32],
      expectedRoot: zero,
    };
    const decoded = await indexerFor({ result: openings }).getStorageMemberOpenings(request);
    expect(decoded.openings[0]).toMatchObject({ kind: "present", path: { index: 1 } });
    expect(decoded.openings[0]?.path.siblings).toHaveLength(QUAD_HEIGHT);
    for (const changed of [
      { root: { ...root, root: OTHER } },
      { openings: [{ ...opening, record: { ...record, escrowKey: TAG } }] },
    ])
      await expect(
        indexerFor({ result: { ...openings, ...changed } }).getStorageMemberOpenings(request),
      ).rejects.toMatchObject({ code: "CLIENT_INVALID_RPC_RESPONSE" });
  });

  it("distinguishes every typed registry RPC failure", async () => {
    const request = { registry: REGISTRY, members: [zero], expectedRoot: zero };
    for (const [rpcCode, code] of [
      [-32070, "RING_REGISTRY_OUT_OF_SYNC"],
      [-32071, "RING_REGISTRY_ROOT_CHANGED"],
      [-32075, "RING_REGISTRY_PAGE_GAP"],
    ] as const) {
      const indexer = indexerFor({ error: { code: rpcCode, message: "private diagnostics" } });
      await expect(indexer.getStorageMemberOpenings(request)).rejects.toMatchObject({ code });
    }
    for (const unassigned of [-32072, -32073, -32076]) {
      const indexer = indexerFor({ error: { code: unassigned, message: "private diagnostics" } });
      await expect(indexer.getStorageMemberOpenings(request)).rejects.toMatchObject({
        code: "CLIENT_INDEXER",
      });
    }
  });

  it("decodes contiguous member pages", async () => {
    const request = {
      registry: REGISTRY,
      expectedRoot: zero,
      startIndex: 1,
      limit: MAX_RING_MEMBER_BATCH,
    };
    const page = {
      context: CONTEXT,
      root: { ...root, nextIndex: 3 },
      records: [
        { record, path: quadPath(1) },
        { record: { ...record, member: OTHER }, path: quadPath(2) },
      ],
      nextLeafIndex: null,
    };
    const decoded = await indexerFor({ result: page }).getStorageMemberRecords(request);
    expect(decoded.records.map((entry) => entry.path.index)).toEqual([1, 2]);
    expect(decoded.nextLeafIndex).toBeUndefined();
  });

  it("accepts u64 strings only past 2^53 and rejects negative, overflowed or small strings", async () => {
    const request = {
      registry: REGISTRY,
      members: [new Uint8Array(32).fill(5) as Bytes32],
      expectedRoot: zero,
    };
    const u64Max = "18446744073709551615";
    const pastSafe = "9007199254740993";
    const wide = {
      ...openings,
      root: { ...root, revision: pastSafe },
      openings: [
        {
          ...opening,
          record: {
            ...record,
            lists: u64Max,
            mintPolicy: {
              ...record.mintPolicy,
              cap: u64Max,
              threshold: pastSafe,
              limits: { ...record.mintPolicy.limits, senderCap: u64Max },
            },
          },
        },
      ],
    };
    const decoded = await indexerFor({ result: wide }).getStorageMemberOpenings(request);
    expect(decoded.root.revision).toBe(BigInt(pastSafe));
    const decodedOpening = decoded.openings[0];
    if (decodedOpening?.kind !== "present") throw new Error("expected present");
    expect(decodedOpening.record.lists).toBe(BigInt(u64Max));
    expect(decodedOpening.record.mintPolicy.cap).toBe(BigInt(u64Max));
    expect(decodedOpening.record.mintPolicy.threshold).toBe(BigInt(pastSafe));
    expect(decodedOpening.record.mintPolicy.limits.senderCap).toBe(BigInt(u64Max));

    // The transport quotes an integer only past the safe range, a quoted smaller one has a second spelling.
    for (const bad of ["-1", "-0", "01", "+1", "18446744073709551616", "5", "9007199254740991"]) {
      await expect(
        indexerFor({
          result: { ...openings, root: { ...root, revision: bad } },
        }).getStorageMemberOpenings(request),
      ).rejects.toMatchObject({ code: "CLIENT_INVALID_RPC_RESPONSE" });
      await expect(
        indexerFor({
          result: {
            ...openings,
            openings: [{ ...opening, record: { ...record, lists: bad } }],
          },
        }).getStorageMemberOpenings(request),
      ).rejects.toMatchObject({ code: "CLIENT_INVALID_RPC_RESPONSE" });
    }
  });
});
