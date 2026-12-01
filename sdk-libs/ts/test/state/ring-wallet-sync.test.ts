import { isDeepStrictEqual } from "node:util";
import { equalBytes } from "@heliuslabs/spr/internal";
import type { Address } from "@heliuslabs/spr/interface";
import { address, type Signature } from "@solana/kit";
import { describe, expect, it, vi } from "vitest";
import {
  Data,
  LocalShieldedKeys,
  SOL_MINT,
  ShieldedKeypair,
  Utxo,
  ViewingKey,
  syncWallet,
  type Bytes16,
  type Bytes32,
} from "@heliuslabs/spr";
import { DEFAULT_TREE_ID, type Bytes33 } from "@heliuslabs/spr/interface";
import { X25519PublicKey } from "@heliuslabs/spr/keypair";
import {
  bytesKey,
  ZERO_NULLIFIER_PK,
  encodeBase58,
  treeAddress,
  encodeMergeOutputData,
  encryptConfidential,
  encodeOutputData,
  encodeProofless,
  encryptMergeOutput,
  mergeOutputBlinding,
  mergeOutputKey,
  poseidon,
} from "@heliuslabs/spr/internal";
import {
  AssetRegistry,
  Wallet,
  assetField,
  decryptTransactions,
  ownerUtxoHash,
  type IndexedShieldedTransaction,
  EncryptedScheme,
} from "@heliuslabs/spr/transaction";

import {
  encodeRingBodyOutput,
  encodeRingOutput,
  RingScheme,
} from "../../src/protocol/transaction/output.js";
import { deliveredSlotSecret, slotTag } from "../../src/crypto/derivation/ring-stream.js";
import { noteState } from "../../src/state/exposed-notes.js";
import { LocalRingKeys } from "../../src/state/ring-keys.js";
import { ringNoteCodec, syncRingWallet, type RingSyncClient } from "../../src/state/ring-sync.js";
import { AnonymousWallet, anonymousWalletInternal } from "../../src/state/anonymous-wallet.js";
import { ViewingHistory, viewingHistoryInternal } from "../../src/state/viewing-history.js";
import {
  RING as SCAN_RING,
  ScanIndexer,
  ScanWallet,
  sealedNote,
  signature,
} from "../helpers/ring-scan.js";

const RING = address("9vyTbYGyh3cwxkAQpjjFQGXmdJP6p9B6YcQ5pNuXPNbh");
const TREE = treeAddress(DEFAULT_TREE_ID);
const SALT = new Uint8Array(16).fill(7) as Bytes16;
const FIRST_NULLIFIER = new Uint8Array(32).fill(9) as Bytes32;
const AMOUNT = 25_000n;

/** Below the field modulus, a commitment binds it. */
function blinding(fill = 3): Bytes32 {
  const bytes = new Uint8Array(32).fill(fill);
  bytes[0] = 0;
  return bytes as Bytes32;
}

function note(
  owner: ShieldedKeypair,
  asset: Address = SOL_MINT,
  fill?: number,
): Readonly<{ utxo: Utxo; hash: Bytes32 }> {
  const utxo = new Utxo({
    owner: owner.shieldedAddress().signingPublicKey,
    asset,
    amount: AMOUNT,
    blinding: blinding(fill),
    data: new Data(),
    ringProgramId: RING,
  });
  return { utxo, hash: utxo.hash(owner.nullifierPublicKey(), DEFAULT_TREE_ID) };
}

function transaction(
  txKey: ViewingKey,
  viewTag: Bytes32,
  hash: Bytes32,
  payload: Uint8Array,
): IndexedShieldedTransaction {
  return {
    slot: 1n,
    txSignature: "1".repeat(64) as Signature,
    eventIndex: 0,
    txViewingPublicKey: txKey.publicKey(),
    salt: SALT,
    outputSlots: [
      {
        viewTag,
        outputContext: { hash, tree: TREE, treeId: DEFAULT_TREE_ID, leafIndex: 0n },
        payload,
      },
    ],
    messages: [],
    nullifiers: [FIRST_NULLIFIER],
    proofless: false,
    ringProgramId: RING,
  };
}

async function opened(keys: LocalRingKeys, transactions: readonly IndexedShieldedTransaction[]) {
  const wallet = new Wallet({ identity: keys.address() });
  await decryptTransactions({
    wallet,
    keys,
    transactions,
    ring: ringNoteCodec({ ringProgramId: RING, keys, assets: wallet.registry }),
  });
  return wallet.utxos();
}

describe("ringNoteCodec", () => {
  it("opens a delivered note under ring keys and nothing for a stranger", async () => {
    const recipient = ShieldedKeypair.generate();
    const tx = ringBody(recipient);
    const notes = await opened(LocalRingKeys.fromKeypair(recipient), [tx]);
    expect(notes.map((entry) => [entry.utxo.amount, entry.utxo.asset])).toEqual([
      [AMOUNT, SOL_MINT],
    ]);
    expect(notes[0]?.outputContext.hash).toEqual(note(recipient).hash);
    expect(notes[0]?.outputContext.tree).toBe(TREE);
    expect(notes[0]?.spent).toBe(false);
    const stranger = await opened(LocalRingKeys.fromKeypair(ShieldedKeypair.generate()), [tx]);
    expect(stranger).toEqual([]);
  });

  it("credits a delivered note once core rebuilds its commitment", async () => {
    const recipient = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(recipient);
    const assets = new AssetRegistry();
    const wallet = new Wallet({ identity: recipient.shieldedAddress() });
    await decryptTransactions({
      wallet,
      keys,
      transactions: [ringBody(recipient)],
      ring: ringNoteCodec({ ringProgramId: RING, keys, assets }),
    });
    expect(wallet.ringBalances(true)).toEqual([
      { ringProgramId: RING, assets: [{ assetId: 1n, mint: SOL_MINT, amount: AMOUNT, utxos: [] }] },
    ]);
  });
});

/** `rows` answer tag reads and `spends` nullifier reads, every page snapshots `tip`. */
function syncClient(
  transactions: readonly IndexedShieldedTransaction[],
  spends: readonly IndexedShieldedTransaction[] = [],
  finalized?: readonly IndexedShieldedTransaction[],
) {
  const rows = [...transactions];
  const spent = [...spends];
  const tip: { slot: bigint; finalized?: bigint } = {
    slot: [20n, ...transactions.map((tx) => tx.slot), ...spends.map((tx) => tx.slot)].reduce(
      (a, b) => (a > b ? a : b),
    ),
  };
  const page = <T>(data: readonly T[]) => ({
    context: { slot: tip.slot, blockTime: 0n },
    data,
    paginationToken: null,
  });
  const verifyFinalizedTransfer: Awaited<
    ReturnType<NonNullable<RingSyncClient["finalizedHistory"]>>
  >["verify"] = async (indexed, ring) => {
    const transaction = (finalized ?? [...rows, ...spent]).filter(
      (row) => row.txSignature === indexed.txSignature,
    );
    if (transaction.length === 0) throw new Error("finalized transaction unavailable");
    return transaction.find((row) => row.ringProgramId === ring && isDeepStrictEqual(indexed, row));
  };
  const history = { verify: verifyFinalizedTransfer };
  return {
    history,
    finalizedHistory: async () => ({ slot: tip.finalized ?? tip.slot, verify: history.verify }),
    rows,
    spent,
    tip,
    getEncryptedUtxosByTags: vi.fn<RingSyncClient["getEncryptedUtxosByTags"]>(async () => page([])),
    getShieldedTransactionsByTags: vi.fn<RingSyncClient["getShieldedTransactionsByTags"]>(
      async (request) =>
        page(
          rows
            .filter(
              (tx) =>
                tx.slot > (request.filters?.slot?.gt ?? 0n) &&
                tx.slot <= (request.filters?.slot?.lte ?? tip.slot),
            )
            // An indexer serves only a row publishing a requested tag.
            .filter((tx) =>
              [...tx.outputSlots, ...tx.messages].some(({ viewTag }) =>
                request.tags.some((tag) => equalBytes(tag, viewTag)),
              ),
            )
            .map((tx) => ({ slot: tx.slot, signature: tx.txSignature, events: [tx] })),
        ),
    ),
    getShieldedTransactionsByNullifiers: vi.fn<
      RingSyncClient["getShieldedTransactionsByNullifiers"]
    >(async (request) =>
      page(
        spent
          .filter(
            (tx) =>
              tx.slot > (request.filters?.slot?.gt ?? 0n) &&
              tx.slot <= (request.filters?.slot?.lte ?? tip.slot),
          )
          .filter((tx) =>
            tx.nullifiers.some((nullifier) =>
              request.nullifiers.some((asked) => equalBytes(asked, nullifier)),
            ),
          )
          .map((tx) => ({ slot: tx.slot, signature: tx.txSignature, events: [tx] })),
      ),
    ),
  };
}

function ringWallet(owner: ShieldedKeypair): AnonymousWallet {
  const identity = owner.shieldedAddress();
  return AnonymousWallet.create(
    new Wallet({ identity }),
    ViewingHistory.create(identity.viewingPublicKey, 0n),
  );
}

/** Ring body under the sender's agreement with the recipient key. */
function ringBody(
  recipient: ShieldedKeypair,
  hash: Bytes32 = note(recipient).hash,
  mint: Address = SOL_MINT,
  fill?: number,
  nullifierPk?: Bytes32,
): IndexedShieldedTransaction {
  const txKey = ViewingKey.generate();
  const viewing = recipient.shieldedAddress().viewingPublicKey;
  const slotSecret = deliveredSlotSecret({
    agreement: txKey.ecdh(viewing),
    txViewingKey: txKey.publicKey(),
    recipientViewingKey: viewing,
    salt: SALT,
    outputIndex: 0,
    firstNullifier: FIRST_NULLIFIER,
  });
  const body = sealedNote(slotSecret, {
    owner: recipient.shieldedAddress(),
    ...(nullifierPk === undefined ? {} : { nullifierPk }),
    blinding: blinding(fill),
    amount: AMOUNT,
    mint,
  });
  return transaction(
    txKey,
    slotTag(viewing.u()),
    hash,
    encodeRingBodyOutput(body, new Uint8Array()),
  );
}

/** The slot tags `owner` lists for `stream` at `start..end`, derived by the core key. */
function streamTags(
  owner: ShieldedKeypair,
  stream: "sender" | "request",
  start: number,
  end: number,
): Bytes32[] {
  const viewing = owner.viewingKey();
  try {
    return Array.from({ length: end - start }, (_, offset) => {
      const index = BigInt(start + offset);
      return slotTag(
        stream === "sender" ? viewing.senderViewTag(index) : viewing.recipientRequestViewTag(index),
      );
    });
  } finally {
    viewing.destroy();
  }
}

/** A payment to `recipient` its frame publishes under `viewTag`, one commitment and one signature per `fill`. */
function taggedBody(
  recipient: ShieldedKeypair,
  viewTag: Bytes32,
  fill: number,
  slot = 1n,
): IndexedShieldedTransaction {
  const tx = ringBody(recipient, note(recipient, SOL_MINT, fill).hash, SOL_MINT, fill);
  const [published] = tx.outputSlots;
  if (published === undefined) throw new Error("no slot");
  return {
    ...tx,
    slot,
    txSignature: signature(BigInt(fill)),
    outputSlots: [{ ...published, viewTag }],
  };
}

describe("ring bodies", () => {
  it("opens a note under the ring key with its mint from the body", async () => {
    const recipient = ShieldedKeypair.generate();
    const notes = await opened(LocalRingKeys.fromKeypair(recipient), [
      ringBody(recipient, note(recipient).hash),
    ]);
    expect(notes.map((entry) => [entry.utxo.amount, entry.utxo.asset])).toEqual([
      [AMOUNT, SOL_MINT],
    ]);
    const [held] = notes;
    if (held === undefined) throw new Error("no note");
    expect(noteState(held)).toBe("spendable");
  });

  it("opens a note under the zero key as exposed", async () => {
    const recipient = ShieldedKeypair.generate();
    const hash = note(recipient).utxo.hash(ZERO_NULLIFIER_PK as Bytes32, DEFAULT_TREE_ID);
    const body = ringBody(recipient, hash, SOL_MINT, undefined, ZERO_NULLIFIER_PK as Bytes32);
    const notes = await opened(LocalRingKeys.fromKeypair(recipient), [body]);
    const [held] = notes;
    if (held === undefined) throw new Error("no note");
    expect(noteState(held)).toBe("exposedIfSpent");
  });

  it("skips a commitment neither candidate rebuilds", async () => {
    const recipient = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(recipient);
    const other = new Uint8Array(32).fill(1) as Bytes32;
    expect(await opened(keys, [ringBody(recipient, other)])).toEqual([]);
  });

  it("refuses the sync when the holder fails on a ring body slot", async () => {
    const recipient = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(recipient);
    const failure = new Error("holder offline");
    vi.spyOn(keys, "ringDeliverySecrets").mockRejectedValue(failure);
    await expect(opened(keys, [ringBody(recipient, note(recipient).hash)])).rejects.toBe(failure);
  });
});

/** A ring merge spending `nullifier`, its output encrypted under the owner's nullifier key. */
function mergeOf(owner: ShieldedKeypair, nullifier: Bytes32, mint: Address) {
  const key = owner.nullifierKey();
  const salt = new Uint8Array(16).fill(3) as Bytes16;
  const ringDataHash = new Uint8Array(32).fill(5) as Bytes32;
  const commitment = ownerUtxoHash({
    owner: poseidon([
      owner.shieldedAddress().signingPublicKey.ownerProofInputHash(),
      key.publicKey(),
    ]),
    asset: mint,
    amount: AMOUNT,
    blinding: mergeOutputBlinding(key, nullifier),
    treeId: DEFAULT_TREE_ID,
    ringDataHash,
    ringProgramId: RING,
  });
  const transaction: IndexedShieldedTransaction = {
    slot: 25n,
    txSignature: "6".repeat(64) as Signature,
    eventIndex: 0,
    proofless: false,
    ringProgramId: RING,
    nullifiers: [nullifier, new Uint8Array(32).fill(7) as Bytes32],
    messages: [],
    outputSlots: [
      {
        viewTag: nullifier,
        payload: encodeMergeOutputData({
          salt,
          ciphertext: encryptMergeOutput(
            { amount: AMOUNT, mint },
            mergeOutputKey(key, nullifier),
            salt,
          ),
          ringDataHash,
        }),
        outputContext: { hash: commitment, tree: TREE, treeId: DEFAULT_TREE_ID, leafIndex: 4n },
      },
    ],
  };
  return { transaction, commitment };
}

describe("syncRingWallet", () => {
  it("keeps every cursor behind finality and reads the deferred payment on the next sync", async () => {
    const owner = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(owner);
    const wallet = ringWallet(owner);
    const payment = { ...ringBody(owner), slot: 15n };
    const client = syncClient([payment]);
    client.tip.finalized = 10n;
    await syncRingWallet({ wallet, keys, client });
    expect(wallet.notes()).toEqual([]);
    expect(wallet.history().current().tagPosition).toBe(10n);
    for (const stream of ["transactions", "proofless"] as const)
      expect(wallet.wallet._checkpointEntries(stream).map(([, slot]) => slot)).toEqual(
        expect.arrayContaining([10n]),
      );
    client.tip.finalized = 15n;
    await syncRingWallet({ wallet, keys, client });
    expect(wallet.notes().map((note) => note.utxo.amount)).toEqual([AMOUNT]);
    expect(wallet.history().current().tagPosition).toBe(15n);
    await syncRingWallet({ wallet, keys, client });
    expect(
      wallet.wallet._syncCheckpoint("nullifiers", bytesKey(wallet.notes()[0]!.nullifier)),
    ).toBe(15n);
  });

  it("refuses a required slot above the finalized slot and reads nothing", async () => {
    const owner = ShieldedKeypair.generate();
    const wallet = ringWallet(owner);
    const client = syncClient([{ ...ringBody(owner), slot: 15n }]);
    client.tip.finalized = 10n;
    const before = wallet.toJson();
    await expect(
      syncRingWallet({
        wallet,
        keys: LocalRingKeys.fromKeypair(owner),
        client,
        config: { requireSlot: 11n },
      }),
    ).rejects.toMatchObject({ code: "RING_FINALITY_BEHIND" });
    expect(wallet.toJson()).toBe(before);
    expect(client.getShieldedTransactionsByTags).not.toHaveBeenCalled();
    await syncRingWallet({
      wallet,
      keys: LocalRingKeys.fromKeypair(owner),
      client,
      config: { requireSlot: 10n },
    });
    expect(wallet.history().current().tagPosition).toBe(10n);
  });

  it("keeps every stored position when the finalized slot is behind it", async () => {
    const owner = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(owner);
    const wallet = ringWallet(owner);
    const client = syncClient([{ ...ringBody(owner), slot: 15n }]);
    await syncRingWallet({ wallet, keys, client });
    expect(wallet.history().current().tagPosition).toBe(20n);
    const stored = wallet.toJson();
    const reads = [
      client.getShieldedTransactionsByTags,
      client.getEncryptedUtxosByTags,
      client.getShieldedTransactionsByNullifiers,
    ];
    const before = reads.map((read) => read.mock.calls.length);
    client.tip.finalized = 19n;
    await expect(syncRingWallet({ wallet, keys, client })).resolves.toEqual({
      storedUtxos: 0,
      unparsedTransactions: 0,
      undecryptableCandidates: 0,
      unknownAssetIds: [],
      unknownAssetFields: [],
      unregisteredRingNotes: [],
    });
    expect(wallet.toJson()).toBe(stored);
    expect(reads.map((read) => read.mock.calls.length)).toEqual(before);
    await expect(
      syncRingWallet({ wallet, keys, client, config: { requireSlot: 20n } }),
    ).rejects.toMatchObject({ code: "RING_FINALITY_BEHIND" });
    // A core checkpoint alone above the finalized slot keeps its place and sends no request.
    const core = ringWallet(owner);
    core.wallet._setSyncCheckpoint("nullifiers", bytesKey(new Uint8Array(32).fill(5)), 30n);
    const other = syncClient([]);
    other.tip.finalized = 19n;
    await syncRingWallet({ wallet: core, keys, client: other });
    for (const read of [
      other.getShieldedTransactionsByTags,
      other.getEncryptedUtxosByTags,
      other.getShieldedTransactionsByNullifiers,
    ])
      for (const [request] of read.mock.calls) {
        const slot = request.filters?.slot;
        expect(slot?.gt ?? -1n).toBeLessThan(slot?.lte ?? 0n);
      }
    expect(core.history().current().tagPosition).toBe(19n);
    const history = wallet.history();
    const viewing = keys.viewingPublicKeys();
    expect(viewingHistoryInternal.withTagPosition(history, viewing, 19n).toJson()).toBe(
      history.toJson(),
    );
    expect(
      viewingHistoryInternal.withTagPosition(history, viewing, 21n).current().tagPosition,
    ).toBe(21n);
  });

  it("keeps the wallet unchanged without finalized history", async () => {
    const owner = ShieldedKeypair.generate();
    const wallet = ringWallet(owner);
    const { finalizedHistory: _, ...client } = syncClient([]);
    const before = wallet.toJson();
    await expect(
      syncRingWallet({ wallet, keys: LocalRingKeys.fromKeypair(owner), client }),
    ).rejects.toMatchObject({ code: "RING_ORIGIN_UNAVAILABLE" });
    expect(wallet.toJson()).toBe(before);
    expect(client.getShieldedTransactionsByTags).not.toHaveBeenCalled();
  });

  it("authenticates the exit before core credits its default-ring note", async () => {
    const owner = ShieldedKeypair.generate();
    const wallet = ringWallet(owner);
    const keys = LocalRingKeys.fromKeypair(owner);
    const tx = ViewingKey.generate();
    const utxo = new Utxo({
      owner: owner.signingPublicKey(),
      asset: SOL_MINT,
      amount: AMOUNT,
      blinding: blinding(),
    });
    const payload = encodeOutputData(
      EncryptedScheme.confidential,
      encryptConfidential(
        tx,
        owner.viewingPublicKey(),
        { assetId: 1n, amount: AMOUNT, blinding: blinding(), data: new Data() },
        SALT,
        0,
      ),
    );
    const exit = transaction(
      tx,
      owner.signingPublicKey().confidentialViewTag(),
      utxo.hash(owner.nullifierPublicKey(), DEFAULT_TREE_ID),
      payload,
    );
    const fake = { ...exit, txSignature: signature(70n) };
    const before = wallet.toJson();
    await expect(
      syncRingWallet({ wallet, keys, client: syncClient([fake], [], [exit]) }),
    ).rejects.toThrow();
    expect(wallet.toJson()).toBe(before);
    await syncRingWallet({ wallet, keys, client: syncClient([exit]) });
    expect(
      wallet.wallet.utxos().map((entry) => [entry.utxo.amount, entry.utxo.ringProgramId]),
    ).toEqual([[AMOUNT, undefined]]);
  });

  it("refuses an unverified ring note in a proofless output", async () => {
    const owner = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(owner);
    const wallet = ringWallet(owner);
    const client = syncClient([]);
    const tx = ringBody(owner);
    const output = tx.outputSlots[0]!;
    const payload = encodeOutputData(
      EncryptedScheme.proofless,
      encodeProofless({
        owner: owner.signingPublicKey().ed25519(),
        asset: SOL_MINT,
        amount: AMOUNT,
        blinding: blinding(),
        ringProgramId: RING,
      }),
    );
    const outputSlot = {
      ...output,
      viewTag: owner.signingPublicKey().confidentialViewTag(),
      payload,
    };
    client.getEncryptedUtxosByTags.mockImplementation(async ({ tags }) => ({
      context: { slot: 20n, blockTime: 0n },
      paginationToken: null,
      data: tags.some((tag) => equalBytes(tag, outputSlot.viewTag))
        ? [
            {
              slot: tx.slot,
              signature: tx.txSignature,
              outputs: [{ slot: tx.slot, txSignature: tx.txSignature, outputSlot }],
            },
          ]
        : [],
    }));
    const core = ringWallet(owner).wallet;
    await syncWallet({ wallet: core, keys, client });
    expect(core.utxos().map((entry) => entry.utxo.ringProgramId)).toEqual([RING]);
    const before = wallet.toJson();
    await expect(syncRingWallet({ wallet, keys, client })).rejects.toMatchObject({
      code: "RING_HISTORY_PAGE_INVALID",
    });
    expect(wallet.toJson()).toBe(before);
  });

  it("requires a finalized ring spend when a cached nullifier matches a new note", async () => {
    const owner = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(owner);
    const wallet = ringWallet(owner);
    const paid = { ...ringBody(owner), slot: 22n };
    const [received] = await opened(keys, [paid]);
    if (received === undefined) throw new Error("no note");
    wallet.wallet._replace({
      ...wallet.wallet._state(),
      nullifiers: new Set([bytesKey(received.nullifier)]),
    });
    const before = wallet.toJson();
    await expect(
      syncRingWallet({ wallet, keys, client: syncClient([paid]) }),
    ).rejects.toMatchObject({
      code: "RING_HISTORY_PAGE_INVALID",
    });
    expect(wallet.toJson()).toBe(before);
    const spend = {
      ...paid,
      txSignature: signature(9n),
      slot: 25n,
      nullifiers: [received.nullifier],
      outputSlots: [],
    };
    await syncRingWallet({ wallet, keys, client: syncClient([paid], [spend]) });
    expect(wallet.wallet.utxos().map((entry) => entry.spent)).toEqual([true]);
  });

  it("requires a finalized event for each ring spend and merge before it releases the note", async () => {
    const owner = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(owner);
    const wallet = ringWallet(owner);
    const paid = ringBody(owner);
    await syncRingWallet({ wallet, keys, client: syncClient([paid]) });
    const before = wallet.toJson();
    const nullifier = wallet.notes()[0]!.nullifier;
    const merge = mergeOf(owner, nullifier, SOL_MINT).transaction;
    const { ringProgramId: _, ...missingRing } = merge;
    const wrongSpend = { ...merge, nullifiers: [blinding(19)] };
    for (const row of [
      { ...paid, txSignature: signature(8n), slot: 25n, nullifiers: [nullifier] },
      missingRing,
      wrongSpend,
      merge,
    ]) {
      const client = syncClient([], [], [wrongSpend]);
      client.tip.slot = 30n;
      client.getShieldedTransactionsByNullifiers.mockResolvedValue({
        context: { slot: 30n, blockTime: 0n },
        paginationToken: null,
        data: [{ slot: row.slot, signature: row.txSignature, events: [row] }],
      });
      if (row === merge) {
        await syncRingWallet({ wallet, keys, client });
        expect(wallet.wallet.utxos().map((entry) => entry.spent)).toEqual([false]);
      } else {
        await expect(syncRingWallet({ wallet, keys, client })).rejects.toThrow();
        expect(wallet.toJson()).toBe(before);
      }
    }
  });
  it("credits an anonymous payment under its bootstrap tag in one sync and drops it once a later sync reads its spend", async () => {
    const alice = new ScanWallet(1);
    const bob = new ScanWallet(2);
    const paid = alice.seal(new ScanIndexer(), [
      { to: bob.address, amount: 30n, reply: alice.replyTo() },
    ]);
    const client = syncClient([paid]);
    const ring = AnonymousWallet.create(new Wallet({ identity: bob.address }), bob.fresh());
    const input = { wallet: ring, keys: bob.keys, client };

    await syncRingWallet(input);

    // No ring history is read, the indexer serves the rows of the listed tags alone.
    expect(
      client.getShieldedTransactionsByTags.mock.calls.every(
        ([request]) => request.ringProgramId === undefined,
      ),
    ).toBe(true);

    expect(ring.wallet.ringBalances(true)).toEqual([
      {
        ringProgramId: SCAN_RING,
        assets: [{ assetId: 1n, mint: SOL_MINT, amount: 30n, utxos: [] }],
      },
    ]);
    expect(ring.pendingClaims().map((claim) => claim.claimedViewingKey)).toEqual([
      alice.viewingKey,
    ]);
    expect(ring.wallet._state().nullifiers).toEqual(new Set());
    const [received] = ring.notes();
    if (received === undefined) throw new Error("no note");
    client.spent.push({
      ...paid,
      slot: paid.slot + 1n,
      txSignature: signature(99n),
      outputSlots: [],
      messages: [],
      nullifiers: [received.nullifier],
    });
    await syncRingWallet(input);
    expect(ring.wallet.ringBalances(true)).toEqual([]);
  });

  it("reads a confidential payment under the slot tag it publishes", async () => {
    const recipient = ShieldedKeypair.generate();
    const ring = ringWallet(recipient);
    const { wallet } = ring;
    const client = syncClient([ringBody(recipient)]);
    await syncRingWallet({ wallet: ring, keys: LocalRingKeys.fromKeypair(recipient), client });
    expect(wallet.utxos().map((entry) => entry.utxo.amount)).toEqual([AMOUNT]);
  });

  it("resumes every previously listed tag above the saved position on a quiet stream", async () => {
    const recipient = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(recipient);
    const ring = ringWallet(recipient);
    const { wallet } = ring;
    const client = syncClient([ringBody(recipient)]);
    const retry = { numRetries: 2, delayMs: 1n, maxDelayMs: 2n };
    const context = { signal: new AbortController().signal };
    const input = {
      wallet: ring,
      keys,
      client,
      config: { requireSlot: 7n, retry, queryChunk: 3, pageLimit: 5 },
    };

    const report = await syncRingWallet(input, context);

    expect(report.storedUtxos).toBe(1);
    expect(wallet.utxos().map((entry) => entry.utxo.amount)).toEqual([AMOUNT]);
    // The core tags, then the bootstrap tag and the window of each stream past its counter.
    const viewing = keys.viewingPublicKeys()[0]!;
    const listed = [
      slotTag(viewing.u()),
      ...streamTags(recipient, "sender", 0, 64),
      ...streamTags(recipient, "request", 0, 64),
    ];
    expect(
      client.getShieldedTransactionsByTags.mock.calls.map(([request]) => request.tags),
    ).toEqual([expect.anything(), listed]);
    expect(client.getEncryptedUtxosByTags.mock.calls.map(([request]) => request.tags)).toEqual([
      expect.anything(),
      [viewing.u()],
    ]);
    expect(client.getShieldedTransactionsByTags.mock.calls[1]).toEqual([
      expect.objectContaining({ limit: 5 }),
      { poll: retry, requireSlot: 7n },
      context,
    ]);
    expect(client.getShieldedTransactionsByNullifiers.mock.calls[0]).toEqual([
      expect.objectContaining({ limit: 5, nullifiers: [wallet.utxos()[0]?.nullifier] }),
      { poll: retry, requireSlot: 7n },
      context,
    ]);
    for (const stream of ["transactions", "proofless"] as const)
      expect(wallet._syncCheckpoint(stream, bytesKey(viewing.u()))).toBe(20n);
    expect(ring.history().current().tagPosition).toBe(20n);
    expect(ring.toJson()).toContain('"tagPosition":20}');

    const tagged = client.getShieldedTransactionsByTags.mock.calls.length;
    const deposits = client.getEncryptedUtxosByTags.mock.calls.length;
    const second = await syncRingWallet(input, context);

    expect(second.storedUtxos).toBe(0);
    expect(wallet.utxos()).toHaveLength(1);
    // No slot lies above the position at an unmoved finalized slot, no request leaves.
    expect(client.getShieldedTransactionsByTags.mock.calls.slice(tagged)).toEqual([]);
    expect(client.getEncryptedUtxosByTags.mock.calls.slice(deposits)).toEqual([]);
    expect(ring.history().current().tagPosition).toBe(20n);
  });

  it("opens a later payment and a spend once above the cursors", async () => {
    const recipient = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(recipient);
    const ring = ringWallet(recipient);
    const { wallet } = ring;
    const client = syncClient([ringBody(recipient)]);
    await syncRingWallet({ wallet: ring, keys, client });
    const [first] = wallet.utxos();
    if (first === undefined) throw new Error("no note");
    const later = {
      ...ringBody(recipient, note(recipient, SOL_MINT, 2).hash, SOL_MINT, 2),
      txSignature: signature(25n),
      slot: 25n,
    };
    client.rows.push(later);
    client.spent.push({
      ...later,
      txSignature: "3".repeat(64) as Signature,
      nullifiers: [first.nullifier],
      outputSlots: [],
    });
    client.tip.slot = 30n;

    const report = await syncRingWallet({ wallet: ring, keys, client });

    expect(report.storedUtxos).toBe(1);
    expect(wallet.utxos().map((entry) => [entry.utxo.amount, entry.spent])).toEqual([
      [AMOUNT, true],
      [AMOUNT, false],
    ]);
    const third = await syncRingWallet({ wallet: ring, keys, client });
    expect(third.storedUtxos).toBe(0);
    expect(wallet.utxos()).toHaveLength(2);
  });

  it("reads ring notes below an existing core checkpoint", async () => {
    const recipient = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(recipient);
    const ring = ringWallet(recipient);
    const { wallet } = ring;
    const client = syncClient([ringBody(recipient)]);
    await syncWallet({ wallet, keys, client });
    const tag = bytesKey(keys.viewingPublicKeys()[0]!.u());
    expect(wallet._syncCheckpoint("transactions", tag)).toBe(20n);
    expect(wallet.utxos()).toEqual([]);

    const report = await syncRingWallet({ wallet: ring, keys, client });

    expect(report.storedUtxos).toBe(1);
    expect(wallet.utxos().map((entry) => entry.utxo.amount)).toEqual([AMOUNT]);
    const slotRead = client.getShieldedTransactionsByTags.mock.calls.find(([request]) =>
      equalBytes(request.tags[0]!, slotTag(keys.viewingPublicKeys()[0]!.u())),
    );
    expect(slotRead?.[0].filters).toEqual({ slot: { lte: 20n } });
  });

  it("refuses keys without ring derivations before the core sync reads, ring keys then read the history", async () => {
    const recipient = ShieldedKeypair.generate();
    const ring = ringWallet(recipient);
    const { wallet } = ring;
    const client = syncClient([ringBody(recipient)]);
    const revision = wallet._revision;
    await expect(
      syncRingWallet({
        wallet: ring,
        keys: LocalShieldedKeys.fromKeypair(recipient) as never,
        client,
      }),
    ).rejects.toMatchObject({ code: "RING_KEYS_REQUIRED" });
    expect(client.getShieldedTransactionsByTags).not.toHaveBeenCalled();
    expect(client.getEncryptedUtxosByTags).not.toHaveBeenCalled();
    expect(wallet._revision).toBe(revision);

    const report = await syncRingWallet({
      wallet: ring,
      keys: LocalRingKeys.fromKeypair(recipient),
      client,
    });

    expect(report.storedUtxos).toBe(1);
    expect(wallet.utxos().map((entry) => entry.utxo.amount)).toEqual([AMOUNT]);
  });

  it("keeps the wallet unchanged when a ring spend read fails", async () => {
    const recipient = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(recipient);
    const ring = ringWallet(recipient);
    const { wallet } = ring;
    const client = syncClient([ringBody(recipient)]);
    const failure = new Error("unavailable");
    client.getShieldedTransactionsByNullifiers.mockRejectedValueOnce(failure);
    const before = wallet._state();
    const revision = wallet._revision;

    await expect(syncRingWallet({ wallet: ring, keys, client })).rejects.toBe(failure);

    expect(wallet._state()).toEqual(before);
    expect(wallet._revision).toBe(revision);
    expect(wallet.lastSynced).toBe(0n);
    expect(wallet._checkpointEntries("transactions")).toEqual([]);
    expect(wallet._checkpointEntries("proofless")).toEqual([]);
  });

  it("keeps the wallet unchanged when ring nullifier derivation fails", async () => {
    const recipient = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(recipient);
    const ring = ringWallet(recipient);
    const { wallet } = ring;
    const client = syncClient([ringBody(recipient)]);
    vi.spyOn(keys, "derive").mockResolvedValue([]);
    const before = wallet._state();

    await expect(syncRingWallet({ wallet: ring, keys, client })).rejects.toMatchObject({
      code: "TRANSACTION_KEYS_BATCH_MISMATCH",
    });

    expect(wallet._state()).toEqual(before);
    expect(wallet._checkpointEntries("transactions")).toEqual([]);
    expect(client.getShieldedTransactionsByNullifiers).not.toHaveBeenCalled();
  });

  it("refuses the sync and moves nothing when the key holder fails on a delivered slot", async () => {
    const recipient = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(recipient);
    const ring = ringWallet(recipient);
    const { wallet } = ring;
    const client = syncClient([ringBody(recipient)]);
    const failure = new Error("holder offline");
    vi.spyOn(keys, "ringDeliverySecrets").mockRejectedValue(failure);
    const before = wallet._state();

    await expect(syncRingWallet({ wallet: ring, keys, client })).rejects.toBe(failure);

    expect(wallet._state()).toEqual(before);
    expect(wallet.lastSynced).toBe(0n);
    expect(wallet._checkpointEntries("transactions")).toEqual([]);
  });

  it("refuses a holder that answers no secret for a delivered slot", async () => {
    const recipient = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(recipient);
    vi.spyOn(keys, "ringDeliverySecrets").mockResolvedValue([]);
    await expect(opened(keys, [ringBody(recipient)])).rejects.toMatchObject({
      code: "WALLET_KEYS_BATCH_MISMATCH",
    });
  });

  it("skips a body off its length and keeps the note beside it", async () => {
    const recipient = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(recipient);
    const good = ringBody(recipient);
    const [slot] = good.outputSlots;
    if (slot === undefined) throw new Error("no slot");
    const short = {
      ...good,
      txSignature: "2".repeat(64) as Signature,
      outputSlots: [
        {
          ...slot,
          payload: encodeRingOutput(RingScheme.ringBody, new Uint8Array(5)),
        },
      ],
    };
    const notes = await opened(keys, [short, good]);
    expect(notes.map((entry) => entry.utxo.amount)).toEqual([AMOUNT]);
  });

  it("asks the holder nothing for a published key or first nullifier no agreement accepts", async () => {
    const recipient = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(recipient);
    const asked = vi.spyOn(keys, "ringDeliverySecrets");
    const good = ringBody(recipient);
    const smallOrder = X25519PublicKey.fromBytes(
      new Uint8Array([4, ...new Uint8Array(32)]) as Bytes33,
    );
    const notes = await opened(keys, [
      { ...good, txViewingPublicKey: smallOrder },
      { ...good, nullifiers: [new Uint8Array(32).fill(0xff) as Bytes32] },
    ]);
    expect(notes).toEqual([]);
    expect(asked).not.toHaveBeenCalled();
  });

  it("keeps a note under an unregistered mint pending and credits it once the mint registers", async () => {
    const recipient = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(recipient);
    const ring = ringWallet(recipient);
    const unknownMint = encodeBase58(new Uint8Array(32).fill(1));
    const unregistered = {
      ...ringBody(recipient, note(recipient, unknownMint).hash, unknownMint),
      txSignature: "2".repeat(64) as Signature,
    };
    const client = syncClient([unregistered, ringBody(recipient)]);
    const sol = { assetId: 1n, mint: SOL_MINT, amount: AMOUNT, utxos: [] };

    const report = await syncRingWallet({ wallet: ring, keys, client });

    expect(report.storedUtxos).toBe(1);
    expect(ring.wallet.ringBalances(true)).toEqual([{ ringProgramId: RING, assets: [sol] }]);
    expect(ring.pendingOpenings().map((entry) => entry.utxo.asset)).toEqual([unknownMint]);
    expect(report.unregisteredRingNotes).toEqual(ring.pendingOpenings());
    expect(report.unknownAssetFields).toEqual([assetField(unknownMint)]);
    expect(ring.history().current().tagPosition).toBe(20n);
    ring.wallet.ensureAsset(9n, unknownMint);
    const promoted = await syncRingWallet({ wallet: ring, keys, client });

    expect(promoted.storedUtxos).toBe(1);
    expect(ring.pendingOpenings()).toEqual([]);
    expect(ring.wallet.ringBalances(true)).toEqual([
      {
        ringProgramId: RING,
        assets: [sol, { assetId: 9n, mint: unknownMint, amount: AMOUNT, utxos: [] }],
      },
    ]);
  });

  it("refuses a held key the history lists no entry for and moves nothing", async () => {
    const recipient = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(recipient);
    const identity = recipient.shieldedAddress();
    const ring = AnonymousWallet.create(
      new Wallet({ identity }),
      ViewingHistory.create(ShieldedKeypair.generate().shieldedAddress().viewingPublicKey, 0n),
    );
    const client = syncClient([ringBody(recipient)]);
    const before = ring.toJson();

    await expect(syncRingWallet({ wallet: ring, keys, client })).rejects.toMatchObject({
      code: "RING_HELD_KEY_NOT_IN_HISTORY",
    });

    expect(ring.toJson()).toBe(before);
    expect(client.getShieldedTransactionsByTags.mock.calls).toHaveLength(1);
  });

  it("refuses a stored document whose pending notes name another identity", () => {
    const document = JSON.parse(ringWallet(ShieldedKeypair.generate()).toJson()) as Record<
      string,
      unknown
    >;
    const other = JSON.parse(ringWallet(ShieldedKeypair.generate()).toJson()) as Record<
      string,
      unknown
    >;
    expect(() =>
      AnonymousWallet.fromJson(JSON.stringify({ ...document, pending: other["pending"] })),
    ).toThrow(expect.objectContaining({ code: "RING_WALLET_DOCUMENT" }));
  });

  it("stores a merge output of an unregistered mint as pending and spendable once the mint registers", async () => {
    const recipient = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(recipient);
    const ring = ringWallet(recipient);
    const { hash } = note(recipient);
    const nullifier = recipient.nullifierKey().nullifier(hash, blinding());
    const unknownMint = encodeBase58(new Uint8Array(32).fill(1));
    const merge = mergeOf(recipient, nullifier, unknownMint);
    const client = syncClient([ringBody(recipient)], [merge.transaction]);

    await syncRingWallet({ wallet: ring, keys, client });

    expect(ring.wallet.utxos().map((entry) => [entry.outputContext.hash, entry.spent])).toEqual([
      [hash, true],
    ]);
    expect(ring.pendingOpenings().map((entry) => entry.outputContext.hash)).toEqual([
      merge.commitment,
    ]);
    expect(anonymousWalletInternal.mergeRetries(ring)).toEqual([]);
    ring.wallet.ensureAsset(9n, unknownMint);
    await syncRingWallet({ wallet: ring, keys, client });
    expect(ring.pendingOpenings()).toEqual([]);
    expect(ring.wallet.utxos().map((entry) => entry.outputContext.hash)).toEqual([
      hash,
      merge.commitment,
    ]);
  });

  it("rereads a stored merge retry until the indexer returns its spend row", async () => {
    const recipient = ShieldedKeypair.generate();
    const keys = LocalRingKeys.fromKeypair(recipient);
    const { hash } = note(recipient);
    const nullifier = recipient.nullifierKey().nullifier(hash, blinding());
    const merge = mergeOf(recipient, nullifier, SOL_MINT);
    const client = syncClient([ringBody(recipient)], [{ ...merge.transaction, outputSlots: [] }]);
    const synced = ringWallet(recipient);
    await syncRingWallet({ wallet: synced, keys, client });
    // A Rust sync whose registry lacked the merge mint stored the spend as a retry.
    const document = JSON.parse(synced.toJson()) as Record<string, unknown>;
    expect(document["mergeRetries"]).toEqual([]);
    const ring = AnonymousWallet.fromJson(
      JSON.stringify({ ...document, mergeRetries: [bytesKey(nullifier)] }),
    );

    // A lagging indexer returns no spend row, the retry stays.
    client.spent.length = 0;
    await syncRingWallet({ wallet: ring, keys, client });
    expect(anonymousWalletInternal.mergeRetries(ring)).toEqual([nullifier]);
    expect(ring.wallet.utxos()).toHaveLength(1);

    client.spent.push(merge.transaction);
    await syncRingWallet({ wallet: ring, keys, client });
    expect(anonymousWalletInternal.mergeRetries(ring)).toEqual([]);
    expect(ring.wallet.utxos().map((entry) => [entry.outputContext.hash, entry.spent])).toEqual([
      [hash, true],
      [merge.commitment, false],
    ]);
    expect(JSON.parse(ring.toJson())).toMatchObject({ mergeRetries: [] });
  });
});

describe("tag streams", () => {
  it("matches another finalized slot of the same event when its tag enters a later window", async () => {
    const sender = new ScanWallet(1);
    const recipient = new ScanWallet(2);
    const indexer = new ScanIndexer();
    const payment = (index: number) => ({
      to: recipient.address,
      amount: 10n,
      tag: streamTags(recipient.keypair, "request", index, index + 1)[0]!,
    });
    const client = syncClient([
      sender.seal(indexer, [payment(63), payment(127)]),
      sender.seal(indexer, [payment(191)]),
    ]);
    const checked = vi.spyOn(client.history, "verify");
    const wallet = AnonymousWallet.create(
      new Wallet({ identity: recipient.address }),
      recipient.fresh(),
    );
    await syncRingWallet({ wallet, keys: recipient.keys, client });
    expect(wallet.history().current().requestCount).toBe(192n);
    expect(wallet.notes()).toHaveLength(3);
    expect(new Set(checked.mock.calls.map(([row]) => row.txSignature)).size).toBe(2);
  });

  const fresh = () => {
    const recipient = ShieldedKeypair.generate();
    return { recipient, keys: LocalRingKeys.fromKeypair(recipient), ring: ringWallet(recipient) };
  };
  it("drops contradicted candidates before it counts tags or deduplicates events", async () => {
    const { recipient, keys, ring } = fresh();
    const genuine = ringBody(recipient);
    const slot = genuine.outputSlots[0]!;
    const tag = streamTags(recipient, "request", 63, 64)[0]!;
    const relabelled = { ...genuine, outputSlots: [{ ...slot, viewTag: tag }] };
    const { ringProgramId: _, ...defaultLabel } = genuine;
    const client = syncClient(
      [defaultLabel, relabelled, { ...genuine, eventIndex: 1 }, genuine],
      [],
      [genuine],
    );
    await syncRingWallet({ wallet: ring, keys, client });
    expect(ring.notes().map((entry) => entry.utxo.amount)).toEqual([AMOUNT]);
    expect(ring.history().current().request.next).toBe(0n);
    expect(ring.history().current().tagPosition).toBe(client.tip.slot);
    expect(ring.pendingClaims()).toHaveLength(0);
  });
  it("opens sibling ring payments only after a finalized ring tag matches", async () => {
    const { recipient, keys } = fresh();
    const paid = ringBody(recipient);
    const slot = paid.outputSlots[0]!;
    const other = ringBody(recipient, note(recipient, SOL_MINT, 12).hash, SOL_MINT, 12);
    const otherSlot = other.outputSlots[0]!;
    const sibling = {
      ...other,
      eventIndex: 2,
      outputSlots: [
        {
          ...otherSlot,
          viewTag: blinding(12),
          outputContext: { ...otherSlot.outputContext, leafIndex: 1n },
        },
      ],
    };
    const { ringProgramId: _, ...defaultLabel } = paid;
    for (const [match, finalized] of [
      [defaultLabel, [sibling]],
      [paid, [sibling]],
      [paid, [paid, sibling]],
    ] as const) {
      const client = syncClient([], [], finalized);
      client.getShieldedTransactionsByTags.mockImplementation(async ({ tags }) => ({
        context: { slot: client.tip.slot, blockTime: 0n },
        paginationToken: null,
        data: tags.some((tag) => equalBytes(tag, slot.viewTag))
          ? [{ slot: paid.slot, signature: paid.txSignature, events: [match, sibling] }]
          : [],
      }));
      const wallet = ringWallet(recipient);
      await syncRingWallet({ wallet, keys, client });
      expect(wallet.notes()).toHaveLength(finalized.length === 2 ? 2 : 0);
      expect(wallet.history().current().tagPosition).toBe(client.tip.slot);
    }
  });

  it("retains its checkpoints when finalized transaction history is unavailable", async () => {
    const { recipient, keys, ring } = fresh();
    const genuine = ringBody(recipient);
    const candidate = { ...genuine, txSignature: signature(90n) };
    const client = syncClient([genuine, candidate], [], [genuine]);
    const before = ring.toJson();
    await expect(syncRingWallet({ wallet: ring, keys, client })).rejects.toThrow();
    expect(ring.toJson()).toBe(before);
  });

  /** The tags of each ring read after the core read at `from`, with the slot the read starts after. */
  const ringReads = (client: ReturnType<typeof syncClient>, from = 0) =>
    client.getShieldedTransactionsByTags.mock.calls
      .slice(from + 1)
      .map(([request]) => ({ after: request.filters?.slot?.gt, tags: request.tags }));

  it("finds a payment under a request tag and the wallet's own slot under its sender tag, each moves its counter past it", async () => {
    const { recipient, keys, ring } = fresh();
    const stranger = ShieldedKeypair.generate();
    const [third, fifth] = streamTags(recipient, "request", 3, 6).filter((_, at) => at !== 1);
    const [sender] = streamTags(recipient, "sender", 0, 1);
    if (third === undefined || fifth === undefined || sender === undefined) throw new Error("tags");
    const client = syncClient([
      taggedBody(recipient, third, 2),
      taggedBody(recipient, sender, 4),
      // A tag proves no ownership, a body another key opens moves no counter and credits nothing.
      taggedBody(stranger, fifth, 6),
    ]);

    const report = await syncRingWallet({ wallet: ring, keys, client });

    expect(report.storedUtxos).toBe(2);
    expect(ring.wallet.utxos().map((entry) => entry.utxo.amount)).toEqual([AMOUNT, AMOUNT]);
    const { tx, request, tagPosition } = ring.history().current();
    expect([tx.next, tx.scanned]).toEqual([1n, 1n]);
    expect([request.next, request.scanned]).toEqual([4n, 4n]);
    expect(tagPosition).toBe(20n);
    expect(ring.toJson()).toContain(
      '"tx":{"next":1,"scanned":1,"readEnd":65},"request":{"next":4,"scanned":4,"readEnd":68}',
    );
  });

  it("moves no counter on a row under the highest listed tag that opens under no held key, the sync reads one round", async () => {
    const { recipient, keys, ring } = fresh();
    const stranger = ShieldedKeypair.generate();
    const client = syncClient([]);
    // Each of the first three ring reads answers a stranger's body under its last tag.
    const answer = client.getShieldedTransactionsByTags.getMockImplementation();
    if (answer === undefined) throw new Error("no tag read");
    const echoed: Bytes32[] = [];
    let calls = 0;
    client.getShieldedTransactionsByTags.mockImplementation(async (request, ...rest) => {
      const tag = request.tags.at(-1);
      calls += 1;
      if (calls > 1 && tag !== undefined && echoed.length < 3) {
        echoed.push(tag);
        client.rows.push(taggedBody(stranger, tag, 10 + echoed.length));
      }
      return answer(request, ...rest);
    });

    await syncRingWallet({ wallet: ring, keys, client });

    const { tx, request } = ring.history().current();
    expect([tx.next, tx.scanned, request.next, request.scanned]).toEqual([0n, 0n, 0n, 0n]);
    expect(echoed).toEqual(streamTags(recipient, "request", 63, 64));
    expect(ringReads(client)).toHaveLength(1);
  });

  it("lists the window past each counter and the next window in the same sync once a tag is found", async () => {
    const { recipient, keys, ring } = fresh();
    const [near] = streamTags(recipient, "request", 60, 61);
    const [far] = streamTags(recipient, "request", 100, 101);
    if (near === undefined || far === undefined) throw new Error("tags");
    const client = syncClient([taggedBody(recipient, near, 2), taggedBody(recipient, far, 4)]);

    const report = await syncRingWallet({ wallet: ring, keys, client });

    expect(report.storedUtxos).toBe(2);
    expect(ring.history().current().request.scanned).toBe(101n);
    // The bootstrap tag and both windows, then 64..125 past index 60, then 125..165 past index 100.
    const reads = ringReads(client);
    expect(reads.map(({ after, tags }) => [after, tags.length])).toEqual([
      [undefined, 129],
      [undefined, 61],
      [undefined, 40],
    ]);
    expect(reads[1]?.tags).toEqual(streamTags(recipient, "request", 64, 125));
    expect(reads[2]?.tags).toEqual(streamTags(recipient, "request", 125, 165));
  });

  it("stops a seed-only restore at the first 64 unpaid requests in a row, a stated request count reaches the next", async () => {
    const { recipient, keys, ring: restored } = fresh();
    const [hidden] = streamTags(recipient, "request", 64, 65);
    if (hidden === undefined) throw new Error("tag");
    const client = syncClient([taggedBody(recipient, hidden, 2)]);

    // A restore from the seed alone lists 64 request tags, it reads no tag of request 64.
    expect((await syncRingWallet({ wallet: restored, keys, client })).storedUtxos).toBe(0);
    expect(restored.history().current().request.scanned).toBe(0n);

    const counted = ringWallet(recipient);
    counted.updateHistory({
      expected: counted.history(),
      updated: counted.history().withRequestCount(1n),
    });
    expect((await syncRingWallet({ wallet: counted, keys, client })).storedUtxos).toBe(1);
    expect(counted.history().current().request.scanned).toBe(65n);
  });

  it("reads an index within the window of a found one from the tag position and every other index from the first indexed block", async () => {
    const { recipient, keys, ring } = fresh();
    const [paid] = streamTags(recipient, "request", 3, 4);
    const [later] = streamTags(recipient, "request", 150, 151);
    if (paid === undefined || later === undefined) throw new Error("tags");
    const client = syncClient([taggedBody(recipient, paid, 2)]);
    await syncRingWallet({ wallet: ring, keys, client });
    expect(ring.history().current().request.scanned).toBe(4n);

    // The wallet minted requests no sync listed, a row past the stored position pays a request in the new window.
    ring.updateHistory({
      expected: ring.history(),
      updated: ring.history().withRequestCount(100n),
    });
    client.rows.push(taggedBody(recipient, later, 4, 25n));
    client.tip.slot = 30n;
    const before = client.getShieldedTransactionsByTags.mock.calls.length;

    const report = await syncRingWallet({ wallet: ring, keys, client });

    expect(report.storedUtxos).toBe(1);
    const bootstrap = slotTag(keys.viewingPublicKeys()[0]!.u());
    expect(ringReads(client, before)).toEqual([
      {
        after: undefined,
        tags: streamTags(recipient, "request", 68, 164),
      },
      {
        after: 20n,
        tags: [
          bootstrap,
          ...streamTags(recipient, "sender", 0, 64),
          ...streamTags(recipient, "request", 0, 68),
        ],
      },
      // A later round lists only tags no sync read.
      { after: undefined, tags: streamTags(recipient, "request", 164, 215) },
    ]);
    const { request, tagPosition } = ring.history().current();
    expect([request.next, request.scanned]).toEqual([151n, 151n]);
    expect(tagPosition).toBe(30n);
  });
});
