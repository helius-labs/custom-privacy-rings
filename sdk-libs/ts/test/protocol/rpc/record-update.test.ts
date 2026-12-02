import { readFileSync } from "node:fs";

import { createKeyPairSignerFromPrivateKeyBytes, getBase58Decoder, signBytes } from "@solana/kit";
import { describe, expect, it } from "vitest";

import type { Address, Bytes32, Bytes33 } from "@heliuslabs/spr/interface";
import { addressBytes, indexerScalars } from "@heliuslabs/spr/internal";
import { P256ReaderKey, readerKeyMember } from "../../../src/protocol/membership/reader-access.js";
import {
  AuthorityRecordUpdate,
  WalletRecordUpdate,
} from "../../../src/operations/management/record-updates.js";
import { listWrite } from "../../../src/protocol/membership/record-writes.js";
import { listTagOf } from "../../../src/crypto/keys/list-salt.js";
import {
  ListId,
  memberOfIdentity,
  memberOfTag,
  recordBit,
} from "../../../src/protocol/membership/policy.js";
import {
  privateListKey,
  privateRevocationKeys,
  publicListKey,
} from "../../../src/protocol/membership/private-list.js";
import {
  recordUpdateMessage,
  recordUpdateStatementHash,
  recordUpdateWrite,
  signRecordUpdate,
  verifyRecordUpdate,
  type UnsignedRecordUpdate,
} from "../../../src/protocol/ring-rpc/record-update.js";
import type {
  RecordUpdateEntry,
  SubmitRecordUpdateRequest,
} from "../../../src/protocol/ring-rpc/ring-rpc-types.js";
import { encodeSubmitRecordUpdateRequest } from "../../../src/protocol/ring-rpc/ring-rpc-codec.js";
import { EMPTY_MINT_POLICY } from "../../../src/protocol/membership/mint-policy.js";
import { RingRpc } from "../../../src/rpc/ring-rpc.js";

const base58 = getBase58Decoder();
const decoder = new TextDecoder();

type RecordUpdateVector = { message: string; wire: string; updateId: string };

function filled(byte: number): Address {
  return base58.decode(new Uint8Array(32).fill(byte)) as Address;
}

/** The wallet's `ringViewing` write, then `entries`. */
function update(
  wallet: Address,
  entries: readonly RecordUpdateEntry[],
  awaitedLists = 0n,
): UnsignedRecordUpdate {
  const lists = new WalletRecordUpdate({
    genesisHash: new Uint8Array(32).fill(3) as Bytes32,
    ringProgramId: filled(1),
    registry: filled(2),
    wallet,
    validUntilSlot: 4242n,
  }).withLists(listWrite({ set: [ListId.ringViewing] }));
  return {
    registry: filled(2),
    update: {
      genesisHash: indexerScalars.hash(new Uint8Array(32).fill(3) as Bytes32),
      ring: filled(1),
      entries: [...lists.entries(), ...entries],
      validUntilSlot: 4242n,
      awaitedLists,
    },
  };
}

describe("submitRecordUpdate", () => {
  it("signs a wallet update byte for byte as the Rust vector and verifies it", async () => {
    const vector = JSON.parse(
      readFileSync(
        new URL("../../../../../test-vectors/rpc/record_update.json", import.meta.url),
        "utf8",
      ),
    ) as RecordUpdateVector;
    const wallet = await createKeyPairSignerFromPrivateKeyBytes(new Uint8Array(32).fill(7));
    const reader = P256ReaderKey.fromBytes(
      Uint8Array.from(
        Buffer.from("036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", "hex"),
      ) as Bytes33,
    );
    const signed = await signRecordUpdate(
      update(wallet.address, [
        {
          kind: "walletGrant",
          wallet: indexerScalars.hash(memberOfTag(addressBytes(wallet.address, "wallet"))),
          reader: indexerScalars.hash(readerKeyMember(reader)),
          access: "granted",
        },
      ]),
      wallet,
    );
    expect(decoder.decode(recordUpdateMessage(signed, signed.signer))).toBe(vector.message);
    expect(JSON.stringify(encodeSubmitRecordUpdateRequest(signed))).toBe(vector.wire);
    expect(verifyRecordUpdate(signed)).toEqual(
      indexerScalars.hashBytes(vector.updateId as Parameters<typeof indexerScalars.hashBytes>[0]),
    );
    // A wallet signs the text, a signature over the bare statement hash never verifies.
    const bare = {
      ...signed,
      signature: base58.decode(
        await signBytes(wallet.keyPair.privateKey, recordUpdateStatementHash(signed)),
      ) as typeof signed.signature,
    };
    expect(() => verifyRecordUpdate(bare)).toThrow();
    // The signature covers the slot bound, a later one names another statement.
    const extended = { ...signed, update: { ...signed.update, validUntilSlot: 4243n } };
    expect(() => verifyRecordUpdate(extended)).toThrow();
  });

  it("snapshots and validates builder targets upfront and normalizes invalid verifyRecordUpdate inputs", async () => {
    const wallet = await createKeyPairSignerFromPrivateKeyBytes(new Uint8Array(32).fill(7));
    const genesisHash = new Uint8Array(32).fill(3) as Bytes32;
    const targetInput = {
      genesisHash,
      ringProgramId: filled(1),
      registry: filled(2),
      validUntilSlot: 4242n,
    };
    const walletUpdate = new WalletRecordUpdate({
      ...targetInput,
      wallet: wallet.address,
    }).withLists(listWrite({ set: [ListId.ringViewing] }));
    const authorityUpdate = new AuthorityRecordUpdate({
      ...targetInput,
      authority: wallet.address,
    }).withWrite(
      memberOfTag(addressBytes(wallet.address, "wallet")),
      listWrite({ set: [ListId.allow] }),
    );

    genesisHash.fill(0xaa);
    targetInput.validUntilSlot = 9999n;
    const signedWallet = await walletUpdate.sign(wallet);
    const signedAuthority = await authorityUpdate.sign(wallet);
    expect(signedWallet.update.genesisHash).toBe(
      indexerScalars.hash(new Uint8Array(32).fill(3) as Bytes32),
    );
    expect(signedWallet.update.validUntilSlot).toBe(4242n);
    expect(signedAuthority.update.genesisHash).toBe(
      indexerScalars.hash(new Uint8Array(32).fill(3) as Bytes32),
    );

    const invalidUpdate = expect.objectContaining({ code: "RING_RECORD_UPDATE_INVALID" });
    expect(
      () =>
        new WalletRecordUpdate({
          genesisHash: new Uint8Array(31) as Bytes32,
          ringProgramId: filled(1),
          registry: filled(2),
          validUntilSlot: 1n,
          wallet: wallet.address,
        }),
    ).toThrow(invalidUpdate);
    expect(
      () =>
        new AuthorityRecordUpdate({
          genesisHash: new Uint8Array(32).fill(3) as Bytes32,
          ringProgramId: "bad-ring" as Address,
          registry: filled(2),
          validUntilSlot: 1n,
          authority: wallet.address,
        }),
    ).toThrow(invalidUpdate);
    expect(
      () =>
        new AuthorityRecordUpdate({
          genesisHash: new Uint8Array(32).fill(3) as Bytes32,
          ringProgramId: filled(1),
          registry: filled(2),
          validUntilSlot: 1n,
          authority: "bad-authority" as Address,
        }),
    ).toThrow(invalidUpdate);
    expect(
      () =>
        new WalletRecordUpdate({
          genesisHash: new Uint8Array(32).fill(3) as Bytes32,
          ringProgramId: filled(1),
          registry: filled(2),
          validUntilSlot: -1n,
          wallet: wallet.address,
        }),
    ).toThrow(invalidUpdate);

    const walletHash = indexerScalars.hash(memberOfTag(addressBytes(wallet.address, "wallet")));
    const badAccess: unknown = {
      kind: "walletGrant",
      wallet: walletHash,
      reader: walletHash,
      access: "admin",
    };
    expect(() => recordUpdateWrite(badAccess as RecordUpdateEntry)).toThrow(invalidUpdate);
    const badKind: unknown = { kind: "delete" };
    expect(() => recordUpdateWrite(badKind as RecordUpdateEntry)).toThrow(invalidUpdate);
    const missingMintPolicy: unknown = { kind: "write", member: walletHash, mask: 0n, value: 0n };
    expect(() => recordUpdateWrite(missingMintPolicy as RecordUpdateEntry)).toThrow(invalidUpdate);
    const badMintPolicy: unknown = {
      kind: "write",
      member: walletHash,
      mask: 0n,
      value: 0n,
      mintPolicy: {},
    };
    expect(() => recordUpdateWrite(badMintPolicy as RecordUpdateEntry)).toThrow(invalidUpdate);
    const stringMintPolicy: unknown = {
      kind: "write",
      member: walletHash,
      mask: 1n,
      value: 1n,
      mintPolicy: "bad",
    };
    expect(() => recordUpdateWrite(stringMintPolicy as RecordUpdateEntry)).toThrow(invalidUpdate);

    const rawMember = new Uint8Array(32).fill(0x09) as Bytes32;
    const copied = memberOfIdentity(rawMember);
    rawMember.fill(0x01);
    expect(copied).toEqual(new Uint8Array(32).fill(0x09));
    const notBytes: unknown = "not-bytes";
    expect(() => memberOfIdentity(notBytes as Bytes32)).toThrow(
      expect.objectContaining({ code: "RING_ENTRY_INVALID" }),
    );
    expect(() => memberOfIdentity(new Uint8Array(31) as Bytes32)).toThrow(
      expect.objectContaining({ code: "RING_ENTRY_INVALID" }),
    );

    const badCases: readonly unknown[] = [
      { ...signedWallet, signature: "0OIl-invalid-base58" },
      { ...signedWallet, signer: "invalid-signer" },
      { ...signedWallet, registry: "invalid-registry" },
      { ...signedWallet, update: { ...signedWallet.update, ring: "invalid-ring" } },
      { ...signedWallet, update: { ...signedWallet.update, genesisHash: "0OIl-bad" } },
      { ...signedWallet, update: { ...signedWallet.update, validUntilSlot: "4242" } },
      { ...signedWallet, update: { ...signedWallet.update, awaitedLists: 123 } },
    ];
    for (const malformed of badCases) {
      expect(() => verifyRecordUpdate(malformed as SubmitRecordUpdateRequest)).toThrow(
        invalidUpdate,
      );
    }
  });
});

describe("mint policy admission", () => {
  it("binds a validated snapshot of cap and window pairs before signing", async () => {
    const wallet = await createKeyPairSignerFromPrivateKeyBytes(new Uint8Array(32).fill(7));
    const member = memberOfTag(addressBytes(wallet.address));
    const patch = new AuthorityRecordUpdate({
      authority: wallet.address,
      ringProgramId: filled(1),
      registry: filled(2),
      genesisHash: new Uint8Array(32).fill(3) as Bytes32,
      validUntilSlot: 4242n,
    });
    const limits = { ...EMPTY_MINT_POLICY.limits, depositCap: 1n, depositWindowSlots: 5n };
    const policy = { ...EMPTY_MINT_POLICY, limits };
    const accepted = patch.withMintPolicy(member, policy);
    const expected = recordUpdateStatementHash(update(wallet.address, accepted.entries()));
    limits.depositWindowSlots = 0n;
    expect(() => patch.withMintPolicy(member, policy)).toThrow();
    expect(recordUpdateStatementHash(update(wallet.address, accepted.entries()))).toEqual(expected);
    const entry = accepted.entries()[0];
    if (entry?.kind !== "write") throw new Error("expected write");
    await expect(
      signRecordUpdate(update(wallet.address, [{ ...entry, mintPolicy: policy }]), wallet),
    ).rejects.toThrow();
  });
});

describe("exact u64", () => {
  it("sends a mint policy cap and limit past 2^53 in their exact digits", async () => {
    const u64Max = (1n << 64n) - 1n;
    const wallet = await createKeyPairSignerFromPrivateKeyBytes(new Uint8Array(32).fill(7));
    const signed = await signRecordUpdate(
      update(wallet.address, [
        {
          kind: "write",
          member: indexerScalars.hash(new Uint8Array(32).fill(5) as Bytes32),
          mask: 0n,
          value: 0n,
          mintPolicy: {
            ...EMPTY_MINT_POLICY,
            cap: u64Max,
            limits: { ...EMPTY_MINT_POLICY.limits, volumeCap: u64Max, volumeWindowSlots: 1n },
          },
        },
      ]),
      wallet,
    );
    const bodies: string[] = [];
    const rpc = new RingRpc("http://ring.example", {
      allowInsecureHttp: true,
      fetch: (async (_url: unknown, init?: RequestInit) => {
        bodies.push(String(init?.body));
        const updateId = indexerScalars.hash(verifyRecordUpdate(signed));
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { updateId } }), {
          headers: { "content-type": "application/json" },
        });
      }) as typeof globalThis.fetch,
    });
    await rpc.submitRecordUpdate(signed);
    expect(bodies[0]).toContain('"threshold":0,"cap":18446744073709551615,"cosignAbove":0,');
    expect(bodies[0]).toContain('"volumeCap":18446744073709551615,"volumeWindowSlots":1,');
  });
});

describe("list approval", () => {
  it("signs an update pending list approval byte for byte as the Rust vector and binds its awaited lists", async () => {
    const vector = JSON.parse(
      readFileSync(
        new URL("../../../../../test-vectors/rpc/list_approval_update.json", import.meta.url),
        "utf8",
      ),
    ) as RecordUpdateVector;
    const wallet = await createKeyPairSignerFromPrivateKeyBytes(new Uint8Array(32).fill(7));
    const signed = await signRecordUpdate(
      update(wallet.address, [], recordBit(ListId.allow)),
      wallet,
    );
    expect(decoder.decode(recordUpdateMessage(signed, signed.signer))).toBe(vector.message);
    expect(JSON.stringify(encodeSubmitRecordUpdateRequest(signed))).toBe(vector.wire);
    expect(verifyRecordUpdate(signed)).toEqual(
      indexerScalars.hashBytes(vector.updateId as Parameters<typeof indexerScalars.hashBytes>[0]),
    );
    // A signature pending list approval never verifies as a plain update.
    const plain = { ...signed, update: { ...signed.update, awaitedLists: 0n } };
    expect(() => verifyRecordUpdate(plain)).toThrow();
  });
});

describe("owner private-list revocation", () => {
  const owner = filled(11);
  const listSalt = new Uint8Array(32).fill(0x12) as Bytes32;
  const otherSalt = new Uint8Array(32).fill(0x1d) as Bytes32;
  const zero = new Uint8Array(32) as Bytes32;
  const chain = () => {
    const ownerPkHash = memberOfTag(addressBytes(owner, "owner"));
    const listTag = listTagOf(listSalt);
    return { ownerPkHash, listTag, enrolled: { ownerPkHash, listTag } };
  };
  const refusal = (reason: string) =>
    expect.objectContaining({ code: "RING_ENTRY_INVALID", details: { reason } });

  it("writes the enrolled owner key or refuses missing and mismatched salts", () => {
    const { ownerPkHash, enrolled } = chain();
    expect(privateRevocationKeys({ listSalt }, enrolled)).toEqual([
      { member: privateListKey(ownerPkHash, listSalt), kind: "owner" },
    ]);
    expect(() => privateRevocationKeys({}, enrolled)).toThrowError(refusal("missingListSalt"));
    for (const wrong of [otherSalt, zero])
      expect(() => privateRevocationKeys({ listSalt: wrong }, enrolled)).toThrowError(
        refusal("listSaltMismatch"),
      );
  });

  it("writes no key when the owner has no enrolled listTag", () => {
    const { ownerPkHash } = chain();
    expect(privateRevocationKeys({ listSalt }, { ownerPkHash })).toEqual([]);
    expect(privateRevocationKeys({}, { ownerPkHash })).toEqual([]);
  });

  it("refuses a key, a salt or a tag of another length", () => {
    const { ownerPkHash, enrolled } = chain();
    for (const length of [0, 31, 33]) {
      const bad = new Uint8Array(length) as Bytes32;
      const invalidLength = expect.objectContaining({ code: "INTERFACE_INVALID_LENGTH" });
      expect(() => publicListKey(bad)).toThrowError(invalidLength);
      expect(() => privateListKey(bad, listSalt)).toThrowError(invalidLength);
      expect(() => privateListKey(ownerPkHash, bad)).toThrowError(invalidLength);
      for (const tags of [
        { ...enrolled, ownerPkHash: bad },
        { ...enrolled, listTag: bad },
      ])
        expect(() => privateRevocationKeys({ listSalt }, tags)).toThrowError(invalidLength);
      expect(() => privateRevocationKeys({ listSalt: bad }, enrolled)).toThrowError(invalidLength);
    }
  });
});
