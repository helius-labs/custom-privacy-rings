import { bytesToHex } from "@noble/hashes/utils.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { readFileSync } from "node:fs";

import { address, getAddressEncoder, getBase58Decoder, type Address } from "@solana/kit";
import { describe, expect, it } from "vitest";

import { RingAddress, RingPaymentRequest } from "../../src/crypto/keys/ring-address.js";
import { RingKeyError } from "../../src/crypto/error.js";
import { concatBytes, ZERO_NULLIFIER_PK } from "@heliuslabs/spr/internal";
import {
  KeypairError,
  ShieldedAddress,
  ShieldedKeypair,
  SigningKey,
  ViewingKey,
  X25519PublicKey,
  type Bytes32,
} from "@heliuslabs/spr/keypair";

type ValidCase = Readonly<{
  name: string;
  uri: string;
  recipient: string;
  ring_program_id: string;
  list_salt: string;
  amount: string | null;
  mint: string | null;
  label: string | null;
  tag: string | null;
}>;

type RejectedCase = Readonly<{ name: string; uri: string; error: string }>;

const vectors = JSON.parse(
  readFileSync(
    new URL("../../../../test-vectors/wallet/ring_address.json", import.meta.url),
    "utf8",
  ),
) as Readonly<{ valid: readonly ValidCase[]; rejected: readonly RejectedCase[] }>;

function bytes(value: string): Uint8Array {
  return Uint8Array.from(value.match(/../g)?.map((pair) => Number.parseInt(pair, 16)) ?? []);
}

function rustVariant(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    if (error instanceof KeypairError || error instanceof RingKeyError)
      return error.rustVariant ?? error.code;
    throw error;
  }
  throw new Error("expected a key error");
}

describe("shared ring address vectors (test-vectors/wallet/ring_address.json)", () => {
  it("parses and prints every valid request", () => {
    expect(vectors.valid.length).toBeGreaterThanOrEqual(3);
    for (const vector of vectors.valid) {
      const request = RingPaymentRequest.parse(vector.uri);
      expect(request.toString(), vector.name).toBe(vector.uri);
      expect(bytesToHex(request.address.recipient.toBytes())).toBe(vector.recipient);
      expect(request.address.ringProgramId).toBe(vector.ring_program_id);
      expect(request.amount).toBe(vector.amount === null ? undefined : BigInt(vector.amount));
      expect(request.mint).toBe(vector.mint ?? undefined);
      expect(request.label).toBe(vector.label ?? undefined);
      expect(request.tag).toEqual(vector.tag === null ? undefined : bytes(vector.tag));
      expect(RingAddress.fromBase58(request.address.toBase58()).toBytes()).toEqual(
        request.address.toBytes(),
      );
    }
  });

  it("rejects every malformed request with the Rust variant", () => {
    expect(vectors.rejected.length).toBeGreaterThanOrEqual(16);
    for (const vector of vectors.rejected) {
      expect(
        rustVariant(() => RingPaymentRequest.parse(vector.uri)),
        vector.name,
      ).toBe(vector.error);
    }
  });

  it("builds the fixture request from the wallet keys", () => {
    const vector = vectors.valid.find((row) => row.name === "bare");
    if (vector === undefined) throw new Error("no valid vector");
    const wallet = ShieldedKeypair.fromKeypair(
      SigningKey.fromEd25519Bytes(new Uint8Array(32).fill(7) as Bytes32),
    ).shieldedAddress();
    const ring = address(vector.ring_program_id);
    const viewing = ViewingKey.fromBytes(new Uint8Array(32).fill(0x21) as Bytes32);
    const ringAddress = new RingAddress({
      recipient: ShieldedAddress.fromPublicKeys(
        wallet.signingPublicKey,
        wallet.nullifierPublicKey,
        viewing.publicKey(),
      ),
      ringProgramId: ring,
    });
    const request = new RingPaymentRequest({ address: ringAddress });
    viewing.destroy();
    expect(RingAddress.fromBase58(ringAddress.toBase58()).toBytes()).toEqual(ringAddress.toBytes());
    expect(RingPaymentRequest.parse(request.toString()).toString()).toBe(request.toString());
    expect(bytesToHex(ShieldedAddress.fromBytes(bytes(vector.recipient)).toBytes())).toBe(
      vector.recipient,
    );
  });

  it("encodes static RingAddress without listSalt and carries list_salt on RingPaymentRequest", () => {
    const wallet = ShieldedKeypair.fromKeypair(
      SigningKey.fromEd25519Bytes(new Uint8Array(32).fill(7) as Bytes32),
    ).shieldedAddress();
    const ring = address("9vyTbYGyh3cwxkAQpjjFQGXmdJP6p9B6YcQ5pNuXPNbh");
    const ringAddress = new RingAddress({ recipient: wallet, ringProgramId: ring });
    expect(ringAddress.toBytes()).toHaveLength(135);
    expect(RingAddress.fromBase58(ringAddress.toBase58()).equals(ringAddress)).toBe(true);

    const listSalt = new Uint8Array(32) as Bytes32;
    listSalt[31] = 7;
    const tag = new Uint8Array(32).fill(0x45) as Bytes32;
    const request = new RingPaymentRequest({
      address: ringAddress,
      amount: 42n,
      mint: address("5i1Ty3d3n2c3hYwdeaxkhtgMMSJUCiKYdpZK9TmPc5un"),
      label: "rent",
      tag,
      listSalt,
    });
    const parsed = RingPaymentRequest.parse(request.toString());
    expect(parsed.toString()).toBe(request.toString());
    expect(parsed.listSalt).toEqual(listSalt);
    expect(parsed.tag).toEqual(tag);

    const zero = getBase58Decoder().decode(new Uint8Array(32));
    const encodedSalt = getBase58Decoder().decode(listSalt);
    for (const [query, variant] of [
      [`list_salt=${zero}`, "InvalidRingAddressListSalt"],
      ["list_salt=", "InvalidRingAddressListSalt"],
      [`list_salt=${encodedSalt}&list_salt=${encodedSalt}`, "DuplicateRingPaymentKey"],
    ] as const) {
      expect(
        rustVariant(() => RingPaymentRequest.parse(`zolana:${ringAddress.toBase58()}?${query}`)),
        query,
      ).toBe(variant);
    }

    const zeroKey = ShieldedAddress.fromPublicKeys(
      wallet.signingPublicKey,
      ZERO_NULLIFIER_PK as Bytes32,
      wallet.viewingPublicKey,
    );
    const zeroAddress = new RingAddress({ recipient: zeroKey, ringProgramId: ring });
    expect(rustVariant(() => new RingPaymentRequest({ address: zeroAddress, listSalt }))).toBe(
      "InvalidRingAddressListSalt",
    );
  });

  function freshRingAddress(): RingAddress {
    const wallet = ShieldedKeypair.fromKeypair(
      SigningKey.fromEd25519Bytes(new Uint8Array(32).fill(7) as Bytes32),
    ).shieldedAddress();
    return new RingAddress({
      recipient: wallet,
      ringProgramId: address("9vyTbYGyh3cwxkAQpjjFQGXmdJP6p9B6YcQ5pNuXPNbh"),
    });
  }

  it("prints a bare request and refuses the retired deposit tag key", () => {
    const ringAddress = freshRingAddress();
    const bare = new RingPaymentRequest({ address: ringAddress, amount: 5n });
    expect(RingPaymentRequest.parse(bare.toString()).amount).toBe(5n);
    expect(bare.toString()).toContain("?amount=5");
    expect(new RingPaymentRequest({ address: ringAddress }).toString()).not.toContain("?");
    const tag = `00${"45".repeat(31)}`;
    expect(
      rustVariant(() =>
        RingPaymentRequest.parse(`zolana:${ringAddress.toBase58()}?deposit_tag=${tag}`),
      ),
    ).toBe("UnknownRingPaymentKey");
  });

  it("round-trips every field", () => {
    const ringAddress = freshRingAddress();
    const request = new RingPaymentRequest({
      address: ringAddress,
      amount: (1n << 64n) - 1n,
      mint: address("5i1Ty3d3n2c3hYwdeaxkhtgMMSJUCiKYdpZK9TmPc5un"),
      label: "a=b&c?d/\u00e9 !*'()",
      tag: new Uint8Array(32).fill(0x45) as Bytes32,
    });
    const parsed = RingPaymentRequest.parse(request.toString());
    expect(parsed.toString()).toBe(request.toString());
    expect(parsed.amount).toBe(request.amount);
    expect(parsed.mint).toBe(request.mint);
    expect(parsed.label).toBe(request.label);
    expect(parsed.tag).toEqual(request.tag);
  });

  it("prints the tag last in base58 and refuses one that is not 32 bytes", () => {
    const ringAddress = freshRingAddress();
    const base = `zolana:${ringAddress.toBase58()}`;
    const tag = new Uint8Array(32).fill(0x45) as Bytes32;
    const text = getBase58Decoder().decode(tag);
    const tagged = new RingPaymentRequest({ address: ringAddress, label: "rent", tag });
    expect(tagged.toString()).toBe(`${base}?label=rent&tag=${text}`);
    const short = getBase58Decoder().decode(tag.subarray(1));
    const long = getBase58Decoder().decode(Uint8Array.of(...tag, 1));
    for (const [query, variant] of [
      [`tag=${short}`, "InvalidRingPaymentTag"],
      [`tag=${long}`, "InvalidRingPaymentTag"],
      ["tag=", "InvalidRingPaymentTag"],
      [`tag=${"45".repeat(32)}0`, "InvalidRingPaymentTag"],
      [`tag=${text}&tag=${text}`, "DuplicateRingPaymentKey"],
    ] as const)
      expect(
        rustVariant(() => RingPaymentRequest.parse(`${base}?${query}`)),
        query,
      ).toBe(variant);
    expect(
      rustVariant(
        () => new RingPaymentRequest({ address: ringAddress, tag: tag.subarray(1) as Bytes32 }),
      ),
    ).toBe("InvalidRingPaymentTag");
  });

  it("validates RingAddress and RingPaymentRequest constructor inputs and throws RingKeyError from fromBytes", () => {
    const valid = freshRingAddress();
    const lowOrder = X25519PublicKey.fromBytes(Uint8Array.of(4, 1, ...new Uint8Array(31)));
    const lowRecipient = ShieldedAddress.fromPublicKeys(
      valid.recipient.signingPublicKey,
      valid.recipient.nullifierPublicKey,
      lowOrder,
    );

    expect(
      () => new RingAddress({ recipient: lowRecipient, ringProgramId: valid.ringProgramId }),
    ).toThrow(
      expect.objectContaining({ name: "RingKeyError", code: "KEYPAIR_NON_CONTRIBUTORY_KEY" }),
    );
    const badRecipient: unknown = { notAddress: true };
    expect(
      () =>
        new RingAddress({
          recipient: badRecipient as ShieldedAddress,
          ringProgramId: valid.ringProgramId,
        }),
    ).toThrow(expect.objectContaining({ name: "RingKeyError", code: "KEYPAIR_INVALID_LENGTH" }));
    expect(
      () =>
        new RingAddress({
          recipient: valid.recipient,
          ringProgramId: "not-a-solana-address" as Address,
        }),
    ).toThrow(
      expect.objectContaining({
        name: "RingKeyError",
        code: "KEYPAIR_INVALID_RING_ADDRESS_BASE58",
      }),
    );

    const body = concatBytes(
      lowRecipient.toBytes(),
      new Uint8Array(getAddressEncoder().encode(valid.ringProgramId)),
    );
    const checksum = sha256(
      concatBytes(new TextEncoder().encode("zolana/ring-addr"), body),
    ).subarray(0, 4);
    const rawLowOrder = concatBytes(body, checksum);
    expect(() => RingAddress.fromBytes(rawLowOrder)).toThrow(RingKeyError);
    expect(() => RingAddress.fromBytes(rawLowOrder)).toThrow(
      expect.objectContaining({ code: "KEYPAIR_NON_CONTRIBUTORY_KEY" }),
    );

    const badAddress: unknown = { notRingAddress: true };
    expect(() => new RingPaymentRequest({ address: badAddress as RingAddress })).toThrow(
      expect.objectContaining({ name: "RingKeyError", code: "KEYPAIR_INVALID_LENGTH" }),
    );
    const badLabel: unknown = 123;
    expect(() => new RingPaymentRequest({ address: valid, label: badLabel as string })).toThrow(
      expect.objectContaining({ name: "RingKeyError", code: "KEYPAIR_INVALID_RING_PAYMENT_LABEL" }),
    );
    expect(() => new RingPaymentRequest({ address: valid, label: "\uD800" })).toThrow(
      expect.objectContaining({ name: "RingKeyError", code: "KEYPAIR_INVALID_RING_PAYMENT_LABEL" }),
    );
    expect(
      () =>
        new RingPaymentRequest({
          address: valid,
          mint: `${valid.ringProgramId}&amount=1` as Address,
        }),
    ).toThrow(
      expect.objectContaining({ name: "RingKeyError", code: "KEYPAIR_INVALID_RING_PAYMENT_MINT" }),
    );
  });
});
