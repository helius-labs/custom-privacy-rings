import { readFileSync } from "node:fs";

import {
  createKeyPairSignerFromPrivateKeyBytes,
  getBase58Decoder,
  getBase64Encoder,
  type Address,
} from "@solana/kit";
import { describe, expect, it, vi } from "vitest";

import { initializePoseidon } from "@heliuslabs/spr";
import {
  Writer,
  ZERO_NULLIFIER_PK,
  addressBytes,
  splInterfaceWithBump,
} from "@heliuslabs/spr/internal";
import { TransactWithdrawal, type Bytes31, type Bytes32 } from "@heliuslabs/spr/interface";
import {
  NullifierKey,
  ShieldedAddress,
  ShieldedKeypair,
  SigningKey,
  ViewingKey,
} from "@heliuslabs/spr/keypair";
import {
  AssetRegistry,
  ProofInputUtxo,
  SOL_MINT,
  Utxo,
  createExternalData,
  createProofOutput,
} from "@heliuslabs/spr/transaction";

import { SecretReader } from "../../../src/protocol/codec/secret-reader.js";
import { AnonymousPlan } from "../../../src/protocol/transaction/anonymous-plan.js";
import {
  decodeRelayProofInputs,
  depositRequestDigest,
  encodeRelayMergeInputs,
  encodeRelayProofInputs,
  mergeRequestDigest,
  relayLegs,
  writeRelayListSalts,
  type RelayProofInputs,
  type RelayRail,
} from "../../../src/protocol/ring-rpc/relay-proof-inputs.js";
import { relayRequestAttestation, signMessage } from "../../../src/rpc/ring-rpc.js";

await initializePoseidon();

const base58 = getBase58Decoder();

function filled(byte: number, length = 32): Uint8Array {
  return new Uint8Array(length).fill(byte);
}

function address(byte: number): Address {
  return base58.decode(filled(byte)) as Address;
}

function ownerSpend() {
  const owner = ShieldedKeypair.fromKeypair(SigningKey.fromEd25519Bytes(filled(5) as Bytes32));
  const sender = owner.shieldedAddress();
  const ring = address(6);
  const utxo = new Utxo({
    owner: sender.signingPublicKey,
    asset: SOL_MINT,
    amount: 900n,
    blinding: filled(11) as Bytes32,
    ringProgramId: ring,
  });
  const utxoHash = utxo.proofInput(sender.nullifierPublicKey, 4).hash();
  const spend = new ProofInputUtxo({
    utxo,
    nullifierPublicKey: sender.nullifierPublicKey,
    nullifier: utxo.nullifier(utxoHash, owner.nullifierKey()),
    treeId: 4,
  });
  return { owner, sender, ring, spend };
}

function anonymousPayload() {
  const vector = JSON.parse(
    readFileSync(
      new URL("../../../../../test-vectors/rpc/relay_proof_inputs.json", import.meta.url),
      "utf8",
    ),
  ) as { proofInputs: string };
  const { owner, sender, ring, spend } = ownerSpend();
  const txViewingKey = ViewingKey.fromBytes(filled(13) as Bytes32);
  const recipient = address(14);
  const proofInputs: RelayProofInputs = {
    rail: {
      kind: "anonymous",
      plan: AnonymousPlan.fromRecipients([owner.viewingPublicKey()]),
      ownerExposed: false,
    },
    ringProgramId: ring,
    sender,
    nullifierKey: owner.nullifierKey(),
    txViewingKey,
    inputs: [spend, ProofInputUtxo.dummy(filled(27) as Bytes32, 4)],
    leafIndexes: [17n, 0n],
    outputs: [
      createProofOutput({
        ownerAddress: sender,
        asset: SOL_MINT,
        amount: 800n,
        blinding: filled(12) as Bytes32,
        ringProgramId: ring,
      }),
    ],
    externalData: createExternalData({
      interfaceTransfers: [
        {
          kind: "sol",
          isDeposit: false,
          amount: 100n,
          userSolAccount: recipient,
        },
      ],
      txViewingPublicKey: txViewingKey.publicKey(),
      salt: filled(15, 16) as never,
      outputs: [
        {
          utxoHash: filled(16) as Bytes32,
          ownerTag: { kind: "inline", value: filled(17) as Bytes32 },
          data: Uint8Array.of(18, 19),
        },
      ],
      resolvedOwnerTags: [filled(20) as Bytes32],
      messages: [{ viewTag: filled(21) as Bytes32, data: Uint8Array.of(22) }],
    }),
    interfaceTransferAccounts: [TransactWithdrawal.sol({ recipient })],
    blindingSeed: filled(28) as Bytes32,
    outputTreeId: 4,
    wideOwners: false,
    assets: new AssetRegistry(),
    listSalts: [],
    coOwners: [],
  };
  const wire = new Uint8Array(getBase64Encoder().encode(vector.proofInputs));
  return { proofInputs, wire, spend, recipient };
}

describe("relay proof inputs", () => {
  it("preserves caller-owned relay bytes when it clears decoded secrets", async () => {
    const { wire } = anonymousPayload();
    const input = Buffer.from(wire);
    await decodeRelayProofInputs(input, new AssetRegistry());
    expect(new Uint8Array(input)).toEqual(wire);
  });

  it("refuses noncanonical encodings of the transaction viewing scalar", async () => {
    const { wire, proofInputs } = anonymousPayload();
    const scalar = proofInputs.txViewingKey.secretBytes();
    const start = Buffer.from(wire).indexOf(scalar);
    expect(start).toBeGreaterThanOrEqual(0);
    for (const [byte, bit] of [
      [0, 1],
      [31, 0x40],
      [31, 0x80],
    ] as const) {
      const alias = wire.slice();
      alias[start + byte] = (alias[start + byte] ?? 0) ^ bit;
      await expect(decodeRelayProofInputs(alias, new AssetRegistry())).rejects.toMatchObject({
        code: "RING_AUDIT_NONCANONICAL_KEY",
      });
    }
  });

  it("names the sender's and other owners' salts, a zero-key salt left out", () => {
    const { sender } = ownerSpend();
    const senderOwner = sender.signingPublicKey.ownerProofInputHash();
    const owner = filled(70) as Bytes32;
    const salt = filled(71) as Bytes32;
    const written = writeRelayListSalts(new Writer(), [
      { owner: senderOwner, salt },
      { owner, salt },
      { owner: filled(72) as Bytes32, salt: filled(0) as Bytes32 },
    ]).finish();
    // Ring RPC reads every salt it screens from the payload, the sender's too.
    expect(written).toEqual(Uint8Array.of(2, ...senderOwner, ...salt, ...owner, ...salt));
  });

  it("encodes the anonymous payload byte for byte as the Rust vector and derives its spend on decode", async () => {
    const { proofInputs, wire, spend, recipient } = anonymousPayload();
    expect(encodeRelayProofInputs(proofInputs)).toEqual(wire);
    const read = await decodeRelayProofInputs(wire, new AssetRegistry());
    expect(read.inputs[0]?.nullifier()).toEqual(spend.nullifier());
    expect(encodeRelayProofInputs(read)).toEqual(wire);
    expect(read.approvalBlinder).toBeUndefined();

    const blinder = filled(29) as Bytes32;
    const disclosed = encodeRelayProofInputs({ ...proofInputs, approvalBlinder: blinder });
    expect(disclosed).toEqual(Uint8Array.of(...wire.subarray(0, -1), 1, ...blinder));
    expect((await decodeRelayProofInputs(disclosed, new AssetRegistry())).approvalBlinder).toEqual(
      blinder,
    );
    const badTag = wire.slice();
    badTag[badTag.length - 1] = 2;
    await expect(decodeRelayProofInputs(badTag, new AssetRegistry())).rejects.toMatchObject({
      code: "RING_RELAY_PROOF_INPUTS",
    });
    const badWideOwners = wire.slice();
    badWideOwners[badWideOwners.length - 3] = 2;
    await expect(decodeRelayProofInputs(badWideOwners, new AssetRegistry())).rejects.toMatchObject({
      code: "RING_RELAY_PROOF_INPUTS",
      details: { reason: "wideOwners" },
    });

    const anonymous = proofInputs.rail as Extract<RelayRail, { kind: "anonymous" }>;
    const exposed = await decodeRelayProofInputs(
      encodeRelayProofInputs({ ...proofInputs, rail: { ...anonymous, ownerExposed: true } }),
      new AssetRegistry(),
    );
    expect(exposed.rail).toMatchObject({ kind: "anonymous", ownerExposed: true });
    expect(read.rail).toMatchObject({ kind: "anonymous", ownerExposed: false });

    const { plan } = anonymous;
    const delegated = await decodeRelayProofInputs(
      encodeRelayProofInputs({
        ...proofInputs,
        rail: { kind: "delegate", delegate: recipient, plan },
      }),
      new AssetRegistry(),
    );
    expect(delegated.rail).toMatchObject({ kind: "delegate", delegate: recipient });
    const plainPlan = (delegated.rail as Extract<RelayRail, { kind: "delegate" }>).plan;
    expect(plainPlan?.payments.map((payment) => payment.recipient.toBytes())).toEqual(
      plan.payments.map((payment) => payment.recipient.toBytes()),
    );
    const planless = await decodeRelayProofInputs(
      encodeRelayProofInputs({ ...proofInputs, rail: { kind: "delegate", delegate: recipient } }),
      new AssetRegistry(),
    );
    expect(planless.rail).toEqual({ kind: "delegate", delegate: recipient });
  });

  describe("deposit legs", () => {
    const funder = address(30);
    const mint = address(31);
    const tokenAuthority = address(32);
    const userTokenAccount = address(33);
    const tokenProgram = address(34);
    const funded = async (): Promise<RelayProofInputs> => {
      const { proofInputs } = anonymousPayload();
      const [splTokenInterface, splInterfaceBump] = await splInterfaceWithBump(mint);
      return {
        ...proofInputs,
        externalData: proofInputs.externalData.withInterfaceTransfers([
          { kind: "sol", isDeposit: true, amount: 7n, userSolAccount: funder },
          {
            kind: "spl",
            mint,
            isDeposit: true,
            amount: 8n,
            tokenAccount: userTokenAccount,
            splInterfaceBump,
          },
        ]),
        interfaceTransferAccounts: [
          TransactWithdrawal.sol({ recipient: funder }),
          {
            kind: "splDeposit",
            mint,
            splTokenInterface,
            tokenAuthority,
            userTokenAccount,
            tokenProgram,
          },
        ],
      };
    };

    it("writes each leg in the Rust `LegWire` layout and reads it back", async () => {
      const { wire, recipient } = anonymousPayload();
      const withdrawal = new Writer()
        .u8(1, "legs")
        .u8(0, "tag")
        .u64(100n, "amount")
        .bytes(addressBytes(recipient), 32, "recipient")
        .finish();
      const at = Buffer.from(wire).indexOf(withdrawal);
      expect(at).toBeGreaterThan(0);
      const legs = new Writer()
        .u8(2, "legs")
        .u8(2, "tag")
        .u64(7n, "amount")
        .bytes(addressBytes(funder), 32, "funder")
        .u8(3, "tag")
        .bytes(addressBytes(mint), 32, "mint")
        .u64(8n, "amount")
        .bytes(addressBytes(tokenAuthority), 32, "tokenAuthority")
        .bytes(addressBytes(userTokenAccount), 32, "userTokenAccount")
        .bytes(addressBytes(tokenProgram), 32, "tokenProgram")
        .finish();
      const input = await funded();
      const encoded = encodeRelayProofInputs(input);
      expect(encoded).toEqual(
        Uint8Array.of(...wire.subarray(0, at), ...legs, ...wire.subarray(at + withdrawal.length)),
      );
      const read = await decodeRelayProofInputs(encoded, new AssetRegistry());
      expect(read.externalData.interfaceTransfers).toEqual(input.externalData.interfaceTransfers);
      expect(read.interfaceTransferAccounts).toEqual(input.interfaceTransferAccounts);
      expect(encodeRelayProofInputs(read)).toEqual(encoded);
    });

    it("refuses a leg whose accounts name another funder, mint or direction", async () => {
      const input = await funded();
      const [sol, spl] = input.interfaceTransferAccounts;
      if (sol === undefined || spl?.kind !== "splDeposit") throw new Error("two legs");
      const refusesAt = (index: number, accounts: RelayProofInputs["interfaceTransferAccounts"]) =>
        expect(() =>
          encodeRelayProofInputs({ ...input, interfaceTransferAccounts: accounts }),
        ).toThrow(
          expect.objectContaining({
            code: "RING_RELAY_PROOF_INPUTS",
            details: { reason: "settlement", index },
          }),
        );
      refusesAt(0, [TransactWithdrawal.sol({ recipient: mint }), spl]);
      refusesAt(1, [sol, { ...spl, mint: funder }]);
      refusesAt(1, [sol, { ...spl, userTokenAccount: funder }]);
      refusesAt(1, [
        sol,
        TransactWithdrawal.spl({
          mint,
          splTokenInterface: spl.splTokenInterface,
          recipientTokenAccount: userTokenAccount,
          tokenProgram,
        }),
      ]);
      refusesAt(1, [sol]);
    });

    it("refuses a leg tag past the deposits", async () => {
      const encoded = encodeRelayProofInputs(await funded());
      const tag = Buffer.from(encoded).indexOf(
        Uint8Array.of(2, ...new Writer().u64(7n, "amount").finish(), ...addressBytes(funder)),
      );
      const forged = encoded.slice();
      forged[tag] = 4;
      await expect(decodeRelayProofInputs(forged, new AssetRegistry())).rejects.toMatchObject({
        code: "RING_RELAY_PROOF_INPUTS",
      });
    });
  });

  it("encodes the merge payload byte for byte as the Rust vector", () => {
    const vector = JSON.parse(
      readFileSync(
        new URL("../../../../../test-vectors/rpc/relay_merge_inputs.json", import.meta.url),
        "utf8",
      ),
    ) as { proofInputs: string };
    const { owner, sender, ring, spend } = ownerSpend();
    const encoded = encodeRelayMergeInputs({
      ringProgramId: ring,
      sender,
      nullifierKey: owner.nullifierKey(),
      inputs: [spend],
      leafIndexes: [17n],
      assets: new AssetRegistry(),
    });
    expect(encoded).toEqual(new Uint8Array(getBase64Encoder().encode(vector.proofInputs)));

    const zeroSender = ShieldedAddress.fromPublicKeys(
      sender.signingPublicKey,
      ZERO_NULLIFIER_PK as Bytes32,
      sender.viewingPublicKey,
    );
    const zeroNullifierKey = NullifierKey.fromSecret(new Uint8Array(31) as Bytes31);
    expect(() =>
      encodeRelayMergeInputs({
        ringProgramId: ring,
        sender: zeroSender,
        nullifierKey: zeroNullifierKey,
        inputs: [],
        leafIndexes: [],
        assets: new AssetRegistry(),
      }),
    ).toThrow(
      expect.objectContaining({
        code: "RING_RELAY_PROOF_INPUTS",
        details: { reason: "nullifierKey" },
      }),
    );
  });

  it("clears private fields allocated before a trailing byte invalidates the relay", async () => {
    const { proofInputs } = anonymousPayload();
    const encoded = encodeRelayProofInputs({
      ...proofInputs,
      listSalts: [{ owner: filled(7) as Bytes32, salt: filled(8) as Bytes32 }],
      approvalBlinder: filled(9) as Bytes32,
    });
    const names = [
      "input.blinding",
      "output.blinding",
      "blindingSeed",
      "listSalts.salt",
      "approvalBlinder",
    ];
    const reads = vi.spyOn(SecretReader.prototype, "bytes");
    try {
      await expect(
        decodeRelayProofInputs(Uint8Array.of(...encoded, 0), proofInputs.assets),
      ).rejects.toThrow();
      for (const name of names) {
        const fields = reads.mock.calls.flatMap(([length, label], index) =>
          length === 32 && label === name ? [reads.mock.results[index]!.value as Uint8Array] : [],
        );
        expect(fields.length, name).toBeGreaterThan(0);
        expect(
          fields.every((field) => field.every((byte) => byte === 0)),
          name,
        ).toBe(true);
      }
    } finally {
      reads.mockRestore();
    }
  });

  it("destroys allocated keys when decodeRelayProofInputs fails partway through", async () => {
    const { wire } = anonymousPayload();
    const withCoOwnerAndBadBlinder = Uint8Array.of(
      ...wire.subarray(0, -2),
      1,
      ...filled(41, 32),
      ...filled(42, 31),
      2,
    );
    const destroyNullifier = vi.spyOn(NullifierKey.prototype, "destroy");
    const destroyViewing = vi.spyOn(ViewingKey.prototype, "destroy");
    try {
      await expect(
        decodeRelayProofInputs(withCoOwnerAndBadBlinder, new AssetRegistry()),
      ).rejects.toMatchObject({
        code: "RING_RELAY_PROOF_INPUTS",
      });
      expect(destroyNullifier).toHaveBeenCalledTimes(2);
      expect(destroyViewing).toHaveBeenCalledTimes(1);
    } finally {
      destroyNullifier.mockRestore();
      destroyViewing.mockRestore();
    }
  });

  it("reads and writes the Rust deposit rail vector byte for byte", async () => {
    const vector = JSON.parse(
      readFileSync(
        new URL("../../../../../test-vectors/rpc/relay_deposit_proof_inputs.json", import.meta.url),
        "utf8",
      ),
    ) as { proofInputs: string };
    const wire = new Uint8Array(getBase64Encoder().encode(vector.proofInputs));
    const read = await decodeRelayProofInputs(wire, new AssetRegistry());
    expect(read.rail).toMatchObject({ kind: "deposit", plan: expect.anything() });
    expect(read.inputs.every((spent) => spent.isDummy())).toBe(true);
    expect(encodeRelayProofInputs(read)).toEqual(wire);
  });

  it("writes the deposit rail as tag 3, its plan exactly on an anonymous ring", async () => {
    const { proofInputs } = anonymousPayload();
    const { plan } = proofInputs.rail as Extract<RelayRail, { kind: "anonymous" }>;
    for (const rail of [{ kind: "deposit" } as const, { kind: "deposit", plan } as const]) {
      const wire = encodeRelayProofInputs({ ...proofInputs, rail });
      expect(wire[0]).toBe(3);
      expect(wire[1]).toBe(rail.plan === undefined ? 0 : 1);
      const read = await decodeRelayProofInputs(wire, new AssetRegistry());
      expect(read.rail.kind).toBe("deposit");
      expect(encodeRelayProofInputs(read)).toEqual(wire);
    }
  });
});

describe("relay_request_attestation.json", () => {
  type Signed = { message: string; signature: string };
  const read = (name: string) =>
    JSON.parse(
      readFileSync(new URL(`../../../../../test-vectors/rpc/${name}`, import.meta.url), "utf8"),
    ) as unknown;
  const vector = read("relay_request_attestation.json") as {
    deposit: Signed & { proofInputs: string };
    merge: Signed;
  };
  const target = {
    cluster: filled(1) as Bytes32,
    service: address(2),
    ringProgramId: address(6),
  };
  const bytes = (encoded: string) => new Uint8Array(getBase64Encoder().encode(encoded));
  const signed = async (seed: number, message: Uint8Array) => {
    const signer = await createKeyPairSignerFromPrivateKeyBytes(filled(seed));
    return { signer, signature: base58.decode(await signMessage(signer, message)) };
  };

  it("writes the funder's text and signature byte for byte as Rust", async () => {
    const payload = bytes(vector.deposit.proofInputs);
    const decoded = await decodeRelayProofInputs(payload, new AssetRegistry());
    const funder = await createKeyPairSignerFromPrivateKeyBytes(filled(8));
    const message = relayRequestAttestation({
      target,
      signer: funder.address,
      request: {
        kind: "deposit",
        digest: depositRequestDigest(payload),
        legs: relayLegs(decoded.externalData.interfaceTransfers),
      },
    });
    expect(new TextDecoder().decode(message)).toBe(vector.deposit.message);
    expect((await signed(8, message)).signature).toBe(vector.deposit.signature);
  });

  it("writes the merge owner's text and signature byte for byte as Rust", async () => {
    const payload = bytes((read("relay_merge_inputs.json") as { proofInputs: string }).proofInputs);
    const owner = await createKeyPairSignerFromPrivateKeyBytes(filled(5));
    const message = relayRequestAttestation({
      target,
      signer: owner.address,
      request: { kind: "merge", digest: mergeRequestDigest(payload) },
    });
    expect(new TextDecoder().decode(message)).toBe(vector.merge.message);
    expect((await signed(5, message)).signature).toBe(vector.merge.signature);
  });

  it("refuses a malformed signer, mint, amount or digest", () => {
    const request = (overrides: Readonly<Record<string, unknown>>) => () =>
      relayRequestAttestation({
        target,
        signer: address(8),
        request: {
          kind: "deposit",
          digest: filled(3) as Bytes32,
          legs: [{ isDeposit: true, mint: SOL_MINT, amount: 1n }],
        },
        ...overrides,
      } as Parameters<typeof relayRequestAttestation>[0]);
    expect(request({})).not.toThrow();
    expect(request({ signer: "not an address" })).toThrow();
    expect(
      request({
        request: {
          kind: "deposit",
          digest: filled(3),
          legs: [{ isDeposit: true, mint: "x", amount: 1n }],
        },
      }),
    ).toThrow();
    expect(
      request({
        request: {
          kind: "deposit",
          digest: filled(3),
          legs: [{ isDeposit: true, mint: SOL_MINT, amount: -1n }],
        },
      }),
    ).toThrow();
    expect(request({ request: { kind: "merge", digest: filled(3, 31) } })).toThrow();
  });
});
