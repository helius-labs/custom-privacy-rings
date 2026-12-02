import { address, generateKeyPairSigner, type Address } from "@solana/kit";
import { beforeAll, describe, expect, it, vi } from "vitest";

import { readFileSync } from "node:fs";

import { initializePoseidon } from "@heliuslabs/spr";
import {
  BN254_SCALAR_ORDER,
  Reader,
  SYSTEM_PROGRAM,
  Writer,
  ZERO_32,
  ZERO_NULLIFIER_PK,
  addressBytes,
  bigIntBytes,
  hashBytes,
} from "@heliuslabs/spr/internal";
import type { Bytes32, Bytes33, Bytes64 } from "@heliuslabs/spr/interface";
import { ShieldedKeypair, SigningKey, X25519Keypair } from "@heliuslabs/spr/keypair";
import { hexToBytes } from "@noble/hashes/utils.js";

import { ownedAccount, ringPolicyData } from "../../helpers/ring-accounts.js";
import { ringIdField } from "../../../src/crypto/derivation/ring-stream.js";
import { listTagOf } from "../../../src/crypto/keys/list-salt.js";
import {
  APPLY_ENROLLMENTS_TAG,
  CANCEL_ENROLLMENT_INTENT_TAG,
  SUBMIT_ENROLLMENT_INTENT_TAG,
  applyEnrollmentsInstruction,
  cancelEnrollmentIntentInstruction,
  checkEnrollment,
  enrollBatchInstruction,
  enrollmentRequest,
  enrollmentState,
  fetchEnrollmentIntent,
  ownerGrantInstruction,
  proveEnrollment,
  submitEnrollmentIntentInstruction,
  type EnrollmentSeal,
  type EnrollmentState,
} from "../../../src/operations/management/enrollment.js";
import {
  APPLY_ENROLLMENTS_IX_DATA_SIZE,
  ENROLLMENT_INTENT_DISCRIMINATOR,
  ENROLLMENT_INTENT_PAYLOAD_LEN,
} from "../../../src/protocol/codec/storage-writes.js";
import {
  ENROLLMENT_BATCH,
  EnrollmentKind,
  encodeEnrollmentChange,
  encodeEnrollmentRecord,
} from "../../../src/protocol/ring-rpc/enrollment-write.js";
import { RingInstructionTag } from "../../../src/protocol/transaction/instruction-tag.js";
import {
  TRACKING_CAPACITY,
  TRACKING_QUAD_HEIGHT,
} from "../../../src/protocol/membership/tracking.js";
import { RingError } from "../../../src/protocol/error.js";
import { memberOfTag } from "../../../src/protocol/membership/policy.js";
import {
  TRACKING_EMPTY_ROOT,
  TRACKING_ROOT_HISTORY,
  TRACKING_SENTINEL,
  decodeOwnerGrant,
  decodeTrackingRegistry,
  trackingEntryHash,
  trackingEntryOf,
  trackingRotationOf,
  trackingRecordHash,
  verifyTrackingOpening,
  viewingKeyHash,
  type TrackingRecord,
} from "../../../src/protocol/membership/tracking.js";
import {
  enrollmentIntentAddress,
  ownerGrantPda,
  ringAuthAddress,
  ringPolicyAddress,
  ringPolicyPda,
  STORAGE_PROGRAM_ID,
} from "../../../src/protocol/pda/index.js";
import { registerKeyStatementHash } from "../../../src/protocol/proof/statement.js";
import type { RegisterKeyProofRequest } from "../../../src/protocol/proof/ring-proof-requests.js";
import { poseidon } from "@heliuslabs/spr/internal";
import type { FixtureTrackingEntry } from "../../helpers/member-registry.js";
import { ringTrackingClient, trackingClient } from "../../helpers/tracking-client.js";

const REGISTRY = address("Stor111111111111111111111111111111111111111");
const OWNER = address("Cura111111111111111111111111111111111111111");
const RING = address("9vyTbYGyh3cwxkAQpjjFQGXmdJP6p9B6YcQ5pNuXPNbh");
const field = (value: number): Bytes32 => new Uint8Array(32).fill(value) as Bytes32;
const PROOF = new Uint8Array(192).fill(5);
const VIEWING_U = field(0x15);

const SEAL: EnrollmentSeal = Object.freeze({
  nullifierPk: field(0x11),
  listTag: field(0x12),
  ephU: field(0x13),
  ciphertext: new Uint8Array(64).fill(0x14) as Bytes64,
});

function stored(): EnrollmentState {
  return { root: field(0x01), record: TRACKING_SENTINEL, seal: SEAL, viewingU: VIEWING_U, seq: 0n };
}

/** `owner`'s leaf as an applied `SEAL` enrollment would insert it. */
function sealedEntry(owner: Address, viewingU: Bytes32 = VIEWING_U): FixtureTrackingEntry {
  return {
    member: memberOfTag(addressBytes(owner, "owner")),
    nullifierPk: SEAL.nullifierPk,
    ctHash: hashBytes(SEAL.ciphertext) as Bytes32,
    listTag: SEAL.listTag,
    viewingHash: viewingKeyHash(viewingU, 0n),
    seal: {
      owner,
      viewingU,
      seq: 0n,
      ephPk: Uint8Array.of(4, ...SEAL.ephU),
      ciphertext: SEAL.ciphertext,
    },
  };
}

/** The ring pinning `REGISTRY`, its tree holding `applied`. */
function ringClient(applied: readonly FixtureTrackingEntry[] = []) {
  return ringTrackingClient(RING, REGISTRY, [...applied]);
}

beforeAll(initializePoseidon);

describe("checkEnrollment", () => {
  it("passes a first enrollment and refuses an owner a root already holds", () => {
    expect(() => checkEnrollment({ seal: SEAL, stored: undefined })).not.toThrow();
    expect(() => checkEnrollment({ seal: SEAL, stored: stored() })).toThrow(
      "RING_ALREADY_ENROLLED",
    );
  });

  it("refuses the zero key before the owner signs", () => {
    expect(() =>
      checkEnrollment({
        seal: { ...SEAL, nullifierPk: ZERO_NULLIFIER_PK as Bytes32 },
        stored: undefined,
      }),
    ).toThrow("RING_ENROLLMENT_ZERO_KEY");
  });
});

describe("tracking accounts", () => {
  it("decodes a registry of its authority and 128 roots and refuses a next index past the tree", () => {
    const data = new Uint8Array(106 + 48 * TRACKING_ROOT_HISTORY);
    expect(data).toHaveLength(6250);
    data[0] = 3;
    data.set(addressBytes(OWNER, "authority"), 1);
    data.set(field(0x21), 33);
    data.set(X25519Keypair.generate().publicKey().toBytes(), 65);
    const nextIndex = (value: bigint) => new DataView(data.buffer).setBigUint64(98, value, true);
    nextIndex(1n);
    data.set(TRACKING_EMPTY_ROOT, 106);
    data.set(field(0x22), 106 + 48 * (TRACKING_ROOT_HISTORY - 1));
    const decoded = decodeTrackingRegistry(data);
    expect(decoded.authority).toBe(OWNER);
    expect(decoded.ringId).toEqual(field(0x21));
    expect(decoded.nextIndex).toBe(1n);
    expect(decoded.roots).toHaveLength(TRACKING_ROOT_HISTORY);
    expect(decoded.roots[0]?.hash).toEqual(TRACKING_EMPTY_ROOT);
    expect(decoded.roots[1]).toBeUndefined();
    expect(decoded.roots[TRACKING_ROOT_HISTORY - 1]?.hash).toEqual(field(0x22));
    // A full tree's next index is its capacity, the u64 field holds no index past it.
    nextIndex(TRACKING_CAPACITY);
    expect(decodeTrackingRegistry(data).nextIndex).toBe(1n << 32n);
    nextIndex(TRACKING_CAPACITY + 1n);
    expect(() => decodeTrackingRegistry(data)).toThrow("RING_TRACKING_INVALID");
    nextIndex(0n);
    expect(() => decodeTrackingRegistry(data)).toThrow("RING_TRACKING_INVALID");
    expect(() => decodeTrackingRegistry(data.subarray(0, 6218))).toThrow("RING_TRACKING_INVALID");
  });

  it("binds the proven bit and the viewing key in the entry hash", () => {
    const entry = trackingEntryOf({
      member: field(0x05),
      nullifierPk: SEAL.nullifierPk,
      listTag: SEAL.listTag,
      viewingU: VIEWING_U,
      ciphertext: SEAL.ciphertext,
    });
    expect(entry.proven).toBe(true);
    expect(entry.ctHash).toEqual(hashBytes(SEAL.ciphertext));
    expect(entry.viewingHash).toEqual(viewingKeyHash(VIEWING_U, 0n));
    expect(trackingEntryHash({ ...entry, proven: false })).not.toEqual(trackingEntryHash(entry));
    expect(trackingEntryHash({ ...entry, viewingHash: field(0x01) })).not.toEqual(
      trackingEntryHash(entry),
    );
  });

  it("decodes an owner grant and rejects non-boolean active bytes", () => {
    const data = new Uint8Array(2);
    data[0] = 5;
    data[1] = 1;
    expect(decodeOwnerGrant(data).active).toBe(true);
    data[1] = 0;
    expect(decodeOwnerGrant(data).active).toBe(false);
    for (const bad of [2, 255]) {
      data[1] = bad;
      expect(() => decodeOwnerGrant(data)).toThrow("RING_TRACKING_INVALID");
    }
  });
});

describe("tracking openings", () => {
  const paths = () => {
    const zeros: Bytes32[] = [ZERO_32];
    for (let level = 0; level < TRACKING_QUAD_HEIGHT; level += 1) {
      const below = zeros[level] as Bytes32;
      zeros.push(poseidon([below, below, below, below]) as Bytes32);
    }
    return zeros;
  };

  /** The tree holding only `leaf` at index 0. */
  function single(leaf: TrackingRecord) {
    const zeros = paths();
    const siblings = zeros.slice(0, TRACKING_QUAD_HEIGHT).map((zero) => [zero, zero, zero]);
    let root = trackingRecordHash(leaf);
    for (const level of siblings) root = poseidon([root, ...level]) as Bytes32;
    return { root, path: { index: 0, siblings } };
  }

  it("folds the sentinel to the registry's first root", () => {
    expect(single(TRACKING_SENTINEL).root).toEqual(TRACKING_EMPTY_ROOT);
  });

  it("proves absence through the low row and refuses a member outside it", () => {
    const { root, path } = single(TRACKING_SENTINEL);
    expect(
      verifyTrackingOpening({ kind: "absent", low: TRACKING_SENTINEL, path }, root, field(0x05)),
    ).toBeUndefined();
    const member = field(0x05);
    const low = { ...TRACKING_SENTINEL, next: field(0x04) };
    const short = single(low);
    expect(() =>
      verifyTrackingOpening({ kind: "absent", low, path: short.path }, short.root, member),
    ).toThrow("RING_TRACKING_INVALID");
  });

  it("returns a present row only under its own root and member", () => {
    const record = { ...TRACKING_SENTINEL, member: field(0x05), revision: 2n };
    const { root, path } = single(record);
    expect(verifyTrackingOpening({ kind: "present", record, path }, root, field(0x05))).toEqual(
      record,
    );
    expect(() =>
      verifyTrackingOpening({ kind: "present", record, path }, field(0x06), field(0x05)),
    ).toThrow("RING_TRACKING_INVALID");
    expect(() =>
      verifyTrackingOpening({ kind: "present", record, path }, root, field(0x06)),
    ).toThrow("RING_TRACKING_INVALID");
  });
  it("refuses a member outside the range the sentinel brackets", () => {
    const { root, path } = single(TRACKING_SENTINEL);
    for (const member of [
      ZERO_32,
      bigIntBytes(BN254_SCALAR_ORDER - 1n) as Bytes32,
      bigIntBytes(BN254_SCALAR_ORDER) as Bytes32,
    ]) {
      expect(() =>
        verifyTrackingOpening({ kind: "absent", low: TRACKING_SENTINEL, path }, root, member),
      ).toThrow("RING_MEMBER_REGISTRY_INVALID");
    }
  });
});

describe("enrollment requests", () => {
  it("lays out an Enroll change as kind 0, record and proof under the ring's registry", async () => {
    const first = await enrollmentRequest(
      { ringProgramId: RING, owner: OWNER, seal: SEAL, viewingU: VIEWING_U, proof: PROOF },
      await ringClient(),
    );
    expect(first).toMatchObject({ ring: RING, registry: REGISTRY, owner: OWNER });
    const change = encodeEnrollmentChange(first.change);
    expect(change).toHaveLength(385);
    const data = new Reader(change);
    expect(data.u8("kind")).toBe(0);
    expect(data.bytes(32, "nullifierPk")).toEqual(SEAL.nullifierPk);
    expect(data.bytes(32, "listTag")).toEqual(SEAL.listTag);
    expect(data.bytes(32, "viewingU")).toEqual(VIEWING_U);
    expect(data.bytes(32, "ephU")).toEqual(SEAL.ephU);
    expect(data.bytes(64, "ciphertext")).toEqual(SEAL.ciphertext);
    expect(data.bytes(192, "proof")).toEqual(PROOF);
    data.done();
  });

  it("builds SubmitEnrollmentIntent, CancelEnrollmentIntent, ApplyEnrollments, and EnrollBatch instructions", async () => {
    const payer = address("29d2S7vB453rNYFdR5Ycwt7y9haRT5fwVwL9zTmBhfV2");
    const writer = address("4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T");
    const intent = await enrollmentIntentAddress(REGISTRY, OWNER);
    const member = memberOfTag(addressBytes(OWNER, "owner"));
    const enrollChange = {
      kind: "enroll",
      record: { ...SEAL, viewingU: VIEWING_U },
      proof: PROOF,
    } as const;
    const entry = trackingEntryOf({ member, ...enrollChange.record });
    expect(entry).toMatchObject({
      proven: true,
      ctHash: hashBytes(SEAL.ciphertext),
      priorViewingHash: ZERO_32,
      viewingHash: viewingKeyHash(VIEWING_U, 0n),
    });

    const submitEnroll = await submitEnrollmentIntentInstruction({
      payer,
      owner: OWNER,
      trackingRegistry: REGISTRY,
      change: enrollChange,
    });
    expect(submitEnroll.programAddress).toBe(STORAGE_PROGRAM_ID);
    expect(submitEnroll.data).toHaveLength(386);
    expect(submitEnroll.data?.[0]).toBe(SUBMIT_ENROLLMENT_INTENT_TAG);
    expect(submitEnroll.data?.[1]).toBe(EnrollmentKind.enroll);
    expect(submitEnroll.accounts?.map(({ address: a, role }) => [a, role])).toEqual([
      [payer, 3],
      [OWNER, 2],
      [REGISTRY, 0],
      [intent, 1],
      [SYSTEM_PROGRAM, 0],
    ]);

    const priorU = field(0x16);
    const rotateChange = {
      kind: "rotate",
      viewingU: VIEWING_U,
      priorViewingU: priorU,
      priorSeq: 2n,
    } as const;
    const encoded = encodeEnrollmentChange(rotateChange);
    expect(encoded).toHaveLength(73);
    expect(encoded.subarray(33, 65)).toEqual(priorU);
    expect(encoded.subarray(65)).toEqual(Uint8Array.of(2, 0, 0, 0, 0, 0, 0, 0));
    expect(
      trackingRotationOf({ member, viewingU: VIEWING_U, priorViewingU: priorU, priorSeq: 2n }),
    ).toMatchObject({
      nullifierPk: ZERO_32,
      ctHash: ZERO_32,
      listTag: ZERO_32,
      viewingHash: viewingKeyHash(VIEWING_U, 3n),
      priorViewingHash: viewingKeyHash(priorU, 2n),
      proven: false,
    });
    expect(() =>
      trackingRotationOf({
        member,
        viewingU: VIEWING_U,
        priorViewingU: priorU,
        priorSeq: (1n << 64n) - 1n,
      }),
    ).toThrow("RING_TRACKING_INVALID");

    const submitRotate = await submitEnrollmentIntentInstruction({
      payer,
      owner: OWNER,
      trackingRegistry: REGISTRY,
      change: rotateChange,
    });
    expect(submitRotate.data).toHaveLength(74);
    expect(submitRotate.data?.[0]).toBe(SUBMIT_ENROLLMENT_INTENT_TAG);
    expect(submitRotate.data?.[1]).toBe(EnrollmentKind.rotate);

    const cancel = await cancelEnrollmentIntentInstruction({
      owner: OWNER,
      payer,
      trackingRegistry: REGISTRY,
    });
    expect(cancel.programAddress).toBe(STORAGE_PROGRAM_ID);
    expect(cancel.data).toEqual(Uint8Array.of(CANCEL_ENROLLMENT_INTENT_TAG));
    expect(cancel.accounts?.map(({ address: a, role }) => [a, role])).toEqual([
      [OWNER, 2],
      [payer, 1],
      [REGISTRY, 0],
      [intent, 1],
    ]);

    expect(ENROLLMENT_BATCH).toBe(8);
    const applyData = {
      revision: 1n,
      newRoot: field(0x31),
      newNextIndex: 2n,
      count: 1,
      proof: PROOF,
    };
    const applyIx = applyEnrollmentsInstruction({
      authority: writer,
      trackingRegistry: REGISTRY,
      data: applyData,
      intents: [{ intent, payer }],
    });
    expect(applyIx.programAddress).toBe(STORAGE_PROGRAM_ID);
    expect(applyIx.data).toHaveLength(1 + APPLY_ENROLLMENTS_IX_DATA_SIZE);
    expect(applyIx.data?.[0]).toBe(APPLY_ENROLLMENTS_TAG);
    expect(applyIx.accounts?.map(({ address: a, role }) => [a, role])).toEqual([
      [writer, 2],
      [REGISTRY, 1],
      [STORAGE_PROGRAM_ID, 0],
      [intent, 1],
      [payer, 1],
    ]);

    const batchIx = await enrollBatchInstruction({
      ringProgramId: RING,
      writer,
      trackingRegistry: REGISTRY,
      data: applyData,
      intents: [{ intent, payer }],
    });
    expect(batchIx.programAddress).toBe(RING);
    expect(batchIx.data).toHaveLength(1 + APPLY_ENROLLMENTS_IX_DATA_SIZE);
    expect(batchIx.data?.[0]).toBe(RingInstructionTag.enrollBatch);
    expect(batchIx.accounts?.map(({ address: a, role }) => [a, role])).toEqual([
      [writer, 2],
      [await ringPolicyAddress(RING), 0],
      [await ringAuthAddress(RING), 0],
      [REGISTRY, 1],
      [STORAGE_PROGRAM_ID, 0],
      [intent, 1],
      [payer, 1],
    ]);

    const intentBytes = new Writer()
      .u8(ENROLLMENT_INTENT_DISCRIMINATOR, "discriminator")
      .u8(EnrollmentKind.enroll, "kind")
      .bytes(addressBytes(OWNER, "owner"), 32, "owner")
      .bytes(addressBytes(payer, "payer"), 32, "payer")
      .bytes(
        encodeEnrollmentRecord({ ...SEAL, viewingU: VIEWING_U }),
        ENROLLMENT_INTENT_PAYLOAD_LEN,
        "payload",
      )
      .finish();
    const fetched = await fetchEnrollmentIntent(
      {
        getAccount: async (account) =>
          account === intent
            ? { owner: STORAGE_PROGRAM_ID, lamports: 1n, data: intentBytes }
            : undefined,
      },
      { trackingRegistry: REGISTRY, owner: OWNER },
    );
    expect(fetched).toMatchObject({ kind: "enroll", owner: OWNER, payer });

    const dusted = await fetchEnrollmentIntent(
      {
        getAccount: async (account) =>
          account === intent
            ? { owner: SYSTEM_PROGRAM, lamports: 1n, data: new Uint8Array(0) }
            : undefined,
      },
      { trackingRegistry: REGISTRY, owner: OWNER },
    );
    expect(dusted).toBeUndefined();

    const wrongOwnerBytes = new Writer()
      .u8(ENROLLMENT_INTENT_DISCRIMINATOR, "discriminator")
      .u8(EnrollmentKind.enroll, "kind")
      .bytes(addressBytes(payer, "owner"), 32, "owner")
      .bytes(addressBytes(payer, "payer"), 32, "payer")
      .bytes(
        encodeEnrollmentRecord({ ...SEAL, viewingU: VIEWING_U }),
        ENROLLMENT_INTENT_PAYLOAD_LEN,
        "payload",
      )
      .finish();
    await expect(
      fetchEnrollmentIntent(
        {
          getAccount: async (account) =>
            account === intent
              ? { owner: STORAGE_PROGRAM_ID, lamports: 1n, data: wrongOwnerBytes }
              : undefined,
        },
        { trackingRegistry: REGISTRY, owner: OWNER },
      ),
    ).rejects.toMatchObject({ code: "RING_STORAGE_WRITE_INVALID" });
  });

  it("checks the owner's leaf under the newest root before the owner signs", async () => {
    const request = async (applied: readonly FixtureTrackingEntry[]) =>
      enrollmentRequest(
        { ringProgramId: RING, owner: OWNER, seal: SEAL, viewingU: field(0x16), proof: PROOF },
        await ringClient(applied),
      );
    await expect(request([])).resolves.toBeDefined();
    await expect(request([sealedEntry(OWNER)])).rejects.toMatchObject({
      code: "RING_ALREADY_ENROLLED",
    });
    await expect(
      enrollmentRequest(
        {
          ringProgramId: RING,
          owner: OWNER,
          seal: { ...SEAL, nullifierPk: ZERO_NULLIFIER_PK as Bytes32 },
          viewingU: VIEWING_U,
          proof: PROOF,
        },
        await ringClient(),
      ),
    ).rejects.toMatchObject({ code: "RING_ENROLLMENT_ZERO_KEY" });
  });

  it("refuses a noncanonical viewing key and a proof off its length", async () => {
    const client = await ringClient();
    const order8 = Uint8Array.from(
      Buffer.from("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", "hex"),
    ) as Bytes32;
    for (const badViewingU of [
      new Uint8Array(32).fill(0xff) as Bytes32,
      new Uint8Array(32) as Bytes32,
      Uint8Array.of(1, ...new Uint8Array(31)) as Bytes32,
      order8,
    ]) {
      await expect(
        enrollmentRequest(
          {
            ringProgramId: RING,
            owner: OWNER,
            seal: SEAL,
            viewingU: badViewingU,
            proof: PROOF,
          },
          client,
        ),
      ).rejects.toMatchObject({ code: "RING_NONCANONICAL_VIEWING_KEY" });
    }
    await expect(
      enrollmentRequest(
        {
          ringProgramId: RING,
          owner: OWNER,
          seal: SEAL,
          viewingU: VIEWING_U,
          proof: PROOF.subarray(1),
        },
        client,
      ),
    ).rejects.toMatchObject({ code: "RING_PROOF_LENGTH" });
  });

  it("writes an owner grant under the split reader key", async () => {
    const owner = await generateKeyPairSigner();
    const reader = address("9vyTbYGyh3cwxkAQpjjFQGXmdJP6p9B6YcQ5pNuXPNbh");
    const built = await ownerGrantInstruction({
      payer: owner,
      owner,
      trackingRegistry: REGISTRY,
      reader,
      active: true,
    });
    const data = new Uint8Array(built.data ?? []);
    expect(data[0]).toBe(8);
    expect(data).toHaveLength(1 + 34 + 1);
    expect(data[35]).toBe(1);
    const [grant] = await ownerGrantPda(REGISTRY, owner.address, data.subarray(1, 35));
    expect(built.accounts?.[3]?.address).toBe(grant);
  });
});

const SALT = Uint8Array.of(0, ...new Uint8Array(31).fill(9)) as Bytes32;

describe("proveEnrollment", () => {
  const auditor = X25519Keypair.generate();

  it("seals the holder key to the ring auditor and states ring, member and list tag", async () => {
    const holder = ShieldedKeypair.fromKeypair(
      SigningKey.fromEd25519Bytes(new Uint8Array(32).fill(7) as Bytes32),
    );
    const ringId = ringIdField(RING);
    const [policy, bump] = await ringPolicyPda(RING);
    const seen: RegisterKeyProofRequest[] = [];
    const { seal, proof } = await proveEnrollment({
      holder,
      owner: OWNER,
      ringProgramId: RING,
      listSalt: SALT,
      client: {
        getAccount: async (key) =>
          key === policy
            ? ownedAccount(
                RING,
                ringPolicyData({ bump, auditorPublicKey: auditor.publicKey().toBytes() }),
              )
            : undefined,
      },
      prover: {
        proveRing: async (request: RegisterKeyProofRequest) => {
          seen.push({ ...request });
          return PROOF;
        },
      } as never,
    });
    expect(proof).toEqual(PROOF);
    expect(seal.nullifierPk).toEqual(holder.nullifierPublicKey());
    expect(seal.listTag).toEqual(listTagOf(SALT));
    const [request] = seen;
    if (request === undefined) throw new Error("no proof asked");
    expect(request.ringId).toEqual(ringId);
    expect(request.member).toEqual(memberOfTag(addressBytes(OWNER, "owner")));
    expect(request.publicInputHash).toEqual(
      registerKeyStatementHash({
        ringId,
        member: request.member,
        nullifierPk: seal.nullifierPk,
        listTag: seal.listTag,
        auditorPubkey: auditor.publicKey().toBytes() as Bytes33,
        ephU: seal.ephU,
        ciphertext: seal.ciphertext,
      }),
    );
    // The holder wipes its copies once the prover answers.
    expect(request.nullifierSecret.every((byte) => byte === 0)).toBe(true);
    expect(request.ephSk.every((byte) => byte === 0)).toBe(true);
  });

  it("refuses a missing or foreign ring policy before loading the holder key", async () => {
    const holder = ShieldedKeypair.fromKeypair(
      SigningKey.fromEd25519Bytes(new Uint8Array(32).fill(7) as Bytes32),
    );
    const nullifierKey = vi.spyOn(holder, "nullifierKey");
    const proveRing = vi.fn();
    await expect(
      proveEnrollment({
        holder,
        owner: OWNER,
        ringProgramId: RING,
        listSalt: SALT,
        client: { getAccount: async () => undefined } as never,
        prover: { proveRing } as never,
      }),
    ).rejects.toMatchObject({ code: "RING_POLICY_MISSING" });
    await expect(
      proveEnrollment({
        holder,
        owner: OWNER,
        ringProgramId: RING,
        listSalt: SALT,
        client: { getAccount: async () => ownedAccount(OWNER, new Uint8Array()) } as never,
        prover: { proveRing } as never,
      }),
    ).rejects.toMatchObject({ code: "RING_POLICY_INVALID", details: { owner: OWNER } });
    expect(proveRing).not.toHaveBeenCalled();
    expect(nullifierKey).not.toHaveBeenCalled();
  });

  it("reads the applied leaf and nothing for an owner no root holds", async () => {
    const applied = await enrollmentState(
      { trackingRegistry: REGISTRY, owner: OWNER },
      trackingClient(RING, REGISTRY, [sealedEntry(OWNER)]),
    );
    expect(applied).toMatchObject({ seal: SEAL, viewingU: VIEWING_U });
    expect(
      await enrollmentState(
        { trackingRegistry: REGISTRY, owner: OWNER },
        trackingClient(RING, REGISTRY, []),
      ),
    ).toBeUndefined();
  });

  it("rereads the root and the openings while the indexer lags an apply, Rust `is_projection_lag`", async () => {
    // An apply between the account read and the openings moves the root the indexer serves.
    const applied = [sealedEntry(OWNER)];
    const client = trackingClient(RING, REGISTRY, applied);
    const getTrackingOpenings = vi
      .fn(client.getTrackingOpenings)
      .mockRejectedValueOnce(new RingError("RING_REGISTRY_ROOT_CHANGED"))
      .mockRejectedValueOnce(new RingError("RING_REGISTRY_OUT_OF_SYNC"));
    const state = await enrollmentState(
      { trackingRegistry: REGISTRY, owner: OWNER },
      { ...client, getTrackingOpenings },
    );
    expect(state).toMatchObject({ seal: SEAL, viewingU: VIEWING_U });
    expect(getTrackingOpenings).toHaveBeenCalledTimes(3);
    // A refusal that names no lag stops at once.
    const refused = vi
      .fn(client.getTrackingOpenings)
      .mockRejectedValue(new RingError("RING_TRACKING_INVALID"));
    await expect(
      enrollmentState(
        { trackingRegistry: REGISTRY, owner: OWNER },
        { ...client, getTrackingOpenings: refused },
      ),
    ).rejects.toMatchObject({ code: "RING_TRACKING_INVALID" });
    expect(refused).toHaveBeenCalledTimes(1);
  });

  it("refuses a served viewing key the leaf does not hash", async () => {
    const entry = sealedEntry(OWNER);
    const forged = { ...entry, seal: { ...entry.seal!, viewingU: field(0x17) } };
    await expect(
      enrollmentState(
        { trackingRegistry: REGISTRY, owner: OWNER },
        trackingClient(RING, REGISTRY, [forged]),
      ),
    ).rejects.toMatchObject({ code: "RING_VIEWING_KEY_MISMATCH" });
  });
});

describe("list salt vector", () => {
  const vector = JSON.parse(
    readFileSync(
      new URL("../../../../../test-vectors/proof/ring-statements.json", import.meta.url),
      "utf8",
    ),
  ) as { tracking: Record<string, string> };

  it("derives the list salt and tag the Go circuit proves", () => {
    const { list_salt: salt, secret_list_tag: tag } = vector.tracking;
    if (salt === undefined || tag === undefined) throw new Error("no vector");
    expect(Buffer.from(listTagOf(hexToBytes(salt) as Bytes32)).toString("hex")).toBe(tag);
  });
});
