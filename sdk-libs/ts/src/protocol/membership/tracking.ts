/** The per-ring tracking registry, Rust `custom_ring_interface::tracking`. */
import { hexToBytes } from "@noble/hashes/utils.js";

import type { Address } from "@solana/kit";

import {
  bigIntBytes,
  checkedBytes,
  encodeBase58,
  equalBytes,
  hashBytes,
  U64_MAX,
  poseidon,
  Reader,
  ZERO_32,
} from "@heliuslabs/spr/internal";
import type { Bytes32, Bytes33, Bytes64 } from "@heliuslabs/spr/interface";

import { checkedViewingKey } from "../../crypto/keys/x25519.js";
import { packBytesBe } from "../../crypto/derivation/hasher.js";
import { domainField, RingDomain } from "../../crypto/derivation/ring-domain.js";
import { RingError } from "../error.js";
import type { StorageRegistryRoot } from "../codec/ring-codecs.js";
import {
  fillRecordPool,
  verifyIndexedOpening,
  verifyIndexedPool,
  type IndexedOpening,
  type PoolSubject,
  type QuadPath,
} from "./member-registry.js";
import { checkMember, FIELD_MAX } from "./member-opening.js";

/** Rust `TRACKING_QUAD_HEIGHT`. */
export const TRACKING_QUAD_HEIGHT = 16;
/** Rust `TRACKING_CAPACITY`. */
export const TRACKING_CAPACITY = 1n << BigInt(2 * TRACKING_QUAD_HEIGHT);
/** Rust `TRACKING_ROOT_HISTORY`. */
export const TRACKING_ROOT_HISTORY = 128;
/** The sentinel at leaf 0 under zero subtrees. */
export const TRACKING_EMPTY_ROOT = hexToBytes(
  "197ce7e4cc6e23ed6f4d5b32303dd91e032f9afdc7f8dd424ab2638d245e4559",
) as Bytes32;

const REGISTRY_DISCRIMINATOR = 3;
const OWNER_GRANT_DISCRIMINATOR = 5;
const REGISTRY_SIZE = 106 + 48 * TRACKING_ROOT_HISTORY;
const OWNER_GRANT_SIZE = 2;

export interface TrackingRegistry {
  /** The ring's `ring_auth`, the one signer of `ApplyEnrollments`. */
  readonly authority: Address;
  readonly ringId: Bytes32;
  readonly auditorPubkey: Bytes33;
  /** At most `TRACKING_CAPACITY`. */
  readonly nextIndex: bigint;
  /** Newest first. */
  readonly roots: readonly (StorageRegistryRoot | undefined)[];
}

/** The address names the registry, the owner and the reader. */
export interface OwnerGrant {
  readonly active: boolean;
}

export interface TrackingFields {
  readonly member: Bytes32;
  readonly nullifierPk: Bytes32;
  readonly ctHash: Bytes32;
  readonly listTag: Bytes32;
  /** `viewingKeyHash` of the key and its rotation counter. */
  readonly viewingHash: Bytes32;
}

/** One enrollment an apply chains, Rust `TrackingEntry`. */
export interface TrackingEntry extends TrackingFields {
  /** The leaf's viewing hash a Rotate replaces, zero on an Enroll. */
  readonly priorViewingHash: Bytes32;
  /** Set when the write carried a verified `RegisterKey` proof, only a proven entry inserts. */
  readonly proven: boolean;
}

export interface TrackingRecord extends TrackingFields {
  readonly next: Bytes32;
}

/** A member under one root, its row or the low row bracketing its absence. */
export type TrackingOpening = IndexedOpening<TrackingRecord>;

/** @internal */
export const TRACKING_SENTINEL: TrackingRecord = Object.freeze({
  member: ZERO_32,
  next: FIELD_MAX,
  nullifierPk: ZERO_32,
  ctHash: ZERO_32,
  listTag: ZERO_32,
  viewingHash: ZERO_32,
});

export function decodeTrackingRegistry(data: Uint8Array): TrackingRegistry {
  const reader = account(data, REGISTRY_DISCRIMINATOR, REGISTRY_SIZE);
  const authority = encodeBase58(reader.bytes(32, "authority"));
  const ringId = reader.bytes(32, "ringId") as Bytes32;
  const auditorPubkey = checkedViewingKey(reader.bytes(33, "auditorPubkey")).toBytes();
  const nextIndex = reader.u64("nextIndex");
  const roots = Array.from({ length: TRACKING_ROOT_HISTORY }, () => {
    const hash = reader.bytes(32, "root.hash") as Bytes32;
    const revision = reader.u64("root.revision");
    const expiresAt = reader.u64("root.expiresAt");
    return equalBytes(hash, ZERO_32) ? undefined : Object.freeze({ hash, revision, expiresAt });
  });
  reader.done();
  if (nextIndex < 1n || nextIndex > TRACKING_CAPACITY)
    throw new RingError("RING_TRACKING_INVALID", { details: { nextIndex: nextIndex.toString() } });
  return Object.freeze({
    authority,
    ringId,
    auditorPubkey,
    nextIndex,
    roots: Object.freeze(roots),
  });
}

export function decodeOwnerGrant(data: Uint8Array): OwnerGrant {
  const reader = account(data, OWNER_GRANT_DISCRIMINATOR, OWNER_GRANT_SIZE);
  const active = reader.u8("active");
  reader.done();
  if (active !== 0 && active !== 1)
    throw new RingError("RING_TRACKING_INVALID", { details: { active } });
  return Object.freeze({ active: active === 1 });
}

/** Rust `TrackingEntry::from_enroll`, proven since every Enroll carries a `RegisterKey` proof. */
export function trackingEntryOf(
  input: Readonly<{
    member: Bytes32;
    nullifierPk: Bytes32;
    listTag: Bytes32;
    viewingU: Bytes32;
    ciphertext: Bytes64;
  }>,
): TrackingEntry {
  return Object.freeze({
    member: input.member,
    nullifierPk: input.nullifierPk,
    ctHash: hashBytes(checkedBytes<Bytes64>(input.ciphertext, 64, "ciphertext")) as Bytes32,
    listTag: input.listTag,
    viewingHash: viewingKeyHash(input.viewingU, 0n),
    priorViewingHash: ZERO_32,
    proven: true,
  });
}

/** Rust `TrackingEntry::from_rotation`, moves a present leaf's viewing hash only from `priorViewingU` at `priorSeq`. */
export function trackingRotationOf(
  input: Readonly<{
    member: Bytes32;
    viewingU: Bytes32;
    priorViewingU: Bytes32;
    priorSeq: bigint;
  }>,
): TrackingEntry {
  if (input.priorSeq < 0n || input.priorSeq >= U64_MAX)
    throw new RingError("RING_TRACKING_INVALID", {
      details: { reason: "priorSeq", priorSeq: input.priorSeq.toString() },
    });
  return Object.freeze({
    member: input.member,
    nullifierPk: ZERO_32,
    ctHash: ZERO_32,
    listTag: ZERO_32,
    viewingHash: viewingKeyHash(input.viewingU, input.priorSeq + 1n),
    priorViewingHash: viewingKeyHash(input.priorViewingU, input.priorSeq),
    proven: false,
  });
}

/** Rust `viewing_hash`, two limbs as an X25519 `u` can exceed the field, `seq` sets a returning key's hash apart. */
export function viewingKeyHash(viewingU: Bytes32, seq: bigint): Bytes32 {
  return poseidon([
    domainField(RingDomain.viewingHash),
    ...packBytesBe(checkedBytes<Bytes32>(viewingU, 32, "viewing key")),
    bigIntBytes(seq) as Bytes32,
  ]) as Bytes32;
}

/** `Poseidon(CRTQ, member, nullifier_pk, ct_hash, list_tag, viewing_hash, prior_viewing_hash, proven)`. */
export function trackingEntryHash(entry: TrackingEntry): Bytes32 {
  return poseidon([
    domainField(RingDomain.trackingEntry),
    ...trackingFields(entry),
    checkedBytes<Bytes32>(entry.priorViewingHash, 32, "prior viewing hash"),
    bigIntBytes(entry.proven ? 1n : 0n) as Bytes32,
  ]) as Bytes32;
}

/** `Poseidon(CRTK, member, next, nullifier_pk, ct_hash, list_tag, viewing_hash)`. */
export function trackingRecordHash(record: TrackingRecord): Bytes32 {
  const [member, ...keys] = trackingFields(record);
  return poseidon([
    domainField(RingDomain.trackingLeaf),
    member as Bytes32,
    checkedBytes<Bytes32>(record.next, 32, "next"),
    ...keys,
  ]) as Bytes32;
}

/** The member's row under `root`, `undefined` proves it unenrolled there. */
export function verifyTrackingOpening(
  opening: TrackingOpening,
  root: Bytes32,
  member: Bytes32,
): TrackingRecord | undefined {
  return verifyIndexedOpening({
    opening,
    root,
    member,
    height: TRACKING_QUAD_HEIGHT,
    hashRecord: trackingRecordHash,
    checkMember,
    refuse,
  });
}

/** A leaf the indexer served, its path cut at the canopy. */
export interface ServedTrackingRecord {
  readonly record: TrackingRecord;
  readonly path: QuadPath;
  /** Absent without a seal, unauthenticated until it rebuilds the leaf's `viewingHash`. */
  readonly seq?: bigint;
}

/** Rust `GetTrackingRecordPoolResponse`, unverified until `verifyTrackingPool` checks it. */
export interface ServedTrackingPool {
  /** Distinct leaves in first use order. */
  readonly records: readonly ServedTrackingRecord[];
  readonly canopy: readonly Bytes32[];
  /** `subjects[i]` indexes the record holding or bracketing member `i`. */
  readonly subjects: readonly number[];
}

/** A tracking pool at its capacity, records and subjects repeating cyclically. */
export interface VerifiedTrackingPool {
  readonly records: readonly TrackingRecord[];
  readonly canopy: readonly Bytes32[];
  readonly paths: readonly QuadPath[];
  readonly subjects: readonly PoolSubject[];
  /** Each member's row in member order, `undefined` proves it unenrolled under the root. */
  readonly rows: readonly (TrackingRecord | undefined)[];
  /** Each member's served counter, unauthenticated until it rebuilds the row's `viewingHash`. */
  readonly seqs: readonly (bigint | undefined)[];
}

/** Every member's read under `root`, each pool path folding through the canopy into `root`. */
export function verifyTrackingPool(
  input: Readonly<{
    pool: ServedTrackingPool;
    root: Bytes32;
    members: readonly Bytes32[];
    openings: number;
  }>,
): VerifiedTrackingPool {
  const { pool, root, members, openings } = input;
  const verified = verifyIndexedPool({
    pool,
    root,
    members,
    openings,
    height: TRACKING_QUAD_HEIGHT,
    hashRecord: trackingRecordHash,
    checkMember,
    refuse,
    maxMembers: openings,
  });
  return Object.freeze({
    ...fillRecordPool(pool, members, openings),
    rows: Object.freeze(
      verified.map(({ served, present }) => (present ? served.record : undefined)),
    ),
    seqs: Object.freeze(verified.map(({ served, present }) => (present ? served.seq : undefined))),
  });
}

function trackingFields(fields: TrackingFields): readonly Bytes32[] {
  return [
    checkedBytes<Bytes32>(fields.member, 32, "member"),
    checkedBytes<Bytes32>(fields.nullifierPk, 32, "nullifier pk"),
    checkedBytes<Bytes32>(fields.ctHash, 32, "ct hash"),
    checkedBytes<Bytes32>(fields.listTag, 32, "list tag"),
    checkedBytes<Bytes32>(fields.viewingHash, 32, "viewing hash"),
  ];
}

function account(data: Uint8Array, discriminator: number, size: number): Reader {
  if (data.length !== size || data[0] !== discriminator)
    throw new RingError("RING_TRACKING_INVALID", {
      details: { length: data.length, discriminator: data[0] },
    });
  const reader = new Reader(data);
  reader.u8("discriminator");
  return reader;
}

function invalid(reason: string): RingError {
  return new RingError("RING_TRACKING_INVALID", { details: { reason } });
}

function refuse(reason: string): never {
  throw invalid(reason);
}
