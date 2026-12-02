/** Rust `zolana_ring_indexer::tracking`. */
import {
  equalBytes,
  indexerCodec,
  indexerScalars,
  type MethodDescriptor,
} from "@heliuslabs/spr/internal";
import type { Address, Bytes32 } from "@heliuslabs/spr/interface";

import { RingError } from "../error.js";
import {
  TRACKING_CAPACITY,
  TRACKING_QUAD_HEIGHT,
  viewingKeyHash,
  type ServedTrackingPool,
  type TrackingOpening,
  type TrackingRecord,
} from "../membership/tracking.js";
import {
  decodeBoolean,
  decodeOpeningsResponse,
  decodeQuadPath,
  decodeRecordPoolResponse,
  encodeOpeningsRequest,
  getStorageRecordPoolMethod,
} from "./indexer-codec.js";
import type { StorageRecordPool } from "./indexer-types.js";
import { schemaWire } from "../wire-primitives.js";
import { defined } from "../defined.js";

const { object } = indexerCodec;
const { u64, hash: field } = schemaWire;
const { checkedAddress, checkedBase64, schemaFailure } = indexerScalars;

export interface TrackingOpeningsRequest {
  readonly registry: Address;
  readonly members: readonly Bytes32[];
  readonly expectedRoot: Bytes32;
}

/** Unauthenticated until `verifyViewingKeyHash` matches the leaf. */
export interface TrackingSeal {
  readonly owner: Address;
  readonly viewingU: Bytes32;
  /** Rotation counter in the leaf's `viewingHash`, zero on a first enrollment. */
  readonly seq: bigint;
  readonly ephPk: Uint8Array;
  readonly ciphertext: Uint8Array;
}

/** Unverified until `verifyTrackingOpening` checks it under the bound root. */
export type ServedTrackingOpening = TrackingOpening & Readonly<{ seal?: TrackingSeal }>;

export interface TrackingOpenings {
  readonly slot: bigint;
  readonly root: Bytes32;
  readonly revision: bigint;
  readonly openings: readonly ServedTrackingOpening[];
}

/** Refused unless the viewing key and counter match the verified leaf. */
export function verifyViewingKeyHash(seal: TrackingSeal, record: TrackingRecord): Bytes32 {
  if (!equalBytes(viewingKeyHash(seal.viewingU, seal.seq), record.viewingHash))
    throw new RingError("RING_VIEWING_KEY_MISMATCH");
  return seal.viewingU;
}

export const getTrackingOpeningsMethod: MethodDescriptor<
  TrackingOpeningsRequest,
  TrackingOpenings
> = {
  name: "getTrackingOpenings",
  encodeRequest: encodeOpeningsRequest,
  decodeResponse: (value) => {
    const { context, root, openings } = decodeOpeningsResponse(value, TRACKING_CAPACITY, opening);
    return Object.freeze({
      slot: context.slot,
      root: root.root,
      revision: root.revision,
      openings,
    });
  },
};

export interface TrackingRecordPoolRequest extends TrackingOpeningsRequest {
  readonly openings: number;
}

export type TrackingRecordPool = ServedTrackingPool & Pick<StorageRecordPool, "context" | "root">;

export const getTrackingRecordPoolMethod: MethodDescriptor<
  TrackingRecordPoolRequest,
  TrackingRecordPool
> = {
  name: "getTrackingRecordPool",
  encodeRequest: getStorageRecordPoolMethod.encodeRequest,
  decodeResponse: (value) =>
    decodeRecordPoolResponse(value, {
      capacity: TRACKING_CAPACITY,
      height: TRACKING_QUAD_HEIGHT,
      decodeEntry: (entry, path, levels) => {
        const served = object(entry, path, ["record", "path"]);
        const { record, seal } = servedRecord(served["record"], `${path}.record`);
        return Object.freeze({
          record,
          path: decodeQuadPath(served["path"], `${path}.path`, TRACKING_CAPACITY, levels),
          ...(seal === undefined ? {} : { seq: seal.seq }),
        });
      },
    }),
};

function opening(value: unknown, path: string): ServedTrackingOpening {
  const row = object(value, path, ["present", "record", "path"]);
  const present = decodeBoolean(row["present"], `${path}.present`);
  const { record, seal } = servedRecord(row["record"], `${path}.record`);
  const proofPath = decodeQuadPath(
    row["path"],
    `${path}.path`,
    TRACKING_CAPACITY,
    TRACKING_QUAD_HEIGHT,
  );
  return Object.freeze(
    present
      ? { kind: "present", record, path: proofPath, ...defined({ seal }) }
      : { kind: "absent", low: record, path: proofPath },
  );
}

function servedRecord(
  value: unknown,
  path: string,
): Readonly<{ record: TrackingRecord; seal?: TrackingSeal }> {
  const row = object(value, path, [
    "member",
    "next",
    "nullifierPk",
    "ctHash",
    "listTag",
    "viewingHash",
    "seal",
  ]);
  const seal = row["seal"];
  return {
    record: Object.freeze({
      member: field(row["member"], `${path}.member`),
      next: field(row["next"], `${path}.next`),
      nullifierPk: field(row["nullifierPk"], `${path}.nullifierPk`),
      ctHash: field(row["ctHash"], `${path}.ctHash`),
      listTag: field(row["listTag"], `${path}.listTag`),
      viewingHash: field(row["viewingHash"], `${path}.viewingHash`),
    }),
    ...(seal == null ? {} : { seal: sealOf(seal, `${path}.seal`) }),
  };
}

function sealOf(value: unknown, path: string): TrackingSeal {
  const row = object(value, path, ["owner", "viewingU", "seq", "ephPk", "ciphertext"]);
  return Object.freeze({
    owner: checkedAddress(row["owner"], `${path}.owner`),
    viewingU: viewingKey(row["viewingU"], `${path}.viewingU`),
    seq: u64(row["seq"], `${path}.seq`),
    ephPk: bytes(row["ephPk"], `${path}.ephPk`),
    ciphertext: bytes(row["ciphertext"], `${path}.ciphertext`),
  });
}

/** Base64, an X25519 `u` can exceed the field a hash holds. */
function viewingKey(value: unknown, path: string): Bytes32 {
  const key = bytes(value, path);
  if (key.length !== 32)
    return schemaFailure("INDEXER_SCHEMA_INVALID_TYPE", path, "32 bytes", value);
  return key as Bytes32;
}

function bytes(value: unknown, path: string): Uint8Array {
  return indexerScalars.base64Bytes(checkedBase64(value, path));
}
