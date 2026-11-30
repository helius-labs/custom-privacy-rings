import { waitForProjection } from "@heliuslabs/spr/internal";
import type { Address, Bytes32, RequestContext } from "@heliuslabs/spr/interface";

import type { StorageRegistryRoot } from "../protocol/codec/ring-codecs.js";
import { MAX_RING_MEMBER_BATCH } from "../protocol/indexer/indexer-codec.js";
import { MEMBER_REGISTRY_PROJECTION_ERRORS } from "./projection.js";

/** A storage root a proof binds, named by the revision the program reads it back by. */
export interface BoundRoot {
  readonly ringProgramId: Address;
  readonly registry: Address;
  readonly revision: bigint;
  readonly root: Bytes32;
}

export function newestRegistryRoot(
  roots: readonly (StorageRegistryRoot | undefined)[],
  onMissing: () => never,
): StorageRegistryRoot {
  const newest = roots[0];
  if (newest === undefined) onMissing();
  return newest;
}

export function boundRootOf(
  input: Readonly<{ ringProgramId: Address; registry: Address; root: StorageRegistryRoot }>,
): BoundRoot {
  return Object.freeze({
    ringProgramId: input.ringProgramId,
    registry: input.registry,
    revision: input.root.revision,
    root: input.root.hash,
  });
}

export function withRegistryProjection<T>(
  read: (attempt: RequestContext | undefined) => Promise<T>,
  context?: RequestContext,
): Promise<T> {
  return waitForProjection(read, MEMBER_REGISTRY_PROJECTION_ERRORS, context);
}

export async function readBatchedOpenings<O, R>(
  input: Readonly<{
    members: readonly Bytes32[];
    fetch: (chunk: readonly Bytes32[]) => Promise<readonly O[]>;
    onShortBatch: (count: number) => never;
    map: (opening: O, member: Bytes32) => R;
  }>,
): Promise<readonly R[]> {
  const reads: R[] = [];
  for (let offset = 0; offset < input.members.length; offset += MAX_RING_MEMBER_BATCH) {
    const chunk = input.members.slice(offset, offset + MAX_RING_MEMBER_BATCH);
    const openings = await input.fetch(chunk);
    if (openings.length !== chunk.length) input.onShortBatch(openings.length);
    chunk.forEach((member, index) => {
      const opening = openings[index];
      if (opening === undefined) input.onShortBatch(openings.length);
      reads.push(input.map(opening, member));
    });
  }
  return reads;
}
