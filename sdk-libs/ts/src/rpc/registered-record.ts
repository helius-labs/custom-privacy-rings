import { type RingRecordReader, type StorageRoot } from "./ports.js";
import type { ChainReader } from "@heliuslabs/spr/client";
import { equalBytes } from "@heliuslabs/spr/internal";
import type { Address, Bytes32, RequestContext } from "@heliuslabs/spr/interface";

import { fetchRingPolicy, fetchStorageRegistry } from "../protocol/membership/config.js";
import { RingError } from "../protocol/error.js";
import { MemberOpeningRead, verifyRecordPool } from "../protocol/membership/member-opening.js";
import { fillRecordPool, type RecordPool } from "../protocol/membership/member-registry.js";
import {
  boundRootOf,
  newestRegistryRoot,
  readBatchedOpenings,
  withRegistryProjection,
  type BoundRoot,
} from "./registry-read.js";

export type { BoundRoot };

export type RingRecordReadClient = Pick<ChainReader, "getAccount"> &
  Pick<RingRecordReader, "getStorageMemberOpenings">;

/** The newest root the live `registry` holds. */
export async function fetchBoundRoot(
  input: Readonly<{
    client: Pick<ChainReader, "getAccount">;
    ringProgramId: Address;
    registry: Address;
  }>,
  context?: RequestContext,
): Promise<BoundRoot> {
  const registry = await fetchStorageRegistry(input.client, input.registry, context);
  const root = newestRegistryRoot(registry.roots, () => {
    throw new RingError("RING_MEMBER_REGISTRY_INVALID", { details: { registry: input.registry } });
  });
  return boundRootOf({ ringProgramId: input.ringProgramId, registry: input.registry, root });
}

export type RegistryRoot = Omit<BoundRoot, "ringProgramId">;

/** Members' records under the ring's newest own root, in member order, Rust `MemberRecords::read`. */
export async function readMemberRecords(
  input: Readonly<{
    client: RingRecordReadClient;
    ringProgramId: Address;
    members: readonly Bytes32[];
  }>,
  context?: RequestContext,
): Promise<readonly MemberOpeningRead[]> {
  return (await readOwnRecords(input, context)).reads;
}

function readOwnRecords(
  input: Readonly<{
    client: RingRecordReadClient;
    ringProgramId: Address;
    members: readonly Bytes32[];
  }>,
  context?: RequestContext,
): Promise<Readonly<{ root: BoundRoot; reads: readonly MemberOpeningRead[] }>> {
  return withRegistryProjection(async (attempt) => {
    const policy = await fetchRingPolicy(input.client, input.ringProgramId, attempt);
    const root = await fetchBoundRoot(
      { client: input.client, ringProgramId: input.ringProgramId, registry: policy.records },
      attempt,
    );
    const reads = await readBatchedOpenings({
      members: input.members,
      fetch: async (members) => {
        const served = await input.client.getStorageMemberOpenings(
          { registry: root.registry, members, expectedRoot: root.root },
          attempt,
        );
        checkServedRoot(served.root, root, "openings");
        return served.openings;
      },
      onShortBatch: () => {
        throw new RingError("RING_MEMBER_REGISTRY_INVALID", { details: { reason: "openings" } });
      },
      map: (opening, member) => MemberOpeningRead.verify(opening, root.root, member),
    });
    return { root, reads };
  }, context);
}

/** A pool verified under its root, with every member's read in member order. */
export interface RecordPoolRead {
  /** Records and subjects repeat cyclically up to the pool capacity. */
  readonly pool: RecordPool;
  readonly reads: readonly MemberOpeningRead[];
}

/** `members` under `root` in one pool of `openings` records. */
export async function readRecordPool(
  input: Readonly<{
    client: Pick<RingRecordReader, "getStorageRecordPool">;
    root: BoundRoot;
    members: readonly Bytes32[];
    openings: number;
  }>,
  context?: RequestContext,
): Promise<RecordPoolRead> {
  const { members, openings, root } = input;
  if (members.length < 1 || members.length > openings)
    throw new RingError("RING_MEMBER_REGISTRY_INVALID", { details: { reason: "poolCapacity" } });
  const served = await input.client.getStorageRecordPool(
    { registry: root.registry, members, expectedRoot: root.root, openings },
    context,
  );
  checkServedRoot(served.root, root, "pool");
  const reads = verifyRecordPool(served, root.root, members, openings);
  return Object.freeze({
    pool: fillRecordPool(served, members, openings),
    reads,
  });
}

/** An indexer answer under a root or revision other than the bound one is refused. */
function checkServedRoot(served: StorageRoot, bound: RegistryRoot, reason: string): void {
  if (!equalBytes(served.root, bound.root) || served.revision !== bound.revision)
    throw new RingError("RING_ROOT_NOT_SERVED", {
      details: { reason, registry: bound.registry, revision: served.revision.toString() },
    });
}
