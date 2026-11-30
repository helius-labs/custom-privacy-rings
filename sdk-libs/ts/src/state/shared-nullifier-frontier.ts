import type { IndexerReader, IndexerRpcConfig } from "@heliuslabs/spr/client";
import type { Bytes32, RequestContext } from "@heliuslabs/spr/interface";
import { bytesKey } from "@heliuslabs/spr/internal";
import type { IndexedShieldedTransaction } from "@heliuslabs/spr/transaction";

import { RingError } from "../protocol/error.js";
import { nextHistoryToken, TAGS_PER_REQUEST, type HalvingPageLimit } from "../rpc/history.js";
import { unseen } from "./batch.js";

export const DEFAULT_NULLIFIER_CHUNK = TAGS_PER_REQUEST;

export interface NullifierSpendQuery {
  readonly client: Pick<IndexerReader, "getShieldedTransactionsByNullifiers">;
  readonly nullifiers: readonly Bytes32[];
  readonly chunkSize?: number;
  readonly pageLimit: HalvingPageLimit;
  readonly config?: IndexerRpcConfig;
  readonly context?: RequestContext;
}

export async function fetchNullifierSpends(
  input: NullifierSpendQuery,
): Promise<readonly IndexedShieldedTransaction[]> {
  const chunkSize = input.chunkSize ?? DEFAULT_NULLIFIER_CHUNK;
  const rows: IndexedShieldedTransaction[] = [];
  for (let start = 0; start < input.nullifiers.length; start += chunkSize) {
    const nullifiers = input.nullifiers.slice(start, start + chunkSize);
    const followed = new Set<string>();
    let token: string | undefined;
    for (;;) {
      const paginationToken = token === undefined ? {} : { paginationToken: token };
      const page = await input.pageLimit.read((limit) =>
        input.client.getShieldedTransactionsByNullifiers(
          { nullifiers, ...paginationToken, limit },
          input.config,
          input.context,
        ),
      );
      rows.push(...page.data.flatMap((item) => item.events));
      const next = nextHistoryToken(token, page);
      if (next === undefined) break;
      if (followed.has(next)) throw new RingError("RING_HISTORY_PAGE_INVALID");
      followed.add(next);
      token = next;
    }
  }
  return rows;
}

export interface NullifierFrontierInput {
  readonly initialNullifiers?: readonly Bytes32[];
  readonly initialSpends?: readonly IndexedShieldedTransaction[];
  readonly nextNullifiers?: () => Promise<readonly Bytes32[]>;
  readonly fetchSpends: (
    frontier: readonly Bytes32[],
  ) => Promise<readonly IndexedShieldedTransaction[]>;
  readonly processSpends: (
    spends: readonly IndexedShieldedTransaction[],
  ) => Promise<readonly Bytes32[] | void>;
}

export async function walkNullifierFrontier(input: NullifierFrontierInput): Promise<void> {
  const queried = new Set<string>();
  let pendingSpends = input.initialSpends ?? [];
  let seed = input.initialNullifiers ?? [];
  for (;;) {
    const extra = input.nextNullifiers === undefined ? [] : await input.nextNullifiers();
    const frontier = [...extra, ...seed].filter((nullifier) =>
      unseen(queried, bytesKey(nullifier)),
    );
    seed = [];
    if (frontier.length === 0 && pendingSpends.length === 0) return;
    const fetched = frontier.length === 0 ? [] : await input.fetchSpends(frontier);
    const spends = pendingSpends.length === 0 ? fetched : [...pendingSpends, ...fetched];
    pendingSpends = [];
    const discovered = await input.processSpends(spends);
    if (discovered !== undefined && discovered.length > 0) seed = discovered;
  }
}
