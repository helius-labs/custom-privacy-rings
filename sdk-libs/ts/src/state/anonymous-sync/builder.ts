import type { IndexerRpcConfig } from "@heliuslabs/spr/client";
import { equalBytes } from "@heliuslabs/spr/internal";
import type { Address, Bytes32, RequestContext } from "@heliuslabs/spr/interface";
import type { ShieldedAddress } from "@heliuslabs/spr/keypair";
import type { AssetRegistry, ShieldedKeys, WalletUtxo } from "@heliuslabs/spr/transaction";
import { finalizedReads, scanLimits } from "../../rpc/history.js";
import { anonymousWalletInternal, type AnonymousWallet } from "../anonymous-wallet.js";
import { isZeroKeyNote } from "../exposed-notes.js";
import type { RingKeys } from "../ring-keys.js";
import { finalizedHistoryOf, requireFinalized } from "../ring-sync.js";
import { RingError } from "../../protocol/error.js";
import { ViewingHistory } from "../viewing-history.js";
import {
  type SyncFields,
  type AnonymousSyncClient,
  type AnonymousScan,
  RecoveryPaused,
  issuedScans,
  type IssuedScan,
  type AuditorRecovery,
  type SyncKeys,
} from "./scan-result.js";
import { Scan } from "./scan-session.js";

const ANONYMOUS_SYNC_TOKEN = Symbol("AnonymousSync");

/** The every-site read of each ring of the history, each body tried under every held key with no use of its tag. */
export class AnonymousSync {
  readonly #fields: SyncFields;

  private constructor(token: symbol, fields: SyncFields) {
    if (token !== ANONYMOUS_SYNC_TOKEN)
      throw new TypeError("AnonymousSync constructor is internal");
    this.#fields = fields;
    Object.freeze(this);
  }

  static create(keys: ShieldedKeys & RingKeys, assets: AssetRegistry): AnonymousSync {
    return new AnonymousSync(ANONYMOUS_SYNC_TOKEN, {
      keys,
      assets,
      config: undefined,
      fullRescan: false,
      held: [],
      recipients: [],
      limits: scanLimits({}),
    });
  }

  withIndexerConfig(config: IndexerRpcConfig): AnonymousSync {
    return new AnonymousSync(ANONYMOUS_SYNC_TOKEN, { ...this.#fields, config });
  }

  /** Every stream from index 0 and every ring from its start, for a wallet that keeps no notes between syncs. */
  withFullRescan(): AnonymousSync {
    return new AnonymousSync(ANONYMOUS_SYNC_TOKEN, { ...this.#fields, fullRescan: true });
  }

  /** Include pending openings to retain their later spends. */
  withHeldNotes(held: readonly WalletUtxo[]): AnonymousSync {
    return new AnonymousSync(ANONYMOUS_SYNC_TOKEN, {
      ...this.#fields,
      held: Object.freeze([...held]),
    });
  }

  /** The recipients' addresses the wallet holds, a sent payment verifies only against one. */
  withRecipientAddresses(recipients: readonly ShieldedAddress[]): AnonymousSync {
    return new AnonymousSync(ANONYMOUS_SYNC_TOKEN, {
      ...this.#fields,
      recipients: Object.freeze([...recipients]),
    });
  }

  withScanLimits(input: Readonly<{ pageSize?: number; maxPages?: number }>): AnonymousSync {
    return new AnonymousSync(ANONYMOUS_SYNC_TOKEN, { ...this.#fields, limits: scanLimits(input) });
  }

  /** An entry whose key the holder lacks stays as stored, a held key without an entry is refused until the history adds it. */
  async fetch(
    client: AnonymousSyncClient,
    history: ViewingHistory,
    context?: RequestContext,
  ): Promise<AnonymousScan> {
    const scan = await this.#scan(client, history, context);
    if (scan.behindStoredPosition()) return unread(scan, { history });
    try {
      await scan.rings();
      await scan.merges();
    } catch (error) {
      if (!(error instanceof RecoveryPaused)) throw error;
      scan.pause();
    }
    return scan.result();
  }

  async fetchWallet(
    client: AnonymousSyncClient,
    wallet: AnonymousWallet,
    context?: RequestContext,
  ): Promise<AnonymousScan> {
    return this.#fetchWallet(client, wallet, undefined, context);
  }

  async fullScanWallet(
    client: AnonymousSyncClient,
    wallet: AnonymousWallet,
    ring: Address,
    context?: RequestContext,
  ): Promise<AnonymousScan> {
    return this.#fetchWallet(client, wallet, ring, context);
  }

  async #fetchWallet(
    client: AnonymousSyncClient,
    wallet: AnonymousWallet,
    ring: Address | undefined,
    context: RequestContext | undefined,
  ): Promise<AnonymousScan> {
    const original = anonymousWalletInternal.recoveryState(wallet);
    const history = wallet.history();
    const fields = {
      ...this.#fields,
      minimumSlot: anonymousWalletInternal.recoveryMinimumSlot(wallet),
      held: [...wallet.notes(), ...wallet.pendingOpenings()],
    };
    if (!equalBytes(fields.keys.address().toBytes(), wallet.wallet.identity.toBytes()))
      throw new RingError("RING_SCAN_HISTORY_CHANGED");
    if (fields.keys.viewingPublicKeys().some((key) => history.entry(key) === undefined))
      throw new RingError("RING_VIEWING_HISTORY_INVALID", {
        details: { reason: "a held viewing key has no entry" },
      });
    const scan = new Scan(fields, await this.#finalized(client, context), history, context);
    const issued = {
      history,
      wallet,
      revision: original.revision,
      coreRevision: original.coreRevision,
    };
    // A paused read stays at its target, `resume` refuses a finalized slot below it.
    if (original.session === null && scan.behindStoredPosition()) return unread(scan, issued);
    const session = await scan.resume(original.session, ring);
    const result = await scan.result();
    issuedScans.set(result, { ...issued, session });
    return result;
  }

  /** Tries every slot of `ring` from its start, spends resolve from the same pages. */
  async fullScan(
    client: AnonymousSyncClient,
    history: ViewingHistory,
    ring: Address,
    context?: RequestContext,
  ): Promise<AnonymousScan> {
    const scan = await this.#scan(client, history, context);
    if (scan.behindStoredPosition()) return unread(scan, { history });
    try {
      await scan.recover(ring);
      await scan.merges();
    } catch (error) {
      if (!(error instanceof RecoveryPaused)) throw error;
      scan.pause();
    }
    return scan.result();
  }

  async #scan(
    client: AnonymousSyncClient,
    history: ViewingHistory,
    context: RequestContext | undefined,
  ): Promise<Scan> {
    if (this.#fields.keys.viewingPublicKeys().some((key) => history.entry(key) === undefined))
      throw new RingError("RING_VIEWING_HISTORY_INVALID", {
        details: { reason: "a held viewing key has no entry" },
      });
    return new Scan(this.#fields, await this.#finalized(client, context), history, context);
  }

  async #finalized(client: AnonymousSyncClient, context: RequestContext | undefined) {
    const chain = await finalizedHistoryOf(client, context);
    requireFinalized(chain, this.#fields.config?.requireSlot);
    return { client: finalizedReads(client, chain.slot), chain };
  }
}

async function unread(
  scan: Scan,
  issued: Omit<IssuedScan, "session" | "unread">,
): Promise<AnonymousScan> {
  const result = await scan.result();
  issuedScans.set(result, { ...issued, unread: true });
  return result;
}

export interface RingFullScan {
  readonly status: "Paused" | "Complete";
  readonly pauseReason: "pageBudget" | "assetLookup" | null;
  readonly targetSlot: bigint | null;
  /** Under the wallet's own nullifier key. */
  readonly utxos: readonly WalletUtxo[];
  /** Unspent zero-key notes in publication order. */
  readonly exposedIfSpent: readonly WalletUtxo[];
  /** The nullifiers of the spent zero-key notes. */
  readonly spentExposed: readonly Bytes32[];
  readonly pending: readonly WalletUtxo[];
  readonly auditorRecovery: AuditorRecovery;
}

/** A wrong tag hides nothing here, every held key tries every site of `ring`. */
export async function ringFullScan(
  input: Readonly<{
    keys: SyncKeys;
    assets: AssetRegistry;
    client: AnonymousSyncClient;
    ring: Address;
    config?: IndexerRpcConfig;
  }>,
  context?: RequestContext,
): Promise<RingFullScan> {
  const [current, ...retired] = [...input.keys.viewingPublicKeys()].reverse();
  if (current === undefined)
    throw new RingError("RING_VIEWING_HISTORY_INVALID", {
      details: { reason: "no held viewing key" },
    });
  const history = retired
    .reduce(
      (held, key, index) => held.withRotatedKey(key, BigInt(index + 1)),
      ViewingHistory.create(current, 0n),
    )
    .withRing(input.ring);
  const sync = AnonymousSync.create(input.keys, input.assets);
  const scan = await (
    input.config === undefined ? sync : sync.withIndexerConfig(input.config)
  ).fullScan(input.client, history, input.ring, context);
  const zeroKey = scan.utxos.filter(isZeroKeyNote);
  return Object.freeze({
    utxos: Object.freeze(scan.utxos.filter((note) => !isZeroKeyNote(note))),
    exposedIfSpent: Object.freeze(zeroKey.filter((note) => !note.spent)),
    spentExposed: Object.freeze(zeroKey.filter((note) => note.spent).map((note) => note.nullifier)),
    pending: scan.pendingOpenings,
    auditorRecovery: scan.auditorRecovery,
    status: scan.status,
    pauseReason: scan.pauseReason,
    targetSlot: scan.targetSlot,
  });
}
