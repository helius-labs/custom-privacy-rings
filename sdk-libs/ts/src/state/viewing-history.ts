/** Rust `zolana_ring_client::viewing_history`. */
import { checkedViewingKey, contributoryViewingKey } from "../crypto/keys/x25519.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { address as checkedRing, type Address } from "@solana/kit";
import type { RequestContext } from "@heliuslabs/spr";
import { addressBytes, U64_MAX, wireDecoder } from "@heliuslabs/spr/internal";
import { X25519PublicKey, type ViewTag } from "@heliuslabs/spr/keypair";

import { RingError } from "../protocol/error.js";
import {
  invalidObjectField,
  isUnsignedBigint,
  parseExactJson,
} from "../protocol/wire-primitives.js";
import { exactlyOne } from "./batch.js";
import type { RingKeys, ViewTagRequest, ViewTagStream } from "./ring-keys.js";

/** How far past its counter a stream is read, zolana's `DEFAULT_TAG_WINDOW`. */
export const TAG_WINDOW = 64n;

const STREAM_COUNTER_TOKEN = Symbol("StreamCounter");
const TRANSFER_TAGS_TOKEN = Symbol("TransferTags");
const VIEWING_KEY_ENTRY_TOKEN = Symbol("RingViewingKeyEntry");
const VIEWING_HISTORY_TOKEN = Symbol("ViewingHistory");

/** @internal */
export interface StreamCounterInternal {
  listed(counter: StreamCounter): ViewTagRequest["indices"];
  readBefore(counter: StreamCounter): ViewTagRequest["indices"];
}

let streamCounterOps!: StreamCounterInternal;
let restoreCounter!: (
  stored: Readonly<{ next: bigint; scanned: bigint; readEnd?: bigint }>,
) => StreamCounter;
let counterReadEnd!: (counter: StreamCounter) => bigint;
let counterReadThrough!: (counter: StreamCounter) => StreamCounter;
let counterMinted!: (counter: StreamCounter) => StreamCounter;
let counterFound!: (counter: StreamCounter, index: bigint) => StreamCounter;
let counterAtLeast!: (counter: StreamCounter, next: bigint) => StreamCounter;

/** `scanned` never passes `next`. */
export class StreamCounter {
  /** The index the next request or send takes. */
  readonly next: bigint;
  /** Past the highest index a sync found. */
  readonly scanned: bigint;

  readonly #readEnd: bigint;

  private constructor(token: symbol, next: bigint, scanned: bigint, readEnd: bigint = 0n) {
    if (token !== STREAM_COUNTER_TOKEN)
      throw new TypeError("StreamCounter constructor is internal");
    this.#readEnd = readEnd;
    this.next = next;
    this.scanned = scanned;
    Object.freeze(this);
  }

  static {
    streamCounterOps = Object.freeze<StreamCounterInternal>({
      listed: (counter) => counter.#listed(),
      readBefore: (counter) => counter.#readBefore(),
    });
    restoreCounter = (stored) => {
      if (stored.scanned > stored.next) throw invalid("a scan watermark passes its next index");
      const counter = new StreamCounter(
        STREAM_COUNTER_TOKEN,
        stored.next,
        stored.scanned,
        stored.readEnd,
      );
      if (counter.#readEnd > counter.#listed().end)
        throw invalid("tag coverage exceeds the listed range");
      return counter;
    };
    counterReadEnd = (counter) => counter.#readEnd;
    counterReadThrough = (counter) => counter.#readThrough();
    counterMinted = (counter) => counter.#minted();
    counterFound = (counter, index) => counter.#found(index);
    counterAtLeast = (counter, next) => counter.#atLeast(next);
  }

  #listed(): ViewTagRequest["indices"] {
    return Object.freeze({ start: 0n, end: min(this.next + TAG_WINDOW, U64_MAX) });
  }

  #readBefore(): ViewTagRequest["indices"] {
    return Object.freeze({ start: 0n, end: this.#readEnd });
  }

  #readThrough(): StreamCounter {
    return new StreamCounter(STREAM_COUNTER_TOKEN, this.next, this.scanned, this.#listed().end);
  }

  #minted(): StreamCounter {
    if (this.next === U64_MAX) throw new RingError("RING_COUNTER_OVERFLOW");
    return new StreamCounter(STREAM_COUNTER_TOKEN, this.next + 1n, this.scanned, this.#readEnd);
  }

  #found(index: bigint): StreamCounter {
    const scanned = max(this.scanned, past(index));
    return new StreamCounter(STREAM_COUNTER_TOKEN, max(this.next, scanned), scanned, this.#readEnd);
  }

  #atLeast(next: bigint): StreamCounter {
    return new StreamCounter(
      STREAM_COUNTER_TOKEN,
      max(this.next, next),
      this.scanned,
      this.#readEnd,
    );
  }
}

const emptyCounter = restoreCounter({ next: 0n, scanned: 0n });

/** @internal */
export const streamCounterInternal: StreamCounterInternal = streamCounterOps;

let createTransferTags!: (
  fields: Readonly<{ viewingPublicKey: X25519PublicKey; sender: ViewTag }>,
) => TransferTags;

/** The sender tag a wallet's history gives one transfer, a payment carries its own request tag. */
export class TransferTags {
  /** The key the sender tag derives from. */
  readonly viewingPublicKey: X25519PublicKey;
  /** Published once in a frame, on the first slot the wallet's own key opens. */
  readonly sender: ViewTag;

  private constructor(
    token: symbol,
    fields: Readonly<{ viewingPublicKey: X25519PublicKey; sender: ViewTag }>,
  ) {
    if (token !== TRANSFER_TAGS_TOKEN) throw new TypeError("TransferTags constructor is internal");
    this.viewingPublicKey = fields.viewingPublicKey;
    this.sender = fields.sender;
    Object.freeze(this);
  }

  static {
    createTransferTags = (fields) => new TransferTags(TRANSFER_TAGS_TOKEN, fields);
  }
}

/** @internal */
export interface ViewingKeyEntryInternal {
  streams(entry: RingViewingKeyEntry): readonly (readonly [ViewTagStream, StreamCounter])[];
}

let viewingKeyEntryOps!: ViewingKeyEntryInternal;
let createViewingKeyEntry!: (
  viewingPublicKey: X25519PublicKey,
  createdAt: bigint,
) => RingViewingKeyEntry;
let restoreViewingKeyEntry!: (
  fields: Readonly<{
    viewingPublicKey: X25519PublicKey;
    createdAt: bigint;
    tx: StreamCounter;
    request: StreamCounter;
    ringPositions: readonly RingPosition[];
    tagPosition: bigint | null;
  }>,
) => RingViewingKeyEntry;
let entryFound!: (
  entry: RingViewingKeyEntry,
  stream: ViewTagStream,
  index: bigint,
) => RingViewingKeyEntry;
let entryMinted!: (
  entry: RingViewingKeyEntry,
  stream: ViewTagStream,
) => Readonly<{ index: bigint; entry: RingViewingKeyEntry }>;
let entryRequestsAtLeast!: (entry: RingViewingKeyEntry, count: bigint) => RingViewingKeyEntry;
let entryWithRingPosition!: (
  entry: RingViewingKeyEntry,
  ring: Address,
  afterSlot: bigint | null,
) => RingViewingKeyEntry;
let entryWithTagPosition!: (entry: RingViewingKeyEntry, afterSlot: bigint) => RingViewingKeyEntry;
let entryProgressMatches!: (entry: RingViewingKeyEntry, stored: RingViewingKeyEntry) => boolean;
let entryWithScanProgress!: (
  entry: RingViewingKeyEntry,
  read: RingViewingKeyEntry,
) => RingViewingKeyEntry;

export class RingViewingKeyEntry {
  readonly viewingPublicKey: X25519PublicKey;
  readonly createdAt: bigint;
  readonly tx: StreamCounter;
  readonly request: StreamCounter;
  /** `null` reads the ring from its start. */
  readonly #ringPositions: ReadonlyMap<Address, bigint | null>;
  /** The tag read is complete through it, `null` reads from the start. */
  readonly tagPosition: bigint | null;

  private constructor(token: symbol, fields: EntryFields) {
    if (token !== VIEWING_KEY_ENTRY_TOKEN)
      throw new TypeError("RingViewingKeyEntry constructor is internal");
    this.viewingPublicKey = fields.viewingPublicKey;
    this.createdAt = fields.createdAt;
    this.tx = fields.tx;
    this.request = fields.request;
    this.#ringPositions = new Map(fields.ringPositions);
    this.tagPosition = fields.tagPosition;
    Object.freeze(this);
  }

  static {
    viewingKeyEntryOps = Object.freeze<ViewingKeyEntryInternal>({
      streams: (entry) => entry.#streams(),
    });
    createViewingKeyEntry = (viewingPublicKey, createdAt) =>
      new RingViewingKeyEntry(VIEWING_KEY_ENTRY_TOKEN, {
        viewingPublicKey: checkedHistoryViewingKey(viewingPublicKey),
        createdAt: checkedI64(createdAt, "createdAt"),
        tx: emptyCounter,
        request: emptyCounter,
        ringPositions: new Map(),
        tagPosition: null,
      });
    restoreViewingKeyEntry = (fields) => {
      const ringPositions = new Map(fields.ringPositions.map((row) => [row.ring, row.afterSlot]));
      if (ringPositions.size !== fields.ringPositions.length)
        throw invalid("ringPositions repeats a ring");
      return new RingViewingKeyEntry(VIEWING_KEY_ENTRY_TOKEN, {
        viewingPublicKey: fields.viewingPublicKey,
        createdAt: checkedI64(fields.createdAt, "createdAt"),
        tx: fields.tx,
        request: fields.request,
        ringPositions,
        tagPosition: fields.tagPosition,
      });
    };
    entryFound = (entry, stream, index) => entry.#found(stream, index);
    entryMinted = (entry, stream) => entry.#minted(stream);
    entryRequestsAtLeast = (entry, count) => entry.#requestsAtLeast(count);
    entryWithRingPosition = (entry, ring, afterSlot) => entry.#withRingPosition(ring, afterSlot);
    entryWithTagPosition = (entry, afterSlot) => entry.#withTagPosition(afterSlot);
    entryProgressMatches = (entry, stored) => entry.#progressMatches(stored);
    entryWithScanProgress = (entry, read) => entry.#withScanProgress(read);
  }

  get txCount(): bigint {
    return this.tx.next;
  }

  get requestCount(): bigint {
    return this.request.next;
  }

  ringPositions(): readonly RingPosition[] {
    return [...this.#ringPositions].map(([ring, afterSlot]) => Object.freeze({ ring, afterSlot }));
  }

  /** `undefined` for a ring the key does not read. */
  ringPosition(ring: Address): bigint | null | undefined {
    return this.#ringPositions.get(ring);
  }

  #streams(): readonly (readonly [ViewTagStream, StreamCounter])[] {
    return [
      ["sender", this.tx],
      ["request", this.request],
    ];
  }

  #found(stream: ViewTagStream, index: bigint): RingViewingKeyEntry {
    return this.#counted(stream, (counter) => counterFound(counter, index));
  }

  #minted(stream: ViewTagStream): Readonly<{ index: bigint; entry: RingViewingKeyEntry }> {
    const index = this[counterOf(stream)].next;
    return { index, entry: this.#counted(stream, (counter) => counterMinted(counter)) };
  }

  #requestsAtLeast(count: bigint): RingViewingKeyEntry {
    return this.#counted("request", (counter) => counterAtLeast(counter, count));
  }

  #withRingPosition(ring: Address, afterSlot: bigint | null): RingViewingKeyEntry {
    return new RingViewingKeyEntry(VIEWING_KEY_ENTRY_TOKEN, {
      ...this.#fields(),
      ringPositions: new Map([...this.#ringPositions, [ring, afterSlot]]),
    });
  }

  #withTagPosition(afterSlot: bigint): RingViewingKeyEntry {
    if (this.tagPosition !== null && afterSlot < this.tagPosition) return this;
    return new RingViewingKeyEntry(VIEWING_KEY_ENTRY_TOKEN, {
      ...this.#fields(),
      tagPosition: afterSlot,
      tx: counterReadThrough(this.tx),
      request: counterReadThrough(this.request),
    });
  }

  #progressMatches(stored: RingViewingKeyEntry): boolean {
    const counters = COUNTERS.every(
      (stream) =>
        this[stream].next >= stored[stream].next &&
        this[stream].scanned === stored[stream].scanned &&
        counterReadEnd(this[stream]) === counterReadEnd(stored[stream]),
    );
    const keptEvery = stored
      .ringPositions()
      .every(({ ring, afterSlot }) => this.ringPosition(ring) === afterSlot);
    const addedUnread = this.ringPositions().every(
      ({ ring, afterSlot }) => stored.ringPosition(ring) !== undefined || afterSlot === null,
    );
    return counters && keptEvery && addedUnread && this.tagPosition === stored.tagPosition;
  }

  #withScanProgress(read: RingViewingKeyEntry): RingViewingKeyEntry {
    return new RingViewingKeyEntry(VIEWING_KEY_ENTRY_TOKEN, {
      ...this.#fields(),
      tx: counterAtLeast(read.tx, this.tx.next),
      request: counterAtLeast(read.request, this.request.next),
      ringPositions: new Map([...this.#ringPositions, ...read.#ringPositions]),
    });
  }

  #counted(
    stream: ViewTagStream,
    moved: (counter: StreamCounter) => StreamCounter,
  ): RingViewingKeyEntry {
    const counter = counterOf(stream);
    return new RingViewingKeyEntry(VIEWING_KEY_ENTRY_TOKEN, {
      ...this.#fields(),
      [counter]: moved(this[counter]),
    });
  }

  #fields(): EntryFields {
    return {
      viewingPublicKey: this.viewingPublicKey,
      createdAt: this.createdAt,
      tx: this.tx,
      request: this.request,
      ringPositions: this.#ringPositions,
      tagPosition: this.tagPosition,
    };
  }
}

/** @internal */
export const viewingKeyEntryInternal: ViewingKeyEntryInternal = viewingKeyEntryOps;

/** One ring a key reads, `afterSlot` the terminal page's `context.slot` of its last read. */
export type RingPosition = Readonly<{ ring: Address; afterSlot: bigint | null }>;

export type RingRead = RingPosition & Readonly<{ keys: readonly X25519PublicKey[] }>;

/** A tag for one output, `history` advanced past it. */
export interface AdvancedTag<T> {
  readonly expected: ViewingHistory;
  readonly tag: T;
  readonly history: ViewingHistory;
}

/** @internal The holder's answer for an index `AdvancedTag.history` is already past. */
export type PendingTag<T> = (keys: RingKeys, context?: RequestContext) => Promise<T>;

/** @internal */
export interface ViewingHistoryInternal {
  ringReads(
    history: ViewingHistory,
    held: readonly X25519PublicKey[],
    fromStart: boolean,
  ): readonly RingRead[];
  withRingCheckpoint(
    history: ViewingHistory,
    ring: Address,
    viewingPublicKey: X25519PublicKey,
    checkpoint: bigint,
  ): ViewingHistory;
  withTagPosition(
    history: ViewingHistory,
    keys: readonly X25519PublicKey[],
    afterSlot: bigint,
  ): ViewingHistory;
  progressMatches(history: ViewingHistory, stored: ViewingHistory): boolean;
  withScanProgress(history: ViewingHistory, scanned: ViewingHistory): ViewingHistory;
  withFound(
    history: ViewingHistory,
    viewingPublicKey: X25519PublicKey,
    stream: ViewTagStream,
    index: bigint,
  ): ViewingHistory;
  takeSender(history: ViewingHistory): AdvancedTag<PendingTag<TransferTags>>;
  takeRequest(history: ViewingHistory): AdvancedTag<PendingTag<ViewTag>>;
  fromValue(value: unknown): ViewingHistory;
}

let viewingHistoryOps!: ViewingHistoryInternal;

/** Every retained viewing key, oldest first, the last one current. */
export class ViewingHistory {
  readonly entries: readonly RingViewingKeyEntry[];

  private constructor(token: symbol, entries: readonly RingViewingKeyEntry[]) {
    if (token !== VIEWING_HISTORY_TOKEN)
      throw new TypeError("ViewingHistory constructor is internal");
    this.entries = Object.freeze([...entries]);
    Object.freeze(this);
  }

  static {
    viewingHistoryOps = Object.freeze<ViewingHistoryInternal>({
      ringReads: (history, held, fromStart) => history.#ringReads(held, fromStart),
      withRingCheckpoint: (history, ring, viewingPublicKey, checkpoint) =>
        history.#withRingCheckpoint(ring, viewingPublicKey, checkpoint),
      withTagPosition: (history, keys, afterSlot) => history.#withTagPosition(keys, afterSlot),
      progressMatches: (history, stored) => history.#progressMatches(stored),
      withScanProgress: (history, scanned) => history.#withScanProgress(scanned),
      withFound: (history, viewingPublicKey, stream, index) =>
        history.#withFound(viewingPublicKey, stream, index),
      takeSender: (history) => history.#takeSender(),
      takeRequest: (history) => history.#takeRequest(),
      fromValue: (value) => ViewingHistory.#fromValue(value),
    });
  }

  /** A wallet whose one viewing key never paid or was paid. */
  static create(viewingPublicKey: X25519PublicKey, createdAt: bigint): ViewingHistory {
    return new ViewingHistory(VIEWING_HISTORY_TOKEN, [
      createViewingKeyEntry(checkedHistoryViewingKey(viewingPublicKey), createdAt),
    ]);
  }

  /** The rotated key becomes current, its next sync reads every ring of the wallet from its start. */
  withRotatedKey(viewingPublicKey: X25519PublicKey, createdAt: bigint): ViewingHistory {
    const key = checkedHistoryViewingKey(viewingPublicKey);
    const timestamp = checkedI64(createdAt, "createdAt");
    if (timestamp <= this.current().createdAt || this.entry(key) !== undefined)
      throw new RingError("RING_ROTATED_KEY_NOT_NEWER");
    return new ViewingHistory(VIEWING_HISTORY_TOKEN, [
      ...this.entries,
      this.#unreadEntry(key, timestamp),
    ]);
  }

  /** A key the wallet held before its current one, its next sync reads every ring from its start. */
  withImportedKey(viewingPublicKey: X25519PublicKey, createdAt: bigint): ViewingHistory {
    const key = checkedHistoryViewingKey(viewingPublicKey);
    const timestamp = checkedI64(createdAt, "createdAt");
    if (
      timestamp >= this.current().createdAt ||
      this.entries.some((entry) => entry.createdAt === timestamp) ||
      this.entry(key) !== undefined
    )
      throw new RingError("RING_IMPORTED_KEY_NOT_OLDER");
    return new ViewingHistory(
      VIEWING_HISTORY_TOKEN,
      [...this.entries, this.#unreadEntry(key, timestamp)].sort((left, right) =>
        ascending(left.createdAt, right.createdAt),
      ),
    );
  }

  current(): RingViewingKeyEntry {
    const current = this.entries.at(-1);
    // Every constructor and `fromJson` holds at least one entry.
    if (current === undefined) throw invalid("holds no viewing key");
    return current;
  }

  entry(viewingPublicKey: X25519PublicKey): RingViewingKeyEntry | undefined {
    return this.entries.find((entry) => entry.viewingPublicKey.equals(viewingPublicKey));
  }

  #withEntry(index: number, entry: RingViewingKeyEntry): ViewingHistory {
    if (this.entries[index] === undefined) throw invalid("names no viewing key at the index");
    return new ViewingHistory(
      VIEWING_HISTORY_TOKEN,
      this.entries.map((held, at) => (at === index ? entry : held)),
    );
  }

  /** Every ring any key reads, by address text. */
  #rings(): readonly Address[] {
    return [
      ...new Set(this.entries.flatMap((entry) => entry.ringPositions().map(({ ring }) => ring))),
    ].sort();
  }

  withRing(ring: Address, afterSlot: bigint | null = null): ViewingHistory {
    storedRing(ring);
    if (afterSlot !== null) u64(afterSlot, "afterSlot");
    return new ViewingHistory(
      VIEWING_HISTORY_TOKEN,
      this.entries.map((entry) =>
        entry.ringPosition(ring) === undefined
          ? entryWithRingPosition(entry, ring, afterSlot)
          : entry,
      ),
    );
  }

  #ringReads(held: readonly X25519PublicKey[], fromStart: boolean): readonly RingRead[] {
    const reads = new Map<string, RingRead>();
    for (const entry of this.entries.filter((candidate) =>
      held.some((key) => key.equals(candidate.viewingPublicKey)),
    ))
      for (const { ring, afterSlot } of entry.ringPositions()) {
        const position = fromStart ? null : afterSlot;
        const key = `${ring}:${String(position)}`;
        const read = reads.get(key) ?? { ring, afterSlot: position, keys: [] };
        reads.set(key, { ...read, keys: [...read.keys, entry.viewingPublicKey] });
      }
    return [...reads.values()];
  }

  #withRingCheckpoint(
    ring: Address,
    viewingPublicKey: X25519PublicKey,
    checkpoint: bigint,
  ): ViewingHistory {
    const index = this.entries.findIndex((entry) =>
      entry.viewingPublicKey.equals(viewingPublicKey),
    );
    const entry = this.entries[index];
    if (entry === undefined) throw invalid("names no entry for the viewing key");
    const stored = entry.ringPosition(ring);
    if (typeof stored === "bigint" && stored >= checkpoint) return this;
    return this.#withEntry(index, entryWithRingPosition(entry, ring, checkpoint));
  }

  #withTagPosition(keys: readonly X25519PublicKey[], afterSlot: bigint): ViewingHistory {
    return new ViewingHistory(
      VIEWING_HISTORY_TOKEN,
      this.entries.map((entry) =>
        keys.some((key) => key.equals(entry.viewingPublicKey))
          ? entryWithTagPosition(entry, afterSlot)
          : entry,
      ),
    );
  }

  #progressMatches(stored: ViewingHistory): boolean {
    return (
      stored.entries.every((held) => {
        const entry = this.entry(held.viewingPublicKey);
        return entry !== undefined && entryProgressMatches(entry, held);
      }) &&
      this.entries.every(
        (entry) =>
          stored.entry(entry.viewingPublicKey) !== undefined ||
          (entry.tx.scanned === 0n &&
            entry.request.scanned === 0n &&
            entry.ringPositions().every(({ afterSlot }) => afterSlot === null) &&
            entry.tagPosition === null),
      )
    );
  }

  #withScanProgress(scanned: ViewingHistory): ViewingHistory {
    return new ViewingHistory(
      VIEWING_HISTORY_TOKEN,
      this.entries.map((entry) => {
        const read = scanned.entry(entry.viewingPublicKey);
        return read === undefined ? entry : entryWithScanProgress(entry, read);
      }),
    );
  }

  #withFound(
    viewingPublicKey: X25519PublicKey,
    stream: ViewTagStream,
    index: bigint,
  ): ViewingHistory {
    const at = this.entries.findIndex((entry) => entry.viewingPublicKey.equals(viewingPublicKey));
    const entry = this.entries[at];
    return entry === undefined ? this : this.#withEntry(at, entryFound(entry, stream, index));
  }

  /** The sender tag of one transfer under the current key, a transfer built before `history` is stored can repeat it. */
  async select(keys: RingKeys, context?: RequestContext): Promise<AdvancedTag<TransferTags>> {
    const reserved = this.#takeSender();
    return Object.freeze({ ...reserved, tag: await reserved.tag(keys, context) });
  }

  /** The tag of the current key's next payment request. */
  async requestTag(keys: RingKeys, context?: RequestContext): Promise<AdvancedTag<ViewTag>> {
    const reserved = this.#takeRequest();
    return Object.freeze({ ...reserved, tag: await reserved.tag(keys, context) });
  }

  #takeSender(): AdvancedTag<PendingTag<TransferTags>> {
    const { viewingPublicKey } = this.current();
    const reserved = this.#take("sender");
    return {
      ...reserved,
      tag: async (keys, context) =>
        createTransferTags({ viewingPublicKey, sender: await reserved.tag(keys, context) }),
    };
  }

  #takeRequest(): AdvancedTag<PendingTag<ViewTag>> {
    return this.#take("request");
  }

  /** At least `count` requests were minted under the current key, a wallet restored from its seed alone states it. */
  withRequestCount(count: bigint): ViewingHistory {
    return this.#withCurrent(entryRequestsAtLeast(this.current(), u64(count, "request count")));
  }

  /** Its positions and counters decide what a sync skips, store it as key material. */
  toJson(): string {
    const counter = (value: StreamCounter): string => {
      const readEnd = counterReadEnd(value);
      return `{"next":${value.next},"scanned":${value.scanned}${readEnd === 0n ? "" : `,"readEnd":${readEnd}`}}`;
    };
    const entries = this.entries.map((entry) => {
      const positions = [...entry.ringPositions()]
        .sort((left, right) => byAddressBytes(left.ring, right.ring))
        .map(
          ({ ring, afterSlot }) =>
            `{"ring":${JSON.stringify(ring)},"afterSlot":${afterSlot ?? "null"}}`,
        );
      return (
        `{"viewingPubkey":"${keyOf(entry.viewingPublicKey)}","createdAt":${entry.createdAt},` +
        `"tx":${counter(entry.tx)},"request":${counter(entry.request)},` +
        `"ringPositions":[${positions.join(",")}],` +
        `"tagPosition":${entry.tagPosition ?? "null"}}`
      );
    });
    return `{"viewingHistory":[${entries.join(",")}]}`;
  }

  static fromJson(text: string): ViewingHistory {
    return ViewingHistory.#fromValue(parseExact(text));
  }

  static #fromValue(value: unknown): ViewingHistory {
    const stored = record(value, "history");
    known(stored, "history", ["viewingHistory"]);
    const entries: RingViewingKeyEntry[] = [];
    for (const value of list(stored["viewingHistory"], "viewingHistory")) {
      const entry = storedEntry(value);
      const last = entries.at(-1);
      if (
        (last !== undefined && last.createdAt >= entry.createdAt) ||
        entries.some((earlier) => earlier.viewingPublicKey.equals(entry.viewingPublicKey))
      )
        throw invalid("viewing keys repeat or are not oldest first");
      entries.push(entry);
    }
    if (entries.length === 0) throw invalid("holds no viewing key");
    return new ViewingHistory(VIEWING_HISTORY_TOKEN, entries);
  }

  /** `history` holds the index before `tag` asks the holder, concurrent callers never share one. */
  #take(stream: ViewTagStream): AdvancedTag<PendingTag<ViewTag>> {
    const current = this.current();
    const { viewingPublicKey } = current;
    const { index, entry } = entryMinted(current, stream);
    return {
      expected: this,
      history: this.#withCurrent(entry),
      tag: (keys, context) => derivedTag(keys, { viewingPublicKey, stream, index }, context),
    };
  }

  #withCurrent(entry: RingViewingKeyEntry): ViewingHistory {
    return this.#withEntry(this.entries.length - 1, entry);
  }

  /** Every ring the wallet reads is unread under an added key. */
  #unreadEntry(viewingPublicKey: X25519PublicKey, createdAt: bigint): RingViewingKeyEntry {
    return this.#rings().reduce(
      (entry, ring) => entryWithRingPosition(entry, ring, null),
      createViewingKeyEntry(viewingPublicKey, createdAt),
    );
  }
}

/** @internal */
export const viewingHistoryInternal: ViewingHistoryInternal = viewingHistoryOps;

interface EntryFields {
  readonly viewingPublicKey: X25519PublicKey;
  readonly createdAt: bigint;
  readonly tx: StreamCounter;
  readonly request: StreamCounter;
  readonly ringPositions: ReadonlyMap<Address, bigint | null>;
  readonly tagPosition: bigint | null;
}

const COUNTERS = ["tx", "request"] as const;

function counterOf(stream: ViewTagStream): (typeof COUNTERS)[number] {
  return stream === "sender" ? "tx" : "request";
}

async function derivedTag(
  keys: RingKeys,
  tag: Readonly<{ viewingPublicKey: X25519PublicKey; stream: ViewTagStream; index: bigint }>,
  context: RequestContext | undefined,
): Promise<ViewTag> {
  const { viewingPublicKey, stream, index } = tag;
  const indices = { start: index, end: past(index) };
  return exactlyOne(
    exactlyOne(await keys.viewTags([{ viewingPublicKey, stream, indices }], context)),
  );
}

const I64_MIN = -(1n << 63n);
const I64_MAX = (1n << 63n) - 1n;

function storedEntry(value: unknown): RingViewingKeyEntry {
  const stored = record(value, "entry");
  known(stored, "entry", [
    "viewingPubkey",
    "createdAt",
    "tx",
    "request",
    "ringPositions",
    "tagPosition",
  ]);
  return restoreViewingKeyEntry({
    viewingPublicKey: storedViewingKey(stored["viewingPubkey"], () =>
      invalid("viewingPubkey holds a key that is not a tagged X25519 key"),
    ),
    createdAt: integer(stored["createdAt"], "createdAt"),
    tx: storedCounter(stored["tx"], "tx"),
    request: storedCounter(stored["request"], "request"),
    ringPositions: list(stored["ringPositions"], "ringPositions").map(storedPosition),
    tagPosition: stored["tagPosition"] === null ? null : u64(stored["tagPosition"], "tagPosition"),
  });
}

function storedPosition(value: unknown): RingPosition {
  const stored = record(value, "ringPosition");
  known(stored, "ringPosition", ["ring", "afterSlot"]);
  const afterSlot = stored["afterSlot"];
  return Object.freeze({
    ring: storedRing(stored["ring"]),
    afterSlot: afterSlot === null ? null : u64(afterSlot, "afterSlot"),
  });
}

function storedRing(value: unknown): Address {
  if (typeof value !== "string") throw invalid("ring is not an address");
  try {
    return checkedRing(value);
  } catch {
    throw invalid("ring is not an address");
  }
}

function storedCounter(value: unknown, name: string): StreamCounter {
  const stored = record(value, name);
  known(
    stored,
    name,
    Object.hasOwn(stored, "readEnd") ? ["next", "scanned", "readEnd"] : ["next", "scanned"],
  );
  return restoreCounter({
    next: u64(stored["next"], name),
    scanned: u64(stored["scanned"], name),
    readEnd: stored["readEnd"] == null ? 0n : u64(stored["readEnd"], name),
  });
}

export function parseExact(text: string): unknown {
  if (typeof text !== "string") throw invalid("is not JSON text");
  try {
    return parseExactJson(text, BigInt);
  } catch (cause) {
    throw new RingError("RING_VIEWING_HISTORY_INVALID", {
      details: { reason: "does not parse as JSON" },
      cause,
    });
  }
}

const { record } = wireDecoder((name) => invalid(`${name} is not an object`));
const { list } = wireDecoder((name) => invalid(`${name} is not a list`));

function known(value: Readonly<Record<string, unknown>>, name: string, keys: readonly string[]) {
  if (invalidObjectField(value, new Set(keys), keys) !== undefined)
    throw invalid(`${name} names other fields`);
}

function integer(value: unknown, name: string): bigint {
  if (typeof value !== "bigint") throw invalid(`${name} is not an integer`);
  return value;
}

function u64(value: unknown, name: string): bigint {
  const parsed = integer(value, name);
  if (!isUnsignedBigint(parsed)) throw invalid(`${name} is outside u64`);
  return parsed;
}

function checkedI64(value: bigint, name: string): bigint {
  if (typeof value !== "bigint" || value < I64_MIN || value > I64_MAX)
    throw invalid(`${name} is outside i64`);
  return value;
}

function checkedHistoryViewingKey(viewingPublicKey: X25519PublicKey): X25519PublicKey {
  if (!(viewingPublicKey instanceof X25519PublicKey))
    throw invalid("viewingPublicKey is not an X25519PublicKey");
  return contributoryViewingKey(viewingPublicKey);
}

/** An error names the field alone. */
export function storedViewingKey(value: unknown, refuse: () => Error): X25519PublicKey {
  if (typeof value !== "string" || !/^[0-9a-fA-F]{66}$/.test(value)) throw refuse();
  try {
    return checkedViewingKey(hexToBytes(value));
  } catch {
    throw refuse();
  }
}

function keyOf(key: X25519PublicKey): string {
  return bytesToHex(key.toBytes());
}

function invalid(reason: string): RingError {
  return new RingError("RING_VIEWING_HISTORY_INVALID", { details: { reason } });
}

/** `index + 1`, held at `u64::MAX` as Rust `saturating_add`. */
function past(index: bigint): bigint {
  return min(index + 1n, U64_MAX);
}

function max(left: bigint, right: bigint): bigint {
  return left > right ? left : right;
}

function min(left: bigint, right: bigint): bigint {
  return left < right ? left : right;
}

/** Rust orders a `BTreeMap<Address, _>` by the address bytes, base58 text orders another way. */
function byAddressBytes(left: Address, right: Address): number {
  const [leftBytes, rightBytes] = [addressBytes(left), addressBytes(right)];
  const at = leftBytes.findIndex((byte, index) => byte !== rightBytes[index]);
  return at < 0 ? 0 : (leftBytes[at] ?? 0) - (rightBytes[at] ?? 0);
}

function ascending(left: bigint, right: bigint): number {
  return left < right ? -1 : left > right ? 1 : 0;
}
