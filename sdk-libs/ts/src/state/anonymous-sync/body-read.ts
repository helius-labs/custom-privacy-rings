import { bytesKey, equalBytes, isZero } from "@heliuslabs/spr/internal";
import type { Address, Bytes16, Bytes32, RequestContext } from "@heliuslabs/spr/interface";
import type { X25519PublicKey, ShieldedAddress, ViewingKey } from "@heliuslabs/spr/keypair";
import type { IndexedShieldedTransaction, ShieldedKeys } from "@heliuslabs/spr/transaction";
import { txKeySlotSecret } from "../../crypto/derivation/ring-stream.js";
import { isSmallOrder, x25519FromU } from "../../crypto/keys/x25519.js";
import type { ReplyClaim } from "../../protocol/codec/anonymous-delivery.js";
import { parseAuditorMessage } from "../../crypto/audit/audit.js";
import {
  decryptOutputSlot,
  openSealedDisclosure,
  type OpenedOutput,
} from "../../crypto/audit/ring-disclosure.js";
import { RecordKind } from "../../protocol/codec/audit-stream.js";
import {
  auditorMessageLen,
  recipientBodyForms,
  type AuditStreamLayout,
} from "../../protocol/codec/ring-disclosure-layout.js";
import { TRANSFER_SHAPES } from "../../protocol/proof/transfer-shapes.js";
import { ringBodyOutput } from "../../protocol/transaction/output.js";
import { answered, decoded } from "../batch.js";
import { registeredMint } from "../../operations/workflow/recover.js";
import {
  batchRingDeliverySecrets,
  decryptRingOutputSlot,
  decryptSlotBody,
  extractOutputSlots,
  ringDeliveryContext,
  withZeroizedSecrets,
  type OutputSlot,
  type RebuiltRingOutput,
  type RingDeliveryContext,
} from "../shared-output-decrypt.js";
import type { RingKeys } from "../ring-keys.js";
import type { AnonymousStream, SentPayment, BodyReads } from "./scan-result.js";

/** A ring body a held key may open, Rust `Body`. */
export interface Body extends OutputSlot {
  readonly tx: IndexedShieldedTransaction;
  readonly found: AnonymousStream;
}

/** A body the reader's own keys rebuilt. */
interface RebuiltNote extends RebuiltRingOutput {
  readonly body: Body;
  readonly claim: ReplyClaim | undefined;
  readonly pending: boolean;
}

let applyRecipientBody!: (read: BodyRead, body: Body, secret: Bytes32) => void;

/** One viewing key's reading of a batch of bodies. */
export class BodyRead {
  readonly notes: RebuiltNote[] = [];
  readonly unknownMints: Address[] = [];
  readonly sent: SentPayment[] = [];
  readonly #reads: BodyReads;
  readonly #owner: ShieldedAddress;

  constructor(reads: BodyReads) {
    this.#reads = reads;
    this.#owner = reads.keys.address();
  }

  static {
    applyRecipientBody = (read, body, secret) => read.#recipientBody(body, secret);
  }

  /** Only a rebuilt commitment counts, the cipher authenticates nothing. */
  #recipientBody(body: Body, secret: Bytes32): void {
    const opened = decryptRingOutputSlot(
      { owner: this.#owner, assets: this.#reads.assets, output: body },
      secret,
    );
    if (opened === undefined) return;
    // A mint the registry lacks holds the note back, the scan still moves past it.
    const mint = opened.note.utxo.asset;
    const pending = registeredMint(this.#reads.assets, mint) === undefined;
    if (pending) this.unknownMints.push(mint);
    this.notes.push({ ...opened.note, body, claim: opened.claim, pending });
  }

  /** Rust `Scan::list_sent`, an unverified payment is listed only under the one candidate layout or one naming a held key. */
  sentPayments(
    tx: IndexedShieldedTransaction,
    context: RingDeliveryContext,
    txViewingKey: ViewingKey,
  ): void {
    const held = this.#reads.keys.viewingPublicKeys().map((key) => key.u());
    const holds = (key: Bytes32): boolean => held.some((own) => equalBytes(own, key));
    const candidates = [
      ...new Map(
        sentRecipientKeys(tx, txViewingKey, context.salt).map((keys) => [
          keys.map(bytesKey).join(),
          keys,
        ]),
      ).values(),
    ];
    const listed = new Set<number>();
    for (const keys of candidates) {
      const bound = candidates.length === 1 || keys.some(holds);
      for (const [position, recipient] of listedRecipients(keys, holds)) {
        if (listed.has(position)) continue;
        const payment = this.#sentPayment({ tx, context, position, recipient, txViewingKey });
        if (payment === undefined || (!bound && payment.check.kind !== "verified")) continue;
        listed.add(position);
        this.sent.push(payment);
      }
    }
  }

  /** `undefined` on an exit, on a dummy and on a body `recipient` does not open. */
  #sentPayment(
    sealed: Readonly<{
      tx: IndexedShieldedTransaction;
      context: RingDeliveryContext;
      position: number;
      recipient: X25519PublicKey;
      txViewingKey: ViewingKey;
    }>,
  ): SentPayment | undefined {
    const { tx, context, position, recipient } = sealed;
    const slot = tx.outputSlots[position];
    const parts = slot === undefined ? undefined : ringBodyOutput(slot.payload);
    if (slot === undefined || parts === undefined) return undefined;
    const secret = txKeySlotSecret({
      txViewingKey: sealed.txViewingKey,
      recipientViewingKey: recipient,
      salt: context.salt,
      outputIndex: position,
      firstNullifier: context.firstNullifier,
    });
    let opened: OpenedOutput | undefined;
    let verified: ShieldedAddress | undefined;
    try {
      // The amount sits in the record's head, the same bytes under every form.
      for (const form of recipientBodyForms(parts.body.length)) {
        opened = decoded(() => decryptOutputSlot(secret, parts.body, form));
        if (opened !== undefined) break;
      }
      // A dummy's key is in the stream too, its proven record names no note.
      if (opened?.record.kind !== RecordKind.ring) return undefined;
      verified = this.#reads.recipients.find((address) => {
        if (!address.viewingPublicKey.equals(recipient)) return false;
        const rebuilt = decryptSlotBody(
          { owner: address, ring: context.ring, slot, assets: this.#reads.assets },
          secret,
          parts.body,
        );
        if (rebuilt === undefined) return false;
        rebuilt.utxo.blinding.fill(0);
        return true;
      });
      return Object.freeze({
        txSignature: tx.txSignature,
        utxoHash: slot.outputContext.hash,
        position,
        recipientViewingPublicKey: recipient,
        ownerPublicKey: verified?.signingPublicKey,
        amount: opened.record.amount,
        check: Object.freeze(
          verified === undefined
            ? { kind: "unverified" as const }
            : { kind: "verified" as const, mint: opened.record.mint },
        ),
      });
    } finally {
      secret.fill(0);
      opened?.record.blinding.fill(0);
      if (opened?.payload.kind === "opened") opened.payload.payload.data.fill(0);
    }
  }
}

/** Each body's slot secret, one agreement per transaction inside the holder. */
export async function bodySecrets(
  keys: RingKeys,
  viewingPublicKey: X25519PublicKey,
  bodies: readonly Body[],
  context: RequestContext | undefined,
): Promise<readonly (readonly [Body, Bytes32])[]> {
  const delivered = await batchRingDeliverySecrets(keys, [viewingPublicKey], bodies, context);
  return delivered.map(([{ item }, secret]) => [item, secret] as const);
}

/** Wipes every secret it reads. */
export function readBodies(
  reads: BodyReads,
  opened: readonly (readonly [Body, Bytes32])[],
  visit: (open: () => BodyRead) => Promise<void>,
): Promise<void> {
  return withZeroizedSecrets(opened, async (pairs) => {
    for (const [body, secret] of pairs)
      await visit(() => {
        const read = new BodyRead(reads);
        applyRecipientBody(read, body, secret);
        return read;
      });
  });
}

/** The transaction key of each row the entry's key sent, the caller destroys each. */
export async function ownTransactionKeys(
  keys: ShieldedKeys,
  viewingPublicKey: X25519PublicKey,
  rows: readonly IndexedShieldedTransaction[],
  context: RequestContext | undefined,
): Promise<readonly (readonly [IndexedShieldedTransaction, RingDeliveryContext, ViewingKey])[]> {
  const sealed = rows.flatMap((tx) => {
    const slot = ringDeliveryContext(tx);
    return slot === undefined ? [] : [[tx, slot] as const];
  });
  if (sealed.length === 0) return [];
  const returned = await keys.transactionKeys(
    sealed.map(([, slot]) => ({ viewingPublicKey, firstNullifier: slot.firstNullifier })),
    context,
  );
  try {
    const derived = answered(sealed, returned);
    return derived.flatMap(([[tx, slot], txViewingKey]) => {
      if (txViewingKey.publicKey().equals(slot.txViewingPublicKey))
        return [[tx, slot, txViewingKey] as const];
      txViewingKey.destroy();
      return [];
    });
  } catch (error) {
    if (Array.isArray(returned)) {
      for (const key of returned) if (typeof key?.destroy === "function") key.destroy();
    }
    throw error;
  }
}

/**
 * `V_k` of every slot from the auditor stream under the sender's own transaction key, Rust
 * `AuditEnvelope::open_sealed`, the auditor key read from the last message's view tag. The frame
 * names no key class, and an entry key's envelope moves the key counters, so each class the
 * catalog keys at `n` gives one candidate.
 */
function sentRecipientKeys(
  tx: IndexedShieldedTransaction,
  txViewingKey: ViewingKey,
  salt: Bytes16,
): readonly (readonly Bytes32[])[] {
  const message = tx.messages.at(-1);
  if (message === undefined) return [];
  const auditor = decoded(() => x25519FromU(message.viewTag));
  if (auditor === undefined || isSmallOrder(auditor)) return [];
  const exits = tx.outputSlots.filter((slot) => ringBodyOutput(slot.payload) === undefined).length;
  const txViewingSecret = txViewingKey.secretBytes();
  try {
    return senderAuditLayouts(tx.nullifiers.length, tx.outputSlots.length, exits)
      .filter((layout) => auditorMessageLen(layout, exits) === message.data.length)
      .flatMap((layout) => {
        const opened = decoded(() =>
          openSealedDisclosure(txViewingSecret, auditor, {
            layout,
            salt,
            message: parseAuditorMessage(message.data, layout, exits),
          }),
        );
        if (opened === undefined) return [];
        opened.envelope.txViewingSecret.fill(0);
        return [opened.recipientKeys];
      });
  } finally {
    txViewingSecret.fill(0);
  }
}

/**
 * One plain layout, the plain envelope fixes every counter, then one per entry class holding `n`,
 * each unvouched and vouched, and under an exit each with the data bit its record length reads.
 */
function senderAuditLayouts(
  inputs: number,
  outputs: number,
  exits: number,
): readonly AuditStreamLayout[] {
  const entryClasses = new Set(
    TRANSFER_SHAPES.filter((shape) => shape.entry && shape.inputs >= inputs).map(
      (shape) => shape.inputs,
    ),
  );
  const keys = [
    { class: inputs, entry: false },
    ...[...entryClasses].map((keyClass) => ({ class: keyClass, entry: true })),
  ];
  const forms = (exits === 0 ? [false] : [false, true]).map((data) => ({ data, ringData: false }));
  return keys.flatMap((key) =>
    [false, true].flatMap((vouched) =>
      forms.map((records) => ({ key, inputs, outputs, capacity: outputs, vouched, records })),
    ),
  );
}

/** Key `k` names slot `k`, zero keys, the wallet's own change keys and keys no ECDH accepts left out. */
function listedRecipients(
  keys: readonly Bytes32[],
  holds: (key: Bytes32) => boolean,
): readonly (readonly [number, X25519PublicKey])[] {
  return keys.flatMap((key, position) => {
    if (isZero(key) || holds(key)) return [];
    const recipient = decoded(() => x25519FromU(key));
    return recipient === undefined || isSmallOrder(recipient)
      ? []
      : [[position, recipient] as const];
  });
}

/** Every ring body of `tx`, none selected by its tag, Rust `Body::every`. */
export function ringBodies(tx: IndexedShieldedTransaction): readonly Body[] {
  return extractOutputSlots(tx).map((output) => ({ ...output, tx, found: FULL_SCAN }));
}

const FULL_SCAN: AnonymousStream = Object.freeze({ kind: "fullScan" });
