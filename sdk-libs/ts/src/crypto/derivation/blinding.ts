/** The ring side of SPP's output blinding, Rust `custom_ring_interface::blinding`. */
import type { Address, Bytes16, Bytes32 } from "@heliuslabs/spr";
import {
  checkedBytes,
  equalBytes,
  isCanonicalField,
  isZero,
  rightAlign,
  ZERO_NULLIFIER_PK,
} from "@heliuslabs/spr/internal";
import type { ShieldedPublicKey } from "@heliuslabs/spr/keypair";
import {
  assetField,
  Data,
  outputBlindingSeed,
  transactOutputBlinding,
  Utxo,
  type AssetRegistry,
  type ProofOutputUtxo,
  type TreeId,
} from "@heliuslabs/spr/transaction";

import { RecordKind } from "../../protocol/codec/audit-stream.js";
import { recipientBodyForms } from "../../protocol/codec/ring-disclosure-layout.js";
import { decryptOutputSlot, type OpenedOutput } from "../audit/ring-disclosure.js";
import { domainHash, RingDomain } from "./ring-domain.js";
import { borrowedBytes } from "../error.js";
import { packedSecret } from "./ring-stream.js";
import { withOutputFields } from "../../protocol/proof/proof-output.js";
import { defined } from "../../protocol/defined.js";

/** SPP's `blinding_seed`, the seed of every ring output's TXOB blinding. */
export function ringBlindingSeed(txViewingSecret: Bytes32, salt: Bytes16): Bytes32 {
  const saltField = rightAlign(borrowedBytes(salt, 16, "salt"));
  return domainHash(RingDomain.blindingSeed, [
    ...packedSecret(txViewingSecret, "transaction viewing secret"),
    saltField,
  ]);
}

/** `TXOB(first_nullifier, TXOS(first_nullifier, blinding_seed), position)` per output, Rust `OutputBlindings`. */
export class OutputBlindings {
  readonly #firstNullifier: Bytes32;
  readonly #outputSeed: Bytes32;

  /** `blindingSeed` is the rail's `CRBS(tx_viewing_sk, salt)`. */
  constructor(firstNullifier: Bytes32, blindingSeed: Bytes32) {
    this.#firstNullifier = checkedBytes<Bytes32>(firstNullifier, 32, "first nullifier");
    this.#outputSeed = outputBlindingSeed(this.#firstNullifier, blindingSeed);
  }

  at(position: number): Bytes32 {
    return transactOutputBlinding(this.#firstNullifier, this.#outputSeed, position);
  }

  destroy(): void {
    this.#outputSeed.fill(0);
  }
}

/** SPP's TXOB blinding of slot `outputIndex` under the ring blinding seed. */
export function ringOutputBlinding(
  input: Readonly<{ firstNullifier: Bytes32; blindingSeed: Bytes32; outputIndex: number }>,
): Bytes32 {
  const blindings = new OutputBlindings(input.firstNullifier, input.blindingSeed);
  try {
    return blindings.at(input.outputIndex);
  } finally {
    blindings.destroy();
  }
}

/** Every output's blinding rederived at its slot. */
export function ringBlindedOutputs(
  input: Readonly<{
    outputs: readonly ProofOutputUtxo[];
    firstNullifier: Bytes32;
    blindingSeed: Bytes32;
  }>,
): readonly ProofOutputUtxo[] {
  const blindings = new OutputBlindings(input.firstNullifier, input.blindingSeed);
  const outputs: ProofOutputUtxo[] = [];
  try {
    for (const [index, output] of input.outputs.entries()) {
      const blinding = blindings.at(index);
      try {
        outputs.push(withOutputFields(output, { blinding }));
      } finally {
        blinding.fill(0);
      }
    }
    return Object.freeze(outputs);
  } catch (cause) {
    for (const output of outputs) output.blinding.fill(0);
    throw cause;
  } finally {
    blindings.destroy();
  }
}

/** Where a published ring output sits and who reads it, Rust `AnonymousOutput`. */
export interface RingOutputReader {
  readonly owner: RingNoteOwner;
  readonly ring: Address;
  readonly treeId: TreeId;
  readonly commitment: Bytes32;
  readonly assets: AssetRegistry;
}

/** The keys of a ring output's owner. */
export interface RingNoteOwner {
  readonly signingPublicKey: ShieldedPublicKey;
  readonly nullifierPublicKey: Bytes32;
}

/** Ownership holds only when the rebuilt commitment matches the published one. */
export interface DecryptedRingUtxo {
  readonly utxo: Utxo;
  readonly utxoHash: Bytes32;
  /** The reader's key or zero, as the record's bit names it. */
  readonly nullifierPublicKey: Bytes32;
  readonly dataHash?: Bytes32;
  readonly ringDataHash?: Bytes32;
  /** Clear under a mint absent from the registry, spendable once registered. */
  readonly registered: boolean;
}

/**
 * Rust `AnonymousOutput::open`, each form the body length admits tried against the commitment, a
 * form whose payload decodes first.
 */
export function openRecipientBody(
  reader: RingOutputReader,
  slotSecret: Bytes32,
  body: Uint8Array,
): DecryptedRingUtxo | undefined {
  let withoutData: DecryptedRingUtxo | undefined;
  try {
    for (const form of recipientBodyForms(body.length)) {
      let opened: OpenedOutput;
      try {
        opened = decryptOutputSlot(slotSecret, body, form);
      } catch {
        continue;
      }
      try {
        const utxo = openRecipientNote(reader, opened);
        if (utxo === undefined) continue;
        if (opened.payload.kind !== "malformed") {
          withoutData?.utxo.blinding.fill(0);
          return utxo;
        }
        if (withoutData === undefined) withoutData = utxo;
        else utxo.utxo.blinding.fill(0);
      } finally {
        opened.record.blinding.fill(0);
        if (opened.payload.kind === "opened") opened.payload.payload.data.fill(0);
      }
    }
    return withoutData;
  } catch (error) {
    withoutData?.utxo.blinding.fill(0);
    throw error;
  }
}

/**
 * `undefined` unless the record rebuilds the published commitment from its proven hashes under the
 * reader's own key, or the zero key when its bit is set, Rust `AnonymousOutput::open_body`. No
 * registry names the key, so a payment to an unregistered address opens at once. The cipher
 * authenticates nothing, the commitment match alone proves the opening.
 */
export function openRecipientNote(
  reader: RingOutputReader,
  opened: OpenedOutput,
): DecryptedRingUtxo | undefined {
  const { record, payload } = opened;
  if (record.kind !== RecordKind.ring) return undefined;
  if (!isCanonicalField(record.blinding)) return undefined;
  const dataHash = isZero(record.dataHash) ? undefined : record.dataHash;
  const ringDataHash = isZero(record.ringDataHash) ? undefined : record.ringDataHash;
  // Data under a zero hash binds to no commitment, a lost payload leaves the note without it.
  const data =
    payload.kind === "opened" && dataHash !== undefined
      ? new Data([{ kind: "utxoData", bytes: payload.payload.data }])
      : new Data();
  const { signingPublicKey, nullifierPublicKey } = reader.owner;
  const candidate =
    record.key.kind === "zero" ? (ZERO_NULLIFIER_PK as Bytes32) : nullifierPublicKey;
  if (!equalBytes(record.ownerKey, signingPublicKey.confidentialViewTag())) return undefined;
  const utxo = new Utxo({
    owner: signingPublicKey,
    asset: record.mint,
    amount: record.amount,
    blinding: record.blinding,
    data,
    ringProgramId: reader.ring,
  });
  const utxoHash = utxo.hash(candidate, reader.treeId, dataHash, ringDataHash);
  if (!equalBytes(utxoHash, reader.commitment)) {
    utxo.blinding.fill(0);
    return undefined;
  }
  return Object.freeze({
    utxo,
    utxoHash,
    nullifierPublicKey: candidate,
    ...defined({ dataHash, ringDataHash }),
    registered: reader.assets.addressForField(assetField(record.mint)) !== undefined,
  });
}
