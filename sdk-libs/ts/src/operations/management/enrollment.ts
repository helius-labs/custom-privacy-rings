/** Owner opens a PDA intent with `SubmitEnrollmentIntent` for `EnrollBatch` application. */
import type { AccountMeta, Address, Instruction } from "@solana/kit";

import type { ChainReader } from "@heliuslabs/spr/client";
import {
  SYSTEM_PROGRAM,
  Writer,
  addressBytes,
  equalBytes,
  hashBytes,
  instruction,
  meta,
  rightAlign,
  signerAddress,
  type SignerAccount,
} from "@heliuslabs/spr/internal";
import type { Bytes32, Bytes64, RequestContext } from "@heliuslabs/spr/interface";
import type { ShieldedKeypairLike } from "@heliuslabs/spr/keypair";

import { ringIdField } from "../../crypto/derivation/ring-stream.js";
import { listTagOf } from "../../crypto/keys/list-salt.js";
import { checkedCustomRingProof } from "../../protocol/codec/ring-codecs.js";
import {
  APPLY_ENROLLMENTS_IX_DATA_SIZE,
  decodeEnrollmentIntent,
  encodeApplyEnrollmentsIxData,
  type ApplyEnrollmentsIxData,
  type EnrollmentIntent,
} from "../../protocol/codec/storage-writes.js";
import { RingError } from "../../protocol/error.js";
import {
  verifyViewingKeyHash,
  type ServedTrackingOpening,
  type TrackingSeal,
} from "../../protocol/indexer/tracking-codec.js";
import { fetchRingPolicy, presentAccount } from "../../protocol/membership/config.js";
import {
  checkedPriorViewingU,
  checkedViewingKey,
  checkedViewingU,
} from "../../crypto/keys/x25519.js";
import { memberOfTag } from "../../protocol/membership/policy.js";
import { verifyTrackingOpening, type TrackingRecord } from "../../protocol/membership/tracking.js";
import {
  enrollmentIntentAddress,
  ownerGrantPda,
  ringAuthAddress,
  ringPolicyAddress,
  STORAGE_PROGRAM_ID,
} from "../../protocol/pda/index.js";
import { registerKeyStatementHash } from "../../protocol/proof/statement.js";
import {
  ENROLLMENT_BATCH,
  encodeEnrollmentChange,
  type EnrollmentChange,
  type PreparedEnrollment,
} from "../../protocol/ring-rpc/enrollment-write.js";
import { RingInstructionTag } from "../../protocol/transaction/instruction-tag.js";
import type { RingProver, TrackingReader } from "../../rpc/ports.js";
import { readTrackingOpenings, type TrackingTarget } from "../../rpc/tracking-resolver.js";
import { readerKeyBytes, type ReaderKey } from "../../protocol/membership/reader-access.js";
import { isZeroNullifierPk } from "../../state/exposed-notes.js";
import { encryptNullifierKey, type NullifierKeyEnvelope } from "./register-key.js";

export const APPLY_ENROLLMENTS_TAG = 7;
export const OWNER_GRANT_TAG = 8;
export const SUBMIT_ENROLLMENT_INTENT_TAG = 11;
export const CANCEL_ENROLLMENT_INTENT_TAG = 12;

/** The fields a first enrollment proves, fixed once its leaf inserts. */
export interface EnrollmentSeal {
  readonly nullifierPk: Bytes32;
  readonly listTag: Bytes32;
  readonly ephU: Bytes32;
  readonly ciphertext: Bytes64;
}

export interface Enroll {
  readonly ringProgramId: Address;
  readonly owner: Address;
  readonly seal: EnrollmentSeal;
  readonly viewingU: Bytes32;
  /** `proveEnrollment`'s `RegisterKey` proof. */
  readonly proof: Uint8Array;
}

/** The owner's leaf under the newest root, its viewing key checked against the leaf. */
export interface EnrollmentState {
  readonly root: Bytes32;
  readonly record: TrackingRecord;
  readonly seal: EnrollmentSeal;
  readonly viewingU: Bytes32;
  /** Rotation counter in the leaf's `viewingHash`. */
  readonly seq: bigint;
}

export type EnrollmentReadClient = Pick<ChainReader, "getAccount"> &
  Pick<TrackingReader, "getTrackingOpenings">;

export async function enrollmentRequest(
  input: Enroll,
  client: EnrollmentReadClient,
  context?: RequestContext,
): Promise<PreparedEnrollment> {
  const { ringProgramId, owner, seal } = input;
  const { registry, stored } = await readEnrollment(
    { target: { ringProgramId }, owner },
    client,
    context,
  );
  checkEnrollment({ seal, stored });
  const record = Object.freeze({ ...seal, viewingU: checkedViewingU(input.viewingU) });
  const proof = checkedCustomRingProof(input.proof);
  return Object.freeze({
    ring: ringProgramId,
    registry,
    owner,
    change: Object.freeze({ kind: "enroll", record, proof }),
  });
}

/** `undefined` while no root holds the owner's leaf. */
export async function enrollmentState(
  input: Readonly<{ trackingRegistry: Address; owner: Address }>,
  client: EnrollmentReadClient,
  context?: RequestContext,
): Promise<EnrollmentState | undefined> {
  return (
    await readEnrollment({ target: input.trackingRegistry, owner: input.owner }, client, context)
  ).stored;
}

export async function readEnrollment(
  input: Readonly<{ target: TrackingTarget; owner: Address }>,
  client: EnrollmentReadClient,
  context?: RequestContext,
): Promise<Readonly<{ registry: Address; stored?: EnrollmentState }>> {
  const { target, owner } = input;
  const member = memberOfTag(addressBytes(owner, "owner"));
  const read = await readTrackingOpenings({ client, target, members: [member] }, context);
  const root = read.root.hash;
  const opening = read.openings[0] as ServedTrackingOpening;
  const record = verifyTrackingOpening(opening, root, member);
  if (record === undefined) return { registry: read.registry };
  if (opening.kind !== "present" || opening.seal === undefined || opening.seal.owner !== owner)
    throw new RingError("RING_TRACKING_INVALID", { details: { reason: "seal" } });
  const { seal } = opening;
  return {
    registry: read.registry,
    stored: Object.freeze({
      root,
      record,
      seal: storedSeal(seal, record),
      viewingU: checkedPriorViewingU(verifyViewingKeyHash(seal, record)),
      seq: seal.seq,
    }),
  };
}

export function checkEnrollment(
  input: Readonly<{
    seal: EnrollmentSeal;
    stored: EnrollmentState | undefined;
  }>,
): void {
  const { seal, stored } = input;
  if (isZeroNullifierPk(seal.nullifierPk)) throw new RingError("RING_ENROLLMENT_ZERO_KEY");
  // An Enroll names a zero prior viewing hash, the apply refuses it once the leaf exists.
  if (stored !== undefined) throw new RingError("RING_ALREADY_ENROLLED");
}

export async function proveEnrollment(
  input: Readonly<{
    holder: Pick<ShieldedKeypairLike, "nullifierKey">;
    owner: Address;
    ringProgramId: Address;
    /** `RingKeys.listSalt` of the ring. */
    listSalt: Bytes32;
    client: Pick<ChainReader, "getAccount">;
    prover: RingProver;
  }>,
  context?: RequestContext,
): Promise<Readonly<{ seal: EnrollmentSeal; proof: Uint8Array }>> {
  const { auditorPublicKey: auditor } = await fetchRingPolicy(
    input.client,
    input.ringProgramId,
    context,
  );
  const ringId = ringIdField(input.ringProgramId);
  const member = memberOfTag(addressBytes(input.owner, "owner"));
  const nullifierKey = await input.holder.nullifierKey();
  let secret: Uint8Array | undefined;
  let nullifierSecret: Bytes32 | undefined;
  let envelope: NullifierKeyEnvelope | undefined;
  try {
    secret = nullifierKey.secretBytes();
    nullifierSecret = rightAlign(secret);
    secret.fill(0);
    envelope = encryptNullifierKey(nullifierKey, input.listSalt, auditor);
    const seal: EnrollmentSeal = Object.freeze({
      nullifierPk: envelope.nullifierPublicKey,
      listTag: listTagOf(input.listSalt),
      ephU: envelope.sealed.ephemeralPublicKey.u(),
      ciphertext: envelope.sealed.ciphertext,
    });
    const proof = await input.prover.proveRing(
      {
        kind: "registerKey",
        publicInputHash: registerKeyStatementHash({
          ringId,
          member,
          nullifierPk: seal.nullifierPk,
          listTag: seal.listTag,
          auditorPubkey: auditor.toBytes(),
          ephU: seal.ephU,
          ciphertext: seal.ciphertext,
        }),
        ringId,
        member,
        nullifierSecret,
        listSalt: input.listSalt,
        ephSk: envelope.ephemeralSecret,
        auditorPk: auditor.u(),
      },
      context,
    );
    return Object.freeze({ seal, proof: checkedCustomRingProof(proof) });
  } finally {
    secret?.fill(0);
    nullifierSecret?.fill(0);
    envelope?.ephemeralSecret.fill(0);
    nullifierKey.destroy();
  }
}

/** The leaf binds the ciphertext by hash, the ephemeral key by nothing. */
function storedSeal(seal: TrackingSeal, record: TrackingRecord): EnrollmentSeal {
  if (!equalBytes(hashBytes(seal.ciphertext), record.ctHash))
    throw new RingError("RING_TRACKING_INVALID", { details: { reason: "ctHash" } });
  return Object.freeze({
    nullifierPk: record.nullifierPk,
    listTag: record.listTag,
    ephU: ephemeralU(seal.ephPk),
    ciphertext: sealCiphertext(seal.ciphertext),
  });
}

function ephemeralU(ephPk: Uint8Array): Bytes32 {
  try {
    return checkedViewingKey(ephPk).u();
  } catch (cause) {
    throw new RingError("RING_KEY_ENVELOPE_INVALID", { cause });
  }
}

function sealCiphertext(ciphertext: Uint8Array): Bytes64 {
  if (ciphertext.length !== 64) throw new RingError("RING_KEY_ENVELOPE_INVALID");
  return ciphertext as Bytes64;
}

export interface WriteOwnerGrant {
  readonly payer: SignerAccount;
  /** Program owners sign through CPI. */
  readonly owner: SignerAccount;
  readonly trackingRegistry: Address;
  readonly reader: ReaderKey;
  readonly active: boolean;
}

export async function ownerGrantInstruction(input: WriteOwnerGrant): Promise<Instruction> {
  const reader = readerKeyBytes(input.reader);
  const [grant] = await ownerGrantPda(input.trackingRegistry, signerAddress(input.owner), reader);
  return instruction(
    new Writer()
      .u8(OWNER_GRANT_TAG, "tag")
      .bytes(reader, reader.length, "reader")
      .u8(input.active ? 1 : 0, "active")
      .finish(),
    [
      meta(input.payer, true, true),
      meta(input.owner, true, false),
      meta(input.trackingRegistry, false, false),
      meta(grant, false, true),
      meta(SYSTEM_PROGRAM, false, false),
    ],
    STORAGE_PROGRAM_ID,
  );
}

export interface SubmitEnrollmentIntent {
  readonly payer: SignerAccount;
  readonly owner: SignerAccount;
  readonly trackingRegistry: Address;
  readonly change: EnrollmentChange;
}

export interface CancelEnrollmentIntent {
  readonly owner: SignerAccount;
  readonly payer: Address;
  readonly trackingRegistry: Address;
}

export interface PendingEnrollmentIntent {
  readonly intent: Address;
  readonly payer: Address;
}

export interface ApplyEnrollmentsInput {
  readonly authority: SignerAccount;
  readonly trackingRegistry: Address;
  readonly data: ApplyEnrollmentsIxData;
  readonly intents: readonly PendingEnrollmentIntent[];
}

export interface EnrollBatchInput {
  readonly ringProgramId: Address;
  readonly writer: SignerAccount;
  readonly trackingRegistry: Address;
  readonly data: ApplyEnrollmentsIxData;
  readonly intents: readonly PendingEnrollmentIntent[];
}

export async function fetchEnrollmentIntent(
  client: Pick<ChainReader, "getAccount">,
  input: Readonly<{ trackingRegistry: Address; owner: Address }>,
  context?: RequestContext,
): Promise<EnrollmentIntent | undefined> {
  const address = await enrollmentIntentAddress(input.trackingRegistry, input.owner);
  const account = presentAccount(await client.getAccount(address, context));
  if (account === undefined) return undefined;
  if (account.owner !== STORAGE_PROGRAM_ID)
    throw new RingError("RING_STORAGE_WRITE_INVALID", {
      details: { reason: "owner", intent: address, owner: account.owner },
    });
  const intent = decodeEnrollmentIntent(account.data);
  if (intent.owner !== input.owner)
    throw new RingError("RING_STORAGE_WRITE_INVALID", {
      details: { reason: "intentOwner", intent: address, owner: intent.owner },
    });
  return intent;
}

export async function submitEnrollmentIntentInstruction(
  input: SubmitEnrollmentIntent,
): Promise<Instruction> {
  if (input.change.kind === "enroll" && isZeroNullifierPk(input.change.record.nullifierPk))
    throw new RingError("RING_ENROLLMENT_ZERO_KEY");
  const body = encodeEnrollmentChange(input.change);
  const intent = await enrollmentIntentAddress(input.trackingRegistry, signerAddress(input.owner));
  return instruction(
    new Writer().u8(SUBMIT_ENROLLMENT_INTENT_TAG, "tag").bytes(body, body.length, "body").finish(),
    [
      meta(input.payer, true, true),
      meta(input.owner, true, false),
      meta(input.trackingRegistry, false, false),
      meta(intent, false, true),
      meta(SYSTEM_PROGRAM, false, false),
    ],
    STORAGE_PROGRAM_ID,
  );
}

export async function cancelEnrollmentIntentInstruction(
  input: CancelEnrollmentIntent,
): Promise<Instruction> {
  const intent = await enrollmentIntentAddress(input.trackingRegistry, signerAddress(input.owner));
  return instruction(
    Uint8Array.of(CANCEL_ENROLLMENT_INTENT_TAG),
    [
      meta(input.owner, true, false),
      meta(input.payer, false, true),
      meta(input.trackingRegistry, false, false),
      meta(intent, false, true),
    ],
    STORAGE_PROGRAM_ID,
  );
}

export function applyEnrollmentsInstruction(input: ApplyEnrollmentsInput): Instruction {
  const { payload, pairs } = checkedBatchPayload(input);
  return instruction(
    new Writer()
      .u8(APPLY_ENROLLMENTS_TAG, "tag")
      .bytes(payload, APPLY_ENROLLMENTS_IX_DATA_SIZE, "data")
      .finish(),
    [
      meta(input.authority, true, false),
      meta(input.trackingRegistry, false, true),
      meta(STORAGE_PROGRAM_ID, false, false),
      ...pairs,
    ],
    STORAGE_PROGRAM_ID,
  );
}

export async function enrollBatchInstruction(input: EnrollBatchInput): Promise<Instruction> {
  const { payload, pairs } = checkedBatchPayload(input);
  const [ring, ringAuth] = await Promise.all([
    ringPolicyAddress(input.ringProgramId),
    ringAuthAddress(input.ringProgramId),
  ]);
  return instruction(
    new Writer()
      .u8(RingInstructionTag.enrollBatch, "tag")
      .bytes(payload, APPLY_ENROLLMENTS_IX_DATA_SIZE, "data")
      .finish(),
    [
      meta(input.writer, true, false),
      meta(ring, false, false),
      meta(ringAuth, false, false),
      meta(input.trackingRegistry, false, true),
      meta(STORAGE_PROGRAM_ID, false, false),
      ...pairs,
    ],
    input.ringProgramId,
  );
}

function checkedBatchPayload(
  input: Readonly<{
    trackingRegistry: Address;
    data: ApplyEnrollmentsIxData;
    intents: readonly PendingEnrollmentIntent[];
  }>,
): Readonly<{ payload: Uint8Array; pairs: readonly AccountMeta[] }> {
  const { data, intents, trackingRegistry } = input;
  if (intents.length !== data.count || intents.length < 1 || intents.length > ENROLLMENT_BATCH)
    throw new RingError("RING_STORAGE_WRITE_INVALID", {
      details: { reason: "count", count: data.count, intents: intents.length },
    });
  const seen = new Set<Address>();
  const pairs: AccountMeta[] = [];
  for (const { intent, payer } of intents) {
    if (seen.has(intent) || intent === payer || payer === trackingRegistry)
      throw new RingError("RING_STORAGE_WRITE_INVALID", {
        details: { reason: "intentAccounts", intent, payer },
      });
    seen.add(intent);
    pairs.push(meta(intent, false, true), meta(payer, false, true));
  }
  return { payload: encodeApplyEnrollmentsIxData(data), pairs };
}
