import type { BlockhashProvider } from "@heliuslabs/spr/client";
import {
  compileUnsignedTransaction,
  signerAddress,
  type SignerAccount,
} from "@heliuslabs/spr/internal";
import type { Address, Instruction, RequestContext, Transaction } from "@heliuslabs/spr/interface";

import { defined } from "../../protocol/defined.js";
import { RingError } from "../../protocol/error.js";
import type { PreparedEnrollment } from "../../protocol/ring-rpc/enrollment-write.js";
import type { SubmitEnrollmentRequest } from "../../protocol/ring-rpc/ring-rpc-types.js";
import {
  cancelEnrollmentIntentInstruction,
  submitEnrollmentIntentInstruction,
} from "./enrollment.js";

const INTENT_ACCOUNT_UNITS = 50_000;
/** `Enroll` verifies a `RegisterKey` proof on chain. */
const ENROLL_INTENT_PROOF_UNITS = 1_400_000;

export function enrollmentNotifyRequest(enrollment: PreparedEnrollment): SubmitEnrollmentRequest {
  return Object.freeze({ ring: enrollment.ring, owner: enrollment.owner });
}

export async function enrollmentIntentInstruction(
  input: Readonly<{
    payer: SignerAccount;
    owner: SignerAccount;
    enrollment: PreparedEnrollment;
  }>,
): Promise<Instruction> {
  if (signerAddress(input.owner) !== input.enrollment.owner)
    throw new RingError("RING_STORAGE_WRITE_INVALID", { details: { reason: "owner" } });
  return submitEnrollmentIntentInstruction({
    payer: input.payer,
    owner: input.owner,
    trackingRegistry: input.enrollment.registry,
    change: input.enrollment.change,
  });
}

export interface SubmitEnrollmentIntentTransactionParams {
  readonly client: BlockhashProvider;
  readonly payer: Address;
  readonly owner: Address;
  readonly enrollment: PreparedEnrollment;
  readonly computeUnitLimit?: number;
  readonly priorityFeeLamports?: bigint;
}

export async function buildSubmitEnrollmentIntentTransaction(
  params: SubmitEnrollmentIntentTransactionParams,
  context?: RequestContext,
): Promise<Transaction> {
  const [ix, lifetime] = await Promise.all([
    enrollmentIntentInstruction({
      payer: params.payer,
      owner: params.owner,
      enrollment: params.enrollment,
    }),
    params.client.getLatestBlockhash(context),
  ]);
  const defaultUnits =
    params.enrollment.change.kind === "enroll" ? ENROLL_INTENT_PROOF_UNITS : INTENT_ACCOUNT_UNITS;
  return compileUnsignedTransaction({
    feePayer: params.payer,
    lifetime,
    instructions: [ix],
    computeUnitLimit: params.computeUnitLimit ?? defaultUnits,
    ...defined({ priorityFeeLamports: params.priorityFeeLamports }),
  });
}

export interface CancelEnrollmentIntentTransactionParams {
  readonly client: BlockhashProvider;
  readonly owner: Address;
  readonly payer: Address;
  readonly trackingRegistry: Address;
  readonly feePayer?: Address;
  readonly computeUnitLimit?: number;
  readonly priorityFeeLamports?: bigint;
}

export async function buildCancelEnrollmentIntentTransaction(
  params: CancelEnrollmentIntentTransactionParams,
  context?: RequestContext,
): Promise<Transaction> {
  const [ix, lifetime] = await Promise.all([
    cancelEnrollmentIntentInstruction({
      owner: params.owner,
      payer: params.payer,
      trackingRegistry: params.trackingRegistry,
    }),
    params.client.getLatestBlockhash(context),
  ]);
  return compileUnsignedTransaction({
    feePayer: params.feePayer ?? params.owner,
    lifetime,
    instructions: [ix],
    computeUnitLimit: params.computeUnitLimit ?? INTENT_ACCOUNT_UNITS,
    ...defined({ priorityFeeLamports: params.priorityFeeLamports }),
  });
}
