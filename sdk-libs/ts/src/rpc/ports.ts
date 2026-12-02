import type { X25519PublicKey } from "@heliuslabs/spr/keypair";
import type { Bytes32, Bytes64, RequestContext } from "@heliuslabs/spr";
import type { TransactInstructionData, Transaction } from "@heliuslabs/spr/interface";
import type {
  BlockhashProvider,
  ChainReader,
  MergeAssembler,
  ProvenRingTransact,
  Prover,
  TreeContext,
} from "@heliuslabs/spr/client";
import type { Address, MessagePartialSigner, Signature } from "@solana/kit";

import type { OwnerListSalts } from "../protocol/membership/private-list.js";
import type {
  RingMemberOpening,
  RingServedRecord,
} from "../protocol/membership/member-registry.js";
import type {
  TrackingOpenings,
  TrackingOpeningsRequest,
  TrackingRecordPoolRequest,
} from "../protocol/indexer/tracking-codec.js";
import type {
  StorageMemberOpenings,
  StorageMemberPage,
  StorageOpeningsRequest,
  StoragePageRequest,
  StorageRecordPool,
  StorageRecordPoolRequest,
  StorageRoot,
} from "../protocol/indexer/indexer-types.js";
import type { ServedTrackingPool } from "../protocol/membership/tracking.js";
import type { RingProver } from "../protocol/proof/ring-proof-requests.js";
import type { RingReadSigner } from "../protocol/ring-rpc/read-signer.js";
import type {
  CoSignListEntry,
  CoSignListsPage,
  CoSignTransactionRequest,
  CoSignTransactionResponse,
  CreateRecordsRegistryRequest,
  EditCoSignListRequest,
  GetCoSignListsRequest,
  GetListSaltRequest,
  GetPendingListApprovalsRequest,
  MergeSettings,
  PendingListApprovalsPage,
  PrepareAuthorityTransferRequest,
  PrepareRelayRequest,
  ReaderGrantAction,
  RecordUpdateStatus,
  RecordsRegistry,
  RefuseListApprovalRequest,
  RegisterEnrollmentRingRequest,
  RelayQuote,
  RelayQuoteRequest,
  RelayStatus,
  RelayStep,
  SetMergeSettingsRequest,
  SetReaderGrantRequest,
  SubmitEnrollmentRequest,
  SubmitRecordUpdateRequest,
  SubmitRelayRequest,
} from "../protocol/ring-rpc/ring-rpc-types.js";
import type {
  AuditedMergesPage,
  DecryptedRingTransactionsPage,
  RingAuditedUtxosPage,
  SignedAuditedUtxosRead,
} from "./ring-rpc/audit-reads.js";
import type { RingAuditorKey, SignedAuditorKeyRequest } from "./ring-rpc/auditor-key.js";
import type { SignedRingRead } from "./ring-rpc/signed-read.js";
import type { RingReadTarget } from "./ring-rpc/signed-request.js";
import type {
  RingDelegateNotesPage,
  RingDelegateNotesQuery,
  RingSpendCoverage,
  RingWalletActivityPage,
  RingWalletStatusPage,
  RingWalletStatusQuery,
} from "./ring-rpc/wallet-reads.js";
import type { Hash } from "./ring-rpc/wire.js";

export type {
  RingMemberOpening,
  RingProver,
  RingServedRecord,
  StorageMemberOpenings,
  StorageMemberPage,
  StorageOpeningsRequest,
  StoragePageRequest,
  StorageRecordPool,
  StorageRecordPoolRequest,
  StorageRoot,
};

/** The nullifier key an owner enrolled, sealed to the auditor. */
export interface RingSealedKey {
  /** The signer whose owner identity is the tracking row's member. */
  readonly owner: Address;
  readonly nullifierPk: Bytes32;
  readonly ephemeralPublicKey: X25519PublicKey;
  readonly ciphertext: Bytes64;
}

export interface RingRecordReader {
  getStorageMemberOpenings(
    request: StorageOpeningsRequest,
    context?: RequestContext,
  ): Promise<StorageMemberOpenings>;
  getStorageMemberRecords(
    request: StoragePageRequest,
    context?: RequestContext,
  ): Promise<StorageMemberPage>;
  getStorageRecordPool(
    request: StorageRecordPoolRequest,
    context?: RequestContext,
  ): Promise<StorageRecordPool>;
}

export interface TrackingReader {
  getTrackingOpenings(
    request: TrackingOpeningsRequest,
    context?: RequestContext,
  ): Promise<TrackingOpenings>;
  getTrackingRecordPool(
    request: TrackingRecordPoolRequest,
    context?: RequestContext,
  ): Promise<ServedTrackingPool>;
}

export type RingSubmissionStatus =
  | Readonly<{ kind: "unknown" }>
  | Readonly<{ kind: "confirmed"; slot: bigint }>
  | Readonly<{ kind: "failed"; instructionIndex?: number; customCode?: number }>
  | Readonly<{ kind: "expired" }>;

/** Identifies a broadcast awaiting confirmation or expiry. */
export interface RingSubmissionPending {
  readonly signature: Signature;
  readonly lastValidBlockHeight: bigint;
}

/** Separates signing and broadcast from submission status resolution. */
export interface RingSubmissionTransport {
  sign(transaction: Transaction, context?: RequestContext): Promise<Transaction>;
  /** A refusal before broadcast returns `failed`, a throw leaves the signature pending. */
  send(
    transaction: Transaction,
    context?: RequestContext,
  ): Promise<RingSubmissionStatus | undefined>;
  status(pending: RingSubmissionPending, context?: RequestContext): Promise<RingSubmissionStatus>;
}

export type RingMergeClient = TreeContext &
  BlockhashProvider &
  Pick<ChainReader, "getAccount"> &
  Pick<MergeAssembler, "proveMerge"> &
  RingProver;

/** A nullifier key encrypted to the ring auditor. */
export interface RingSealedNullifierKey {
  readonly ephemeralPublicKey: X25519PublicKey;
  readonly ciphertext: Bytes64;
}

export type ProvenAnonymousRingTransact = Omit<ProvenRingTransact, "data"> &
  Readonly<{ data: TransactInstructionData }>;

/** A confidential ring's in-proof owner also proves on it. */
export type AnonymousRingTransactProver = Pick<Prover, "proveAnonymousRingTransact">;

export interface RingWalletRpc {
  getWalletActivity(
    input: Readonly<{
      target: RingReadTarget;
      signer: RingReadSigner;
      wallet: Address;
      cursor?: Uint8Array;
      limit?: bigint;
      timestamp?: bigint;
    }>,
    context?: RequestContext,
  ): Promise<RingWalletActivityPage>;
  readSignedWalletActivity(
    read: SignedRingRead,
    context?: RequestContext,
  ): Promise<RingWalletActivityPage>;
  getWalletStatus(
    input: RingWalletStatusQuery,
    context?: RequestContext,
  ): Promise<RingWalletStatusPage>;
  releaseWalletSnapshot(
    input: RingWalletStatusQuery & Readonly<{ cursor: Uint8Array }>,
    context?: RequestContext,
  ): Promise<void>;
  walletStatusPages(
    input: Omit<RingWalletStatusQuery, "cursor" | "timestamp">,
    context?: RequestContext,
  ): AsyncGenerator<RingWalletStatusPage, void>;
  setReaderGrant(
    request: SetReaderGrantRequest,
    context?: RequestContext,
  ): Promise<ReaderGrantAction>;
  setMergeSettings(
    request: SetMergeSettingsRequest,
    context?: RequestContext,
  ): Promise<MergeSettings>;
  submitEnrollment(request: SubmitEnrollmentRequest, context?: RequestContext): Promise<void>;
}

export interface RingRelayerRpc {
  getRelayQuote(request: RelayQuoteRequest, context?: RequestContext): Promise<RelayQuote>;
  prepareRelay(request: PrepareRelayRequest, context?: RequestContext): Promise<RelayStep>;
  submitRelay(request: SubmitRelayRequest, context?: RequestContext): Promise<RelayStatus>;
  getRelayStatus(relayId: RelayStep["relayId"], context?: RequestContext): Promise<RelayStatus>;
}

export interface RingCoSignerRpc {
  coSignTransaction(
    request: CoSignTransactionRequest,
    context?: RequestContext,
  ): Promise<CoSignTransactionResponse>;
  editCoSignList(
    request: EditCoSignListRequest,
    context?: RequestContext,
  ): Promise<CoSignListEntry>;
  getCoSignLists(
    request: GetCoSignListsRequest,
    context?: RequestContext,
  ): Promise<CoSignListsPage>;
}

export interface RingAuditorRpc {
  getDecryptedTransactions(
    input: Readonly<{
      target: RingReadTarget;
      signer: RingReadSigner;
      cursor?: Uint8Array;
      limit?: bigint;
      timestamp?: bigint;
    }>,
    context?: RequestContext,
  ): Promise<DecryptedRingTransactionsPage>;
  readSigned(
    read: SignedRingRead,
    context?: RequestContext,
  ): Promise<DecryptedRingTransactionsPage>;
  getAuditedUtxos(
    input: Readonly<{
      target: RingReadTarget;
      utxoHashes: readonly Bytes32[];
      signer: RingReadSigner;
      wallet?: Address;
      timestamp?: bigint;
    }>,
    context?: RequestContext,
  ): Promise<RingAuditedUtxosPage>;
  readSignedUtxos(
    read: SignedAuditedUtxosRead,
    context?: RequestContext,
  ): Promise<RingAuditedUtxosPage>;
  getAuditedMerges(
    input: Readonly<{
      target: RingReadTarget;
      signer: RingReadSigner;
      cursor?: Uint8Array;
      limit?: bigint;
      wallet?: Address;
      timestamp?: bigint;
    }>,
    context?: RequestContext,
  ): Promise<AuditedMergesPage>;
  readSignedMerges(read: SignedRingRead, context?: RequestContext): Promise<AuditedMergesPage>;
  getSpendCoverage(
    input: Readonly<{
      target: RingReadTarget;
      authority: MessagePartialSigner;
      timestamp?: bigint;
      cursor?: Uint8Array;
    }>,
    context?: RequestContext,
  ): Promise<RingSpendCoverage>;
  getListSalt(request: GetListSaltRequest, context?: RequestContext): Promise<OwnerListSalts>;
}

export interface RingDelegateRpc {
  getDelegateNotes(
    input: RingDelegateNotesQuery,
    context?: RequestContext,
  ): Promise<RingDelegateNotesPage>;
  releaseDelegateSnapshot(
    input: RingDelegateNotesQuery & Readonly<{ cursor: Uint8Array }>,
    context?: RequestContext,
  ): Promise<void>;
  delegateNotesPages(
    input: Omit<RingDelegateNotesQuery, "cursor" | "timestamp">,
    context?: RequestContext,
  ): AsyncGenerator<RingDelegateNotesPage, void>;
  prepareAuthorityTransfer(
    request: PrepareAuthorityTransferRequest,
    context?: RequestContext,
  ): Promise<RelayStep>;
}

export interface RingAdminRpc {
  createAuditorKey(
    input: Readonly<{
      ringProgramId: Address;
      genesisHash: Bytes32;
      authority: MessagePartialSigner;
      servicePublicKey: Address;
      timestamp?: bigint;
    }>,
    context?: RequestContext,
  ): Promise<RingAuditorKey>;
  createAuditorKeySigned(
    request: SignedAuditorKeyRequest,
    servicePublicKey: Address,
    context?: RequestContext,
  ): Promise<RingAuditorKey>;
  createRecordsRegistry(
    request: CreateRecordsRegistryRequest,
    context?: RequestContext,
  ): Promise<RecordsRegistry>;
  registerEnrollmentRing(
    request: RegisterEnrollmentRingRequest,
    context?: RequestContext,
  ): Promise<void>;
  submitRecordUpdate(request: SubmitRecordUpdateRequest, context?: RequestContext): Promise<Hash>;
  getRecordUpdateStatus(updateId: Hash, context?: RequestContext): Promise<RecordUpdateStatus>;
  getPendingListApprovals(
    request: GetPendingListApprovalsRequest,
    context?: RequestContext,
  ): Promise<PendingListApprovalsPage>;
  refuseListApproval(
    request: RefuseListApprovalRequest,
    context?: RequestContext,
  ): Promise<RecordUpdateStatus>;
}
