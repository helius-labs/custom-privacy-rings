import * as advanced from "@heliuslabs/zolana-custom-rings/advanced";

// @ts-expect-error Only a verified opening can construct the reader.
export type OpeningConstructor = ConstructorParameters<typeof advanced.MemberOpeningRead>;
// @ts-expect-error Viewing history entries have no runtime export.
export const entryConstructor = advanced.RingViewingKeyEntry;

export {
  ListId,
  P256ReaderKey,
  RingMergeSettingsRequest,
  RingProgramBinary,
  enrollmentRequest,
  updateViewingKey,
} from "@heliuslabs/zolana-custom-rings";
export {
  admitTransfer,
  memberRecordHash,
  parseAuditorMessage,
  quadPathRoot,
  registerKeyStatementHash,
  ringRail,
  ringRailOf,
  openRecipientNote,
  OutputBlindings,
  RING_ERROR_CODES,
  RING_RULE_SLOTS,
  RING_SOURCE_SLOTS,
} from "@heliuslabs/zolana-custom-rings/advanced";
export type {
  AuditorEnvelope,
  TransferStatement,
  AuditStreamLayout,
  TransferRoots,
  RegisterKeyStatement,
  RuleRefusal,
  PendingEnrollmentIntent,
  StreamCounter,
} from "@heliuslabs/zolana-custom-rings/advanced";
export {
  RingAddress,
  RingKeyError,
  RingPaymentRequest,
  type RingKeyErrorCode,
  type RingPaymentRequestFields,
} from "@heliuslabs/zolana-custom-rings/keypair";
export {
  decryptRingDisclosure,
  transferStatementHash,
} from "@heliuslabs/zolana-custom-rings/advanced";
export type { RingDisclosure } from "@heliuslabs/zolana-custom-rings/advanced";
export type {
  AnonymousRecovery,
  BoundPolicy,
  BoundRoot,
  CircuitWidth,
  EncodedRuleTable,
  EnrollmentIntent,
  FrameExtensions,
  Member,
  MemberOpeningRead as RootMemberOpeningRead,
  MergeSettings,
  OwnerDebit,
  OwnerListSalts,
  PreparedEnrollment,
  ProgramCommitment,
  ProgramPlan,
  RelayResult,
  ReplyClaim,
  RingAdminRpc,
  RingAuditReader,
  RingAuditorRpc,
  RingCoSignerRpc,
  RingDelegateRpc,
  RingMergeEncryptor,
  RingPolicyAdminParams,
  RingRail,
  RingRelayerRpc,
  RingRpcOptions,
  RingSealedNullifierKey,
  RingSubmissionTransport,
  RingTransactAccounts,
  RingTransactData,
  RingTransferClient,
  RingViewingKeyEntry,
  RingWalletRpc,
  RuleTable,
  SealedMergeRecord,
  SetMergeSettingsRequest,
  SourceSpends,
  SubmitEnrollmentRequest,
  SyncKeys,
} from "@heliuslabs/zolana-custom-rings";
export {
  buildRingDelegateTransferTransaction,
  createRingDelegateSubmission,
  prepareRingTransferRelay,
  prepareRingWithdrawalRelay,
  prepareRingExitRelay,
  prepareRingEntryRelay,
  createKitRingSubmissionTransport,
  listWrite,
  recoverRingMemberNotes,
  buildRingDelegateRecoveredTransaction,
  createRingDelegateRecoveredSubmission,
  PreparedRingDeposit,
  readMemberRecords,
} from "@heliuslabs/zolana-custom-rings";
export {
  encryptNullifierKey,
  fetchEncryptedNullifierKey,
  decryptNullifierKey,
  initializeRingInstruction,
  MemberOpeningRead,
  type RingSealedKeyClient,
  type RingSealedKeyEntry,
  type NullifierKeyEnvelope,
} from "@heliuslabs/zolana-custom-rings/advanced";
export type {
  RingRecordReadClient,
  RingDelegateTransferClient,
  RingDepositClient,
  RingDelegateTransferParams,
  RingTransactionSubmission,
  RingSubmissionResult,
  RingRecoveryClient,
  RingRecoveryParams,
  RingRecoveryProgress,
  RingRecoveryStep,
  RecoveredRingNotes,
  RingDelegateRecoveredParams,
} from "@heliuslabs/zolana-custom-rings";
export { prepareRingMergeRelay } from "@heliuslabs/zolana-custom-rings";
export {
  buildRingDepositTransaction,
  buildRingEntryTransaction,
  buildRingExitTransaction,
  buildRingMergeTransaction,
  buildRingTransferTransaction,
  buildRingWithdrawalTransaction,
  createRingDepositSubmission,
  createRingEntrySubmission,
  createRingExitSubmission,
  createRingMergeSubmission,
  createRingTransferSubmission,
  createRingWithdrawalSubmission,
} from "@heliuslabs/zolana-custom-rings";
export type {
  AnonymousSpendOwner,
  RingAnonymousRail,
  RingDirectRail,
  RingMergeTransactionParams,
  RingOwnerRail,
  RingPublicOwnerRail,
  PublicOwnerTransferClient,
} from "@heliuslabs/zolana-custom-rings";
export { RingTransfer } from "@heliuslabs/zolana-custom-rings";
export { QUAD_CAPACITY } from "@heliuslabs/zolana-custom-rings/advanced";
export type {
  IndexedOpening,
  MemberRecord,
  RecordWrite,
  RecordOpening,
  RecordWriteProofInput,
} from "@heliuslabs/zolana-custom-rings/advanced";
export {
  CustomRingClient,
  createCustomRingClient,
  type CustomRingClientConfig,
} from "@heliuslabs/zolana-custom-rings";
export {
  RING_KEYS,
  RING_PROVING_KEY_SHA256S,
  ringInputOpening,
  ringOutputOpening,
  type RingProver,
  type TrackingProofInputs,
} from "@heliuslabs/zolana-custom-rings/client";
export { AnonymousSync, ViewingHistory, type AnonymousScan } from "@heliuslabs/zolana-custom-rings";
