# Enrollment Invariants

Covers the ring program's `EnrollBatch` (tag 66) and the storage program's `InitializeTracking` (tag 9), `ApplyEnrollments` (tag 7), `SubmitEnrollmentIntent` (tag 11) and `CancelEnrollmentIntent` (tag 12).

A ring's tracking registry has `ring_auth` as its authority, so every batch reaches it through `EnrollBatch`. Each owner creates an `EnrollmentIntent` PDA through `SubmitEnrollmentIntent` with its owner signature and any `RegisterKey` proof, or closes it with `CancelEnrollmentIntent`. Storage verifies the apply proof over the intent PDAs, closes each intent into its recorded payer and emits the applied event. The shared root history rule (`advance_roots`, `root_at`), the canonical PDA creation and the storage dispatch live in `cross-cutting.md`.

## EnrollBatch

### Authorization and Accounts

- [x] **INV-ENROLL-01: only the enrollment writer submits**
  - Covered by: `program-tests/custom-ring/tests/rules/operator_rules.rs` `only_the_enrollment_writer_reaches_storage_through_the_ring_pda` (the policy authority) (LiteSVM)
  - Kind: precondition
  - Statement: every `EnrollBatch` whose first account is not a signer holding the `EnrollmentWriter` role returns Err before the storage CPI.
  - Location: `programs/custom-ring/src/instructions/tracking/enroll_batch.rs:22, 30-35` (`fn process_enroll_batch_ix`)
  - Error: `CustomRingError::UnauthorizedAuthority = 8107`
  - Severity: Critical (`ring_auth` signs as the tracking registry's authority)
  - Suggested test: negative per other role, harness: LiteSVM

- [x] **INV-ENROLL-02: the batch goes to the registry the ring pins**
  - Covered by: `program-tests/custom-ring/tests/rules/operator_rules.rs` `only_the_enrollment_writer_reaches_storage_through_the_ring_pda` (LiteSVM)
  - Kind: precondition
  - Statement: every `EnrollBatch` whose `tracking_registry` account differs from the ring's `tracking` pin returns Err before the storage CPI.
  - Location: `programs/custom-ring/src/instructions/tracking/enroll_batch.rs:36-38` (`fn process_enroll_batch_ix`)
  - Error: `CustomRingError::InvalidTrackingRegistry = 8502`
  - Severity: Critical (the ring PDA would sign for another registry it created)
  - Suggested test: negative, harness: LiteSVM

- [ ] **INV-ENROLL-03: the `ring_auth` account is the ring PDA**
  - Not covered.
  - Kind: precondition
  - Statement: every `EnrollBatch` whose `ring_auth` account differs from the PDA of `[RING_AUTH_PDA_SEED]` returns Err before the storage CPI.
  - Location: `programs/custom-ring/src/instructions/tracking/enroll_batch.rs:41` (`fn process_enroll_batch_ix`)
  - Error: `CustomRingError::MissingRingAuth = 8104`
  - Severity: Medium (storage would refuse the authority, `INV-ST-APPLY-05`)
  - Suggested test: negative, harness: LiteSVM

- [ ] **INV-ENROLL-04: the tracking account is writable**
  - Not covered.
  - Kind: precondition
  - Statement: every `EnrollBatch` whose `tracking_registry` account is read-only returns Err.
  - Location: `programs/custom-ring/src/instructions/tracking/enroll_batch.rs:25` (`fn process_enroll_batch_ix`)
  - Error: `AccountError::AccountNotMutable = 20002`
  - Severity: Medium
  - Suggested test: negative, harness: LiteSVM

### CPI

- [x] **INV-ENROLL-05: the ring forwards the batch unchanged under `ring_auth`**
  - Covered by: `program-tests/custom-ring/tests/rules/operator_rules.rs` `only_the_enrollment_writer_reaches_storage_through_the_ring_pda` (storage accepts `ring_auth` and stops at `MissingAccounts`, plus `TooManyAccounts` and `InvalidInstructionData`), `pda_enrollment_intent_cancel_and_apply_through_vault_cpi` (an enroll and a rotation land) (LiteSVM)
  - Kind: postcondition
  - Statement: a successful `EnrollBatch` makes exactly one CPI, to the storage program, with data exactly `APPLY_ENROLLMENTS || data` of size `1 + ApplyEnrollmentsIxData::SIZE` and accounts `[ring_auth, tracking_registry, storage_program]` followed by at most `ENROLLMENT_BATCH` intent and payer pairs, `ring_auth` raised to signer.
  - Location: `programs/custom-ring/src/instructions/tracking/enroll_batch.rs:37-50` (`fn process_enroll_batch_ix`)
  - Severity: Critical
  - Suggested test: positive with inner instruction inspection, harness: LiteSVM

- [-] **INV-ENROLL-06: retired**
  - Retired. `EnrollBatch` no longer forwards an owner signer slot because owner consent moved to `SubmitEnrollmentIntent`. `RingAuth::check_slot` (`programs/custom-ring/src/instructions/tracking/enroll_batch.rs:43`) pins `ring_auth` to forwarded index 0 alone (`CustomRingError::RingAuthOutOfSlot = 8234`).
  - Kind: retired

### Frame

- [ ] **INV-ENROLL-07: the ring program writes nothing of its own**
  - Not covered.
  - Kind: frame
  - Statement: after every `EnrollBatch`, the ring account is unchanged and the only account the call changes is the tracking registry, through storage.
  - Location: `programs/custom-ring/src/instructions/tracking/enroll_batch.rs:16-53` (`fn process_enroll_batch_ix`)
  - Severity: Medium
  - Suggested test: positive with an account snapshot, harness: LiteSVM

- [ ] **INV-ENROLL-08: enrollment runs while the ring is paused**
  - Not covered.
  - Kind: reachability
  - Statement: for every ring whose SPP `RingConfig.paused` is set, an otherwise valid `EnrollBatch` succeeds. Neither program reads the pause flag on the enrollment path.
  - Location: `programs/custom-ring/src/instructions/tracking/enroll_batch.rs:16-53` (`fn process_enroll_batch_ix`)
  - Severity: Medium
  - Suggested test: positive after `SetPaused`, harness: localnet

## Storage InitializeTracking

### Accounts and Authorization

- [ ] **INV-ST-INIT-TRACK-01: the instruction names four accounts**
  - Not covered.
  - Kind: precondition
  - Statement: every `InitializeTracking` with fewer than four accounts returns Err.
  - Location: `programs/storage/src/instructions/initialize_tracking.rs:28-31` (`fn process_initialize_tracking_ix`)
  - Error: `StorageError::MissingAccounts = 9010`
  - Severity: Medium
  - Suggested test: negative, harness: LiteSVM storage

- [x] **INV-ST-INIT-TRACK-02: the payer and the creator sign**
  - Covered by: `program-tests/custom-ring/tests/storage_lifecycle.rs` `a_tracking_registry_pins_ring_and_auditor_at_its_canonical_address` (unsigned creator) (LiteSVM storage)
  - Kind: precondition
  - Statement: every `InitializeTracking` whose payer or creator is not a signer returns Err.
  - Location: `programs/storage/src/instructions/initialize_tracking.rs:32-33` (`fn process_initialize_tracking_ix`)
  - Error: `StorageError::MissingSignature = 9011`
  - Severity: High (the creator's key in the seeds keeps every other signer off the address)
  - Suggested test: negative per account, harness: LiteSVM storage

- [ ] **INV-ST-INIT-TRACK-03: the fourth account is the system program**
  - Not covered.
  - Kind: precondition
  - Statement: every `InitializeTracking` whose fourth account is not the system program id returns Err.
  - Location: `programs/storage/src/instructions/initialize_tracking.rs:34-36` (`fn process_initialize_tracking_ix`)
  - Error: `StorageError::InvalidSystemProgram = 9013`
  - Severity: Medium
  - Suggested test: negative, harness: LiteSVM storage

### Instruction Data Validation

- [ ] **INV-ST-INIT-TRACK-04: the data is exactly 65 bytes**
  - Not covered.
  - Kind: precondition
  - Statement: every `InitializeTracking` whose data after the tag is not exactly `InitializeTrackingIxData::SIZE` (65) bytes returns Err.
  - Location: `programs/storage/src/instructions/initialize_tracking.rs:27` (`fn process_initialize_tracking_ix`), `programs/storage/src/lib.rs:82-84` (`fn parse`)
  - Error: `StorageError::InvalidInstructionData = 9005`
  - Severity: Medium
  - Suggested test: negative at 64 and 66, harness: LiteSVM storage

- [ ] **INV-ST-INIT-TRACK-05: the ring id is a nonzero canonical field value**
  - Not covered. Every test uses a canonical nonzero id.
  - Kind: precondition
  - Statement: every `InitializeTracking` whose ring id is zero or not a canonical BN254 scalar returns Err.
  - Location: `program-libs/interface/src/accounts/tracking.rs:205-208` (`fn InitializeTrackingIxData::check`)
  - Error: `StorageError::InvalidTrackingRegistry = 9022`
  - Severity: Medium
  - Suggested test: negative at zero and at the modulus, harness: LiteSVM storage

- [x] **INV-ST-INIT-TRACK-06: the auditor key is tagged, canonical and of large order**
  - Covered by: `program-tests/custom-ring/tests/storage_lifecycle.rs` `a_tracking_registry_pins_ring_and_auditor_at_its_canonical_address` (untagged, low order) (LiteSVM storage)
  - Kind: precondition
  - Statement: every `InitializeTracking` whose auditor key fails `is_auditor_key` returns Err.
  - Location: `program-libs/interface/src/accounts/tracking.rs:209-211` (`fn InitializeTrackingIxData::check`)
  - Error: `StorageError::InvalidAuditorKey = 9033`
  - Severity: High (no enrollment could ever seal to the key)
  - Suggested test: negative per low order point, harness: LiteSVM storage

### Create

- [x] **INV-ST-INIT-TRACK-07: the registry sits at the creator's canonical PDA**
  - Covered by: `program-tests/custom-ring/tests/storage_lifecycle.rs` `a_tracking_registry_pins_ring_and_auditor_at_its_canonical_address` (an address of another ring id) (LiteSVM storage), `program-tests/custom-ring/tests/rules/operator_rules.rs` `initialize_refuses_a_tracking_account_off_its_seeds` (LiteSVM)
  - Kind: precondition
  - Statement: every `InitializeTracking` whose registry account is not the writable PDA of `[b"tracking_registry", creator, ring_id]` returns Err.
  - Location: `programs/storage/src/loader.rs:66-73` (`fn TrackingRegistryInit::init`), `programs/storage/src/loader.rs:338-345` (`fn CanonicalPda::bump`)
  - Error: `StorageError::InvalidTrackingRegistry = 9022`
  - Severity: High
  - Suggested test: negative, harness: LiteSVM storage

- [x] **INV-ST-INIT-TRACK-08: a registry is created once**
  - Covered by: `program-tests/custom-ring/tests/storage_lifecycle.rs` `a_tracking_registry_pins_ring_and_auditor_at_its_canonical_address` (LiteSVM storage)
  - Kind: precondition
  - Statement: every `InitializeTracking` over an account that holds data returns Err.
  - Location: `programs/storage/src/loader.rs:351-353` (`fn CanonicalPda::create`)
  - Error: `StorageError::AlreadyInitialized = 9014`
  - Severity: High
  - Suggested test: negative, harness: LiteSVM storage

- [x] **INV-ST-INIT-TRACK-09: a new registry holds the sentinel root at revision zero**
  - Covered by: `program-tests/custom-ring/tests/storage_lifecycle.rs` `a_tracking_registry_pins_ring_and_auditor_at_its_canonical_address` (LiteSVM storage), `sdk-libs/client/tests/accounts.rs` `a_tracking_registry_starts_at_the_sentinel_and_pins_ring_and_auditor` (library)
  - Kind: postcondition
  - Statement: after a successful `InitializeTracking`, the registry is exactly `TrackingRegistry::SIZE` (6250) bytes with discriminator 3, `authority` equal to the creator, the requested ring id and auditor key, `next_index` 1, `roots[0]` equal to `TRACKING_EMPTY_ROOT` at revision 0 and every other root entry zero.
  - Location: `programs/storage/src/loader.rs:73-77` (`fn TrackingRegistryInit::init`), `program-libs/interface/src/accounts/tracking.rs:113-120` (`fn TrackingRegistry::init`)
  - Severity: High
  - Suggested test: positive, harness: LiteSVM storage

- [ ] **INV-ST-INIT-TRACK-10: the ring id, the auditor key and the authority are final**
  - Partial coverage: no instruction writes them, see `INV-ST-UPDATE-AUTH-05` for the authority. No test tries every storage instruction against a tracking registry.
  - Kind: state
  - Statement: after `InitializeTracking`, no storage instruction changes the registry's `ring_id`, `auditor_pubkey` or `authority`.
  - Location: `program-libs/interface/src/accounts/tracking.rs:135-152` (`fn TrackingRegistry::update`, the one writer after `init`)
  - Severity: Critical (every first enrollment seals to this key)
  - Suggested test: property over every storage instruction, harness: LiteSVM storage

- [ ] **INV-ST-INIT-TRACK-11: a creation changes the payer and the new registry alone**
  - Not covered.
  - Kind: frame
  - Statement: after every successful `InitializeTracking`, every account other than the payer and the registry is unchanged, and the payer's lamports decrease by exactly the rent the registry takes beyond a donated balance.
  - Location: `programs/storage/src/loader.rs:349-368` (`fn CanonicalPda::create`)
  - Severity: Medium
  - Suggested test: positive with lamport deltas, harness: LiteSVM storage

## Storage ApplyEnrollments

### Instruction Data Validation

- [x] **INV-ST-APPLY-01: a batch names 1 to 8 intents in a fixed header**
  - Covered by: `program-tests/custom-ring/tests/storage_lifecycle.rs` `an_apply_validates_intent_accounts_and_batch_bounds` (count 0 and 9) (LiteSVM storage), `sdk-libs/client/tests/accounts.rs` `apply_and_submit_intent_requests_parse_strictly`, `an_apply_names_one_to_a_full_batch_of_writes` (library)
  - Kind: precondition
  - Statement: every `ApplyEnrollments` returns `NoEnrollmentsNamed` for a count of 0, `BatchTooLarge` for a count above `ENROLLMENT_BATCH` (8), and `InvalidInstructionData` when the data length differs from `ApplyEnrollmentsIxData::SIZE`.
  - Location: `program-libs/interface/src/instructions/storage.rs:319-324` (`fn ApplyEnrollmentsRequest::parse`), `storage.rs:339-345` (`fn ApplyEnrollmentsIxData::check_count`)
  - Error: `StorageError::NoEnrollmentsNamed = 9030` / `StorageError::BatchTooLarge = 9006` / `StorageError::InvalidInstructionData = 9005`
  - Severity: Medium
  - Suggested test: negative per case, harness: LiteSVM storage

### Accounts and Authorization

- [x] **INV-ST-APPLY-02: the instruction names three fixed accounts and `2 * count` trailing intent and payer accounts**
  - Covered by: `program-tests/custom-ring/tests/storage_lifecycle.rs` `an_apply_validates_intent_accounts_and_batch_bounds` (short and extra trailing accounts) (LiteSVM storage)
  - Kind: precondition
  - Statement: every `ApplyEnrollments` with fewer than `3 + 2 * count` accounts returns `MissingAccounts`, and every one with more returns `InvalidInstructionData`.
  - Location: `programs/storage/src/instructions/apply_enrollments.rs:33-41` (`fn process_apply_enrollments_ix`)
  - Error: `StorageError::MissingAccounts = 9010` / `StorageError::InvalidInstructionData = 9005`
  - Severity: Medium
  - Suggested test: negative, harness: LiteSVM storage

- [x] **INV-ST-APPLY-03: the third account is the storage program**
  - Covered by: `program-tests/custom-ring/tests/storage_lifecycle.rs` `an_apply_needs_the_registry_authority_and_the_storage_program` (LiteSVM storage)
  - Kind: precondition
  - Statement: every `ApplyEnrollments` whose third account is not the storage program id returns Err.
  - Location: `programs/storage/src/instructions/apply_enrollments.rs:43` (`fn process_apply_enrollments_ix`), `programs/storage/src/loader.rs:343-351` (`fn check_storage_program`)
  - Error: `StorageError::InvalidStorageProgram = 9041`
  - Severity: Medium (the event self CPI resolves the program from this account)
  - Suggested test: negative, harness: LiteSVM storage

- [x] **INV-ST-APPLY-04: the registry is a writable program tracking registry**
  - Covered by: `program-tests/custom-ring/tests/storage_lifecycle.rs` `an_apply_needs_the_registry_authority_and_the_storage_program` (a policy registry in the slot) (LiteSVM storage)
  - Kind: precondition
  - Statement: every `ApplyEnrollments` whose second account is not a program-owned, writable `TrackingRegistry` of exact size, discriminator 3 and `next_index` in 1 to `TRACKING_CAPACITY` returns Err.
  - Location: `programs/storage/src/loader.rs:156-166` (`fn load_tracking_registry_mut`), `loader.rs:206-219` (`fn ProgramAccount::load_mut`)
  - Error: `StorageError::InvalidTrackingRegistry = 9022`
  - Severity: High
  - Suggested test: negative per field, harness: LiteSVM storage

- [x] **INV-ST-APPLY-05: only the registry's authority applies**
  - Covered by: `program-tests/custom-ring/tests/storage_lifecycle.rs` `an_apply_needs_the_registry_authority_and_the_storage_program` (unsigned, another signer) (LiteSVM storage), `program-tests/custom-ring/tests/rules/operator_rules.rs` `pda_enrollment_intent_cancel_and_apply_through_vault_cpi` (LiteSVM)
  - Kind: precondition
  - Statement: every `ApplyEnrollments` whose first account does not sign returns `MissingSignature`, and every one whose first account is not the registry's `authority` returns `Unauthorized`.
  - Location: `programs/storage/src/instructions/apply_enrollments.rs:42, 47-49` (`fn process_apply_enrollments_ix`)
  - Error: `StorageError::MissingSignature = 9011` / `StorageError::Unauthorized = 9001`
  - Severity: Critical
  - Suggested test: negative both legs, harness: LiteSVM storage

### Owner Consent

- [-] **INV-ST-APPLY-06: retired**
  - Retired. Ed25519 precompile signature introspection on `ApplyEnrollments` was replaced by owner-signed `EnrollmentIntent` PDAs created through `SubmitEnrollmentIntent` (`programs/storage/src/instructions/enrollment_intent.rs`).
  - Kind: retired

- [-] **INV-ST-APPLY-07: retired**
  - Retired. Inline owner signature descriptors on `ApplyEnrollments` were replaced by `EnrollmentIntent` PDA verification (`EnrollmentIntentPda::check`, `load_enrollment_intent` in `programs/storage/src/instructions/apply_enrollments.rs:66-98`, covered by `storage_lifecycle.rs` `enrollment_intents_open_cancel_and_refund_payer_rent` and `an_apply_validates_intent_accounts_and_batch_bounds`).
  - Kind: retired

- [-] **INV-ST-APPLY-08: retired**
  - Retired. The single-write PDA owner path on `ApplyEnrollments` was replaced by CPI calls to `SubmitEnrollmentIntent` and `CancelEnrollmentIntent` (covered by `storage_lifecycle.rs` `a_program_owner_submits_and_cancels_enrollment_intent_through_cpi` and `operator_rules.rs` `pda_enrollment_intent_cancel_and_apply_through_vault_cpi`).
  - Kind: retired

### Write Checks

- [x] **INV-ST-APPLY-09: every viewing key is nonzero and canonical**
  - Covered by: `program-tests/custom-ring/tests/storage_lifecycle.rs` `enrollment_intents_open_cancel_and_refund_payer_rent` (a zero rotation key) (LiteSVM storage), `sdk-libs/client/tests/accounts.rs` `the_enrollment_checks_what_no_proof_binds_and_refuses_a_zero_key` (library)
  - Kind: precondition
  - Statement: every `SubmitEnrollmentIntent` whose viewing key is zero or not a canonical X25519 coordinate returns Err.
  - Location: `programs/storage/src/instructions/enrollment_intent.rs:27` (`fn process_submit_enrollment_intent_ix`), `program-libs/interface/src/instructions/storage.rs:284-299` (`fn SubmitEnrollmentIntentRequest::check`), `program-libs/interface/src/accounts/tracking.rs:233-238` (`fn check_viewing_key`)
  - Error: `StorageError::NonCanonicalViewingKey = 9021`
  - Severity: High (a sender would seal to a key that opens nothing)
  - Suggested test: negative per write kind, harness: LiteSVM storage

- [x] **INV-ST-APPLY-10: no write enrolls the zero nullifier key**
  - Covered by: `program-tests/custom-ring/tests/storage_lifecycle.rs` `enrollment_intents_open_cancel_and_refund_payer_rent` (LiteSVM storage), `sdk-libs/client/tests/accounts.rs` `the_enrollment_checks_what_no_proof_binds_and_refuses_a_zero_key` (library)
  - Kind: precondition
  - Statement: every enroll `SubmitEnrollmentIntent` whose nullifier key is `ZERO_NULLIFIER_PUBKEY` returns Err.
  - Location: `programs/storage/src/instructions/enrollment_intent.rs:27` (`fn process_submit_enrollment_intent_ix`), `program-libs/interface/src/accounts/tracking.rs:220-222` (`fn EnrollIxData::check`)
  - Error: `StorageError::ZeroNullifierKey = 9028`
  - Severity: High (a zero key's row would read as present)
  - Suggested test: negative, harness: LiteSVM storage

- [ ] **INV-ST-APPLY-11: the enrolled nullifier key and list tag are canonical field values**
  - Partial coverage: `sdk-libs/client/tests/accounts.rs` `the_enrollment_checks_what_no_proof_binds_and_refuses_a_zero_key` (library). No on-chain test.
  - Kind: precondition
  - Statement: every enroll `SubmitEnrollmentIntent` whose nullifier key or list tag is not a canonical BN254 scalar returns Err.
  - Location: `programs/storage/src/instructions/enrollment_intent.rs:27` (`fn process_submit_enrollment_intent_ix`), `program-libs/interface/src/accounts/tracking.rs:223-227` (`fn EnrollIxData::check`)
  - Error: `StorageError::InvalidInstructionData = 9005`
  - Severity: Medium
  - Suggested test: negative, harness: LiteSVM storage

- [x] **INV-ST-APPLY-12: every first enrollment proves its seal to the registry's auditor**
  - Covered by: `program-tests/custom-ring/tests/storage_lifecycle.rs` `enrollment_intents_open_cancel_and_refund_payer_rent` (a zero proof) (LiteSVM storage), `program-tests/custom-ring/tests/rules/operator_rules.rs` `pda_enrollment_intent_cancel_and_apply_through_vault_cpi` (a real proof lands) (LiteSVM)
  - Kind: precondition
  - Statement: every enroll `SubmitEnrollmentIntent` returns Err unless its `RegisterKey` proof verifies over the registry's `ring_id`, the owner's member identity, the write's nullifier key, list tag, ephemeral key, ciphertext hash and the registry's `auditor_pubkey`.
  - Location: `programs/storage/src/instructions/enrollment_intent.rs:39-48` (`fn process_submit_enrollment_intent_ix`), `program-libs/interface/src/proof/verification.rs:57-78` (`fn RegisterKeyCheck::verify`), `program-libs/interface/src/proof/statement.rs:468-483` (`fn RegisterKeyStatement::elements`)
  - Error: `StorageError::ProofVerificationFailed = 9008`
  - Severity: Critical (a false seal would hide an owner's nullifier secret from the auditor)
  - Suggested test: negative per statement element with a real proof, harness: LiteSVM

- [x] **INV-ST-APPLY-13: a rotation's sequence number stays in u64**
  - Covered by: `program-tests/custom-ring/tests/storage_lifecycle.rs` `enrollment_intents_open_cancel_and_refund_payer_rent` (LiteSVM storage), `program-libs/interface/src/instructions/storage.rs` `submit_enrollment_intent_round_trips_and_rejects_trailing_bytes` (unit)
  - Kind: precondition
  - Statement: every rotation `SubmitEnrollmentIntent` whose prior sequence number is `u64::MAX` returns Err.
  - Location: `program-libs/interface/src/instructions/storage.rs:294-295` (`fn SubmitEnrollmentIntentRequest::check`), `program-libs/interface/src/accounts/tracking.rs:175` (`fn TrackingEntry::from_rotation`)
  - Error: `StorageError::InvalidInstructionData = 9005`
  - Severity: Medium
  - Suggested test: negative, harness: library

### Apply Proof and Root

- [x] **INV-ST-APPLY-14: the apply names the registry's current revision**
  - Covered by: `program-tests/custom-ring/tests/storage_lifecycle.rs` `an_apply_validates_intent_accounts_and_batch_bounds` (revision 1 on an empty registry) (LiteSVM storage)
  - Kind: precondition
  - Statement: every `ApplyEnrollments` whose revision differs from the newest root's revision returns Err.
  - Location: `programs/storage/src/instructions/apply_enrollments.rs:52-57` (`fn process_apply_enrollments_ix`), `program-libs/interface/src/accounts/storage.rs:261-263` (`fn advance_roots`)
  - Error: `StorageError::RevisionChanged = 9002`
  - Severity: High
  - Suggested test: negative, harness: LiteSVM storage

- [x] **INV-ST-APPLY-15: the next index stays within the tree**
  - Covered by: `program-tests/custom-ring/tests/storage_lifecycle.rs` `an_apply_past_two_to_the_thirty_two_leaves_is_refused` (LiteSVM storage), `sdk-libs/client/tests/accounts.rs` `an_apply_fills_the_last_leaf_and_refuses_an_index_past_it` (library)
  - Kind: precondition
  - Statement: every `ApplyEnrollments` whose new next index is 0 or strictly greater than `TRACKING_CAPACITY` (2^32) returns Err and leaves the registry unchanged.
  - Location: `program-libs/interface/src/accounts/tracking.rs:135-139` (`fn TrackingRegistry::update`)
  - Error: `StorageError::TrackingTreeFull = 9036`
  - Severity: Medium
  - Suggested test: negative at capacity + 1, harness: LiteSVM storage

- [x] **INV-ST-APPLY-16: no apply evicts an unexpired root**
  - Covered by: `program-tests/custom-ring/tests/storage_lifecycle.rs` `an_apply_over_unexpired_roots_waits_until_the_oldest_expires` (LiteSVM storage), `sdk-libs/client/tests/accounts.rs` `a_tracking_update_waits_while_its_eviction_would_drop_an_unexpired_root` (library)
  - Kind: precondition
  - Statement: every `ApplyEnrollments` at a slot strictly below the expiry of the oldest kept root returns Err and leaves the registry unchanged, and the same apply passes that check once the slot reaches the expiry.
  - Location: `program-libs/interface/src/accounts/storage.rs:269-271` (`fn advance_roots`, `Retirement::Retained`)
  - Error: `StorageError::RootHistoryRetained = 9037`
  - Severity: High (an in-flight proof under a kept root must still settle)
  - Suggested test: negative then positive at the expiry slot, harness: LiteSVM storage

- [x] **INV-ST-APPLY-17: the apply proof binds the transition and the ordered intents**
  - Covered by: `program-tests/custom-ring/tests/storage_lifecycle.rs` `submitted_intents_reach_the_apply_proof_under_the_registry_authority` (a zero proof leaves the root and intent accounts unchanged) (LiteSVM storage), `program-tests/custom-ring/tests/rules/operator_rules.rs` `pda_enrollment_intent_cancel_and_apply_through_vault_cpi` (a real proof lands) (LiteSVM)
  - Kind: precondition
  - Statement: every `ApplyEnrollments` returns Err unless its proof verifies under the `ApplyEnrollments` key of `apply_width(count)` over `[APPLY_ENROLLMENTS, old root, new root, old next index, new next index, chain start, chain end, count]`, with the old values read from the account, the chain started at `(registry, revision)` and linked over every loaded intent entry hash in account order.
  - Location: `programs/storage/src/instructions/apply_enrollments.rs:60-117` (`fn process_apply_enrollments_ix`), `program-libs/interface/src/accounts/tracking.rs:262-267` (`fn tracking_chain_start`), `program-libs/interface/src/proof/statement.rs:433-444` (`fn ApplyEnrollmentsStatement::elements`)
  - Error: `StorageError::ProofVerificationFailed = 9008`
  - Severity: Critical (a root the proof does not bind would hold rows no owner signed)
  - Suggested test: negative per statement element with a real proof, harness: LiteSVM storage

- [x] **INV-ST-APPLY-18: a failed apply proof reverts the root it wrote**
  - Covered by: `program-tests/custom-ring/tests/storage_lifecycle.rs` `submitted_intents_reach_the_apply_proof_under_the_registry_authority`, `an_apply_over_unexpired_roots_waits_until_the_oldest_expires` (the registry equals its value before) (LiteSVM storage)
  - Kind: rollback
  - Statement: when the apply proof fails after the registry's roots and next index were written, every byte of the registry equals its value before the instruction.
  - Location: `programs/storage/src/instructions/apply_enrollments.rs:52-117` (`fn process_apply_enrollments_ix`, the update at 52 precedes the proof at 109)
  - Severity: Critical
  - Suggested test: negative with a byte compare, harness: LiteSVM storage

### Success and Frame

- [x] **INV-ST-APPLY-19: a successful apply moves the root one revision on and keeps the old one for the grace**
  - Covered by: `program-tests/custom-ring/tests/rules/operator_rules.rs` `pda_enrollment_intent_cancel_and_apply_through_vault_cpi` (newest root, revision, next index) (LiteSVM), `sdk-libs/client/tests/accounts.rs` `a_tracking_update_serves_the_old_root_for_its_grace` (library)
  - Kind: postcondition
  - Statement: after a successful `ApplyEnrollments` at slot `s`, `roots[0]` is exactly the new root at revision `r + 1`, the outgoing root sits at `roots[1]` with expiry `s + TRACKING_GRACE_SLOTS` (750), and `next_index` is exactly the new next index.
  - Location: `program-libs/interface/src/accounts/tracking.rs:135-151` (`fn TrackingRegistry::update`), `program-libs/interface/src/accounts/storage.rs:255-286` (`fn advance_roots`)
  - Severity: High
  - Suggested test: positive with the expiry read back, harness: LiteSVM storage

- [ ] **INV-ST-APPLY-20: a successful apply emits one event carrying every applied entry**
  - Partial coverage: `sdk-libs/client/tests/accounts.rs` `an_event_decodes_only_under_its_tag_kind_and_exact_entries` (library) pins the encoding. No on-chain test reads the inner instruction.
  - Kind: postcondition
  - Statement: after a successful `ApplyEnrollments`, the transaction holds exactly one storage self CPI with zero accounts and data `EMIT_EVENT || ENROLLMENTS_APPLIED || { registry, new revision, new root, new next index, count } || every EnrollmentEventEntry`, and no event is emitted on a refused apply.
  - Location: `programs/storage/src/instructions/apply_enrollments.rs:127-134` (`fn process_apply_enrollments_ix`), `programs/storage/src/lib.rs:76-87` (`fn emit_event`), `program-libs/interface/src/instructions/storage.rs:431-446` (`fn StorageEvent::encode`)
  - Severity: High (the tree and every sealed secret rebuild from events alone)
  - Suggested test: positive with inner instruction inspection, harness: LiteSVM

- [ ] **INV-ST-APPLY-21: an apply changes the tracking registry, closes each consumed intent and refunds its payer alone**
  - Partial coverage: `program-tests/custom-ring/tests/rules/operator_rules.rs` `pda_enrollment_intent_cancel_and_apply_through_vault_cpi` asserts each intent closes and refunds exact rent to `payer` (LiteSVM). No test checks every other registry field across an apply.
  - Kind: frame
  - Statement: after every `ApplyEnrollments`, every field of the registry other than `roots` and `next_index` is unchanged, each consumed `EnrollmentIntent` closes into its recorded `payer`, and no other account changes.
  - Location: `program-libs/interface/src/accounts/tracking.rs:135-151` (`fn TrackingRegistry::update`), `programs/storage/src/instructions/apply_enrollments.rs:118-126` (`fn process_apply_enrollments_ix`)
  - Severity: Medium
  - Suggested test: positive with an account snapshot, harness: LiteSVM storage

- [ ] **INV-ST-APPLY-22: the tree semantics of an apply live in the circuit**
  - Not testable here. INSUFFICIENT_INFO: the sorted insertion, the refusal of a present owner's second enroll, the no-op of a rotation for an absent owner and the move of the viewing hash alone live in `prover/circuits/registry/apply_enrollments.go`, outside the analyzed source.
  - Kind: state
  - Statement: the storage program checks no tree position, and admits exactly the root the apply proof binds.
  - Location: `programs/storage/src/instructions/apply_enrollments.rs:11-14` (module contract)
  - Severity: Critical
  - Suggested test: none in this crate, harness: Go circuit tests
