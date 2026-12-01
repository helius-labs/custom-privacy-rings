# Proof composition

A ring transfer settles only when the ring proof and SPP's proof both verify over values the ring program rebuilds. This guide states which side enforces each guarantee. Read it before you change a ring circuit, a statement builder or a program binding. `TransferStatement::elements` in `program-libs/interface/src/proof/statement.rs` contains the exact encoding.

## Enforcers

Each guarantee below names its enforcer as the subject of the sentence:

- The circuit states a local constraint in `prover/circuits`, true of every proof that verifies under the key.
- The program states a program fact. The ring or Storage program derives the value from accounts and the frame, or refuses the transaction before verification.
- SPP states a guarantee of the SPP program or its proof. The ring relies on it through shared values and does not check it again.
- A reader states an off-chain check. It protects the party that runs it and binds nobody else.

A statement element enforces nothing alone. It fixes a value, and a constraint or a program check gives the value its meaning.

## The cross-component argument

1. The program builds the statement from the frame it forwards to SPP. The statement hash is the one public input of the ring proof, so the prover picks no element the program derives.
2. The circuit opens each output through `audit.OpenSlots` and each input through `OpenInputs`, both through `shared.UtxoWires.OpenSlot`, which admits a note or a dummy. Audit, policy and the tracking checks read those wires, so no two sections describe different notes.
3. The circuit holds its inputs to SPP's spent notes in note order, then dummies, and its outputs to SPP's output form, dummies last. It reopens `private_tx_hash` over the opened notes, the real outputs, the address chain and the blinding. The address chain is a private witness the shared hash alone checks. SPP's proof binds the same hash to its nullifiers and outputs, and both proofs keep dummies last, so the opened slots are the slots SPP settles at SPP's indices.
4. The program hands SPP the frame's output hashes and binds each slot's record through `record_chain`. SPP zero-fills past `m`, and the circuit refuses a note at or past `m`.
5. SPP derives every output blinding and `private_tx_blinding` from one seed. The circuit derives `private_tx_blinding` as `TXPB(n0, CRBS(tx_viewing_sk, salt))` from the sealed key and reopens `private_tx_hash` over it, so the sealed key fixes SPP's seed. SPP then holds each published blinding to that seed, a dummy's included.
6. The program reads each registry root live from the account the ring binds. A record opening under that root therefore carries the write rules of the Storage program and of its apply circuits.
7. SPP's external data hash covers each frame's tags, payloads and messages. It binds the submitted bytes and proves nothing about what they contain.

No Go test composes the ring proof with SPP's full proof. Steps 3, 4 and 7 are true across the program binding. Step 3's address witness is tested in `TestAddressChainIsBoundThroughThePrivateTransactionHash`. Step 5 is tested against SPP's own blinding and `private_tx_hash` checks in `blinding_composition_test.go`.

## Predicate ledger

Tests sit under `prover/circuits/transfer` unless the entry names another path.

### The statement has one schema and one length

- The program builds `TransferStatement::elements`, with the element count last.
- The circuit ends `Define` with one `HashChain4` equality, and `closeStatement` appends the same count.
- The tests are `TestTransferStatementVector`, `TestSignerSetVector` and `TestStatementBindsEveryElement`.

### A rail is one fixed combination of bits

- The program fixes the rail from the instruction tag, the ring mode and the frame flags. `rail_bits` writes `in_proof`, `hidden` and `delegate`, and the program writes `has_delegate` (`ring.delegate().is_some()`) immediately after `delegate` (45 statement elements).
- `delegate` and `has_delegate` stay independent. A Token-2022 `PermanentDelegate` transfer on a ring with `ring.delegate() == None` sets `delegate = 1` and `has_delegate = 0`, so the circuit does not constrain `delegate` to imply `has_delegate`.
- The program refuses `OWNER_IN_PROOF` on an anonymous ring and on the delegate rail. It refuses reply metadata except on the anonymous frame. It refuses a policy section on the delegate rail.
- The circuit holds the four bits boolean with at most one rail bit set, and holds `sender` to zero except on the in-proof rail, in `assertRail`.
- One key serves every rail, so only the program-set `delegate` bit separates the signer and delegate rails.
- The tests are `TestRailsSolve`, `TestRailCells` and `TestDelegateBitIsTheProgramsWall`.

### Every input slot is a note or a canonical dummy

- The circuit opens each slot in `OpenInputs` through `OpenSlot`. A dummy carries nothing but its blinding, as SPP's `CheckDummy` reads it. No address enters a ring input slot.
- The notes come in SPP's note order, then the dummies, in `AssertDummiesLast`. The circuit holds `input_count` to at least one through `SelectCount`, and refuses a note at or past the count.
- The program sets `input_count` to the frame's nullifier count. No statement element carries a nullifier but `n0`, so the proof names no note position.
- The circuit takes the address chain as a private witness, and `private_tx_hash` alone checks it.
- Position `k` is note `k`, the order the entry records and the hidden rail read. The hidden rail holds slot 0 to a note.
- The tests are `TestInputOrder`, `TestAddressSlots`, `TestInputsHoldNotesThenDummies`, `TestInputCompositionRefusesAnotherOrder`, `TestInputCompositionFillsTheEntryBitmap`, `TestAddressChainIsBoundThroughThePrivateTransactionHash` and `TestHiddenOwnerRequiresAFirstNote`, and `TestAnInputSlotHoldsANoteOrADummy` in `prover/circuits/audit`.

### Every live input answers its rail's owner predicate

- Except on the delegate rail, the circuit holds each live input to the run, the hidden owner or the in-proof sender, in `AssertOwners`.
- The circuit reads the hidden owner from input 0, holds that input live and holds the owner outside the run.
- The circuit holds each live ring note to the transfer's ring, in `AssertRingNotes`. Only a key with entry capacity also spends a default-ring note.
- SPP verifies each owner signer, and the hidden owner's signature inside its proof. SPP's authority rail holds every input to the ring.
- The tests are `TestOwnerPredicates`, `TestAnonymousOwnerRails` and `TestEntry`.

### Every live input has its owner's row

- The circuit holds each live input to a live row, in `AssertInputOwners`. Only a zero-key note on the delegate rail goes without.
- The circuit holds a ring note's nonzero key to the row's enrolled key under the tracking root. A default-ring note carries a key the ring never enrolled.
- A hidden owner may spend a zero-key note. Anyone who holds the opening computes that nullifier and names the spender, the wallet decides.
- The circuit holds live rows strictly ascending with zero rows last, except on the delegate rail, in `assertRowsAscending`.
- The tests are `TestInputPredicateOnEveryRail`, `TestZeroKeyInputs`, `TestDelegateInputOwners`, `TestOwnerCapacity`, and `TestRowsAscend` in `prover/circuits/policy`.

### A mint's permanent delegate moves that mint alone

- By design, a Token-2022 mint's `PermanentDelegate` invokes `AuthorityTransfer` independently of `ring.delegate()`, bypassing ring policy rules, caps, and co-signing. The program takes any signer in the delegate slot of `AuthorityTransfer`. A signer other than `ring.delegate` names a mint in the next slot. The program requires a Token-2022 mint whose `PermanentDelegate` is that signer, in `MintDelegate::asset`, and writes `hash_bytes(mint)` as `delegate_asset`. The program writes zero for `ring.delegate`.
- The circuit holds the asset of every live input and every live output to a nonzero `delegate_asset`, an exit included, in `assertAsset`. A zero value holds nothing.
- SPP conserves each asset over the notes and the public slots, and the program refuses a deposit leg on the rail, so no withdrawal of another asset balances.
- The tests are `TestDelegateAssetHoldsEveryNote`, `a_mint_names_its_asset_only_to_its_live_permanent_delegate` in `sdk-libs/client/tests/transact.rs`, `a_mint_names_its_live_permanent_delegate_on_the_authority_rail` in `program-tests/custom-ring/tests/rules/transact_rules.rs` and `a_mint_delegate_moves_its_mint_alone_and_reads_no_secret` in `services/ring-relay/src/operations/authority_transfer.rs`.

### The signer set is the run SPP authorizes

- The program reads the SPP owner run, deduplicates by first occurrence, and builds `signer_count` and `signer_chain`. Each entry must sign, and none can be a demanded co-signer.
- The program refuses a note-spending frame with an empty run on the signer and public-owner rails.
- On the anonymous rails the program takes any other signer. The proof holds the hidden owner out of the run, and the payer, a funder or another signer may still name it.
- The circuit holds each member past the count to zero, and chains zero at a count of zero. It holds the count to zero on the delegate rail.
- The tests are `TestSignerSetVector` and `TestRailsSolve`.

### A zero-key ring output reads its owner's row

- A ring output may carry any nonzero key, in `AssertOutputOwners`. Its note spends only once that key is its owner's enrolled key. A literal zero is refused.
- A zero-key output requires owner absence at the accepted tracking root. A retained root can prove absence during the enrollment grace period.
- An exit reads `Ring = 0`, so it stands outside the rule.
- A present row opens by its leaf, and an absent owner by the leaf that brackets it, in `prover/circuits/registry/tracking.go`.
- The tests are `TestOutputPredicateOnEveryRail`, and `TestTrackingOpeningRefusals` and `TestTrackingOpeningResolvesPresentAndAbsentOwners` in `prover/circuits/registry`.

### Policy sections switch from the rail and two statement values

- The circuit derives every gate once in `Rail.Gates`. Except on the delegate rail, a nonzero `policy_hash` sets `Screened`. A nonzero `own_root` sets `Outflow`.
- The program writes `policy_hash` and `own_root` through `RootRead::transfer`, so no prover bit clears a threshold.
- The circuit holds `policy_hash`, `own_root` and `curator_root` to zero on the delegate rail, in `assertBypass`.
- A disabled section keeps its range checks, table decoding and lookups over zero rows.
- The test is `TestDelegateBypass`, and the tests in `prover/circuits/policy` are `TestPooledPolicyModes`, `TestThresholdsBindOffAPolicy` and `TestDelegateClearsTheMask`.

### Every subject reads its lists from an authenticated record

- The circuit answers each query through a pool bound to a root, present or proven absent, in `resolveSubjects`. No prover list bit reaches a rule.
- `curatorColumns` projects list bits alone, and mint settings read the own pool.
- An owner reads its public lists at `ListKey(owner, 0)`, and an asset at its asset field.
- Private lists apply strictly to enrolled owners. When the owner's tracking row is present (`enrolled == 1`), the circuit asserts `ListTag(list_salt) == row.ListTag` and reads private lists at `ListKey(owner, list_salt)`. Unenrolled owners read public list keys at `ListKey(owner, 0)` only. Registration refuses a zero salt, so no private record sits on the public key.
- `RegistrySlots::load` refuses a salted source that pins another tracking registry. `LiveRoots::tracking` refuses a tracking revision below the highest floor of the salted sources.
- The tests in `program-tests/custom-ring/tests/rules/storage_root_rules.rs` are `a_tracking_root_below_the_salted_floor_is_refused_at_load` and `a_private_list_mapped_to_a_curator_on_another_tracking_registry_is_refused`.
- The tests in `prover/circuits/policy` are `TestPooledPolicyBindsSubjectReferences`, `TestRecordPoolBindsEveryActiveQuery`, `TestPublicAndPrivateBlocksAreTwoRules` and `TestPresentRowCannotSkipTheSaltedRead`.

### Every owner, payment and input asset meets its rules

- The circuit screens each live row under every sender rule, in `assertSenderRules`, whether or not that owner receives an output. Sender rules take no guard (`SenderGuard`), and per-asset `AboveAmountByAsset` guards apply strictly to output owner rules (`PerAssetGuardNotOwner`), because `mintPolicies[o].threshold` compares against per-owner totals.
- The circuit screens each live output and withdrawal leg by owner and asset within its guard, in `assertPaymentRules`.
- When `has_delegate == 0` (`ring.delegate() == None`), delisted-asset withdrawal and exit escape is active (`delist_escape = !has_delegate`). In `paymentScreen.assert`, exits and public withdrawals (`pay.Ring == 0`) are exempt from `Subject::Asset` rules, while ring outputs (`pay.Ring == 1`, including deposits, shielded transfers, and change) stay screened by `Subject::Asset` rules.
- A guard reads same-ring receipts net of the owner's own inputs, and exits and legs gross. Entry funding stays a receipt.
- In `assertInputAssetRules`, when `has_delegate == 1`, every live input (`input.Ring == 1` and `input.Ring == 0`) meets every unconditional asset rule, preventing a zero-value note from moving a delisted asset past the rules. When `has_delegate == 0`, ring inputs (`input.Ring == 1`) skip unconditional asset rules while default-ring entry inputs (`input.Ring == 0`) stay screened, permitting existing holders to exit or withdraw 100% of a delisted asset with zero new ring outputs or default-ring entries.
- The tests in `prover/circuits/policy` are `TestEveryCoOwnerIsScreened`, `TestReceiptTable`, `TestAssetGuardNetsChange`, `TestZeroValueDelistedInputFailsAnUnconditionalAssetRule` and `TestPolicyWithdrawalBindingAndPadding`.

### A voucher's allow entry admits the transfer it signs

- Vouching is enabled unconditionally by design on every policy ring (`Screened == 1`). The circuit verifies one Ed25519 signature over `Poseidon(CRVC, ring_id, private_tx_hash, withdrawal_hash)` on every proof, in `VoucherWires.Open`. `ring_id` is the statement's ring id, so a vouch made for one ring verifies on no other, a transfer of default-ring notes alone included. The tag keeps the signed bytes apart from SPP's owner authorization digest, so a vouch authorizes no spend.
- The program sets the vouched flag from the frame, through bit 0 of the layout element. No prover bit sets it.
- The circuit refuses a vouched transfer unless `Screened` is set, in `resolveSubjects`, so the delegate rail and a ring with no rule table take no voucher.
- The circuit reads the signer's records as an owner's and refuses a signer on neither `Allow` nor `PrivateAllow`, in `assertVouches`. It holds the signer to every sender rule in `assertSenderRules`. The key the stream seals is therefore a listed key the sender rules admit.
- The circuit gives each sender and payment owner the signer's bit on `Allow` and `PrivateAllow` beside its own, in `subjectView.cover`. Every other list reads the subject's own record, and an asset reads no voucher bit.
- The signer answers for the whole transfer. No wire names a covered subject.
- The circuit seals the verified key bytes on the blocks past the last recipient key, and zeros on a transfer nobody vouches for. The program adds `hash_bytes` of the transmitted region to `envelope_digest` on a vouched frame, and zero otherwise.
- The auditor reads the key from the stream. No on-chain value names it.
- A signer on a private allow list needs its list salt in the witness.
- The voucher's records take rows of the record pools and the tracking pool the owners share. A transfer that fills every row leaves none for it.
- A proof nobody vouches for carries a throwaway key and its signature. That key reads no record and enters no ciphertext.
- The tests are `TestVoucherAdmitsUnlistedOwners` and `TestVouchBindsTheTransfer`, `TestStreamSealsTheVoucherKey` in `prover/circuits/audit`, the voucher cases of `TestPolicySections` and `TestVoucherCoversThePrivateAllowList` in `prover/circuits/policy`, and the voucher index cases of `TestPolicyRequestsRejectMalformedPayloads` in `prover/ring`.

### The settled outputs are the audited outputs

- The circuit opens each slot once in `OpenSlots`, then hands one `shared.Output` to the tracking checks, the policy and the stream.
- The circuit reopens `private_tx_hash` in `bindTransaction`. A note relabelled as an address changes the note chain, and `private_tx_hash` fails.
- The circuit holds every output slot to the UTXO or the dummy domain, dummies last, and a dummy to zero fields but its blinding. Ring slot `i` is then SPP slot `i` with no output hash in the statement.
- SPP holds each output's ring id to 0 or the ring's in `AssertRingMemberOrFree`. Its authority rail holds it to the ring's in `AssertRingMember`.
- The record proves `data_hash` and `ring_data_hash` from the slot's own wires. A clear layout bit proves that hash zero on every slot, and an exit holds no ring data hash. A lost payload loses the application data and not the commitment.
- The tests are `TestDataOutputs`, and `TestOutputSlotsKeepSppForm`, `TestDataHashesFollowTheLayoutBits`, `TestRecordLengthsFollowTheFrame` and `TestExitCarriesNoRingData` in `prover/circuits/audit`.

### Every published blinding derives from the sealed key

- The circuit derives `private_tx_blinding` from the sealed key in `OpenEnvelope` and binds it in `bindTransaction`. SPP holds each published slot's blinding to the same seed, a hidden dummy included. Omission removes a suffix, so no index moves.
- The ring proof solves with a changed output blinding, and SPP's derivation refuses it.
- The circuit holds `tx_viewing_sk` to its clamped encoding, so one byte string names the key the auditor recovers.
- The circuit proves no freshness of that key or the salt. A resend repeats the key, and the salt gives it a different keystream.
- The tests are `TestSppSeedComposesOnEveryRail`, `TestRingRefusesAnotherSeed`, `TestRingRefusesAnotherTransactionBlinding` and `TestSppRefusesAChangedOutputBlinding`.
- The tests in `prover/circuits/audit` are `TestSealedKeyStaysClamped` and `TestResendUnderAnotherSaltSealsAnotherStream`.

### Compact padding removes a suffix and nothing else

- The program parses `1 <= m <= N`, refuses a bitmap bit at or past `m`, and refuses a frame of any other length.
- The circuit reads `SelectCount(m, 1, N)`. A live note at or past `m` is refused, every record cell past `m` multiplies by zero, and the key digest stops at `m`.
- The key's cost does not fall with `m`.
- A hidden dummy is a published slot. It has a zero record and stays out of the private chain.
- The tests are `TestCompactFrames` in `prover/circuits/audit`, and `bitmap_bits_past_the_count_are_refused` in `sdk-libs/client/tests/transact.rs`.

### Every slot's record opens to its key and the auditor reads the key

- The program supplies the auditor key from the ring account. It hashes the transmitted envelope and recipient keys into `envelope_digest`, and each slot's record into `record_chain`, from the frame.
- The circuit seals each slot's record to its supplied recipient key under that slot's secret, in `RecordChain`. It refuses a noncanonical key and a zero agreement. By design, no constraint ties `V_i` to the intended recipient, so a wrong `V_i` strands only the sender's payment like a burn while remaining open to the auditor.
- The circuit proves one key expansion and one `CTREncrypt` under `CRING/adt` over the envelope and every recipient key, in `SealStream`. `countedDigest` covers the transmitted envelope over `n` and the keys over `m`, each with its length as a tag.
- The circuit derives each record's kind from the slot, holds the owner key to the owner identity, the mint to the asset and the blinding to the slot's blinding wire. A slot's key counter is fixed by its index.
- The auditor rebuilds each commitment and accepts only an exact match with the published hash. That check is the reader's, and the record proof makes it complete for every slot. The record chain tags each cell with the slot's exit claim, and `TestExitClaimBindsThroughTheCellTag` pins the tag.
- The test in `prover/circuits/transfer` is `TestWrongAuditorRecordFailsAtTheStatement`. The tests in `prover/circuits/audit` are `TestStreamVector`, `TestStreamRangesAreTheSharedVector`, `TestStreamRegionsHoldTheirPlaintext`, `TestRecordsAreSealedToTheSealedRecipientKey`, `TestEveryRecordFieldIsSealed`, `TestKindFollowsTheSlot`, `TestSlotPredicatesRefuseBeforeTheBinding`, `TestReaderRebuildsEverySlot`, `TestZeroAndEnrolledKeysReadApart` and `TestRecordAtAnotherSlotFailsTheReader`.

### The envelope counts the spent notes and names entry inputs

- The circuit seals `R` as the count of notes from the slots. It binds `no_spend` in the statement as `R == 0`.
- The circuit refuses a default-ring input on a key with no entry capacity, since no evidence would open it.
- On an entry key the circuit derives the default bits from the slots, and seals each default-ring note's record at its note position. The record names the owner key, nullifier key, amount, mint and the spent commitment the input section opened.
- No constraint binds a nullifier to an earlier record. The auditor's link is a reader check, and `R` is its completeness check.
- The tests in `prover/circuits/audit` are `TestRealInputCountIsSealed`, `TestNoSpendEqualsAZeroCount`, `TestDefaultInputNeedsEntryCapacity`, `TestDefaultBitsAndRecordsFollowTheSlots`, `TestEntryRecordsFollowNoteOrder`, `TestEntryRecordsServeMixedOwners` and `TestReaderReadsADefaultInput`.

### Each owner's charged outflow stays within the asset's limits

- The circuit computes `debit`, `kept`, `charge` and the charged outflow per row and asset in `constrainOutflow`. The rows' order alone fixes each share.
- The circuit holds each asset's peak charged outflow to a nonzero `cap`. It consumes the statement's gross and does not rebuild it from legs.
- The program folds settled legs into `PublicSlots`, and the gross per asset excludes deposits.
- The tests in `prover/circuits/policy` are `TestDebitKeepsOwnersApart`, `TestSameOwnerExitCountsAsLeaving`, `TestDepositOffsetsASingleOwnersDebit`, `TestOutflowSettlesAtItselfAndRefusesOneBelow`, `TestOwnerPastTheCapBesideOneUnderIt`, `TestOutflowWithNothingLeaving`, `TestDebitVector` and `TestQuantitiesVector`.

### The approval mask is proven and the program acts on it

- The circuit sets `OUTFLOW` from each peak and `WITHDRAWAL` from each gross, and holds the statement's `approval_mask` equal to them.
- The program demands the class of each set bit, and refuses a set bit on the delegate rail.
- The circuit binds a nonzero `approval_totals` to the outflow section's values under a blinder, and refuses one while the section is off.
- The test is `TestApprovalTotalsReachTheStatement`, and the tests in `prover/circuits/policy` are `TestWithdrawalBitReadsTheGross`, `TestApprovalTotalsBindTheProvedOutflow`, `TestApprovalTotalsCoverPrivateAssets`, `TestApprovalTotalsCannotUnderstateOutflow` and `TestApprovalTotalsNeedTheOutflowSection`.

### A relayed signer opens every output before it signs

- SPP takes one signature as authorization for every data-bearing output of that signer. No statement element counts them.
- A relayed signer's SDK requires one opening per published slot, each rebuilding its slot's commitment, before it signs. That check is the reader's and binds nobody else.
- No proof holds a non-exit tag, and Ring RPC checks none on a frame it relays. A public signer's SDK refuses a non-exit slot under a tag its opening does not name. A transfer that publishes no tag its recipient lists and spends none of its notes stays out of that recipient's sync.
- A delegate's SDK holds each payment to its requested tag, or with none to its recipient's bootstrap tag. On an anonymous frame some non-exit slot must publish that tag. The check holds an anonymous output that returns to a requested source to no tag.
- The tests are `a_data_recipient_reads_every_slot_and_signs`, `a_public_owner_signs_only_the_slot_tags_its_terms_name`, `an_anonymous_delegate_holds_each_payment_to_a_published_tag` and `an_anonymous_delegate_refuses_a_payment_to_a_source_under_no_published_tag` in `sdk-libs/client/src/tests/transfer/pipeline/relay.rs`.

### Roots come from the ring's registries

- The program reads each root live at the frame's revision, from the account the ring binds, through `RootRead`.
- The program refuses a records registry of another ring at `Initialize`. It refuses a salted source that pins another tracking registry at `Initialize` and `UpdatePolicy`, before it stores the policy. It refuses one again when a frame reads it.
- The tests are `program-tests/custom-ring/tests/rules/storage_root_rules.rs` and `program-tests/custom-ring/tests/rules/operator_rules.rs`.

### An enrollment binds its owner and its seal

- Enrollment uses the two-step `EnrollmentIntent` PDA flow. In Step 1 (`SubmitEnrollmentIntent`), the Storage program checks the owner's direct signature (EOA wallet, hardware wallet without `signMessage`, or Squads or Realms DAO PDA via CPI), validates the write fields, and for `ENROLL` verifies `RegisterKeyCircuit` on chain against `tracking_registry.{ring_id, auditor_pubkey}` before writing the 258-byte `EnrollmentIntent` PDA at `[b"enrollment_intent", tracking_registry, owner]`. `CancelEnrollmentIntent` lets `owner` close an unapplied intent and refund rent strictly to `intent.payer`.
- `RegisterKeyCircuit` holds the nullifier key and the list tag to nonzero secrets, and seals both secrets under `CRING/nfk`.
- In Step 2 (`ApplyEnrollments`, up to `ENROLLMENT_BATCH = 8` intents), the Storage program validates each `EnrollmentIntent` PDA, computes each `TrackingEntry` from the stored intent (`proven = true` for `ENROLL`, since Step 1 verified `RegisterKey`), updates `TrackingRegistry` after `ApplyEnrollmentsCircuit` verifies, closes every consumed intent PDA refunding rent to `intent.payer`, and emits `EnrollmentsApplied` without the 192-byte proof. `ApplyEnrollmentsCircuit` inserts a proven entry of an absent owner once at the next index and keeps the tree sorted. An entry of a present owner moves only its viewing key hash, so no write changes a leaf's member, nullifier key, ciphertext hash or list tag.
- The proof does not show that the secret came from a particular derivation. A wallet that seals another secret harms itself alone.
- The tests in `prover/circuits/registry` are `TestRegisterKeySealsTheEnrolledSecret`, `TestRegisterKeyRefusals`, `TestApplyEnrollmentsAppliesEntriesInNamedOrder`, `TestApplyEnrollmentsUpdatesPresentOwnersAndSkipsUnprovenAbsentOnes`, `TestApplyEnrollmentsRefusals` and `TestApplyEnrollmentsAtCapacity`.

### A private owner write proves its owner's row and raises the floor

- The Storage program classes each write from its masks. A private write needs its owner's enrolled tracking row unless an asset entry names a mint whose hash is the member.
- A batch with a private write proves under the private apply key. Its statement adds the private write bitmap and the tracking root at the revision the update names. The program reads that root from the tracking registry the source pins.
- `PrivateApplyRecordsCircuit` requires every active private owner write to open an enrolled row (`row.Present == 1`, nonzero `nullifier_pk`, `ListTag(list_salt) == row.ListTag`) under that root and writes strictly to `ListKey(owner, list_salt)`.
- After the proof the program raises `tracking_floor` to the revision together with the new root. A refusal writes neither.
- The tests are `TestPrivateWriteOpensTheOwnersTrackingRow` and `TestPrivateKeyRefusesAPublicMask` in `prover/ringtest/ringregistry`, and `a_private_write_refuses_a_missing_or_substituted_tracking_registry` and `private_proof_failure_and_stale_revision_keep_the_root_and_floor` in `program-tests/custom-ring/tests/storage_lifecycle.rs`.

### A policy update applies its writes in order

- The program chains each entry from the instruction data, and takes the grace from the statement's restrictive bit.
- `ApplyRecordsCircuit` keeps list bits outside each mask, moves mint settings only under the entry's flag, and keeps the records sorted. It sets the restrictive bit exactly when an active write clears a grant list bit (including `PrivateAllow`), sets a deny list bit (including `PrivateBlock` or `PrivateFrozen`), lowers a guard threshold, sets or lowers a cap, co-sign or withdrawal bound, or changes an asset limit. Purely permissive `PrivateAllow` additions set `restrictive = 0` and preserve the 32-root policy history under grace. It reads an absent member's old fields as zero.
- The tests in `prover/circuits/registry` are `TestApplyRecordsAppliesWritesInOrder`, `TestApplyRecordsRefusals` and `TestMintRecordsMatchRustAndPreserveSettings`.

### A hidden sender approves none of its own outflow

- The program supplies each co-signer's identity as a party cell on the anonymous frame.
- The circuit refuses each nonzero cell that equals the hidden owner, in `AssertAnonymousParties`.
- The payer, a funder and the withdrawal destination take no cell, and may name the hidden owner.
- The test is `TestAnonymousOwnerRails`.

### A merge seals its output and keeps one owner

- The program forwards SPP's merge and reads the tracking root under the ring authority alone.
- The circuit holds the output hash to the record's fields and the seed's blinding. It seals the record and the seed under `CRING/mro` to the owner's viewing key, and `eph_sk` with that key under `CRING/mrg` to the auditor.
- The circuit holds the owner's nullifier key to its enrolled row under the tracking root. Registration enrolls no zero key, so no zero-key merge proves. No constraint holds the payer apart from the owner.
- SPP's proof ties every input to that owner, asset and sum, and refuses a note with a data hash. No list, guard, cap or co-signer rule is proven.
- The tests are `TestMergeRefusals`, `TestMergeRecordOffItsOpening`, `TestMergeRecordIsSealedToTheEnvelopesKey`, `TestMergeTrackingRow`, `TestMergeRefusesTheZeroKey`, `TestMergePayer` and `TestMergeRecordRebuildsTheOutput` in `prover/circuits`.

### A deposit is a transfer that spends no note

- The frame sets `no_spend`, every SPP input is a dummy and a deposit leg funds the outputs. The program checks the funder's signature as on any public leg.
- Each output opens to the auditor, holds its key to its owner's row and meets the payment rules, through the transfer sections above. No row is live, so no sender rule binds.
- No ring instruction signs SPP's proofless ring deposit.
- The test is `TestPublicDepositIntoTheRing` in `prover/circuits/transfer`.

## What no proof covers

- The circuit constrains no payload, slot tag or reply, and no recipient key choice. `the_external_data_hash_binds_every_delivery_byte` in `sdk-libs/client/tests/transact.rs` pins the byte binding.
- A reader rebuilds a commitment under its own keys, and that match is its only authentication. [Recipient delivery](audit-and-recovery.md#recipient-delivery) states what recovers a bad tag, a wrong key and a bad payload.
- A reader's coverage describes finalized history, and no proof backs it. [Reading through Ring RPC](audit-and-recovery.md#reading-through-ring-rpc) states what it claims.
- A hidden owner's privacy rests on the conditions in [privacy](privacy.md). No constraint covers them.

## Transfer catalog

Every ring transfer targets one inline 4,096-byte v1 Solana transaction (at most 64 addresses and 10 KiB SPP CPI data). `Shapes` in `prover/circuits/transfer/shapes.go` and `TRANSFER_SHAPES` in `program-libs/interface/src/proof/key_catalog.rs` define 8 transfer proving keys ordered strictly ascending by `(outputs, inputs)` inside each `(entry, frame_wide)` family.

| Key | `(O, I, W, S)` | `entry` | `frame_wide` | `Tracking` | `Records` |
|---|---|---|---|---|---|
| `transfer_2_in24_w4_s4` | `(2, 24, 4, 4)` | false | false | `10` | `12` |
| `transfer_2_in32_w4_s9` | `(2, 32, 4, 9)` | false | false | `15` | `26` |
| `transfer_4_in24_w4_s4` | `(4, 24, 4, 4)` | false | false | `12` | `16` |
| `transfer_8_in16_w4_s4` | `(8, 16, 4, 4)` | false | false | `16` | `26` |
| `transfer_wide_8_in24_w32_s13` | `(8, 24, 32, 13)` | false | true | `42` | `72` |
| `transfer_entry_4_in8_w4_s8` | `(4, 8, 4, 8)` | true | false | `16` | `36` |
| `transfer_entry_8_in4_w4_s4` | `(8, 4, 4, 4)` | true | false | `16` | `40` |
| `transfer_entry_8_in8_w32_s8` | `(8, 8, 32, 8)` | true | true | `41` | `83` |

## Review practice

Keep each output's owner, asset, amount, class and hash together through a section handoff. Pairing one output's fields with another output's hash screens a payment other than the settled one.

For a predicate test, construct an invalid transaction and recompute its statement before solving. A failure otherwise proves only that the public hash changed. For a binding test, keep the proof and change a program-derived field or a settled leg.

Compare ordered elements and counts before hashes when you test across languages. A fixture that repeats the circuit's layout cannot prove agreement with another language. Use compiled BN254 constraints and proof verification alongside solve tests, and check the verifier's public input and commitment structure for each key.

Treat circuit capacity, SPP shape support and serialized transaction fit as separate limits. Measure the assembled frame with its payer, co-signer, settlement accounts and header. A shape with no key is a catalog choice, and an SDK size refusal does not establish a circuit or program restriction.
