# Custom Rings Design Decisions and Limitations

Custom rings layer compliance rules, audit escrow, and delegate control over unmodified Solana Privacy Program (SPP) circuits. Default-ring SPP settles shielded UTXOs with no policy lists, outflow bounds, co-signers, or mandatory disclosure.

Operators deploy one Solana program per ring beside a shared Storage program, supported off chain by Ring RPC, Photon, and `ring-indexer`. The Custom Ring program verifies one composed proof over live roots for every transfer, authority move, and merge, then calls SPP as `ring_auth`. Confidential mode hides mints and amounts with public senders and recipients. Anonymous mode also hides senders and request-tagged recipients. See [spec.md](spec.md) for normative layouts, equations, and instruction checks.

## Design decisions

### 1. Proof composition and settlement

#### Keep audited SPP circuits unmodified

The ring transfer circuit reuses zolana gadgets unchanged and binds its proof to SPP through `private_tx_hash` and `CRBS`-derived blindings. That binding opens `private_tx_hash` over the same UTXO slots so audited and policy-screened UTXOs match SPP settlement one-to-one.

Direct edits to SPP circuits remove one Groth16 verification per transfer and cut compute and instruction bytes. Every policy change then reopens the SPP audit and couples core pool settlement to ring compliance.

#### Compose audit, policy, and tracking into one transfer proof and keep merges separate

One Groth16 circuit proves auditor disclosure, policy rules, outflow caps, tracking leaves, and vouching across all six transfer rails. Those rails cover confidential signer, confidential in-proof, anonymous hidden, anonymous public-owners, delegate, and anonymous delegate transfers. Merges use a separate 16-element proof because a merge preserves owner, asset, and sum and skips policy rules.

Two rejected splits fail under Solana limits:
- Separate audit and policy proofs double on-chain pairings and add extra public inputs for private `nullifier_pk`, `list_salt`, and output records absent from `private_tx_hash`.
- A combined transfer-and-merge circuit causes routine policy updates to reject in-flight merges.

#### Reuse SPP's anonymous rail for confidential in-proof owners

Relayed confidential transfers need a signature-free path when the sender does not sign the Solana transaction directly. The ring reuses SPP's `AnonymousRingEddsa` circuit to prove EdDSA ownership inside SPP and publishes the sender identity in `TransferStatement`.

A dedicated confidential in-proof SPP circuit publishes the same sender identity on chain. That rail requires a new SPP circuit family, verifying key set, and SPP audit scope with no visibility difference.

#### Target compact inline v1 transactions and a fixed 8-key transfer catalog

Transfers expand from one compact 4,096-byte Solana v1 transaction into an up-to-10-KiB SPP CPI. Solana v1 transactions carry up to 4,096 bytes, and the ring program pads 8-byte non-exit tags to 32 bytes inside the CPI. Eight ordered Groth16 proving keys cover all supported transfer shapes.

Address lookup tables break deterministic v1 message verification because table entries can mutate between signing and confirmation. Multi-transaction frame buffers add on-chain buffer accounts, rent lifecycle, and partial-failure cleanup. Universal SNARKs remove the fixed catalog at the cost of higher Solana verification compute.

### 2. State topology, trees, and revocation

#### Deploy one program binary per ring with a shared Storage program

Operators deploy one Custom Ring program per ring, each holding a singleton `RingPolicy` PDA (`[b"policy"]`). All rings share one Storage program with separate 4-ary indexed Merkle trees. `StorageRegistry` uses height 13 ($4^{13} = 67{,}108{,}864$ leaves), and `TrackingRegistry` uses height 16 ($4^{16} = 4{,}294{,}967{,}296$ leaves).

A shared multi-ring program threads ring identifiers through every PDA and binds all institutions to one upgrade authority. A combined policy-and-tracking tree forces routine enrollments to race policy revisions and lets restrictive writes wipe tracking grace.

#### Use two-step `EnrollmentIntent` PDAs with cancelable rent

Owners open a temporary `EnrollmentIntent` PDA in `SubmitEnrollmentIntent`, where Storage verifies the owner signature and `RegisterKey` proof on chain. `enrollment_writer` batches up to 8 intents in `EnrollBatch`, advancing `TrackingRegistry` and refunding rent to each payer. If `enrollment_writer` stalls, the owner cancels the intent to reclaim payer rent immediately.

Two alternatives break real signers and privacy. Off-chain `signMessage` attestations fail on hardware wallets lacking `signMessage` and on program PDAs (DAOs, multisigs) that cannot sign off-chain messages or track live revisions. Permanent per-owner accounts lock rent forever and expose the enrolled owner account inside every anonymous transfer's account list.

#### Retire policy roots on restrictive writes and enforce monotonic `tracking_floor`

`ApplyRecords` proves `restrictive = 1` on any grant removal, new deny bit, tightened bound, or `AssetLimits` edit. Storage then clears all 32 prior policy roots at once. Permissive writes keep prior roots for `grace_slots`. On private owner updates, Storage verifies each owner's live tracking leaf and advances `tracking_floor` to at least that revision.

Immediate retirement on every write stalls in-flight transfers during routine allowlist additions. Grace on restrictive writes lets a freshly blocked or frozen owner spend against an older root. Without `tracking_floor`, an enrolled owner placed on a private deny list proves absence against a pre-enrollment tracking root and bypasses the ban. Private allow writes also raise `tracking_floor`, trading brief re-proving for one monotonic rule.

### 3. Privacy, disclosure, and discovery

#### Share one ECDH output record and leave `V_i` unbound in-circuit

Each output slot publishes one proven transfer record encrypted via ECDH (`X25519(tx_viewing_sk, V_i)`) to sender-chosen `V_i`. The auditor stream seals `tx_viewing_sk`, spent count `R`, default-ring entry records, every `V_i`, and any voucher key to `auditor_pubkey`. Both the recipient and the auditor derive the same slot secret and decrypt that single record.

Separate recipient and auditor ciphertexts exceed the 4,096-byte transaction ceiling on 8-output shapes. In-circuit `TrackingRegistry` checks on `V_i` block payments to unenrolled recipients or add a tracking opening to every slot. Without that check, a wrong `V_i` strands recipient self-sync until authorized auditor recovery through Ring RPC, without crediting another party.

#### Use 8-byte bootstrap tags for unsolicited sends and fresh tags for hiding

Confidential outputs and unsolicited anonymous payments publish the low 8 bytes of the recipient's `bootstrap_slot_tag`. Anonymous payments with a payment request publish a fresh `recipient_request_view_tag`, and anonymous change outputs publish a fresh per-index `sender_view_tag`. On anonymous frames, duplicate tags become random bytes because a wallet matching one tag decrypts every slot in that transaction.

Mandatory interactive handshakes block unsolicited payments to static addresses. Full 32-byte tags in instruction data cut output capacity under 4,096 bytes. Eight bytes filter sync candidates before trial decryption, and `utxo_hash` checks authenticate ownership.

#### Omit `list_salt` from static `RingAddress`

Private lists (`PrivateAllow`, `PrivateBlock`, `PrivateFrozen`) live under `Poseidon(CRPL, owner_identity, list_salt)` for enrolled owners (assets use unsalted `Member::asset(mint)`). `TrackingRegistry` pins `list_tag` permanently and escrows `list_salt` to the auditor. Static `RingAddress` omits `list_salt`. Relayed transfers resolve missing salts from Ring RPC, and direct provers obtain `list_salt` from a payment request or out-of-band exchange.

A static `RingAddress` containing `list_salt` lets any observer derive the private list key and inspect private list status on chain. A ring-wide shared salt lets one compromised recipient expose every other member's private entries. Direct provers need `list_salt` before sending an unsolicited transfer to an enrolled private-list recipient.

#### Keep `CRING/rpl` reply metadata unauthenticated and reuse one `nullifier_secret`

Reply metadata (`CRING/rpl`) travels outside the ring proof and decodes as an unverified claim. Owners reuse SPP's single wallet-wide `nullifier_secret` across rings instead of deriving per-ring secrets.

Authenticated reply metadata gives recipients cryptographic proof of the sender, breaking deniability and weakening anonymity. Per-ring nullifier secrets break SPP `ShieldedAddress` and `owner_hash` compatibility across entries and exits because SPP derives `owner_hash` from `nullifier_pk`.

### 4. Policy, governance, co-signing, and delegation

#### Split five governance roles, isolate `delegate`, and pin immutable `auditor_pubkey`

`Initialize` runs only under the live BPF loader-v3 upgrade authority and fixes `auditor_pubkey` permanently on both `RingPolicy` and `TrackingRegistry`. Five role slots (`admin`, `policy`, `pauser`, `cosign_admin`, `enrollment_writer`) separate operations, and `RingPolicy` requires every role key to stay nonzero and distinct from `delegate`.

Each constraint blocks one concrete failure:
- An ungated `Initialize` lets a front-runner claim `RingPolicy` with hostile keys.
- One key holding both a routine role and `delegate` expands a role compromise into unilateral authority-rail spends.
- In-place `auditor_pubkey` rotation orphans historical `CRING/nfk` nullifier seals and splits recovery across multiple auditor keys.

#### Place hot `auditor_sk` custody in Ring RPC for audit, relay, and managed merges

Ring RPC holds `auditor_sk` to serve decrypted history, resolve private `list_salt` values on relayed transfers, and run opt-in managed merges. It also proves Token-2022 mint-delegate moves internally without releasing holder `nullifier_secret` values.

Cold-only `auditor_sk` custody prevents live history recovery and breaks relayed `list_salt` resolution. It forces mint delegates either to read raw holder secrets or to lose delegate control over enrolled UTXOs.

#### Enable allowlist-only vouching unconditionally

Every policy ring accepts an Ed25519 signature over `(ring_id, private_tx_hash, withdrawal_hash)` from a voucher passing all `Sender` rules. The circuit merges the voucher's `Allow` and `PrivateAllow` grants independently onto each sender and recipient and seals the voucher key to the auditor. A voucher never overrides `Block`, `Frozen`, `PrivateBlock`, `PrivateFrozen`, or `Approval`.

A voucher override on deny lists lets one compromised allowlisted key move funds for blocked or frozen addresses. A per-ring vouching toggle requires an extra circuit flag and statement bit. Operators who disallow third-party vouching omit allowlists or enforce allowlists through co-signers instead.

#### Charge displaced exits proportionally across ascending owner rows

A transfer can return one owner's spent inputs as same-ring outputs and use another input or deposit to fund an exit or public withdrawal. An exit moves funds to the default ring, and a withdrawal moves funds to a public token or SOL account. The circuit computes the excess leaving amount and assigns proportional floor shares across kept inputs in ascending `owner_identity` order.

Raw `debit` caps let a capped owner recycle ring UTXOs back to itself alongside a counterparty's deposit and withdrawal. That pair moves value out of the ring with zero net debit. Prover-chosen floor-rounding remainders let a prover shift units off a capped row.

#### Keep per-transfer bounds on chain and windowed limits in Ring RPC

`MintPolicy` enforces `cap` as a hard circuit bound and `threshold` for `AboveAmountByAsset` guards. Transfers above `cosign_above` or `withdrawal_threshold` trigger mandatory `CoSigner` checks (`APPROVE_OUTFLOW`, `APPROVE_WITHDRAWAL`) alongside optional `TRANSFERS`, `DEPOSITS`, and `WITHDRAWALS` co-signers. Ring RPC evaluates windowed `AssetLimits` and operator lists off chain before co-signing.

On-chain rolling per-owner and ring-wide windows require mutable per-user state. That state exposes anonymous senders and adds write-lock contention on every transfer.

#### Decouple Token-2022 `PermanentDelegate` and gate delist escape on `has_delegate == 0`

`AuthorityTransfer` authorizes either `ring.delegate` (any asset) or a Token-2022 mint's live `PermanentDelegate` (scoped strictly to `delegate_asset = hash_bytes(mint)`), even when `ring.delegate` equals zero. Whenever `ring.delegate` equals zero (never configured or revoked), `has_delegate = 0` enables `DelistWithdrawalOnly`. That mode exempts spent ring UTXOs, exits, and withdrawals from asset rules and continues screening new ring outputs and default-ring entries.

Coupled delegate authorization disables a token creator's Token-2022 delegate whenever a ring omits or revokes `ring.delegate`. An active `ring.delegate` blocks delist escape and preserves operator-managed unwinds. Revoking `ring.delegate` returns unilateral delisted-asset exits to holders.

## Limitations

### 1. Program upgrade authority can replace every on-chain check

Until operators make the Custom Ring, Storage, and SPP binaries immutable, the BPF loader-v3 upgrade authority can deploy replacement code. Upgraded code can bypass proofs, role checks, co-signers, and audit bindings.

### 2. Single-party proving keys allow proof forgery until an MPC ceremony completes

All 24 ring verifying keys require an honest Groth16 setup. Keys generated by a single party retain toxic waste that can forge any transfer, merge, registry, or enrollment proof. Production deployments require multi-party ceremony keys built without test-setup flags.

### 3. Auditor key compromise exposes full ring history and cross-ring spend links

An attacker holding `auditor_sk` (live in Ring RPC) decrypts every transfer record, merge record, sealed voucher key, and enrolled `list_salt`, unmasking private lists. Because enrolled owners seal SPP's single wallet-wide `nullifier_secret`, the attacker can also link that wallet's spends in other custom rings and the default ring. `nullifier_secret` alone does not forge owner spend signatures, so the attacker cannot spend funds without an owner or delegate signing key. Operators rotate `auditor_pubkey` only by deploying a new ring.

### 4. Anonymous recipients without payment requests are linkable on chain

Enrollment publishes every enrolled owner's viewing key on chain. Any anonymous payment without a fresh payment-request tag publishes the static 8-byte `bootstrap_slot_tag` derived from that viewing key. Observers can link those outputs to the enrolled recipient across transactions.

### 5. Unbound recipient keys, tags, app data, and replies rely on auditor recovery or client checks

Circuits do not constrain `V_i`, non-exit short slot tags, application data past the record prefix, or `CRING/rpl` reply metadata. A bad tag requires a full recovery scan. A wrong `V_i` strands recipient self-sync and requires authorized auditor recovery via Ring RPC. Clients drop malformed app data on decode (applications verify `hash(app_data) == data_hash`), and spoofed replies remain unverified sender claims.

### 6. Windowed limits and operator lists bind only Ring RPC co-signed operations

On-chain code verifies `CoSigner` signatures, not `AssetLimits` window counters or operator lists. Merges, `AuthorityTransfer`, transfers without a required co-signer, and transfers signed by another co-signer bypass Ring RPC limits. Each Solana key tracks separate per-sender windows, so one person with multiple keys multiplies per-sender caps.

### 7. Permanent delegates bypass policy rules, caps, and co-signing

Both `ring.delegate` and a Token-2022 mint's `PermanentDelegate` invoke `AuthorityTransfer`, skipping policy rules, outflow caps, and co-signers. Moving an enrolled UTXO requires the holder's `nullifier_secret`. `ring.delegate` reads holder secrets from Ring RPC. A Token-2022 mint delegate receives no raw secrets and relies on Ring RPC to prove moves internally.

### 8. Tracking enrollment throughput caps at 127 batches per 750 slots and trees cannot resize

Every retired `TrackingRegistry` root serves `TRACKING_GRACE_SLOTS = 750` ledger slots across `127` retired entries (`128` total including the current tip). That caps writes at 127 batches (at most 1,016 intents) per 750 slots before returning `RootHistoryRetained`. `StorageRegistry` holds 32 history entries and evicts the oldest graced root when full. Neither tree (`67,108,864` policy leaves, `4,294,967,296` tracking leaves) can resize in place.

### 9. Relayed operations and wallet sync expose metadata to Ring RPC and indexers

Ring RPC receives plaintext opening secrets on relayed transfers and holds `auditor_sk`, so relayed anonymity holds only against external observers. Photon and `ring-indexer` observe every tag stream and nullifier a syncing wallet queries and every Merkle opening a direct prover fetches.

### 10. Fixed circuit widths, private-list salt delivery, and greedy selection constrain direct transfers

Transfers must fit the 8-key catalog (at most 8 outputs, 32 inputs, and 3 public asset slots) and the 4,096-byte v1 transaction ceiling. SDK coin selection greedily picks largest eligible UTXOs without multi-asset backtracking, forcing fragmented balances to merge first. Direct provers cannot send unsolicited transfers on a private-list ring to an enrolled recipient without first obtaining `list_salt`.
