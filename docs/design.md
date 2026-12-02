# Custom rings design decisions and limitations

Custom rings add compliance rules, mandatory audit encryption, and delegate control over unmodified Solana Privacy Program (SPP) circuits. Each ring runs its own Solana program beside one shared Storage program, supported off chain by Ring RPC, Photon, and `ring-indexer`. The ring program verifies one composed Groth16 proof over live roots, then calls SPP as `ring_auth`. See [spec.md](spec.md) for normative layouts, equations, and instruction checks.

## Design decisions

### Proof composition and settlement

#### Keep audited SPP circuits unmodified

The ring transfer circuit reuses zolana gadgets and binds its proof to SPP through `private_tx_hash` and `CRBS`-derived blindings. Recomputing `private_tx_hash` over the same UTXO slots forces audited and policy-screened UTXOs to match SPP settlement.

Direct edits to SPP circuits remove one Groth16 verification per transfer. Policy changes then reopen the SPP audit and couple core settlement to ring compliance.

#### Compose audit, policy, and tracking into one transfer proof

One Groth16 circuit proves audit encryption, policy rules, outflow caps, tracking leaves, and vouching across all six transfer rails. Merges use a separate 16-element proof because a merge preserves owner, asset, and sum and skips policy rules.

Separate audit and policy proofs double on-chain pairings and add public inputs for private `nullifier_pk`, `list_salt`, and output records absent from `private_tx_hash`. Combining merges with transfers causes policy updates to reject in-flight merges.

#### Reuse SPP's anonymous rail for confidential in-proof owners

Relayed confidential transfers reuse SPP's `AnonymousRingEddsa` circuit to prove EdDSA ownership inside SPP and publish the sender in `TransferStatement`. A dedicated confidential in-proof SPP circuit publishes the same sender on chain and adds a new SPP circuit family, verifying key set, and audit scope.

#### Target compact inline v1 transactions and an 8-key catalog

Transfers expand from one 4,096-byte Solana v1 transaction into an up-to-10-KiB SPP CPI, padding 8-byte non-exit tags to 32 bytes. Eight ordered proving keys cover all transfer shapes.

Address lookup tables break deterministic v1 message verification because entries can change between signing and confirmation. Multi-transaction frame buffers add on-chain rent accounts and partial-failure cleanup. Universal SNARKs remove the catalog at higher Solana verification compute.

### State topology, enrollment, and revocation

#### Deploy one binary per ring with shared Storage

Each deployment instantiates one Custom Ring binary holding a singleton `RingPolicy` PDA (`[b"policy"]`). All rings share one Storage program holding separate 4-ary indexed Merkle trees, height-13 `StorageRegistry` ($4^{13}$) and height-16 `TrackingRegistry` ($4^{16}$).

A shared multi-ring binary ties all institutions to one upgrade authority and threads ring IDs through all PDAs. Combining policy and tracking entries in one tree makes routine enrollments race policy revisions and lets restrictive writes drop tracking grace.

#### Use two-step `EnrollmentIntent` PDAs with cancelable rent

Owners open a temporary `EnrollmentIntent` PDA in `SubmitEnrollmentIntent`, where Storage verifies the owner signature and `RegisterKey` proof on chain. `enrollment_writer` batches up to 8 intents in `EnrollBatch` and refunds rent to each payer. Owners cancel stalled intents to reclaim rent.

Off-chain `signMessage` attestations fail on hardware wallets lacking `signMessage` and on program PDAs (DAOs, multisigs). Permanent per-owner accounts lock rent forever and expose the enrolled owner in anonymous account lists.

#### Clear policy roots on restrictive writes and advance `tracking_floor`

Restrictive `ApplyRecords` writes (grant removals, new denies, tightened bounds, or `AssetLimits` edits) clear all 32 prior policy roots. Permissive writes retain prior roots for `grace_slots`. Private owner updates prove a live tracking leaf and raise `tracking_floor`.

Clearing roots on all writes stalls transfers during allowlist additions. Keeping grace on restrictive writes lets a blocked owner spend against a stale root. Dropping `tracking_floor` lets an enrolled owner prove non-membership against a pre-enrollment tracking root to bypass a private deny list.

### Privacy, encryption, and discovery

#### Encrypt one shared ECDH record per slot and leave `V_i` unbound

Each output slot publishes one proven record encrypted with AES-256-CTR under `X25519(tx_viewing_sk, V_i)` for sender-chosen `V_i`. The auditor ciphertext encrypts `tx_viewing_sk`, spent count `R`, entry records, all `V_i`, and any voucher key to `auditor_pubkey`. Recipient and auditor derive the same key and decrypt that single record.

Separate recipient and auditor ciphertexts exceed 4,096 bytes on 8-output shapes. Checking `V_i` against `TrackingRegistry` in-circuit blocks unenrolled recipients or adds a tracking opening per slot. A wrong `V_i` strands recipient self-sync until Ring RPC recovery, crediting no other party.

#### Use 8-byte bootstrap tags for unsolicited sends and fresh tags for hiding

Confidential outputs and unsolicited anonymous outputs publish 8 bytes of `bootstrap_slot_tag`. Request-based anonymous outputs publish a fresh `recipient_request_view_tag`, and anonymous change publishes a per-index `sender_view_tag`. Anonymous frames randomize duplicate tags because one matched tag decrypts all slots in that transaction.

Mandatory handshakes block unsolicited sends to static addresses. Full 32-byte tags in instruction data reduce output capacity under 4,096 bytes. Eight bytes filter sync candidates before trial decryption and `utxo_hash` checks authenticate ownership.

#### Omit `list_salt` from static `RingAddress`

Private owner lists live under `Poseidon(CRPL, owner_identity, list_salt)` for enrolled owners (assets use unsalted `Member::asset(mint)`). `TrackingRegistry` pins `list_tag` and encrypts `list_salt` to `auditor_pubkey`. Relayed transfers fetch omitted salts from Ring RPC, and static `RingAddress` omits `list_salt`.

Putting `list_salt` in `RingAddress` lets any observer compute private list keys on chain. A ring-wide salt lets one compromised recipient expose all members' private entries.

#### Leave `CRING/rpl` unauthenticated and reuse one `nullifier_secret`

Reply metadata (`CRING/rpl`) sits outside the proof as an unverified sender claim. Proving sender identity gives recipients cryptographic proof of the sender and breaks deniability.

Owners reuse SPP's single wallet-wide `nullifier_secret` across rings. Per-ring nullifier secrets break SPP `ShieldedAddress` and `owner_hash` compatibility across entries and exits because SPP derives `owner_hash` from `nullifier_pk`.

### Governance, co-signing, and delegation

#### Split five roles, isolate `delegate`, and fix `auditor_pubkey`

Only the loader-v3 upgrade authority runs `Initialize`, blocking PDA front-running. All five role keys (`admin`, `policy`, `pauser`, `cosign_admin`, `enrollment_writer`) stay nonzero and distinct from `delegate`, isolating the four non-admin roles (`policy`, `pauser`, `cosign_admin`, `enrollment_writer`) from authority-rail spends and keeping `delegate` off governance, while `admin` can revoke (`RevokeDelegate`) and appoint (`SetDelegate`) a delegate. Fixing `auditor_pubkey` avoids orphaning historical `CRING/nfk` ciphertexts across multiple auditor keys.

#### Hold hot `auditor_sk` in Ring RPC

Ring RPC holds `auditor_sk` to decrypt history, fill omitted `list_salt` values on relays, and run opt-in managed merges. It also proves Token-2022 mint-delegate moves without giving raw `nullifier_secret` values to mint delegates. Cold-only custody breaks live recovery, relayed private-list resolution, and secret-isolated mint delegation.

#### Enable allowlist-only vouching on all policy rings

Policy rings accept an Ed25519 signature over `(ring_id, private_tx_hash, withdrawal_hash)` from a voucher passing all `Sender` rules. The circuit merges voucher `Allow` and `PrivateAllow` grants onto each sender and recipient and encrypts the voucher key to `auditor_pubkey`. Deny lists and `Approval` stay enforced, blocking a compromised allowlisted key from moving blocked or frozen funds.

#### Charge displaced exits across ascending owner rows

The circuit distributes excess leaving value (`exits + withdrawals`) across kept inputs in ascending `owner_identity` order using proportional floor shares. Raw `debit` caps alone let a capped owner recycle ring UTXOs back to itself paired with a counterparty's deposit and withdrawal at zero net debit. Fixed ordering stops provers from shifting rounding remainders off a capped row.

#### Enforce per-transfer bounds on chain and windows in Ring RPC

`MintPolicy.cap` fails in-circuit, and crossing `cosign_above` or `withdrawal_threshold` triggers on-chain `CoSigner` checks. Ring RPC checks windowed `AssetLimits` and operator lists off chain because on-chain rolling per-user windows leak anonymous senders and add write-lock contention.

#### Decouple Token-2022 `PermanentDelegate` and gate delist escape on zero `ring.delegate`

`AuthorityTransfer` authorizes `ring.delegate` (any asset) or a Token-2022 mint's live `PermanentDelegate` (`delegate_asset = hash_bytes(mint)`), even with zero `ring.delegate`. Coupling mint delegates to `ring.delegate` breaks token-creator compliance on rings without a ring delegate. Zero `ring.delegate` activates `DelistWithdrawalOnly`, exempting spent ring UTXOs, exits, and withdrawals from asset rules. Holders can exit delisted assets after `ring.delegate` is omitted or revoked.

## Limitations

### Program upgrade authority can replace on-chain checks

Until operators freeze Custom Ring, Storage, and SPP binaries, the upgrade authority can deploy code bypassing proofs, roles, co-signers, and audit bindings.

### Single-party proving keys allow forgery before an MPC ceremony

All 24 ring verifying keys require an honest Groth16 setup. Single-party keys retain toxic waste able to forge any ring proof.

### Auditor key compromise exposes history and cross-ring spend links

An attacker holding `auditor_sk` decrypts all transfer records, merge records, voucher keys, and enrolled `list_salt` values, exposing private lists. Enrolled owners encrypt SPP's wallet-wide `nullifier_secret`, letting the attacker link spends in other rings and the default ring. `nullifier_secret` alone forges no spend signatures. Operators rotate `auditor_pubkey` by deploying a new ring.

### Unsolicited anonymous payments are linkable on chain

Enrollment publishes each owner's viewing key on chain. Unsolicited anonymous payments publish 8 bytes of `bootstrap_slot_tag` derived from that key, linking outputs to the recipient across transactions.

### Unbound `V_i`, tags, app data, and replies rely on client checks or recovery

Circuits leave `V_i`, non-exit short tags, trailing app data, and `CRING/rpl` replies unconstrained. Bad tags require a full scan, and wrong `V_i` values strand self-sync until Ring RPC recovery. Clients drop malformed app data (applications check `hash(app_data) == data_hash`), and replies remain unverified claims.

### Windowed limits and operator lists bind only Ring RPC co-signed transfers

On-chain code verifies `CoSigner` signatures and skips `AssetLimits` windows and operator lists. Merges, `AuthorityTransfer`, transfers without a co-signer, and transfers signed by another co-signer bypass Ring RPC limits. Separate Solana keys hold separate per-sender windows.

### Delegates bypass policy rules, caps, and co-signing

`ring.delegate` and Token-2022 `PermanentDelegate` invoke `AuthorityTransfer`, skipping policy rules, caps, and co-signers. Moving an enrolled UTXO requires the holder's `nullifier_secret`. `ring.delegate` reads holder secrets from Ring RPC, and a mint delegate relies on Ring RPC to prove moves without raw secrets.

### Tracking throughput caps at 127 batches per 750 slots and trees cannot resize

`TrackingRegistry` keeps retired roots for `750` slots across 127 history slots (plus tip). Writes cap at 127 batches (at most 1,016 intents) per 750 slots before `RootHistoryRetained`. `StorageRegistry` holds 32 roots and evicts the oldest graced root when full. Neither tree ($4^{13}$ policy leaves, $4^{16}$ tracking leaves) resizes in place.

### Relayed transfers and wallet sync expose metadata to Ring RPC and indexers

Ring RPC receives plaintext UTXO and viewing secrets on relays and holds `auditor_sk`, so relayed anonymity holds only against external observers. Photon and `ring-indexer` observe each discovery tag, nullifier, and Merkle opening a wallet queries.

### Fixed catalog widths, salt delivery, and greedy selection limit direct sends

Transfers must fit the 8-key catalog (8 outputs, 32 inputs, 3 public assets) and the 4,096-byte v1 ceiling. SDK coin selection takes largest eligible UTXOs with no backtracking, so fragmented balances can need a prior merge. Direct provers need `list_salt` from a payment request or out-of-band exchange for unsolicited sends on private-list rings.
