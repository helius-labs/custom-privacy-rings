# Custom Rings Specification

## Table of Contents

- [Abstract](#abstract)
- [Architecture](#architecture)
- [Glossary](#glossary)
- [Properties](#properties)
- [Constants and Domain Tags](#constants-and-domain-tags)
- [Cryptography and Encoding](#cryptography-and-encoding)
- [Registries and State Trees](#registries-and-state-trees)
- [Ring Proofs and Public Inputs](#ring-proofs-and-public-inputs)
- [On-Chain Programs](#on-chain-programs)
- [Off-Chain Services Boundary](#off-chain-services-boundary)
- [User Flows and Privacy Matrix](#user-flows-and-privacy-matrix)

## Abstract

The Solana Privacy Program (SPP) settles shielded UTXOs in the default ring without policy rules, mandatory auditability, or authority transfers. Regulated pools need programmable lists, outflow caps, co-signing, revocable delegation, immutable audit disclosure, and optional anonymity over unmodified SPP circuits.

Custom rings layer a per-ring Solana program, a shared Storage program, and a composed Groth16 proof ahead of SPP. The ring program verifies a ring proof over live roots on every transfer, authority move, and merge, then invokes SPP as `ring_auth`.

Three mode borders partition ring guarantees:

- **Confidential versus anonymous.** Confidential rings hide assets and amounts and expose senders and recipients. Anonymous rings also hide senders, and hide recipients paid under fresh request tags.
- **Audit-only versus policy.** Audit-only rings enforce audit disclosure and optional per-mint approval thresholds without rule tables. Policy rings add programmable list rules over senders, recipients, and assets.
- **Ring delegate versus Token-2022 permanent delegate.** A `ring.delegate` moves any ring UTXO without owner signatures, policy rules, caps, or co-signers. A Token-2022 `PermanentDelegate` moves only that mint's UTXOs, even without `ring.delegate`.

See [zolana/docs/spec.md](../zolana/docs/spec.md) for SPP primitives, [design.md](design.md) for rationale and limits, and [services/ring-rpc/README.md](../services/ring-rpc/README.md) for Ring RPC methods and errors.

## Architecture

Six components split on-chain enforcement from off-chain proving, indexing, and compliance services. Only the Custom Ring program, Storage program, and SPP enforce state transitions on chain. [On-Chain Programs](#on-chain-programs) specifies all 13 Custom Ring instructions and 9 Storage instructions.

### Components

1. **Custom Ring program.** Per-ring program storing `RingPolicy` and `CoSigner`, verifying ring proofs, checking co-signers and delegates, and calling SPP as `ring_auth`.
2. **Storage program.** Shared program (`rnGSTosTQ9gToNQP44THEZph8xtBtuGa5FEwzhKrWjL`) storing `StorageRegistry`, `TrackingRegistry`, `EnrollmentIntent`, and `OwnerGrant`.
3. **Ring RPC.** Holds `auditor_sk` and optional operator keys for audit reads, relaying, windowed limits, and managed merges.
4. **Ring indexer.** Replays Storage writes and `EnrollmentsApplied` events to maintain quad trees and serve openings.
5. **Ring prover.** Proves the 24-key catalog. Direct clients can prove locally.
6. **SDKs and CLI.** Build compact instructions, manage keys and payment requests, and verify openings and relay messages.

### Ring Modes and Transfer Rails

`Initialize` fixes `RingKind` (`0=AuditOnly`, `1=Policy`, `2=Anonymous`, `3=AnonymousPolicy`). `RingMode` picks confidential (`0`) or anonymous (`2`), and `policy_hash` separates audit-only (`[0; 32]`) from policy rings.

| Rail | Mode | Tag | Bits `(in_proof, hidden, delegate)` | SPP rail | Authorizer | Public on chain |
| --- | --- | ---: | --- | --- | --- | --- |
| Confidential signer | `Confidential` | `55` | `(0, 0, 0)` | `ConfidentialRingEddsa` | SPP signers | Senders, legs, exit tags |
| Confidential in-proof | `Confidential` | `55` | `(1, 0, 0)` | `AnonymousRingEddsa` | In-proof EdDSA | `in_proof_owner`, legs, exit tags |
| Anonymous hidden | `Anonymous` | `55` | `(0, 1, 0)` | `AnonymousRingEddsa` | In-proof EdDSA | Payer, legs, short tags, exit tags |
| Anonymous public | `Anonymous` | `55` | `(0, 0, 0)` | `ConfidentialRingEddsa` | SPP signers | Signers, legs, short tags |
| Delegate (conf.) | `Confidential` | `56` | `(0, 0, 1)` | `RingAuthority` | Delegate | Delegate, mint, withdrawals |
| Delegate (anon.) | `Anonymous` | `56` | `(0, 0, 1)` | `RingAuthority` | Delegate | Delegate, mint, withdrawals, short tags |

## Glossary

Shared SPP types (`PublicKey`, `X25519Pubkey`, `ShieldedAddress`, `ViewTag`) follow [zolana/docs/spec.md#glossary](../zolana/docs/spec.md#glossary).

| Term | Type | Definition |
| --- | --- | --- |
| `ring_id` | `Fr` | `hash_bytes(ring_program_id)` bound in every ring UTXO and proof. |
| `owner_identity` | `Fr` | `solana_owner_identity(owner_pubkey)` per [zolana/docs/spec.md#owner-hash](../zolana/docs/spec.md#owner-hash). |
| `asset_field` | `Fr` | `SOL_ASSET_FIELD` for SOL or `hash_bytes(mint)` for SPL/Token-2022 mints. |
| `nullifier_pk` | `Fr` | Poseidon nullifier public key, or `ZERO_NULLIFIER_PUBKEY` when unenrolled. |
| `list_salt` | `Fr` | Nonzero 31-byte scalar (`list_salt[0] == 0`, `< 2^248`) per viewing key and ring. |
| `list_tag` | `Fr` | `Poseidon(CRPT, list_salt)` fixed in the tracking leaf. |
| `auditor_pubkey` | `[u8; 33]` | Immutable `0x04 \|\| canonical u` large-order X25519 key fixed at `Initialize`. |
| `tx_viewing_pk` | `[u8; 33]` | Per-transfer `0x04 \|\| tx_u` whose clamped `tx_viewing_sk` seals streams and records. |
| `V_i` | `[u8; 32]` | Unbound recipient X25519 u-coordinate for slot `i`, sealed to auditor. |
| Ring / Default-ring UTXO | UTXO | SPP UTXO with `ring_program_id == ring_id` (ring) or `0` (default). |
| Slot record | `105..169` B | Proven plaintext opening slot `i` under `CRDS_i`. |
| `StorageRegistry` | Account (1657 B) | Height-13 policy tree history (32 roots) and `tracking_floor`. |
| `TrackingRegistry` | Account (6250 B) | Height-16 per-ring enrollment history (128 roots). |
| `EnrollmentIntent` | Account (258 B) | Temporary owner-signed PDA holding pending `ENROLL` or `ROTATE`. |
| `OwnerGrant` | Account (2 B) | Owner-signed PDA granting audit read for one `ReaderKeyBytes` (`[u8; 34]`). |
| `RingPolicy` | Account (1157 B) | `[b"policy"]` PDA storing mode, roles, delegate, `auditor_pubkey`, registries, and rules. |
| `CoSigner` | Account (35 B) | `[b"co_signer", signer]` PDA authorizing `signer` across nonzero `CoSignScope` bits. |
| `ring_auth` | Signer PDA | `[b"ring_auth"]` PDA signing CPIs to SPP and Storage. |
| Curator | `StorageRegistry` | Optional external list registry shared across rings (at most one per ring). |
| Voucher | Ed25519 key | Listed key signing `VouchDigest` to satisfy `Allow` or `PrivateAllow`. |

## Properties

### Functional and Privacy Guarantees

**Authorization**

- **P1 (Role separation).** Only the live loader-v3 upgrade authority runs `Initialize`. Only the matching `RingPolicy.roles` signer runs each governance or enrollment-batch instruction.
- **P2 (Delegate isolation).** Every `RingPolicy.roles` key stays nonzero and distinct from `RingPolicy.delegate` across `Initialize`, `UpdateAuthority`, and `SetDelegate`.
- **P3 (Co-signer coverage).** Every non-delegate `Transfer` supplies active `CoSigner` accounts covering matched configured classes (`TRANSFERS`, `DEPOSITS`, `WITHDRAWALS`) and proven `ApprovalMask` classes (`APPROVE_OUTFLOW`, `APPROVE_WITHDRAWAL`). Each authorizes directly or via top-level `ApproveTransfer`.
- **P4 (Anonymous co-signer independence).** On the anonymous rail, the circuit proves the hidden owner differs from every `party_0..4` co-signer cell and published owner signer.
- **P5 (Mint delegate scoping).** When a Token-2022 mint's live `PermanentDelegate` signs `AuthorityTransfer`, the program sets `delegate_asset = hash_bytes(mint)`. The circuit constrains every live input and output to `delegate_asset`.
- **P6 (Owner-authorized enrollment and grants).** `SubmitEnrollmentIntent`, `CancelEnrollmentIntent`, and `OwnerGrant` require the owner's signature on canonical PDAs. Neither `EnrollmentWriter` nor Ring RPC can forge intents or grants.

**Integrity**

- **P7 (SPP settlement binding).** The transfer circuit re-opens `private_tx_hash` using `TXPB(n0, CRBS(tx_viewing_sk, salt))` and enforces dummies-last slot order. Audited and policy-screened UTXOs match SPP settled UTXOs one-to-one.
- **P8 (Single-parse expansion).** The ring program builds `TransferStatement` and expanded SPP `TransactIxData` from one parsed byte slice, preventing statement-to-CPI divergence.
- **P9 (Live root authenticity).** Every `Transfer` and `Merge` resolves roots on chain by revision and slot from pinned `RingPolicy` registries, rejecting forged or expired roots.
- **P10 (Immutable enrollment identity).** After `ApplyEnrollments` inserts a tracking leaf from a verified `RegisterKey` proof, `nullifier_pk`, `ct_hash`, and `list_tag` never change. `ROTATE` updates only `viewing_hash` when `prior_viewing_hash` matches.
- **P11 (Restrictive root retirement).** Any `StorageRegistry` write clearing a grant, setting a deny, tightening a bound, or editing `AssetLimits` proves `restrictive = 1`. Storage clears all 32 prior roots immediately.
- **P12 (Tracking floor monotonicity).** Every private owner write opens the owner's tracking leaf at a live revision and advances `tracking_floor` monotonically. `LiveRoots::tracking` rejects salted-list transfers below `tracking_floor`.

**Confidentiality**

- **P13 (Asset and amount secrecy).** On confidential and anonymous rails, shielded amounts, assets, blindings, and internal recipients stay inside AES-256-CTR ciphertexts under `CRDS_i` and `CR_S`.
- **P14 (Salted private list opacity).** Private list records live under `Poseidon(CRPL, owner_identity, list_salt)` with nonzero `list_salt`, hiding owner linkage on chain without `list_salt`.

**Anonymity and unlinkability**

- **P15 (Anonymous sender hiding).** On the anonymous hidden rail, SPP's `AnonymousRingEddsa` proof authorizes spends without owner signers, hiding the spender from public observers and counterparties.
- **P16 (Request-tagged recipient hiding).** An anonymous output using a fresh `recipient_request_view_tag` hides recipient linkage from public observers until spent publicly or revealed.

**Disclosure**

- **P17 (Mandatory auditor completeness).** Every `Transfer`, `AuthorityTransfer`, and `Merge` proves the auditor stream opens all slots, `tx_viewing_sk`, `R`, entry records, `V_i`, and voucher keys. `Merge` also binds SPP's unproven `PoseidonCtrV1` ciphertext.
- **P18 (Enrolled nullifier key binding).** Every live ring UTXO with `nullifier_pk != ZERO_NULLIFIER_PUBKEY` matches its owner's tracking leaf. Any output using `ZERO_NULLIFIER_PUBKEY` requires no tracking leaf for that owner.

**Controls**

- **P19 (Validated rule table enforcement).** `RingPolicy::set_policy` validates every row, polarity, source slot, and single-curator constraint before writing `policy_hash`. The transfer circuit enforces every active rule under `policy_hash`.
- **P20 (Per-mint caps and approvals).** When `RingPolicy.records` is nonzero, the circuit enforces `charged_outflow <= MintPolicy.cap`, sets `ApprovalMask::OUTFLOW` above `cosign_above`, and sets `ApprovalMask::WITHDRAWAL` above `withdrawal_threshold`.

**Recovery and liveness**

- **P21 (Delisted-asset exit escape).** When `RingPolicy.delegate` is zero (`has_delegate = 0`), the circuit sets `DelistWithdrawalOnly = 1`. Spent ring UTXOs, default-ring exits, and public withdrawals skip asset rules, and the circuit still screens ring outputs and default-ring entries.
- **P22 (Retained tracking grace).** `TrackingRegistry` serves every retired root for `TRACKING_GRACE_SLOTS = 750` across 127 retired slots (128 with tip) and refuses early eviction (`RootHistoryRetained`).

**Trust and upgrade**

- **P23 (Upgrade and ceremony boundary).** On-chain guarantees hold only while Custom Ring, Storage, and SPP binaries stay uncompromised. Groth16 keys must come from an honest ceremony.

### Enforced Controls, Bypasses, and Real-World Gaps

| Control | Enforced predicate | Explicit bypasses | Real-world gap |
| --- | --- | --- | --- |
| Policy rules (`RuleTable`) | Active rules hold on live `Sender`, `OutputOwner`, `Asset` under `policy_hash` (OR in grant row, AND across rows). | `AuthorityTransfer`, `Merge`, `Vouch` (`Allow`/`PrivateAllow`), `DelistWithdrawalOnly` (`has_delegate = 0`), guarded rules `<=` threshold, unenrolled owners on private denies. | Compromised `Policy` replaces rules. Blocked users use unlisted proxies. |
| Outflow cap (`cap`) | `charged_outflow <= cap` per owner and asset when `cap > 0`. | `AuthorityTransfer`, `Merge`, or `cap == 0`. | Split transfers across txs unless co-signer enforces windows. |
| Threshold co-signing | Sets `ApprovalMask` bit `0` (`1`, `OUTFLOW`) or bit `1` (`2`, `WITHDRAWAL`), requiring matching `CoSigner`. | `AuthorityTransfer`, `Merge`, or threshold `== 0`. | Compromised co-signer signs any tx in its scope. |
| Ring RPC `AssetLimits` / lists | Ring RPC checks off chain before co-signing. | Un-co-signed ops, other co-signers, `AuthorityTransfer`. | Separate keys hold separate per-sender windows. |
| Ring pause (`SetPaused`) | Sets SPP `RingConfig.paused = true`, rejecting SPP rails. | Governance and Storage instructions still run. | `Pauser` can halt settlement indefinitely. |

### Non-Goals

1. **Hidden enrollment.** `SubmitEnrollmentIntent` and `EnrollmentsApplied` publicly link owner, `nullifier_pk`, `list_tag`, and `viewing_u`.
2. **Recipient unlinkability without payment requests.** Unsolicited anonymous payments publish static 8-byte `bootstrap_slot_tag`.
3. **Circuit-checked `V_i`, tags, app data, or replies.** Circuits leave `V_i`, short tags, trailing app data, and `CRING/rpl` replies unconstrained.
4. **Relayed privacy from Ring RPC.** Relayed transfers send opening secrets to Ring RPC, and Ring RPC holds `auditor_sk`.
5. **Cross-ring unlinkability against an auditor.** Owners reuse SPP's single `nullifier_secret` across rings, so one ring's auditor can derive nullifiers for `utxo_hash` values it observes elsewhere.
6. **Defense against upgrade authority or toxic setup waste.** Upgrade authority can replace code, and single-party keys allow forgery.
7. **On-chain windowed `AssetLimits`.** Only Ring RPC checks window counters on co-signed transactions.

## Constants and Domain Tags

| Constant | Value | Encoding | Use |
| --- | --- | --- | --- |
| `STORAGE_PROGRAM_ID` | `rnGSTosTQ9gToNQP44THEZph8xtBtuGa5FEwzhKrWjL` | Base58 | Shared Storage program |
| `QUAD_ARITY` | `4` | Children | Indexed tree arity |
| `QUAD_HEIGHT` / `QUAD_CAPACITY` | `13` / `67,108,864` ($4^{13}$) | Levels / leaves | Policy tree size |
| `TRACKING_QUAD_HEIGHT` / `TRACKING_CAPACITY` | `16` / `4,294,967,296` ($4^{16}$) | Levels / leaves | Tracking tree size |
| `ROOT_HISTORY` / `TRACKING_ROOT_HISTORY` | `32` / `128` | Entries | Root history capacity |
| `GRACE_SLOTS` / `TRACKING_GRACE_SLOTS` | `750` | Slots | Policy default and tracking grace |
| `APPLY_BATCH` / `ENROLLMENT_BATCH` | `16` / `8` | Writes | Max writes per apply |
| `MAX_RULES` / `MAX_SOURCES` | `16` / `9` | Slots | Rule rows and source slots |
| `POLICY_TABLE_FIELDS` / `POLICY_TABLE_RATE` | `44` / `11` | Fields | `policy_hash` sponge size |
| `ANONYMOUS_PARTIES` / `MAX_CO_SIGNERS` | `5` / `5` | Accounts | Co-signer party cells and pairs |
| `N_PUBLIC_SLOTS` | `3` | Slots | Distinct public assets per transfer |
| `SLOT_TAG_LEN` / `RING_BODY_SCHEME_TAG` | `8` B / `10` | Bytes / `u8` | Non-exit tag width and SPP scheme |
| `STREAM_FIRST_COUNTER` / `STREAM_BLOCK_LEN` | `2` / `16` | CTR / bytes | Start counter and block size |
| `TAGGED_X25519_KEY_LEN` / `VIEWING_PUBKEY_TAG` | `33` / `0x04` | Bytes / `u8` | `0x04 \|\| canonical u` |
| `RECORD_ZERO_KEY_BIT` | `4` (`0x04`) | `u8` bit | Live `ZERO_NULLIFIER_PUBKEY` flag |
| v1 tx / accounts / CPI | `4,096` B / `64` / `10,240` B | Solana limits | Frame, account, and CPI ceilings |

Every custom-ring Poseidon domain tag is 4 ASCII bytes right-aligned into a 32-byte big-endian BN254 scalar.

| Tag | Hex | First input of | Tag | Hex | First input of |
| --- | --- | --- | --- | --- | --- |
| `CRTX` | `0x43525458` | `TransferStatement` | `CRMG` | `0x43524d47` | `MergePublicInput` |
| `CRDS` | `0x43524453` | Delivered slot secret | `CRPW` | `0x43525057` | `policy_withdrawal_hash` |
| `CRBS` | `0x43524253` | Ring blinding seed | `CRRU` | `0x43525255` | Record-update digest |
| `CR_S` | `0x43525f53` | Auditor ECDH root | `CRPT` | `0x43525054` | `list_tag` |
| `CRQW` | `0x43525157` | `RecordWrite` hash | `CRVC` | `0x43525643` | `VouchDigest` |
| `CRAP` | `0x43524150` | `ApplyRecordsStatement` | `CRTB` | `0x43525442` | `policy_hash` sponge |
| `CRRG` | `0x43525247` | `RegisterKeyStatement` | `CRAO` | `0x4352414f` | `ApprovalTotals` digest |
| `CRTK` | `0x4352544b` | `TrackingRegistry` leaf | `CRPL` | `0x4352504c` | `ListKey(owner, salt)` |
| `CRTQ` | `0x43525451` | `TrackingEntry` write | `CRWG` | `0x43525747` | Wallet grant key |
| `CRVH` | `0x43525648` | `viewing_hash` | `CRDK` | `0x4352444b` | Dummy slot key |
| `CRTA` | `0x43525441` | `ApplyEnrollmentsStatement` | | | |

## Cryptography and Encoding

Custom rings reuse SPP's BN254 Poseidon, `hash_bytes`, `pack_be`, `HashChain4`, X25519, and AES-256-CTR primitives from [zolana/docs/spec.md](../zolana/docs/spec.md#utxo).

### Shared Primitives and Ring Derivations

`right_align(b)` places big-endian bytes `b` at the tail of a 32-byte zeroed field element. `pack_be(b)` splits bytes into 31-byte big-endian chunks per [zolana/docs/spec.md#fixed-byte-proof-input-encoding](../zolana/docs/spec.md#fixed-byte-proof-input-encoding).

- **Left-aligned packing (`pack_left31`).** Split `ct` into 31-byte chunks `c` and encode each as `[0x00] || c || 0^{31 - |c|}`.
- **Counted ciphertext digest (`ciphertext_digest`).** `Poseidon(right_align(u32be(|ct|)), HashChain4(pack_left31(ct)))`, preventing trailing-zero collisions across lengths.
- **Blinding seed (`CRBS`).** Given RFC 7748 clamped `tx_viewing_sk` and 16-byte `salt`, `[sk0, sk1] = pack_be(tx_viewing_sk)` and `blinding_seed = Poseidon(CRBS, sk0, sk1, right_align(salt))`. The circuit sets `private_tx_blinding = TXPB(n0, blinding_seed)` so SPP blindings derive from `tx_viewing_sk`.
- **Auditor shared secret (`CR_S`).** With `dh = X25519(eph_sk, auditor_u)`, compute `shared = Poseidon(CR_S, pack_be(dh), pack_be(0x04 || eph_u), pack_be(auditor_pubkey))`. Transfer streams salt it via `Poseidon(shared, right_align(salt))`.
- **Delivered slot secret (`CRDS`).** For slot `i` and `dh_i = X25519(tx_viewing_sk, V_i)`, compute `CRDS_i = Poseidon(CRDS, pack_be(dh_i), pack_be(tx_viewing_pk), pack_be(0x04 || V_i), right_align(salt), right_align(u32be(i)), n0)`. Both recipient and auditor derive the same `CRDS_i`.
- **Dummy recipient key (`CRDK`).** Clients derive `s = Poseidon(CRDK, pack_be(tx_viewing_sk), right_align(u32be(i)))` as big-endian bytes, clamp `s` as a little-endian scalar (`s[0] &= 248`, `s[31] = (s[31] & 127) | 64`), and compute `V_i = X25519_base(s)`. Circuits do not constrain `CRDK`.
- **List keys and tags.** `list_tag = Poseidon(CRPT, list_salt)`. Public policy key is `Poseidon(CRPL, owner_identity, 0)`, and private policy key is `Poseidon(CRPL, owner_identity, list_salt)` with `list_salt != 0`.
- **Viewing hash (`CRVH`).** For canonical nonzero `viewing_u` and `seq: u64` (`0` on first `ENROLL`, `prior_seq + 1` on `ROTATE`), `[hi, lo] = pack_be(viewing_u)` and `viewing_hash = Poseidon(CRVH, hi, lo, right_align(u64be(seq)))`.
- **Vouch digest (`CRVC`).** `VouchDigest = Poseidon(CRVC, ring_id, private_tx_hash, withdrawal_hash)`. The circuit verifies the voucher's Ed25519 signature and runs all `Sender` rules on the voucher. It ORs the voucher's `Allow` and `PrivateAllow` bits separately onto `Sender` and `OutputOwner`.

### Stream Key Schedule

All six ring ciphertexts use AES-256-CTR with a Poseidon key schedule (`IV = nonce || u32be(counter)`, starting at counter `2`):

```text
head  = Poseidon(right_align(label || 0x00), secret)
tail  = Poseidon(right_align(label || 0x01), secret)
key   = head[1..32] || tail[19]          // 32 bytes
nonce = tail[20..32]                     // 12 bytes
```

| Label | Secret | Plaintext | Statement binding |
| --- | --- | --- | --- |
| `CRING/adt` | `Poseidon(CR_S_shared, salt)` | `envelope_ct` (`tx_viewing_sk`, `R`, entry records), `V_0..V_{m-1}`, optional voucher key | `AuditHead.stream_digest` in `Transfer` |
| `CRING/rcp` | `CRDS_i` | Slot record prefix (+ app data on non-exits). Exit records sit in auditor message | Record prefix ciphertext in `record_chain`. App data unbound |
| `CRING/rpl` | `CRDS_i` | Unproven reply metadata (`>= 97` B) | SPP external data hash only |
| `CRING/nfk` | `CR_S_shared` | 64 B `nullifier_secret \|\| list_salt` | `hash_bytes(ciphertext)` in `RegisterKey` |
| `CRING/mrg` | `CR_S_shared` | 64 B `eph_sk \|\| recipient_u` | `hash_bytes(envelope)` in `Merge` |
| `CRING/mro` | `CRDS_0` (`eph_sk`, `recipient_u`, `salt = 0`, `i = 0`, `n0`) | 169 B merge record (`head \|\| nullifier_pk \|\| seed`) | `hash_bytes(record)` in `Merge` |

### Transfer Record and Output Layouts

Every transfer output slot seals 169 bytes (`TRANSFER_RECORD_LEN`) and publishes a fixed prefix chosen by `RecordForm { data, ring_data }`. Circuits constrain omitted trailing fields to zero.

```text
Transfer record (169 bytes, big-endian integers and canonical BN254 scalars):
  [0..1]     kind       u8: 0 = Dummy, 1 = Ring, 2 = Exit (+4 if live and ZERO_NULLIFIER_PUBKEY)
  [1..9]     amount     u64be (0 on Dummy)
  [9..41]    owner_key  [u8; 32] raw Solana owner address (0 on Dummy)
  [41..73]   mint       [u8; 32] raw mint or SOL_ASSET_ADDRESS (0 on Dummy)
  [73..105]  blinding   fe32be UTXO blinding (0 on Dummy)
  [105..137] tail_0     Exit: nullifier_pk | Ring/Dummy: data_hash if data else ring_data_hash
  [137..169] tail_1     Exit: data_hash    | Ring/Dummy: ring_data_hash
```

| Slot kind | `(!data, !ring_data)` | `(data, !ring_data)` | `(!data, ring_data)` | `(data, ring_data)` |
| --- | ---: | ---: | ---: | ---: |
| `Ring` or `Dummy` | `105` B | `137` B | `137` B | `169` B |
| `Exit` | `137` B | `169` B | `137` B | `169` B |

- **Non-exit framing (scheme `10`).** SPP output `data` is `0x01 || u32le(total_len) || 0x0a || u16le(body_len) || body || reply`. `body` is the `CRING/rcp` record prefix, followed inside that stream by `u16be(app_len) || app_bytes || zero_pad` when `RecordForm.data` is true. Optional `reply` uses `CRING/rpl` over `viewing_u[32] || owner_key[32] || nullifier_pk[32] || wincode(Data) || zero_pad` (`>= 97` B).
- **Exit framing (scheme `3`).** SPP output `data` uses SPP's scheme `3` body, and the proven exit record travels in the auditor message.
- **Merge record (169 B).** `head[105] || fe32be(nullifier_pk)[32] || fe32be(seed)[32]` under `CRING/mro`, where `seed` is the enrolled nullifier secret padded on the left with zero. The output blinding is `TMOB(seed, n0)`.

### Auditor Stream Layout

Every transfer appends one auditor message as SPP's final message under view tag `auditor_pubkey[1..33]`, carrying `0x04 || tx_u || envelope_ct || keys_ct || exit_records_ct...`. Each exit record in `exit_records_ct...` is a separate `CRING/rcp` ciphertext under `CRDS_i` from counter `2`, concatenated in slot order.

| Region | Start CTR | Reserved blocks | Transmitted bytes | Plaintext |
| --- | --- | --- | --- | --- |
| `envelope_ct` | `2` | `E = ceil((head_len + entry_len * class) / 16)` | `33` or `41 + 136 * n` (entry) | `tx_viewing_sk[32] \|\| R` (`u8`), plus entry keys `default_bits` (`u64be`) and `n * entry[136]` |
| Recipient keys | `K0 = 2 + E` | `2 * N` | `32 * m` | `V_0 \|\| ... \|\| V_{m-1}` |
| Voucher key | `K0 + 2 * N` | `2` | `32` if `vouched` else `0` | Voucher Ed25519 pubkey when `AuditLayout` bit `0` equals `1` |

Each 136-byte entry record at index `k` holds `owner_key[32] || fe32be(nullifier_pk)[32] || u64be(amount)[8] || mint[32] || fe32be(utxo_hash)[32]` when bit `k` of `default_bits` equals `1`, and zeros otherwise.

`AuditLayout` packs four bits into one byte (`bit 0 = vouched`, `bit 1 = entry`, `bit 2 = records.data`, `bit 3 = records.ring_data`). `AuditHead.stream_digest` equals `Poseidon(ciphertext_digest(envelope_ct), ciphertext_digest(slot_keys_ct), voucher_key_hash)`, where `voucher_key_hash = hash_bytes(voucher_key_ct)` when vouched and `0` otherwise.

### Policy Table, Outflow Attribution, and Approval Totals

`RingPolicy` stores 9 positional `SourceSlot { list_id: u8, registry: Address }` slots (slot `i` is `0` or list `i + 1`) and 16 rule rows. Bit `list_id - 1` represents list `list_id` in every record bitmap and rule mask.

| List ID | Name | Writer | Policy polarity | Salted | Vouched |
| ---: | --- | --- | --- | --- | --- |
| `1` | `allow` | Authority | Grant (present) | No | Yes |
| `2` | `block` | Authority | Deny (absent) | No | No |
| `3` | `frozen` | Authority | Deny (absent) | No | No |
| `4` | `ring-viewing` | Member (via Ring RPC) | Non-policy | No | No |
| `5` | `private-block` | Authority | Deny (absent) | Yes | No |
| `6` | `reader` | Authority | Non-policy | No | No |
| `7` | `approval` | Authority | Grant (present) | No | No |
| `8` | `private-allow` | Authority | Grant (present) | Yes | Yes |
| `9` | `private-frozen` | Authority | Deny (absent) | Yes | No |

Each 32-byte rule row encodes `reserved[17] (zero) || alternative: u16be || threshold: u64be || guard_tag: u8 || mask: u16be || mode: u8 || subject: u8`. `subject` is `1` (`OutputOwner`), `2` (`Sender`), or `4` (`Asset`). `mode` is `1` (`Present`) or `2` (`Absent`), `guard_tag` is `0` (`Always`), `1` (`AboveAmount`), or `2` (`AboveAmountByAsset`), and `alternative` stays `0` on validated single-polarity rows.

`EncodedRuleTable::validate` enforces six invariants on every policy write:

1. Every referenced list is policy-readable (never `RingViewing` or `Reader`) and mapped in `sources`.
2. At most one distinct nonzero curator registry appears across all 9 slots.
3. Every `present` bit names a grant list, every `absent` bit names a deny list, no row mixes polarities, and deny rows name one list.
4. Validation rejects `AboveAmount(0)`, rejects `AboveAmount` on `Sender`, and allows `AboveAmountByAsset` on `OutputOwner` only.
5. Every `(subject, present, absent)` signature is unique, and rows at index `>= rule_count` stay zero.
6. Grant lists within one row join with OR. Distinct rows join with AND.

`policy_hash` absorbs 44 fields (`CRTB`, 9 `(list_id, registry_field)` pairs, `salted_bits`, `rule_count`, 16 rule rows, 7 zero pads). Each `registry_field` is `[0; 32]` for own records or `hash_bytes(curator)`. Four sponge steps compute `acc = Poseidon(acc, chunk[0..11])` from `acc = 0`.

**Charged outflow and guards.** For owner `o` and asset `a`, let `held` equal all spent inputs of `(o, a)` and `returned` equal same-ring outputs. Set `debit = max(0, held - returned)` and `kept = held - debit`. Let `leaving = exits(a) + gross_withdrawals(a)` and `displaced = min(leaving, sum_debit + sum_kept) - min(leaving, sum_debit)`. If `displaced == 0`, every `charge_k = 0`. Otherwise order distinct live input owners ascending by `owner_identity`:

```text
running_k = sum_{j <= k} kept_j
share_k   = floor(displaced * running_k / sum_kept)
charge_k  = share_k - share_{k-1}
charged_outflow_k = debit_k + charge_k
```

Every owner row must satisfy `charged_outflow_k <= MintPolicy.cap` when `cap > 0`. Amount guards compare `owner_guard = max(0, ring_outputs(o,a) - ring_inputs(o,a)) + exits_and_withdrawals(o,a)`, and scalar `Asset` guards sum `owner_guard` across distinct owners.

**Approvals.** The circuit sets `ApprovalMask::OUTFLOW` (bit `0`, value `1`) when `charged_outflow_k > cosign_above` (`> 0`). It sets `ApprovalMask::WITHDRAWAL` (bit `1`, value `2`) when public `gross > withdrawal_threshold` (`> 0`). Nonzero `approval_totals` equals `HashChain4(CRAO, blinder, [asset, peak, charged_outflow] * N, [asset, peak, outflow, gross] * 3)`. Each `peak` is that slot asset's largest single-owner charged outflow (or debit on public slots).

### Discovery Tags and Payment Requests

Compact transfer frames carry the trailing 8 bytes (`SLOT_TAG_LEN`) of each non-exit `owner_tag`. The ring program zero-pads them to `0^{24} || tag[8]` before calling SPP, while exits carry 32-byte SPP tags.

| Slot class | Discovery tag | Linkability |
| --- | --- | --- |
| Confidential or unsolicited anonymous output | `bootstrap_slot_tag(viewing_u)` (`0^{24} \|\| viewing_u[24..32]`) | Attributable to enrolled owner |
| Anonymous output with payment request | `slot_tag(recipient_request_view_tag(index))` | Fresh, unlinkable |
| Anonymous change output | `slot_tag(sender_view_tag(index))` | Fresh per index |
| Auditor message | `auditor_pubkey[1..33]` (32 bytes) | Static per ring |

`RingAddress` is Base58 of `ShieldedAddress || ring_program_id || sha256("zolana/ring-addr" || body)[0..4]`. Payment requests use `zolana:<RingAddress>?amount=&mint=&label=&tag=&list_salt=` (decimal `u64` `amount`, Base58 `mint`, percent-encoded `label`, Base58 32-byte `tag` and `list_salt`). Query parameters are unauthenticated, and `list_salt` requires `nullifier_pubkey != ZERO_NULLIFIER_PUBKEY` plus a nonzero canonical scalar.

## Registries and State Trees

Both Storage registries are 4-ary indexed Merkle trees whose accounts hold root histories and counters only. Leaf `0` in both trees is the sentinel `(member = 0, next = q - 1)`, bracketing every valid member in `[1, q - 2]`.

- **Policy registry (`StorageRegistry`, height 13).** Leaf hash is `Poseidon(member, next_member, lists, mint_policy_field, withdrawal_threshold, limits_0, limits_1, limits_2)`. `mint_policy_field` packs `threshold || cap || cosign_above` in bytes `8..32`. `limits_0..2` pack the eight `AssetLimits` `u64be` fields (`sender_cap`, `sender_window_slots`, `volume_cap`, `volume_window_slots`, `deposit_cap`, `deposit_window_slots`, `withdrawal_cap`, `withdrawal_window_slots`, three per field then two). `RecordWrite::hash` is `Poseidon(CRQW, member, mask, value, mint_policy_write, withdrawal_threshold, limits_0, limits_1, limits_2)`, with bit 192 of `mint_policy_write` flagging mint replacement. If `restrictive == 1`, all 32 prior roots clear immediately (leaving 31 empty history slots). Otherwise the outgoing root retires with `expires_at = slot + grace_slots`, evicting slot `31` if full.
- **Tracking registry (`TrackingRegistry`, height 16).** Leaf hash is `Poseidon(CRTK, member, next_member, nullifier_pk, ct_hash, list_tag, viewing_hash)`. `TrackingEntry::hash` is `Poseidon(CRTQ, member, nullifier_pk, ct_hash, list_tag, viewing_hash, prior_viewing_hash, proven)`. Only `proven == 1` inserts a leaf (`seq = 0`). `ROTATE` sets `proven = 0`, matches `prior_viewing_hash`, and updates `viewing_hash` to `viewing_hash(new_viewing_u, prior_seq + 1)`. `TrackingRegistry` keeps every retired root for `TRACKING_GRACE_SLOTS = 750` across 127 retired slots and returns `RootHistoryRetained` while slot `127` remains unexpired.
- **Private lists and `tracking_floor`.** Salted lists require `source.tracking_registry == RingPolicy.tracking`. Any `Storage::Update` writing a private list bit without a matching `AssetWrite` preimage opens each owner's tracking leaf at `tracking_revision`. Storage then advances `tracking_floor = max(tracking_floor, tracking_revision)`, and `LiveRoots::tracking` rejects salted transfers below `tracking_floor`.

## Ring Proofs and Public Inputs

All five circuits compile to 192-byte Groth16 + BSB22 (`CustomRingProof`, `proof_a[32] || proof_b[64] || proof_c[32] || commitment[32] || commitment_pok[32]`) over BN254 with one public input derived on chain.

### Statement Index

| Statement | Domain | Chain | Elements | Verifier | Keys |
| --- | --- | --- | ---: | --- | ---: |
| `Transfer` | `CRTX` | `HashChain4` | `45` | Custom Ring (`55`, `56`) | `8` transfer shapes |
| `ApplyRecords` (Public / Private) | `CRAP` | `HashChain4` | `9` / `11` | Storage (`1`) | `10` (`2 * {1,2,4,8,16}`) |
| `ApplyEnrollments` | `CRTA` | `HashChain4` | `8` | Storage (`7`) | `4` (`{1,2,4,8}`) |
| `RegisterKey` | `CRRG` | `HashChain4` | `10` | Storage (`11`) | `1` |
| `Merge` | `CRMG` | 2-ary `HashChain` | `16` | Custom Ring (`57`) | `1` |

### Transfer Statement and Key Catalog

The ring program reconstructs all 45 elements of `TransferStatement` and chains them with `HashChain4`:

| Index | Field | Role |
| --- | --- | --- |
| `0..10` | `CRTX`, `n0`, `ring_id`, `txpk0..1`, `aud0..1`, `stream_digest`, `salt`, `layout` | `AuditHead` binding auditor stream, `tx_viewing_sk`, `V_i`, and `CRBS` seed. |
| `10..14` | `in_proof`, `hidden`, `delegate`, `has_delegate` | Rail bits (at most one set) and `DelistWithdrawalOnly = 1 - has_delegate`. |
| `14..17` | `approval_mask`, `approval_totals`, `no_spend` | Threshold bits, `CRAO` digest, and `R == 0` flag. |
| `17..19` | `m`, `record_chain` | Published slot count and `HashChain4(Poseidon(exit_i, hash_bytes(record_ct_i)))`, zero-padded in slots `m..N`. |
| `19..23` | `n`, `private_tx_hash`, `in_proof_sender`, `delegate_asset` | Input count, SPP hash, confidential in-proof sender, and mint-delegate asset. |
| `23..28` | `party_0..4` | Anonymous co-signer identities (`0` off anonymous rail). Hidden owner must differ. |
| `28..30` | `signer_count`, `signer_chain` | Deduplicated SPP owner signers (`0` on authority rails). |
| `30..34` | `policy_hash`, `own_root`, `curator_root`, `tracking_root` | Live roots from pinned registries (`0` when unread). |
| `34..43` | `3 * (public_asset, public_net, public_gross)` | SPP public slots (withdrawal net is `q - \|amount\|`). |
| `43..45` | `withdrawal_hash`, `45` | `HashChain4(CRPW, len, [owner, asset, amount]...)` and closing length. |

`FrameKey` picks the first matching row in `TRANSFER_SHAPES`:

| Key (`custom_ring_transfer_*`) | `N` | In | W | Own | Entry | Wide / `frame_wide` | Track | Own / Cur |
| --- | ---: | ---: | ---: | ---: | --- | --- | ---: | ---: |
| `2_in24_w4_s4` | `2` | `24` | `4` | `4` | No | No / No | `10` | `39` / `39` |
| `2_in32_w4_s9` | `2` | `32` | `4` | `9` | No | No / No | `15` | `61` / `61` |
| `4_in24_w4_s4` | `4` | `24` | `4` | `4` | No | No / No | `12` | `43` / `43` |
| `8_in16_w4_s4` | `8` | `16` | `4` | `4` | No | No / No | `16` | `45` / `45` |
| `wide_8_in24_w32_s13` | `8` | `24` | `32` | `13` | No | Yes / Yes | `42` | `99` / `99` |
| `entry_4_in8_w4_s8` | `4` | `8` | `4` | `8` | Yes | Yes / No | `16` | `47` / `47` |
| `entry_8_in4_w4_s4` | `8` | `4` | `4` | `4` | Yes | Yes / No | `16` | `47` / `47` |
| `entry_8_in8_w32_s8` | `8` | `8` | `32` | `8` | Yes | Yes / Yes | `41` | `94` / `94` |

### Registry, Enrollment, and Merge Statements

- **`ApplyRecords` (9 or 11 elements, `HashChain4`).** `[CRAP, old_root, new_root, old_next_index, new_next_index, chain_start, chain_end, count, restrictive]`, plus `[private_writes, tracking_root]` on `Private` keys. `chain_start = HashChain4(CRAP, registry_field, revision)` and each write chains `Poseidon(prev, RecordWrite::hash)`.
- **`ApplyEnrollments` (8 elements, `HashChain4`).** `[CRTA, old_root, new_root, old_next_index, new_next_index, chain_start, chain_end, count]`. `chain_start = HashChain4(CRTA, registry_field, revision)` and each entry chains `Poseidon(prev, TrackingEntry::hash)`.
- **`RegisterKey` (10 elements, `HashChain4`).** `[CRRG, ring_id, owner_identity, nullifier_pk, list_tag, aud0, aud1, eph0, eph1, hash_bytes(ciphertext)]`. Proves `nullifier_pk = Poseidon(nullifier_secret)`, `list_tag = Poseidon(CRPT, list_salt)`, `list_salt != 0`, and `CRING/nfk` encryption to `auditor_pubkey`.
- **`Merge` (16 elements, 2-ary `HashChain`).** `[CRMG, output_utxo_hash, first_nullifier, ring_id, aud0, aud1, eph0, eph1, hash_bytes(envelope), hash_bytes(record), payer_identity, tracking_root, right_align(output_salt), ct_amount, ct_mint_lo, ct_mint_hi]`. Proves auditor disclosure, enrolled nullifier key, and equivalence of SPP's unproven `PoseidonCtrV1` ciphertext under `output_salt`. SPP `merge_ring` enforces single owner, single asset, value conservation, nullifiers, and `output_ring_data_hash`.

### Not Proven by Circuits

| Unproven item | Who can lie | Victim observation | Reason |
| --- | --- | --- | --- |
| Recipient key `V_i` | Sender / relay | Cannot decrypt slot `i` until auditor recovery. | Strands self-sync only. Auditor opens `V_i`. |
| Non-exit short tag | Sender / relay | Misses UTXO on tag sync, needs full scan or recovery. | Discovery hint only. SPP checks exit tags only. |
| Trailing app data | Sender / relay | Bad framing drops data. App checks `data_hash`. | Record proves `data_hash` for app verification. |
| Reply (`CRING/rpl`) | Sender / relay | Spoofed sender address or memo claim. | Unverified `SenderMemoClaim`. Proving breaks deniability. |
| Fresh `tx_viewing_sk` / `salt` | Sender / relay | Reuse under equal `n0` reuses CTR stream. | SPP blocks duplicate `n0`. Randomness is unprovable. |
| Dummy `V_i` (`CRDK`) | Sender / relay | Auditor reads `V_i` and sees all-zero dummy. | `CRDK` only lets relays omit dummy keys. |

## On-Chain Programs

All persistent accounts use `#[repr(C)]`, `Pod + Zeroable`, alignment `1`, and little-endian integers. Discriminator `0` marks an uninitialized account.

### Custom Ring Program

#### Accounts

- **`RingPolicy`** (PDA `[b"policy"]`, discriminator `15`, 1157 B):

```rust
#[repr(C)]
pub struct RingPolicy {
    pub discriminator: u8,          // 15
    pub bump: u8,
    pub mode: u8,                   // 0 = Confidential, 2 = Anonymous
    pub co_signers: CoSignerCounts, // counts for TRANSFERS, DEPOSITS, WITHDRAWALS
    pub roles: RingRoles,           // admin, policy, pauser, cosign_admin, enrollment_writer
    pub delegate: Address,          // zero when unset
    pub auditor_pubkey: [u8; 33],   // immutable 0x04 || canonical large-order u
    pub created_slot: [u8; 8],      // LE
    pub records: Address,           // own StorageRegistry, zero disables thresholds
    pub tracking: Address,          // immutable TrackingRegistry PDA
    pub policy_hash: [u8; 32],      // zero on audit-only rings
    pub sources: [SourceSlot; 9],   // 9 * { list_id, registry }
    pub rules: EncodedRuleTable,    // { rule_count, rules[16][32] }
    pub generation: [u8; 4],        // LE policy write counter
    pub generation_slot: [u8; 8],   // LE slot of latest write
}
```

- **`CoSigner`** (PDA `[b"co_signer", signer]`, discriminator `14`, 35 B):

```rust
#[repr(C)]
pub struct CoSigner {
    pub discriminator: u8, // 14
    pub signer: Address,
    pub scope: u8,         // nonzero subset of 0x1f (1,2,4,8,16)
    pub bump: u8,
}
```

- **`ring_auth`** (PDA `[b"ring_auth"]`). SPP's `RingConfig` account (see [zolana/docs/spec.md#ring-accounts](../zolana/docs/spec.md#ring-accounts)) and the CPI signer for SPP and `TrackingRegistry.authority`.

#### Instructions

All 13 Custom Ring tags (`6`, `11`, `27`, `53..=57`, `62`, `64..=67`) avoid colliding with forwarded SPP tags.

**`Initialize` (`53`).**
- **Accounts.** `payer` (S, W), `authority` (S), `ring` (W), `system_program`, `program`, `program_data`, `protocol_config`, `ring_auth` (W), `spp_program`, `tracking_registry` (W), `storage_program`, optional `[records, curator]`.
- **Data.** Wincode `InitializeIxData { auditor_pubkey, kind, roles, policy }`.
- **Checks.** Live upgrade authority (`P1`), large-order `auditor_pubkey` (`P17`), nonzero `roles` (`P2`), validated policy (`P19`), salted sources paired to `tracking` (`P12`).
- **Effects.** Writes `RingPolicy`, calls Storage `InitializeTracking` and SPP `CreateRingConfig`.
- **Not checked.** Immediate SPP activation (SPP `ProtocolConfig` controls activation).

**`UpdatePolicy` (`54`).**
- **Accounts.** `policy_authority` (S), `ring` (W), named registries, and remaining salted sources.
- **Data.** Wincode `UpdatePolicyIxData` (`0=Rules`, `1=Source`, `2=Records`).
- **Checks.** `RingRole::Policy` (`P1`), rejects `Rules`/`Source` on audit-only rings, validates table (`P19`), checks `records.ring_id == ring_id`, pairs salted sources (`P12`).
- **Effects.** Increments `generation`, sets `generation_slot`, writes policy or `records`.
- **Not checked.** In-flight proofs under the prior `policy_hash`.

**`UpdateAuthority` (`6`), `SetPaused` (`11`), `SetCoSigner` (`27`), `ClearCoSigner` (`62`), `SetDelegate` (`64`), `RevokeDelegate` (`67`).**
- **`UpdateAuthority` (`6`).** `admin` (S), `new_key` (S), `ring` (W), `UpdateAuthorityIxData { role }`. Checks `Admin` (`P1`), `new_key != delegate` (`P2`), rotates role. Allows shared keys across roles.
- **`SetPaused` (`11`).** `pauser` (S), `ring`, `ring_auth` (W), `spp_program`, `SetPausedIxData { paused }`. Checks `Pauser` (`P1`), calls SPP `UpdateRingConfig`. Governance and Storage still run.
- **`SetCoSigner` (`27`).** `payer` (S, W), `cosign_admin` (S), `ring` (W), `co_signer_record` (W), `system_program`, `SetCoSignerRecordIxData { signer, scope }`. Checks `CosignAdmin` (`P1`), nonzero scope in `0x1f`, canonical PDA, updates `co_signers`. **Delta `ClearCoSigner` (`62`).** Empty data, `cosign_admin` (S), `ring` (W), `co_signer_record` (W), `rent_recipient` (W), decrements counts and closes account. Neither checks co-signer liveness.
- **`SetDelegate` (`64`).** Empty data, `admin` (S), `ring` (W), `delegate` (S). Checks `Admin` (`P1`), zero `ring.delegate`, `delegate` distinct from roles (`P2`), writes `ring.delegate`. **Delta `RevokeDelegate` (`67`).** `admin` (S), `ring` (W), requires active delegate, clears `ring.delegate` (enabling `P21`). Neither affects Token-2022 `PermanentDelegate` (`P5`).

**`ApproveTransfer` (`65`).**
- **Accounts.** `ring`, `co_signer_record`, `co_signer` (S).
- **Data.** `[position: u8, digest: [u8; 32]]` where `digest = sha256(ring_program_id || u32le(data.len()) || transfer_data || account_keys...)`. `transfer_data` starts at tag `55`, `account_keys...` lists every `Transfer` account, and `position` is the top-level index of the transfer or CPI caller.
- **Checks.** `stack_height() == 1`, valid `RingPolicy`, canonical `CoSigner`, `co_signer` signature (`P3`).
- **Effects.** None. `Transfer` checks this instruction via the instructions sysvar.
- **Not checked.** Target transfer execution later in the transaction.

**`EnrollBatch` (`66`).**
- **Accounts.** `writer` (S), `ring`, `ring_auth`, `tracking_registry` (W), `storage_program`, `1..=8` `[intent (W), payer (W)]` pairs (max 21).
- **Data.** 241-byte `ApplyEnrollmentsIxData`.
- **Checks.** `EnrollmentWriter` (`P1`), `tracking_registry == ring.tracking`, canonical `ring_auth`, account count bound.
- **Effects.** Calls Storage `ApplyEnrollments` signed by `ring_auth`.
- **Not checked.** Intent contents (Storage checks them).

**`Transfer` (`55`) and `AuthorityTransfer` (`56`).**
- **Accounts (`Transfer`).** `ring`, registries (`[own]`, `[curator]`, `tracking`), `0..=5` co-signer pairs (`[record, signer]` or `[record, instructions_sysvar]`), and forwarded SPP accounts. Forwarded accounts place `payer`, `output_tree`, `spp_program`, `system_program`, and `ring_auth` (`ring_config` only) before trees, nullifiers, signers, legs, and cache.
- **Data.** Header holds `transact_flag`, 3-byte `FrameHeader`, `ApprovalMask`, `CustomRingProof`, revisions, `expiry_unix_ts`, `tx_viewing_u`, `salt`, extensions, `interface_transfers`, and SPL withdrawal owners. Trailing sections hold exit bitmap, `m` outputs, replies, auditor stream, `private_tx_hash`, rail proof, compressed `spp_proof`, nullifiers, and input trees.
- **Checks.** Single-parse expansion (`P8`), live roots (`P9`), `tracking_floor` on salted reads (`P12`), `ring_auth` slot, and payer or funder signatures. Checks 1-of-N co-signers (`P3`, one record covers its scope bits), live withdrawal owners, and `TransferStatement` (`P4`, `P7`, `P17` through `P21`).
- **Effects.** Decompresses `spp_proof.b`, appends auditor message last, calls SPP `RING_TRANSACT`.
- **Delta `AuthorityTransfer` (`56`).** Skips policy roots and co-signers, rejects `ApprovalMask != 0`, deposits, `entry` frames, `cache` extensions, and owner signers, and sets `withdrawal_hash = policy_withdrawal_hash(&[])`. Adds `delegate_signer` (S) plus optional `mint`. Sets `delegate_asset = 0` for `ring.delegate`, or `hash_bytes(mint)` for live Token-2022 `PermanentDelegate` (`P5`). Calls SPP `RING_AUTHORITY_TRANSACT`.
- **Not checked.** Unproven fields in [Not Proven by Circuits](#not-proven-by-circuits) and off-chain `AssetLimits` windows.

**`Merge` (`57`).**
- **Accounts.** `ring`, `tracking_registry`, SPP merge accounts (`input_tree` (W), `output_tree` (W), `ring_auth` in `ring_config` only, `payer` (S), `system_program`, `spp_program`, `nullifier_pda`s (W), optional cache).
- **Data.** `tracking_revision`, `output_ring_data_hash`, `CustomRingProof`, `eph_pk`, `envelope[64]`, `record[169]`, compressed SPP merge body.
- **Checks.** Live tracking root (`P9`, ignores `tracking_floor`), `eph_pk[0] == 0x04`, `ring_auth` slot, payer signature, 16-element `MergePublicInput` (`P17`, `P18`).
- **Effects.** Decompresses `proof.b`, calls SPP `RING_MERGE_TRANSACT`.
- **Not checked.** Policy rules, outflow caps, co-signers, and `AssetLimits`.

### Storage Program

#### Accounts

- **`StorageRegistry`** (PDA `[b"storage", creator, registry_id]`, discriminator `1`, 1657 B):

```rust
#[repr(C)]
pub struct StorageRegistry {
    pub discriminator: u8,          // 1
    pub authority: Address,
    pub grace_slots: [u8; 8],       // immutable LE
    pub next_index: [u8; 8],        // LE in 1..=2^26
    pub ring_id: [u8; 32],          // immutable, zero = curator-only
    pub tracking_registry: Address, // immutable, nonzero allows salted lists
    pub tracking_floor: Revision,   // monotonic LE minimum tracking revision
    pub roots: [Root; 32],          // newest first, Root = { hash[32], revision[8], expires_at[8] }
}
```

- **`TrackingRegistry`** (PDA `[b"tracking_registry", creator, ring_id]`, discriminator `3`, 6250 B):

```rust
#[repr(C)]
pub struct TrackingRegistry {
    pub discriminator: u8,         // 3
    pub authority: Address,        // immutable (ring_auth)
    pub ring_id: [u8; 32],         // immutable
    pub auditor_pubkey: [u8; 33],  // immutable
    pub next_index: [u8; 8],       // LE in 1..=2^32
    pub roots: [Root; 128],        // newest first, 750-slot retained grace
}
```

- **`EnrollmentIntent`** (PDA `[b"enrollment_intent", registry, owner]`, discriminator `6`, 258 B). Fields `discriminator: u8`, `kind: u8` (`0=ENROLL`, `1=ROTATE`), `owner: Address`, `payer: Address`, `payload: [u8; 192]`.
- **`OwnerGrant`** (PDA `[b"owner_grant", registry, owner, reader[..2], reader[2..]]`, discriminator `5`, 2 B). Fields `discriminator: u8`, `active: u8` (`0` or `1`).

#### Instructions

Storage implements 9 instructions across tags `0`, `1`, `4`, `7..=12`.

- **`Initialize` (`0`) and `UpdateAuthority` (`4`).** Tag `0` takes `payer` (S, W), `creator` (S), `registry` (W), `system_program`, and 104-byte `InitializeIxData { registry_id, grace_slots, ring_id, tracking_registry }`. Writes sentinel root (`revision = 0`, `next_index = 1`) without checking `tracking_registry` existence. **Delta `UpdateAuthority` (`4`).** Empty data, `authority` (S), `new_authority` (S), `registry` (W), rotates `authority`.
- **`Update` (`1`).** `authority` (S), `registry` (W), plus `tracking_registry` when `private_writes != 0`. Data holds `revision`, `count`, `writes[count]` (145 B each), `asset_count`, `asset_writes`, optional `tracking_revision`, and 233-byte `ApplyRecordsIxData`. Checks `authority`, `revision`, `mask` in `ListSet::STORAGE_WRITES` (all 9 lists), `AssetWrite` preimages, live `tracking_root`, and `ApplyRecordsStatement` (`P11`, `P12`). Advances roots, `next_index`, and `tracking_floor`. Does not check whether public-write owners hold tracking leaves.
- **`InitializeTracking` (`9`).** `payer` (S, W), `creator` (S), `tracking_registry` (W), `system_program`, and 65-byte `InitializeTrackingIxData { ring_id, auditor_pubkey }`. Checks nonzero `ring_id` and large-order `auditor_pubkey`, writes `TRACKING_EMPTY_ROOT`. Does not verify whether `creator` is a ring program.
- **`SubmitEnrollmentIntent` (`11`) and `CancelEnrollmentIntent` (`12`).** Tag `11` takes `payer` (S, W), `owner` (S), `tracking_registry`, `intent` (W), `system_program`, and `0 || EnrollIxData[192] || CustomRingProof[192]` (385 B) or `1 || viewing_u[32] || prior_viewing_u[32] || prior_seq_le[8]` (73 B). Checks signatures (`P6`), canonical viewing keys, and `RegisterKeyStatement` on `ENROLL` (`P10`, `P18`). Does not check prior enrollment. **Delta `CancelEnrollmentIntent` (`12`).** Empty data, `owner` (S), `payer` (W), `tracking_registry`, `intent` (W). Checks registry, canonical PDA, `intent.owner`, and `intent.payer`, then closes `intent` into `payer`.
- **`ApplyEnrollments` (`7`) and `EmitEvent` (`10`).** Tag `7` takes `authority` (S), `tracking_registry` (W), `storage_program`, `1..=8` `[intent (W), payer (W)]` pairs, and 241-byte `ApplyEnrollmentsIxData`. Checks `authority`, `revision`, `Retained` grace (`P22`), intent PDAs, and `ApplyEnrollmentsStatement` (`P10`). Updates roots and `next_index`, closes intents into `intent.payer`, and self-CPIs `EmitEvent` (`tag 10`, `kind 1`, `EnrollmentsApplied`). Indexers must ignore top-level `EmitEvent` calls.
- **`OwnerGrant` (`8`).** `payer` (S, W), `owner` (S), `tracking_registry`, `grant` (W), `system_program`, and 35-byte `OwnerGrantIxData { reader, active }`. Accepts any signing owner (EOA or CPI PDA, `P6`) without enrollment. Validates `active <= 1` and canonical `ReaderKeyBytes` (`0x00` P-256 `0x02`/`0x03`, or `0x01` Ed25519 zero-tailed), then writes `grant.active`.

## Off-Chain Services Boundary

Off-chain services hold no spend power unless configured as `ring.delegate`, a `CoSigner`, or a `RingRole`.

- **Ring RPC** holds `auditor_sk` to decrypt streams, `CRING/nfk` seals, and `CRING/mrg` `envelope` fields, serve history, and resolve `RingListSaltResolver` salts on relays. It also runs record and enrollment writers, checks `AssetLimits` and operator lists before co-signing, and executes opt-in managed merges.
- **Ring indexer** replays `Storage::Update` and inner-CPI `EnrollmentsApplied` events to serve Merkle openings.

See [services/ring-rpc/README.md](../services/ring-rpc/README.md) for JSON-RPC methods, attestations, error codes, KMS flags, and rate limits.

## User Flows and Privacy Matrix

### User Flows

1. **Setup and policy update.** Upgrade authority deploys the binary and calls `Initialize`. `RingRole::Policy` rotates rules, sources, or `records` via `UpdatePolicy`.
2. **Enrollment and rotation.** Owner calls `SubmitEnrollmentIntent` (`ENROLL` with `RegisterKey` proof, or `ROTATE`). `EnrollmentWriter` batches 1 to 8 intents in `EnrollBatch`, refunding payers and emitting `EnrollmentsApplied`.
3. **Policy record update.** Registry authority calls `Storage::Update` with 1 to 16 writes and an `ApplyRecords` proof. Private writes raise `tracking_floor`, and restrictive writes clear all 32 prior roots.
4. **Transfer, deposit, exit, and withdrawal.** Client fetches openings, proves SPP and `TransferStatement`, collects co-signer signatures or `ApproveTransfer`, and submits `Transfer` (plus optional `VouchDigest` signature).

```mermaid
sequenceDiagram
    participant W as Wallet
    participant R as Ring RPC / Co-Signer
    participant I as Ring Indexer
    participant C as Ring Program
    participant S as SPP
    W->>I: Fetch openings
    I-->>W: Merkle paths + revisions
    W->>W: Prove SPP + TransferStatement
    opt Co-signing or relay
        W->>R: Submit transfer + ApprovalTotals
        R-->>W: Signature or ApproveTransfer
    end
    W->>C: Transfer (55)
    C->>C: Check roots, floor, co-signers, proof
    C->>S: CPI ring_transact (ring_auth)
    S-->>C: Verify SPP + settle UTXOs
```

5. **Merge.** Owner or merge service proves SPP merge and `MergePublicInput`, then submits `Merge` (`57`).
6. **Authority transfer.** `ring.delegate` or a Token-2022 `PermanentDelegate` proves `TransferStatement` (`delegate = 1`) and calls `AuthorityTransfer` (`56`) with mandatory auditor disclosure.
7. **Sync and recovery.** Wallet queries Photon by discovery tags, decrypts `CRING/rcp` under `CRDS_i`, and checks `utxo_hash` values. Wallets recover UTXOs with malformed tags or wrong `V_i` via Ring RPC.

### Privacy Guarantee Matrix

Rows marked `(Confidential)` and `(Anonymous)` show mode differences. `ring.delegate` reflects `getDelegateNotes` via Ring RPC. A Token-2022 mint delegate sees only its own move openings without raw `nullifier_secret`.

| Field or linkage | Public chain | Indexer | Counterparty | Ring RPC | Co-signer | `ring.delegate` |
| --- | --- | --- | --- | --- | --- | --- |
| Sender (Confidential) | Public | Public | Public | Public | Public | Public |
| Sender (Anonymous hidden) | Private | Private | Private | Public | Private | Ring RPC |
| Recipient (Confidential / no request) | Attributable (`bootstrap_slot_tag`) | Attributable | Sender only | Public | Attributable | Ring RPC |
| Recipient (Anonymous + request tag) | Private | Query-linkable | Sender only | Public | Private | Ring RPC |
| Shielded asset and amount | Private | Private | Own slots | Public | Private (unless `ApprovalTotals`) | Ring RPC |
| Public deposit / withdrawal | Public | Public | Public | Public | Public | Public |
| Enrollment metadata | Public | Public | Public | Public (+ secrets) | Public | Public (+ `nullifier_secret`) |
| Private list membership | Private (`ListKey`) | Private | Private | Public | Private | Private |
| Spent UTXO link | Private | Private | Own only | Public | Private | Ring RPC |

### Trust Boundaries

| Actor | Capability | Failure impact |
| --- | --- | --- |
| Upgrade authority | Replaces Custom Ring, Storage, or SPP code. | Bypasses on-chain checks and drains vaults. |
| Groth16 setup | Generates proving and verifying keys. | Toxic waste forges any ring or SPP proof. |
| Auditor (`auditor_sk`) | Decrypts streams, `nullifier_secret`, and `list_salt`. | Exposes history and cross-ring links. Cannot forge spends. |
| `Admin` / `Policy` / `Pauser` | Rotates roles, sets delegate, edits rules, pauses. | Halts ring, weakens rules, or sets hostile delegate. |
| `ring.delegate` / mint delegate | Runs `AuthorityTransfer` without owner signature. | Seizes all ring UTXOs or one mint's UTXOs. |
| `CoSigner` / Ring RPC | Co-signs, relays, serves audit history. | Censors moves, reads relayed secrets, or ignores windows. |
| `EnrollmentWriter` | Submits `EnrollBatch` for pending intents. | Delays enrollments. Cannot alter owner-signed intents. |
