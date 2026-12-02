# Custom rings specification

## Table of contents

- [Abstract](#abstract)
- [Architecture](#architecture)
- [Glossary](#glossary)
- [Properties](#properties)
- [Cryptography and encoding](#cryptography-and-encoding)
- [Registries and state trees](#registries-and-state-trees)
- [Ring proofs and public inputs](#ring-proofs-and-public-inputs)
- [On-chain enforcement](#on-chain-enforcement)
- [User flows and privacy matrix](#user-flows-and-privacy-matrix)

## Abstract

The Solana Privacy Program (SPP) settles shielded UTXOs in the default ring without policy lists, mandatory auditability, or authority transfers. Custom rings add programmable lists, outflow caps, co-signing, revocable delegation, mandatory audit encryption, and optional anonymity over unmodified SPP circuits.

Operators deploy one Custom Ring program per ring beside a shared Storage program (`rnGSTosTQ9gToNQP44THEZph8xtBtuGa5FEwzhKrWjL`). The ring program verifies a composed Groth16 proof over live roots on transfers, authority moves, and merges, then invokes SPP as `ring_auth`.

Three mode borders partition ring guarantees:

- Confidential mode hides assets and amounts with public senders and recipients. Anonymous mode hides assets, amounts, senders, and recipients paid under fresh request tags.
- Audit-only rings enforce audit encryption and optional per-mint approval thresholds with no rule table. Policy rings add programmable list rules over senders, recipients, and assets.
- `ring.delegate` moves any ring UTXO without owner signatures, policy rules, caps, or co-signers. A Token-2022 `PermanentDelegate` moves only that mint's UTXOs, even with zero `ring.delegate`.

See [zolana/docs/spec.md](../zolana/docs/spec.md) for SPP primitives, [design.md](design.md) for design decisions and limits, and [services/ring-rpc/README.md](../services/ring-rpc/README.md) for Ring RPC JSON-RPC methods and error codes.

## Architecture

Three on-chain programs enforce ring state transitions. The Custom Ring program stores `RingPolicy` and `CoSigner`, verifies ring proofs, checks roles and co-signers, and invokes SPP as `ring_auth`. The shared Storage program maintains `StorageRegistry`, `TrackingRegistry`, `EnrollmentIntent`, and `OwnerGrant` accounts. SPP manages shielded UTXOs, token vaults, and nullifiers.

Off-chain services hold no spend authority unless configured as `ring.delegate`, a `CoSigner`, or a `RingRole`. Ring RPC holds `auditor_sk` to decrypt history, resolve `list_salt` on relays, and run record and enrollment writers. It also checks windowed `AssetLimits` and operator lists before co-signing and runs opt-in managed merges. `ring-indexer` replays Storage writes and inner-CPI `EnrollmentsApplied` events to serve Merkle openings. The ring prover compiles the 24-key catalog alongside SPP circuits, and direct clients can prove on client hardware.

`Initialize` fixes `RingKind` (`0=AuditOnly`, `1=Policy`, `2=Anonymous`, `3=AnonymousPolicy`). `RingMode` selects confidential (`0`) or anonymous (`2`), and nonzero `policy_hash` marks policy rings.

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
| `ring_id` | `Fr` | `hash_bytes(ring_program_id)` bound in ring UTXOs and proofs |
| `owner_identity` | `Fr` | `solana_owner_identity(owner_pubkey)` ([zolana/docs/spec.md#owner-hash](../zolana/docs/spec.md#owner-hash)) |
| `asset_field` | `Fr` | `SOL_ASSET_FIELD` or `hash_bytes(mint)` |
| `nullifier_pk` | `Fr` | Poseidon nullifier public key, or `ZERO_NULLIFIER_PUBKEY` if unenrolled |
| `list_salt` | `Fr` | Nonzero 31-byte scalar (`list_salt[0] == 0`, `< 2^248`) per viewing key and ring |
| `list_tag` | `Fr` | `Poseidon(CRPT, list_salt)` pinned in the tracking leaf |
| `auditor_pubkey` | `[u8; 33]` | Immutable `0x04 \|\| canonical u` large-order X25519 key |
| `tx_viewing_pk` | `[u8; 33]` | Per-transfer `0x04 \|\| tx_u` whose clamped `tx_viewing_sk` encrypts records |
| `V_i` | `[u8; 32]` | Unbound recipient X25519 u-coordinate for slot `i`, encrypted to `auditor_pubkey` |
| Ring / Default UTXO | UTXO | SPP UTXO with `ring_program_id == ring_id` (ring) or `0` (default) |
| `StorageRegistry` | Account | Height-13 policy tree (`32` roots, default `750`-slot grace) and `tracking_floor` |
| `TrackingRegistry` | Account | Height-16 enrollment tree (`128` roots, fixed `750`-slot retained grace) |
| `EnrollmentIntent` | Account | Temporary owner-signed PDA holding pending `ENROLL` or `ROTATE` |
| `OwnerGrant` | Account | Owner-signed PDA granting audit read for one `ReaderKeyBytes` (`[u8; 34]`) |
| `RingPolicy` | Account | `[b"policy"]` PDA storing mode, roles, delegate, auditor, registries, and rules |
| `CoSigner` | Account | `[b"co_signer", signer]` PDA authorizing `signer` over nonzero `CoSignScope` bits |
| `ring_auth` | Signer PDA | `[b"ring_auth"]` PDA serving as SPP `RingConfig` and CPI signer |
| Curator | `StorageRegistry` | Optional external list registry shared across rings (at most one) |
| Voucher | Ed25519 key | Listed key signing `VouchDigest` to satisfy `Allow` or `PrivateAllow` |

## Properties

### Functional and privacy guarantees

1. Only the live loader-v3 upgrade authority runs `Initialize`. Matching `RingPolicy.roles` signers authorize governance and enrollment batches (`P1`).
2. All five `RingPolicy.roles` keys stay nonzero and distinct from `RingPolicy.delegate` (`P2`).
3. Non-delegate transfers supply active `CoSigner` accounts covering matched configured classes (`TRANSFERS`, `DEPOSITS`, `WITHDRAWALS`) and proven `ApprovalMask` classes (`APPROVE_OUTFLOW`, `APPROVE_WITHDRAWAL`). Each authorizes by signature or top-level `ApproveTransfer` (`P3`).
4. On the anonymous rail, the circuit proves the hidden owner differs from `party_0..4` co-signers and published signers (`P4`).
5. A Token-2022 `PermanentDelegate` signs `AuthorityTransfer` under `delegate_asset = hash_bytes(mint)`, constraining live inputs and outputs to `delegate_asset` (`P5`).
6. `SubmitEnrollmentIntent`, `CancelEnrollmentIntent`, and `OwnerGrant` require the owner's signature on canonical PDAs (`P6`).
7. The transfer circuit recomputes `private_tx_hash` via `TXPB(n0, CRBS(tx_viewing_sk, salt))` with dummies-last slot order (`P7`).
8. The ring program derives `TransferStatement` and expanded SPP `TransactIxData` from one byte slice (`P8`).
9. `Transfer` and `Merge` resolve roots on chain by revision and slot from pinned registries (`P9`).
10. After `ApplyEnrollments` inserts a tracking leaf from a `RegisterKey` proof, `nullifier_pk`, `ct_hash`, and `list_tag` stay fixed. `ROTATE` updates `viewing_hash` after matching `prior_viewing_hash` (`P10`).
11. `StorageRegistry` writes clearing a grant, setting a deny, tightening a bound, or editing `AssetLimits` prove `restrictive = 1` and clear all 32 prior roots (`P11`).
12. Private owner writes verify a live tracking leaf and advance `tracking_floor`. `LiveRoots::tracking` rejects salted transfers below `tracking_floor` (`P12`).
13. Shielded amounts, assets, blindings, and internal recipients stay encrypted with AES-256-CTR under `CRDS_i` and `CR_S` (`P13`).
14. Private owner list keys use `Poseidon(CRPL, owner_identity, list_salt)` with nonzero `list_salt` (`P14`).
15. On the anonymous hidden rail, SPP's `AnonymousRingEddsa` authorizes spends without owner signers (`P15`).
16. Anonymous outputs with a fresh `recipient_request_view_tag` hide recipient linkage until spent or revealed (`P16`).
17. `Transfer`, `AuthorityTransfer`, and `Merge` prove the auditor ciphertext decrypts to all slots, `tx_viewing_sk`, `R`, entry records, `V_i`, and voucher keys. `Merge` also binds SPP's `PoseidonCtrV1` ciphertext (`P17`).
18. Spent live ring UTXOs with nonzero `nullifier_pk` (other than `ZERO_NULLIFIER_PUBKEY`) match the owner's tracking leaf (newly created outputs are not checked against a tracking leaf until spent). Ring outputs with `ZERO_NULLIFIER_PUBKEY` prove recipient absence at the accepted tracking root, and ring outputs reject literal zero `nullifier_pk` (`P18`).
19. `RingPolicy::set_policy` validates rows, polarities, sources, and single-curator rules before writing `policy_hash`, and the transfer circuit enforces active rules (`P19`).
20. With nonzero `RingPolicy.records`, the circuit enforces `charged_outflow <= MintPolicy.cap`, sets `ApprovalMask::OUTFLOW` above `cosign_above`, and sets `ApprovalMask::WITHDRAWAL` above `withdrawal_threshold` (`P20`).
21. With zero `RingPolicy.delegate` (`has_delegate = 0`), `DelistWithdrawalOnly = 1` exempts spent ring UTXOs, exits, and withdrawals from asset rules. Ring outputs and entries stay screened (`P21`).
22. `TrackingRegistry` retains retired roots for `750` slots across 127 retired entries (128 with tip) and returns `RootHistoryRetained` before early eviction (`P22`).
23. On-chain guarantees depend on uncompromised Custom Ring, Storage, and SPP binaries and honest ceremony Groth16 keys (`P23`).

### Controls, bypasses, and real-world gaps

| Control | Enforced predicate | Explicit bypasses | Real-world gap |
| --- | --- | --- | --- |
| Policy rules | Active rules hold on live `Sender`, `OutputOwner`, `Asset` under `policy_hash` (OR in grant row, AND across rows) | `AuthorityTransfer`, `Merge`, `Vouch` (`Allow`/`PrivateAllow`), `DelistWithdrawalOnly`, guarded rules `<=` threshold, unenrolled owners on private denies | Compromised `Policy` replaces rules. Blocked users use unlisted keys |
| Outflow cap | `charged_outflow <= MintPolicy.cap` per owner and asset (`cap > 0`) | `AuthorityTransfer`, `Merge`, or `cap == 0` | Split transfers across transactions unless co-signer checks windows |
| Threshold co-signing | Sets `ApprovalMask` bit `0` (`OUTFLOW`) or `1` (`WITHDRAWAL`), requiring matching `CoSigner` | `AuthorityTransfer`, `Merge`, or threshold `== 0` | Compromised co-signer approves any transfer in scope |
| Ring RPC `AssetLimits` / lists | Ring RPC checks off chain before co-signing | Un-co-signed ops, other co-signers, `AuthorityTransfer` | Separate keys hold separate per-sender windows |
| Ring pause | Sets SPP `RingConfig.paused = true`, blocking SPP rails | Governance and Storage instructions still run | `Pauser` can halt settlement |

### Non-goals

- Hidden enrollment (`SubmitEnrollmentIntent` and `EnrollmentsApplied` publish owner, `nullifier_pk`, `list_tag`, and `viewing_u`).
- Recipient hiding without payment requests (unsolicited anonymous outputs publish static 8-byte `bootstrap_slot_tag`).
- Circuit checks on `V_i`, non-exit tags, trailing app data, or `CRING/rpl` replies.
- Relayed anonymity from Ring RPC (Ring RPC receives plaintext UTXO and viewing secrets and holds `auditor_sk`).
- Cross-ring unlinkability against an auditor (owners reuse SPP's single `nullifier_secret`, letting one auditor derive nullifiers for `utxo_hash` values observed elsewhere).
- Protection against upgrade authority compromise, single-party setup toxic waste, or on-chain windowed `AssetLimits`.

## Cryptography and encoding

Custom rings reuse SPP's BN254 Poseidon, `hash_bytes`, `pack_be`, `HashChain4`, X25519, and AES-256-CTR primitives from [zolana/docs/spec.md](../zolana/docs/spec.md#utxo). `right_align(b)` places big-endian bytes `b` at the tail of a zeroed 32-byte field element, and `pack_be(b)` follows [zolana/docs/spec.md#fixed-byte-proof-input-encoding](../zolana/docs/spec.md#fixed-byte-proof-input-encoding).

Each custom-ring Poseidon domain tag is 4 ASCII bytes right-aligned into a 32-byte big-endian BN254 scalar:

| Tag | Hex | First input of | Tag | Hex | First input of |
| --- | --- | --- | --- | --- | --- |
| `CRTX` | `0x43525458` | `TransferStatement` | `CRMG` | `0x43524d47` | `MergePublicInput` |
| `CRDS` | `0x43524453` | Delivered slot key | `CRPW` | `0x43525057` | `policy_withdrawal_hash` |
| `CRBS` | `0x43524253` | Ring blinding seed | `CRRU` | `0x43525255` | Record-update digest |
| `CR_S` | `0x43525f53` | Auditor ECDH secret | `CRPT` | `0x43525054` | `list_tag` |
| `CRQW` | `0x43525157` | `RecordWrite` hash | `CRVC` | `0x43525643` | `VouchDigest` |
| `CRAP` | `0x43524150` | `ApplyRecordsStatement` | `CRTB` | `0x43525442` | `policy_hash` sponge |
| `CRRG` | `0x43525247` | `RegisterKeyStatement` | `CRAO` | `0x4352414f` | `ApprovalTotals` digest |
| `CRTK` | `0x4352544b` | `TrackingRegistry` leaf | `CRPL` | `0x4352504c` | `ListKey(owner, salt)` |
| `CRTQ` | `0x43525451` | `TrackingEntry` write | `CRWG` | `0x43525747` | Wallet grant key |
| `CRVH` | `0x43525648` | `viewing_hash` | `CRDK` | `0x4352444b` | Dummy slot key |
| `CRTA` | `0x43525441` | `ApplyEnrollmentsStatement` | | | |

### Key and hash derivations

`pack_left31(ct)` splits `ct` into 31-byte chunks `c` encoded as `[0x00] || c || 0^{31 - |c|}`. `ciphertext_digest(ct)` equals `Poseidon(right_align(u32be(|ct|)), HashChain4(pack_left31(ct)))`, preventing trailing-zero length collisions.

```text
// Ring blinding seed (clamped tx_viewing_sk, 16-byte salt)
[sk0, sk1]          = pack_be(tx_viewing_sk)
blinding_seed       = Poseidon(CRBS, sk0, sk1, right_align(salt))
private_tx_blinding = TXPB(n0, blinding_seed)

// Auditor ECDH secret (transfer ciphertext salts via Poseidon(shared, right_align(salt)))
dh     = X25519(eph_sk, auditor_u)
shared = Poseidon(CR_S, pack_be(dh), pack_be(0x04 || eph_u), pack_be(auditor_pubkey))

// Delivered slot key (recipient and auditor derive equal CRDS_i)
dh_i   = X25519(tx_viewing_sk, V_i)
CRDS_i = Poseidon(CRDS, pack_be(dh_i), pack_be(tx_viewing_pk),
                  pack_be(0x04 || V_i), right_align(salt), right_align(u32be(i)), n0)

// List keys, viewing hash (seq = 0 on ENROLL, prior_seq + 1 on ROTATE), and vouch digest
list_tag     = Poseidon(CRPT, list_salt)
list_key     = Poseidon(CRPL, owner_identity, 0_or_list_salt)
viewing_hash = Poseidon(CRVH, pack_be(viewing_u), right_align(u64be(seq)))
VouchDigest  = Poseidon(CRVC, ring_id, private_tx_hash, withdrawal_hash)
```

For dummy slots, clients take big-endian `s = Poseidon(CRDK, pack_be(tx_viewing_sk), right_align(u32be(i)))`, clamp `s` as little-endian (`s[0] &= 248`, `s[31] = (s[31] & 127) | 64`), and compute `V_i = X25519_base(s)`. Circuits leave `CRDK` unconstrained.

On vouched transfers, the circuit verifies the voucher's Ed25519 signature over `VouchDigest` and runs all `Sender` rules on the voucher. It ORs the voucher's `Allow` and `PrivateAllow` bits onto `Sender` and `OutputOwner`.

### AES-256-CTR key schedule

All six ring ciphertexts use AES-256-CTR with a Poseidon key schedule (`IV = nonce || u32be(counter)`, counter starting at `2`):

```text
head  = Poseidon(right_align(label || 0x00), secret)
tail  = Poseidon(right_align(label || 0x01), secret)
key   = head[1..32] || tail[19]          // 32 bytes
nonce = tail[20..32]                     // 12 bytes
```

| Label | Secret | Plaintext | Statement binding |
| --- | --- | --- | --- |
| `CRING/adt` | `Poseidon(CR_S_shared, salt)` | Auditor header, `V_0..V_{m-1}`, optional voucher key | `AuditHead.stream_digest` in `Transfer` |
| `CRING/rcp` | `CRDS_i` | Slot record prefix (+ app data on non-exits). Exit records sit in auditor message | Record prefix ciphertext in `record_chain`. App data unbound |
| `CRING/rpl` | `CRDS_i` | Unproven reply metadata (`>= 97` B) | SPP external data hash |
| `CRING/nfk` | `CR_S_shared` | 64 B `nullifier_secret \|\| list_salt` | `hash_bytes(ciphertext)` in `RegisterKey` |
| `CRING/mrg` | `CR_S_shared` | 64 B `eph_sk \|\| recipient_u` | `hash_bytes(key_ct)` in `Merge` |
| `CRING/mro` | `CRDS_0` (`eph_sk`, `recipient_u`, `salt = 0`, `i = 0`, `n0`) | 169 B merge record (`head \|\| nullifier_pk \|\| seed`) | `hash_bytes(record)` in `Merge` |

### Transfer record and output layouts

Each transfer output slot encrypts 169 bytes (`TRANSFER_RECORD_LEN`) and publishes a prefix selected by `RecordForm { data, ring_data }`. Circuits constrain omitted trailing fields to zero.

```text
Transfer record (169 bytes, big-endian integers and canonical BN254 scalars):
  [0..1]     kind       u8 (0 = Dummy, 1 = Ring, 2 = Exit, +4 if live with ZERO_NULLIFIER_PUBKEY)
  [1..9]     amount     u64be (0 on Dummy)
  [9..41]    owner_key  [u8; 32] raw Solana address (0 on Dummy)
  [41..73]   mint       [u8; 32] raw mint or SOL_ASSET_ADDRESS (0 on Dummy)
  [73..105]  blinding   fe32be UTXO blinding (0 on Dummy)
  [105..137] tail_0     Exit uses nullifier_pk, Ring/Dummy uses data_hash if data else ring_data_hash
  [137..169] tail_1     Exit uses data_hash, Ring/Dummy uses ring_data_hash
```

| Slot kind | `(!data, !ring_data)` | `(data, !ring_data)` | `(!data, ring_data)` | `(data, ring_data)` |
| --- | ---: | ---: | ---: | ---: |
| `Ring` or `Dummy` | `105` B | `137` B | `137` B | `169` B |
| `Exit` | `137` B | `169` B | `137` B | `169` B |

Non-exit outputs (scheme `10`) write `0x01 || u32le(total_len) || 0x0a || u16le(body_len) || body || reply`. `body` carries the `CRING/rcp` record prefix, followed inside that ciphertext by `u16be(app_len) || app_bytes || zero_pad` if `RecordForm.data` is true. Optional `reply` uses `CRING/rpl` over `viewing_u[32] || owner_key[32] || nullifier_pk[32] || wincode(Data) || zero_pad` (`>= 97` B).

Exit outputs (scheme `3`) use SPP's scheme `3` body, and the proven exit record travels in the auditor message. Merge outputs encrypt `head[105] || fe32be(nullifier_pk)[32] || fe32be(seed)[32]` (169 B) under `CRING/mro`, where `seed` is the enrolled nullifier secret padded on the left with zero. The output blinding is `TMOB(seed, n0)`.

### Auditor ciphertext layout

Transfers append one auditor message as SPP's final message under view tag `auditor_pubkey[1..33]`, carrying `0x04 || tx_u || header_ct || keys_ct || voucher_key_ct || exit_records_ct...`. Each exit record in `exit_records_ct...` is a separate `CRING/rcp` ciphertext under `CRDS_i` from counter `2`, in slot order.

| Region | Start CTR | Reserved blocks | Transmitted bytes | Plaintext |
| --- | --- | --- | --- | --- |
| `header_ct` | `2` | `E = ceil((head_len + entry_len * class) / 16)` | `33` or `41 + 136 * n` (entry) | `tx_viewing_sk[32] \|\| R` (`u8`), plus entry keys `default_bits` (`u64be`) and `n * entry[136]` |
| `keys_ct` | `K0 = 2 + E` | `2 * N` | `32 * m` | `V_0 \|\| ... \|\| V_{m-1}` |
| `voucher_key_ct` | `K0 + 2 * N` | `2` | `32` if `vouched` else `0` | Voucher Ed25519 pubkey (`AuditLayout` bit `0 == 1`) |

Entry record `k` (136 B) holds `owner_key[32] || fe32be(nullifier_pk)[32] || u64be(amount)[8] || mint[32] || fe32be(utxo_hash)[32]` when bit `k` of `default_bits` equals `1`, and zeros otherwise. `AuditLayout` packs four bits (`bit 0 = vouched`, `bit 1 = entry`, `bit 2 = records.data`, `bit 3 = records.ring_data`). `AuditHead.stream_digest` equals `Poseidon(ciphertext_digest(header_ct), ciphertext_digest(keys_ct), voucher_key_hash)`, with `voucher_key_hash = hash_bytes(voucher_key_ct)` when vouched and `0` otherwise.

### Policy table, outflow attribution, and approvals

`RingPolicy` stores 9 positional `SourceSlot { list_id, registry }` slots (slot `i` is `0` or list `i + 1`) and 16 rule rows. Bit `list_id - 1` represents list `list_id` in bitmaps and masks.

| List ID | Name | Writer | Polarity | Salted | Vouched |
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

Each 32-byte rule row packs `reserved[17] (zero) || alternative: u16be || threshold: u64be || guard_tag: u8 || mask: u16be || mode: u8 || subject: u8`. `subject` is `1` (`OutputOwner`), `2` (`Sender`), or `4` (`Asset`). `mode` is `1` (`Present`) or `2` (`Absent`), `guard_tag` is `0` (`Always`), `1` (`AboveAmount`), or `2` (`AboveAmountByAsset`), and `alternative` stays `0`.

`EncodedRuleTable::validate` restricts rules to mapped policy-readable lists (never `RingViewing` or `Reader`) and at most one nonzero curator. Rows must hold one polarity (grant bits in `present`, one deny list in `absent`), unique `(subject, present, absent)` tuples, and zero padding past `rule_count`. Validation rejects `AboveAmount(0)`, rejects `AboveAmount` on `Sender`, and allows `AboveAmountByAsset` on `OutputOwner` only. Grant bits within one row join with OR, and distinct rows join with AND.

`policy_hash` absorbs 44 fields (`CRTB`, 9 `(list_id, registry_field)` pairs, `salted_bits`, `rule_count`, 16 rule rows, 7 zero pads), with `registry_field = 0` for own records or `hash_bytes(curator)`. Four sponge steps compute `acc = Poseidon(acc, chunk[0..11])` from `acc = 0`.

For owner `o` and asset `a`, let `held` equal spent inputs of `(o, a)` and `returned` equal same-ring outputs. Set `debit = max(0, held - returned)`, `kept = held - debit`, `leaving = exits(a) + gross_withdrawals(a)`, and `displaced = min(leaving, sum_debit + sum_kept) - min(leaving, sum_debit)`. If `displaced == 0`, each `charge_k = 0`. Otherwise sort distinct live input owners ascending by `owner_identity`:

```text
running_k = sum_{j <= k} kept_j
share_k   = floor(displaced * running_k / sum_kept)
charge_k  = share_k - share_{k-1}
charged_outflow_k = debit_k + charge_k
```

Each owner row must satisfy `charged_outflow_k <= MintPolicy.cap` (`cap > 0`). Amount guards compare `owner_guard = max(0, ring_outputs(o,a) - ring_inputs(o,a)) + exits_and_withdrawals(o,a)`, and `Asset` guards sum `owner_guard` across distinct owners.

The circuit sets `ApprovalMask::OUTFLOW` (bit `0`, value `1`) when `charged_outflow_k > cosign_above` (`> 0`) and `ApprovalMask::WITHDRAWAL` (bit `1`, value `2`) when public `gross > withdrawal_threshold` (`> 0`). Nonzero `approval_totals` equals `HashChain4(CRAO, blinder, [asset, peak, charged_outflow] * N, [asset, peak, outflow, gross] * 3)`. Each `peak` is that slot asset's largest single-owner charged outflow (or debit on public slots).

### Discovery tags and payment requests

Compact transfer instructions carry 8-byte tags (`SLOT_TAG_LEN`) for non-exit outputs, zero-padded on chain to `0^{24} || tag[8]` before calling SPP. Exits carry 32-byte SPP tags.

| Slot class | Discovery tag | Linkability |
| --- | --- | --- |
| Confidential or unsolicited anonymous output | `bootstrap_slot_tag(viewing_u)` (`0^{24} \|\| viewing_u[24..32]`) | Attributable to enrolled owner |
| Anonymous output with payment request | `slot_tag(recipient_request_view_tag(index))` | Fresh, unlinkable |
| Anonymous change output | `slot_tag(sender_view_tag(index))` | Fresh per index |
| Auditor message | `auditor_pubkey[1..33]` (32 bytes) | Static per ring |

`RingAddress` is Base58 of `ShieldedAddress || ring_program_id || sha256("zolana/ring-addr" || body)[0..4]`. Payment requests use `zolana:<RingAddress>?amount=&mint=&label=&tag=&list_salt=`, with unauthenticated query parameters. `list_salt` requires nonzero `nullifier_pubkey` and a nonzero canonical scalar.

## Registries and state trees

Both Storage registries are 4-ary indexed Merkle trees whose accounts store root histories and counters (exact `#[repr(C)]` layouts live in `program-libs/interface/src/accounts/`). Leaf `0` is the sentinel `(member = 0, next = q - 1)`, bracketing valid members in `[1, q - 2]`.

Policy tree (`StorageRegistry`, height 13, $4^{13} = 67{,}108{,}864$ leaves) hashes leaves as `Poseidon(member, next_member, lists, mint_policy_field, withdrawal_threshold, limits_0, limits_1, limits_2)`. `mint_policy_field` packs `threshold || cap || cosign_above` in bytes `8..32`, and `limits_0..2` pack the eight `AssetLimits` `u64be` fields (`sender`, `volume`, `deposit`, `withdrawal` caps and windows). `RecordWrite::hash` is `Poseidon(CRQW, member, mask, value, mint_policy_write, withdrawal_threshold, limits_0, limits_1, limits_2)`, with bit 192 of `mint_policy_write` flagging mint replacement. On `restrictive == 1`, all 32 prior roots clear at once. Permissive writes retire the tip with `expires_at = slot + grace_slots`, evicting slot `31` if full.

Tracking tree (`TrackingRegistry`, height 16, $4^{16} = 4{,}294{,}967{,}296$ leaves) hashes leaves as `Poseidon(CRTK, member, next_member, nullifier_pk, ct_hash, list_tag, viewing_hash)`. `TrackingEntry::hash` is `Poseidon(CRTQ, member, nullifier_pk, ct_hash, list_tag, viewing_hash, prior_viewing_hash, proven)`. `proven == 1` inserts a leaf (`seq = 0`). `ROTATE` sets `proven = 0`, matches `prior_viewing_hash`, and updates `viewing_hash` to `viewing_hash(new_viewing_u, prior_seq + 1)`. `TrackingRegistry` retains retired roots for `750` slots across 127 retired entries (128 with tip) and returns `RootHistoryRetained` if slot `127` remains unexpired.

Salted private lists require `source.tracking_registry == RingPolicy.tracking`. Any `Storage::Update` writing a private list bit without an `AssetWrite` preimage verifies each owner's tracking leaf at `tracking_revision` and advances `tracking_floor = max(tracking_floor, tracking_revision)`. `LiveRoots::tracking` rejects salted transfers below `tracking_floor`.

## Ring proofs and public inputs

All five circuits compile to 192-byte Groth16 + BSB22 (`CustomRingProof`, `proof_a[32] || proof_b[64] || proof_c[32] || commitment[32] || commitment_pok[32]`) over BN254 with one on-chain public input.

| Statement | Domain | Chain | Elements | Verifier | Keys |
| --- | --- | --- | ---: | --- | ---: |
| `Transfer` | `CRTX` | `HashChain4` | `45` | Custom Ring (`55`, `56`) | `8` transfer shapes |
| `ApplyRecords` (Public / Private) | `CRAP` | `HashChain4` | `9` / `11` | Storage (`1`) | `10` (`2 * {1,2,4,8,16}`) |
| `ApplyEnrollments` | `CRTA` | `HashChain4` | `8` | Storage (`7`) | `4` (`{1,2,4,8}`) |
| `RegisterKey` | `CRRG` | `HashChain4` | `10` | Storage (`11`) | `1` |
| `Merge` | `CRMG` | 2-ary `HashChain` | `16` | Custom Ring (`57`) | `1` |

### Transfer statement and key catalog

The ring program reconstructs all 45 elements of `TransferStatement` and chains them with `HashChain4`:

| Index | Field | Role |
| --- | --- | --- |
| `0..10` | `CRTX`, `n0`, `ring_id`, `txpk0..1`, `aud0..1`, `stream_digest`, `salt`, `layout` | `AuditHead` binding auditor ciphertext, `tx_viewing_sk`, `V_i`, and `CRBS` seed |
| `10..14` | `in_proof`, `hidden`, `delegate`, `has_delegate` | Rail bits (at most one set) and `DelistWithdrawalOnly = 1 - has_delegate` |
| `14..17` | `approval_mask`, `approval_totals`, `no_spend` | Threshold bits, `CRAO` digest, and `R == 0` flag |
| `17..19` | `m`, `record_chain` | Published count and `HashChain4(Poseidon(exit_i, hash_bytes(record_ct_i)))`, zero-padded `m..N` |
| `19..23` | `n`, `private_tx_hash`, `in_proof_sender`, `delegate_asset` | Input count, SPP hash, confidential in-proof sender, and mint-delegate asset |
| `23..28` | `party_0..4` | Anonymous co-signer identities (`0` off anonymous rail). Hidden owner must differ |
| `28..30` | `signer_count`, `signer_chain` | Deduplicated SPP owner signers (`0` on authority rails) |
| `30..34` | `policy_hash`, `own_root`, `curator_root`, `tracking_root` | Live roots from pinned registries (`0` when unread) |
| `34..43` | `3 * (public_asset, public_net, public_gross)` | SPP public slots (withdrawal net is `q - \|amount\|`) |
| `43..45` | `withdrawal_hash`, `45` | `HashChain4(CRPW, len, [owner, asset, amount]...)` and closing length |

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

### Registry, enrollment, and merge statements

- `ApplyRecords` (`HashChain4`, 9 or 11 elements) hashes `[CRAP, old_root, new_root, old_next_index, new_next_index, chain_start, chain_end, count, restrictive]` plus `[private_writes, tracking_root]` on `Private` keys. Each write chains `RecordWrite::hash` from `HashChain4(CRAP, registry_field, revision)`.
- `ApplyEnrollments` (`HashChain4`, 8 elements) hashes `[CRTA, old_root, new_root, old_next_index, new_next_index, chain_start, chain_end, count]`, chaining `TrackingEntry::hash` from `HashChain4(CRTA, registry_field, revision)`.
- `RegisterKey` (`HashChain4`, 10 elements) hashes `[CRRG, ring_id, owner_identity, nullifier_pk, list_tag, aud0, aud1, eph0, eph1, hash_bytes(ciphertext)]`. It proves `nullifier_pk = Poseidon(nullifier_secret)`, `list_tag = Poseidon(CRPT, list_salt)`, nonzero `list_salt`, and `CRING/nfk` encryption to `auditor_pubkey`.
- `Merge` (2-ary `HashChain`, 16 elements) hashes `[CRMG, output_utxo_hash, first_nullifier, ring_id, aud0, aud1, eph0, eph1, hash_bytes(key_ct), hash_bytes(record), payer_identity, tracking_root, right_align(output_salt), ct_amount, ct_mint_lo, ct_mint_hi]`. It proves audit encryption, enrolled `nullifier_pk`, and equivalence of SPP's `PoseidonCtrV1` ciphertext. SPP `merge_ring` enforces single owner, single asset, value conservation, nullifiers, and `output_ring_data_hash`.

### Not proven by circuits

| Unproven item | Attacker | Victim observation | Reason |
| --- | --- | --- | --- |
| Recipient key `V_i` | Sender / relay | Cannot decrypt slot `i` until auditor recovery | Strands self-sync. Auditor decrypts `V_i` |
| Non-exit short tag | Sender / relay | Misses UTXO on tag sync, needs full scan or recovery | Discovery hint. SPP checks only exit tags |
| Trailing app data | Sender / relay | Bad framing drops data. App checks `data_hash` | Record proves `data_hash` for app checks |
| Reply (`CRING/rpl`) | Sender / relay | Spoofed sender address or memo claim | Unverified `SenderMemoClaim`. Proving breaks deniability |
| Fresh `tx_viewing_sk` / `salt` | Sender / relay | Reuse under equal `n0` reuses the CTR keystream | SPP blocks duplicate `n0`. Randomness is unprovable |
| Dummy `V_i` (`CRDK`) | Sender / relay | Auditor decrypts `V_i` and sees all-zero dummy | `CRDK` lets relays omit dummy keys |

## On-chain enforcement

Account layouts, PDA seeds, discriminators, and instruction encodings live in `program-libs/interface/src/`.

### Custom Ring program

The 13 Custom Ring instruction tags (`6`, `11`, `27`, `53..=57`, `62`, `64..=67`) avoid colliding with forwarded SPP tags.

- `Initialize` (`53`) requires the live loader-v3 upgrade authority (`P1`). It checks canonical large-order `auditor_pubkey` (`P17`), nonzero `roles` (`P2`), policy rules (`P19`), and salted source pairing (`P12`). It creates `RingPolicy`, calls Storage `InitializeTracking`, and calls SPP `CreateRingConfig` (SPP `ProtocolConfig` controls activation).
- Governance instructions (`UpdatePolicy` `54`, `UpdateAuthority` `6`, `SetPaused` `11`, `SetCoSigner` `27`, `ClearCoSigner` `62`, `SetDelegate` `64`, `RevokeDelegate` `67`) enforce role separation (`P1`, `P2`). `UpdatePolicy` rejects `Rules`/`Source` on audit-only rings and does not grandfather in-flight proofs. `SetPaused` pauses only SPP rails (governance and Storage still run). `RevokeDelegate` clears `ring.delegate` to activate `DelistWithdrawalOnly` (`P21`) without affecting Token-2022 `PermanentDelegate` (`P5`).
- `ApproveTransfer` (`65`) enforces `stack_height() == 1` and a `CoSigner` signature (`P3`) over `sha256(ring_program_id || u32le(data.len()) || transfer_data || account_keys...)` from tag `55`. It writes no state and does not check whether `Transfer` executes later.
- `Transfer` (`55`) builds `TransferStatement` and expanded SPP `TransactIxData` from one byte slice (`P8`). It verifies live roots (`P9`), `tracking_floor` on salted reads (`P12`), `ring_auth` in `ring_config`, and 1-of-N co-signers per class (`P3`). One `CoSigner` covers all bits in its scope. The program checks withdrawal owners, decompresses `spp_proof.b`, appends the auditor message last, and calls SPP `RING_TRANSACT`. Unproven circuit items and off-chain `AssetLimits` windows stay unchecked.
- `AuthorityTransfer` (`56`) skips policy roots and co-signers, rejects `ApprovalMask != 0`, deposits, `entry` frames, `cache` extensions, and owner signers, and sets `withdrawal_hash = policy_withdrawal_hash(&[])`. It sets `delegate_asset = 0` for `ring.delegate`, or `hash_bytes(mint)` after checking live Token-2022 `PermanentDelegate` (`P5`), then calls SPP `RING_AUTHORITY_TRANSACT`.
- `Merge` (`57`) verifies a live tracking root (`P9`, ignoring `tracking_floor`), `eph_pk[0] == 0x04`, `ring_auth` placement, payer signature, and `MergePublicInput` (`P17`, `P18`). It calls SPP `RING_MERGE_TRANSACT` and skips policy rules, caps, and co-signers.
- `EnrollBatch` (`66`) checks `EnrollmentWriter` (`P1`), `ring.tracking`, and `1..=8` `[intent, payer]` pairs, then calls Storage `ApplyEnrollments` as `ring_auth`.

### Storage program

Storage implements 9 instructions across tags `0`, `1`, `4`, `7..=12`.

- `Initialize` (`0`) and `InitializeTracking` (`9`) create `StorageRegistry` and immutable `TrackingRegistry` accounts without checking `tracking_registry` existence or whether `creator` is a ring program. `UpdateAuthority` (`4`) rotates `StorageRegistry.authority` with signatures from both old and new authorities.
- `Update` (`1`) checks `authority`, `revision`, `mask` in `ListSet::STORAGE_WRITES` (all 9 lists), `AssetWrite` preimages, live `tracking_root`, and `ApplyRecordsStatement` (`P11`, `P12`). Ring RPC's record writer enforces the authority and wallet list split off chain. `Update` advances roots and `tracking_floor` without checking enrollment on public writes.
- `SubmitEnrollmentIntent` (`11`) checks signatures (`P6`), canonical viewing keys, and `RegisterKeyStatement` on `ENROLL` (`P10`, `P18`) without checking prior enrollment. `CancelEnrollmentIntent` (`12`) takes `owner`, `payer`, `tracking_registry`, and `intent`, checks PDA ownership and `intent.payer`, and closes `intent` into `payer`.
- `ApplyEnrollments` (`7`) checks `authority`, `revision`, retained 750-slot grace (`P22`), `1..=8` intent PDAs, and `ApplyEnrollmentsStatement` (`P10`). It refunds each `intent.payer` and self-CPIs `EmitEvent` (`tag 10`, `kind 1`, `EnrollmentsApplied`). Indexers must ignore top-level `EmitEvent` calls.
- `OwnerGrant` (`8`) accepts any signing owner (EOA or CPI PDA, `P6`) without enrollment. It validates `active <= 1` and canonical `ReaderKeyBytes` (`0x00` P-256 `0x02`/`0x03`, `0x01` Ed25519 zero-tailed), then writes `grant.active`.

## User flows and privacy matrix

### Transfer flow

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

Setup deploys the ring binary, calls `Initialize`, and rotates policy through `UpdatePolicy`. Enrollment creates `EnrollmentIntent` (`11`), batched by `EnrollmentWriter` in `EnrollBatch` (`66`). Wallets sync from Photon by discovery tags, decrypt `CRING/rcp` under `CRDS_i`, check `utxo_hash`, and recover malformed tags or wrong `V_i` via Ring RPC.

### Privacy guarantee matrix

Rows marked `(Confidential)` and `(Anonymous)` show mode differences. `ring.delegate` reflects `getDelegateNotes` via Ring RPC, and a Token-2022 mint delegate receives input UTXO plaintexts without raw `nullifier_secret`.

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

### Trust boundaries

| Actor | Capability | Failure impact |
| --- | --- | --- |
| Upgrade authority | Replaces Custom Ring, Storage, or SPP code | Bypasses checks and drains vaults |
| Groth16 setup | Generates proving and verifying keys | Toxic waste forges proofs |
| Auditor (`auditor_sk`) | Decrypts ciphertexts, `nullifier_secret`, `list_salt` | Exposes history and cross-ring links. Cannot spend |
| `Admin` / `Policy` / `Pauser` | Rotates roles, sets delegate, edits rules, pauses | Halts ring, weakens rules, or sets hostile delegate |
| `ring.delegate` / mint delegate | Runs `AuthorityTransfer` without owner signature | Seizes ring UTXOs or one mint's UTXOs |
| `CoSigner` / Ring RPC | Co-signs, relays, serves audit history | Censors moves, reads relayed secrets, ignores windows |
| `EnrollmentWriter` | Submits `EnrollBatch` for pending intents | Delays enrollments. Cannot alter intents |
