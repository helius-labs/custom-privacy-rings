# Ring RPC

Ring RPC holds a ring's auditor key (`auditor_sk`), serves decrypted audit history, and runs optional relaying, co-signing, record writing, enrollment batching, and managed merges. See [docs/spec.md](../../docs/spec.md) for protocol semantics and [docs/design.md](../../docs/design.md) for tradeoffs and limitations.

## Keys and startup

Dynamic ring registration requires a persistent store. Without one, the applier serves the rings in `--enrollment-apply-ring`.

Every signing key lives in AWS KMS (`ECC_NIST_EDWARDS25519`, `SIGN_VERIFY`, full ARN, never an alias). A symmetric KMS key wraps the auditor secret and optional database grant secret. Pass one custody manifest via `--custody` / `RING_RPC_CUSTODY` or `--custody-json` / `RING_RPC_CUSTODY_JSON`.

```bash
set -eu -o noclobber
export AWS_REGION="${AWS_REGION:?set the KMS region}"
service="$(ring-rpc signer-ref --key-arn "$SERVICE_KEY_ARN")"
auditor="$(ring-rpc provision --deployment "$DEPLOYMENT" --wrapping-key-arn "$WRAPPING_KEY_ARN" \
  --purpose auditor --genesis-hash "$GENESIS_HASH" --ring-program-id "$RING_RPC_RING_PROGRAM_ID")"
jq -n --argjson service "$service" --argjson auditor "$auditor" \
  '{service:$service,auditor:$auditor}' > custody.json
ring-rpc serve --deployment "$DEPLOYMENT" --ring-program-id "$RING_RPC_RING_PROGRAM_ID" \
  --custody custody.json --rpc-url "$SOLANA_RPC_URL" --indexer-url "$INDEXER_URL"
```

- **Derived mode.** Provision `auditor-root` without `--ring-program-id` to serve multiple rings derived from one root secret. Replacing the root changes every derived auditor address.
- **KMS IAM scope.** Provisioning needs `kms:GetPublicKey` and `kms:GenerateDataKeyWithoutPlaintext`. Runtime needs `kms:GetPublicKey`, `kms:Sign` (`ED25519_SHA_512`), and `kms:Decrypt` scoped to `application=zolana-custom-rings-v1`, `deployment`, `genesis`, `purpose`, and single-ring `ring`. Disable host swap, core dumps, and request-body logging.
- **Startup validation.** `serve` checks flags against the manifest before calling KMS. `--store-url` (persistent `postgres://` or `sqlite://`, never in-memory) and `storage_authority` must appear together. `serve` requires `--prover-url` if and only if operators configure `--store-url` or `enrollment_applier`. `co_signer` and `fee_payer` need `--store-url`, `co_signer` needs `fee_payer`, `--co-signer-approve` and `--co-signer-exit-cap` need `co_signer`, enrollment flags need `enrollment_applier`, and `--reader-grants database` needs `grant_rows`. `serve` refuses duplicate signing addresses, duplicate exit-cap mints, and `grant_rows == auditor`.
- **Localnet emulator.** `--localnet-kms <addr>` (`RING_RPC_LOCALNET_KMS`) excludes `--kms-region`, requires loopback emulator, bind, and RPC URLs, and rejects mainnet, testnet, and devnet genesis hashes.
- **Budgets.** `--enrollment-budget-lamports` (ring cap defaults to one tenth, max rings `--enrollment-max-rings` defaults to `256`), `--relay-budget-lamports`, and `--relay-signer-budget-lamports` all default to `0`. While an active budget is `0`, `submitEnrollment` fails with `-32185` and `prepareRelay` / `prepareAuthorityTransfer` fail with `-32210` (managed merges also pause).

## JSON-RPC methods

All JSON fields use camelCase.

### Status, keys, audit, and enrollment

| Method | Request | Result |
| --- | --- | --- |
| `health` | none | `mode`, `servicePubkey`, optional role pubkeys, `relay`/`recordWriter`/`enrollmentWrites` flags, `readerGrants` (`tree` or `database`) |
| `ringStatus` | `ringProgramId` | `state` (`served`, `foreignAuditor`, or `uninitialized`), `configAuditorPubkey`, `servicePubkey`, `activation` |
| `createAuditorKey` | `ringProgramId`, policy or pre-init upgrade authority auth | `auditorPubkey`, `auditorViewTag`, `servicePubkey`, service signature |
| `getDecryptedTransactions` | `ringProgramId`, page, ring-wide read auth | Decrypted transaction page |
| `getWalletActivity` | `ringProgramId`, `wallet`, page, read auth | Transactions involving `wallet` |
| `getAuditedMerges` | `ringProgramId`, optional `wallet`, page, read auth | Opened merge records and cursor |
| `getAuditedUtxos` | `ringProgramId`, optional `wallet`, 1 to 100 hashes, read auth | `utxos` in request order (`null` if unopened) |
| `getWalletStatus` | `ringProgramId`, `wallet`, optional `cursor`, read auth | `historyThrough`, `enrollment`, `balances`, `notes`, `cursor`, optional `snapshotExpiresAt` |
| `releaseWalletSnapshot` | `getWalletStatus` request + cursor + release-domain auth | `true` |
| `getSpendCoverage` | `ring`, policy authority auth, optional `cursor` | `positionSlot` (page 1), `historyThrough`, `totals` (page 1), `unclassified`, `unreadable`, `integrityFaults`, `cursor` |
| `getDelegateNotes` | `ring`, `delegate`, `owner`, optional `cursor`, delegate auth | Optional `nullifierSecret` and wallet status (`ring.delegate` only) |
| `releaseDelegateSnapshot` | `getDelegateNotes` request + cursor + release-domain auth | `true` |
| `getListSalt` | `ring`, `writer`, `owner`, writer auth | Optional `listSalt` for policy or salted-registry authority |
| `submitEnrollment` | `ring`, `owner` with live on-chain `EnrollmentIntent` PDA | `{}` once queued (`-32180`, `-32181`, `-32182`, `-32184`, `-32185` on refusal) |
| `registerEnrollmentRing` | `ring`, policy authority auth (`register enrollments by <writer>`) | `{}` once registered (`-32181`, `-32186`, `-32600` on refusal) |
| `setReaderGrant` | `ring`, optional `wallet`, `reader`, `grant`/`revoke`, auth | Stored action (`database` mode only, `-32131` in `tree` mode) |

### Relay, co-signing, records, and merges

`serve` registers the five relay methods (`getRelayQuote`, `prepareRelay`, `submitRelay`, `coSignTransaction`, `getRelayStatus`) only when the manifest sets `fee_payer`.

| Method | Request | Result |
| --- | --- | --- |
| `getRelayQuote` | `ring`, operation (`anonymous`, `confidential`, `delegate`, `deposit`, `merge`) | `feePayer` and `validUntilSlot` (at most 150 slots ahead) |
| `prepareRelay` | `ring`, quote, signed `intent` with base64 wincode `proofInputs` | `RelayStep` (`submitted` or `signMessage` with v1 message) |
| `submitRelay` | `relayId`, `signer`, signature over returned v1 message | `RelayStatus` |
| `getRelayStatus` | `relayId` | `awaitingSignature`, `sent`, `confirmed`, or `failed` |
| `coSignTransaction` | Serialized v1 `transaction` (+ optional `approvedTransfer` for CPI callers) | Co-signer signature over the message or `ApproveTransfer` |
| `editCoSignList` | `ring`, policy authority auth, subject edit (`allow`/`block`/`frozen` operator lists) | Updated co-sign list state |
| `getCoSignLists` | `ring`, policy authority auth, optional cursor | Paged operator co-sign list entries |
| `prepareAuthorityTransfer` | `ring`, `delegate`, `transfer` (`sources`, `payments`, empty `exits`, `withdrawals`), `txViewingKey`, auth | `signMessage` (ring delegate) or `signMintTransfer` + `inputOpenings` (mint delegate) |
| `submitRecordUpdate` | `registry`, update entries, `validUntilSlot`, optional `awaitedLists`, signer auth | `updateId` (`CRRU` Poseidon digest) |
| `getRecordUpdateStatus` | `updateId` | `pendingListApproval`, `queued`, `submitted`, `applied` (+ revision), or `refused` |
| `getPendingListApprovals` | `ring`, `registry`, optional `cursor`, policy authority auth | Paged pending updates (`nextCursor` omitted on final page) |
| `refuseListApproval` | `ring`, `registry`, `updateId`, policy authority auth | `refused` status |
| `createRecordsRegistry` | `ring`, policy or upgrade authority auth, v1 creation `message` | `registry`, `storageAuthority`, and signature (omitted if already exists) |
| `setMergeSettings` | `ring`, `owner`, `mint`, `targetNoteCount`, `minAverageAmount`, owner auth | Stored merge settings (`targetNoteCount = 0` revokes) |

## Authentication and reader grants

Nonce-authenticated requests bind a Unix timestamp within skew and a single-use per-ring nonce. `submitRecordUpdate` signs the genesis hash, ring, registry, entries hash, `validUntilSlot`, and awaited lists. Resubmitting the same update returns the same ID. Ed25519 keys sign raw attestation bytes. P-256 passkeys use WebAuthn with user verification and explicit allowed origin and RP ID (cross-origin assertions fail).

- **Self-read and `OwnerGrant`.** In both `--reader-grants` modes, an owner reading its own `wallet` needs no grant. Any reader with an active Storage `OwnerGrant` holds access to that owner's wallet reads.
- **`tree` mode (default).** Ring RPC checks `Reader` list bits against the newest root of `RingPolicy.records` (owner identity or `hash_bytes(p256_reader)` for ring-wide reads, `Member::wallet_grant(wallet, reader)` for wallet reads). Ring RPC returns `-32130` when `RingPolicy.records` is zero, and `setReaderGrant` returns `-32131`.
- **`database` mode.** Requires `--store-url` and `grant_rows`. Stores ring-wide and wallet grants encrypted with AES-256-GCM and HMAC-SHA256 scope tags derived via HKDF-SHA256 (`zolana/ring-rpc-grant-rows`). `setReaderGrant` accepts policy authority for ring-wide grants and wallet signature for wallet grants, keeping the latest signed timestamp. The record writer refuses `reader` list writes with `-32230`.
- **Activity scoping.** `getDecryptedTransactions` requires a ring-wide grant (`-32270` on scope mismatch). `getWalletActivity` returns every output, `payloadErrors` entry, and withdrawal only to a sole spender owning all `R` inputs. Co-owners and output recipients see only their own outputs and received withdrawals.

## Relay, authority transfers, and managed merges

- **Relay proof inputs.** `proofInputs` carries base64 wincode `RelayProofInputs` or `RelayMergeInputs`. `RelayProofInputs` holds the rail, ring, sender address, `nullifier_secret`, `tx_viewing_secret`, input openings, outputs, external data, blinding seed, and output tree. It also carries optional `list_salts`, `wide_owners`, `co_owners`, `approval_blinder`, anonymous plan, exit owner, and `owner_exposure`. On private-list rings, Ring RPC resolves missing enrolled `list_salt` values via `RingListSaltResolver`. `relayId` is SHA-256 of `zolana/ring-rpc-relay` and canonical request JSON.
- **Public-owner signing.** For public-owner relays, `prepareRelay` returns `signMessage`, and each owner validates `RelayTransferTerms` (rebuilding slot `utxo_hash` values and SPP `externalDataHash`) before calling `submitRelay`. `tokenAccountSetup` prepends idempotent ATA creation only for missing withdrawal ATAs.
- **Relay settlement and budgets.** Pending relays store the compiled message without `proofInputs` and re-broadcast every 2 seconds. Reservations release only on finalized failure or finalized blockhash expiry.
- **Authority transfers.** `prepareAuthorityTransfer` requires an empty `exits` array and signs `zolana/ring-rpc-authority-transfer` (`payment:` and `withdrawal:` lines with `-` for absent optional fields). Ring RPC opens holder `nullifier_secret` values from finalized tracking records (`getTrackingRecords` against the finalized root). `getDelegateNotes` serves `ring.delegate` only (`-32220` for mint delegates). Mint delegates receive `inputOpenings` via `prepareAuthorityTransfer` without raw `nullifier_secret`.
- **Managed merges.** `setMergeSettings` verifies the served ring and checks a registered mint when enabling (disabling works even without the mint registry). Updates require strictly newer timestamps (`-32171` on stale, `-32170` without store). When `fee_payer`, store, and prover run, the worker consolidates smallest unspent data-free UTXOs via `OwnerMergeProof` up to `MAX_RING_MERGE_INPUTS` using the relay budget.

## Record writer and co-signer limits

- **Record writer.** Ring RPC enables the record writer when operators pass `--store-url`. Wallets write `ring-viewing` on their own record and `walletGrant` entries. Policy authority writes `allow`, `block`, `frozen`, `private-allow`, `private-block`, `private-frozen`, `reader` (in `tree` mode), `approval`, and `MintPolicy` settings. Update digest `updateId` is `Poseidon(CRRU, hash_bytes(genesisHash), hash_bytes(ring), hash_bytes(registry), entries_hash, validUntilSlot[, awaitedLists])`.
- **List approval and batching.** Wallet updates carrying `awaitedLists` (`allow`, `reader`, or `approval` served by own records) wait in `pendingListApproval`. Policy authority approves them in one batch (`<= 16` writes), calls `refuseListApproval`, or lets `validUntilSlot` expire (`<= MAX_LIST_APPROVAL_WINDOW_SLOTS`). Authority and wallet batches never mix, and one registry runs at most one in-flight batch.
- **Co-signer admission.** `LimitedCoSigner` opens the v1 transfer with `auditor_sk` and reads `AssetLimits` from the newest root of `RingPolicy.records`. It checks operator co-sign lists (`editCoSignList`) and `--co-signer-exit-cap`, then reserves totals keyed by SHA-256 of `(co_signer, message)` under `cosign_admission` write locks.
- **External `coSignTransaction`.** Requires every other required signer's signature upfront (`-32179`) and a `confirmed` blockhash (`-32177`). For CPI callers, `approvedTransfer` must execute exactly once in simulation under the `ApproveTransfer` digest (`-32176`). Reservations lock input nullifiers and deposit funding accounts against concurrent transfers (`-32178`) and settle from finalized ring history.

## Audit results and balance status

- **Projection and backfill.** Ring RPC enumerates finalized ring signatures from an archival Solana RPC and verifies each expected SPP event once in Photon. It opens every transfer and merge record, advancing `historyThrough` only past verified slots (unreadable frames hold `historyThrough` back).
- **Wallet snapshots.** `getWalletStatus` and `getDelegateNotes` return `balances` on page 1 and bind continuation pages to a retained cursor (`base64(ring[32] || wallet[32] || snapshot[32] || after[32])`). Snapshots default to 300 s TTL, capped at 1,024 per store and 2 per `(ring, principal, wallet)`. Call `releaseWalletSnapshot` or `releaseDelegateSnapshot` when done. Zero-key UTXOs of Ed25519 owners read `exposedIfSpent` outside `balances`. `enrollment` reports `notEnrolled` or `applied` from finalized tracking leaves.
- **Spend coverage.** `getSpendCoverage` (policy authority only) pages up to 100 entries per stream for `unclassified`, `unreadable`, and `integrityFaults`. Page 1 returns `totals`, and Ring RPC retains no snapshot between pages.

## Error codes

| Range / Code | Domain | Codes |
| --- | --- | --- |
| `-32009` | Service | Busy or waiting for tracking discovery |
| `-32100..-32106` | Relay | Not relayed (`00`), quote payer (`01`), quote expired (`02`), quote window (`03`), bad proof inputs (`04`), ring mismatch (`05`), rail mismatch (`06`) |
| `-32107..-32113` | Relay | Owner sig (`07`), refused transfer (`08`), co-signer refused (`09`), unknown relay (`10`), unexpected signer (`11`), signer sig (`12`), cluster refused (`13`) |
| `-32130`, `-32131` | Reader grants | Missing records registry (`30`), `setReaderGrant` unavailable in `tree` mode (`31`) |
| `-32140..-32144` | Record writer | Disabled (`40`), empty or `> 16` entries (`41`), bad entry (`42`), bad sig (`43`), expired (`44`) |
| `-32145..-32149` | Record writer | No ring (`45`), wrong registry or authority (`46`), unauthorized entry (`47`), unknown `updateId` (`49`) |
| `-32160..-32164` | Co-signer | Disabled (`60`), over limit (`61`), repeated asset (`62`), limits unreadable (`63`), message scope (`64`) |
| `-32165..-32169` | Co-signer | Class not approved (`65`), released reservation (`66`), operator `frozen` (`67`), `blocked` (`68`), `notAllowed` (`69`) |
| `-32170..-32174` | Merges / snapshots | Merge store missing (`70`), stale merge settings (`71`), expired snapshot cursor (`72`), snapshot capacity full (`73`) |
| `-32175..-32179` | Co-signer | Bad list subject (`75`), `approvedTransfer` not called once (`76`), stale blockhash (`77`), input or funder reserved (`78`), missing required signature (`79`) |
| `-32180..-32182` | Enrollment writer | Unserved ring (`80`), missing policy or tracking or wrong writer (`81`), missing or invalid intent (`82`) |
| `-32184..-32186` | Enrollment writer | Queue full at 64 (`84`), budget spent (`85`), max rings reached (`86`) |
| `-32190` | Cluster | Genesis hash mismatch |
| `-32200..-32206` | Relay checks | Bad ATA setup (`00`), depositor is fee payer (`01`), relay budget (`03`), signer budget (`04`), delegate sig (`06`) |
| `-32207..-32216` | Relay checks | Spent allowance (`07`), active earlier relay (`08`), depositor sig (`09`), relay budget unset (`10`), narrow or wide stream (`11`, `12`), v1 ceiling (`16`) |
| `-32220..-32225` | Authority / reader | Not delegate (`20`), foreign auditor (`21`), source unescrowed (`22`), source key mismatch (`23`), relay unavailable (`24`), unclamped `tx_viewing_sk` (`25`) |
| `-32226..-32230` | Authority / reader | Not list writer (`26`), foreign source UTXO (`27`), unrequested input (`28`), withdrawal mint program mismatch (`29`), `reader` write blocked in `database` (`30`) |
| `-32240..-32245` | List approval | Invalid `awaitedLists` (`40`), not policy authority (`41`), batch over 16 (`42`), unknown pending update (`44`), window over `MAX_LIST_APPROVAL_WINDOW_SLOTS` (`45`) |
| `-32250..-32254` | Rate limits | Public read (`50`), signed read (`51`), signed write (`52`), signer write (`53`), unknown API key digest (`54`, HTTP 401) |
| `-32261`, `-32270` | Setup / grants | Records creation message mismatch (`61`), reader grant scope mismatch (`70`) |
| `-32276`, `-32277`, `-32296` | Asset limits | Unpaired or oversized `AssetLimits` window (`76`), missing asset record on update (`77`), missing asset record on co-sign (`96`) |

## Operation and rate limiting

- **Bind and TLS.** `serve` binds loopback only unless operators pass `--insecure-public-bind`. Place a TLS proxy in front of remote deployments and keep proxy body limits at or below the service limit.
- **Path routing.** `POST /<method>` or `POST /<prefix>/<method>` requires the single JSON-RPC body method to equal the last path segment (`HTTP 400` and `-32601` otherwise) before nonce consumption. `/` remains open for direct self-hosted clients. Disable automatic proxy retries on signed `POST` calls.
- **Photon announcement and probes.** `--photon-registry-url` and `--public-url` announce active methods to Photon. `GET /health` reports identity, and `GET /ready` probes Photon, Solana RPC, and auditor/genesis binding (cached 1 second).
- **Concurrency lanes.** `health` takes no lane. `Public` lane serves `ringStatus`, `getRecordUpdateStatus`, `getRelayQuote`, and `getRelayStatus`. `PagedRead` methods (`getDecryptedTransactions`, `getWalletActivity`, `getAuditedMerges`) authenticate on the `Authentication` lane, release it, and take a per-reader `Read` slot. All remaining 22 methods take the `Authentication` lane. `--max-connections` returns `503` with `retry-after`. Idle headers time out at 10 s and keep-alive at 60 s.
- **Client rate limits.** A client key is TCP IP (IPv6 `/64` plus shared `/48` at 16x), rightmost non-trusted `x-forwarded-for` hop from `--trusted-proxy`, or `--api-key-sha256`. Each client holds three buckets for public reads, signed reads, and signed writes. Public reads are `health`, `ringStatus`, `getRecordUpdateStatus`, `getRelayQuote`, and `getRelayStatus`. Signed reads are `createAuditorKey`, `getDecryptedTransactions`, `getWalletActivity`, `getAuditedMerges`, `getAuditedUtxos`, `getWalletStatus`, `releaseWalletSnapshot`, `getSpendCoverage`, `getDelegateNotes`, `releaseDelegateSnapshot`, `getListSalt`, `getPendingListApprovals`, and `getCoSignLists`. All other methods are signed writes.
- **Signer rate limits.** Successful signed writes with a declared signer (`coSignTransaction` fee payer, `submitRelay` signer, record updates, authority, delegate, merge, and wallet grant writes) also charge that signer's bucket (`-32253`). `prepareRelay`, `submitEnrollment`, and ring-wide `setReaderGrant` charge only the client bucket. Refusals return HTTP 429 with `Retry-After` and `data.retryAfterMs`.
