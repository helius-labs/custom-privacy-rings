# Ring RPC

Ring RPC holds `auditor_sk`, serves decrypted audit history, and runs optional relaying, co-signing, record writing, enrollment batching, and managed merges. See [docs/spec.md](../../docs/spec.md) for protocol rules and [docs/design.md](../../docs/design.md) for tradeoffs and limits.

## Keys and startup

Signing keys live in AWS KMS (`ECC_NIST_EDWARDS25519`, `SIGN_VERIFY`, full ARN, never aliases). A symmetric KMS key encrypts `auditor_sk` and the optional `grant_rows` key. Pass one custody manifest via `--custody` / `RING_RPC_CUSTODY` or `--custody-json` / `RING_RPC_CUSTODY_JSON`.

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

- Provisioning `auditor-root` without `--ring-program-id` enables derived multi-ring mode. Replacing the root changes all derived auditor keys.
- Runtime KMS IAM needs `kms:GetPublicKey`, `kms:Sign` (`ED25519_SHA_512`), and `kms:Decrypt` scoped to `application=zolana-custom-rings-v1`, `deployment`, `genesis`, `purpose`, and `ring`. Disable host swap, core dumps, and request-body logging.
- `serve` validates config before touching KMS. `--store-url` (`postgres://` or `sqlite://`, never in-memory) and `storage_authority` pair together. `--prover-url` must appear if and only if `--store-url` or `enrollment_applier` is set. `co_signer` and `fee_payer` need `--store-url`, `co_signer` needs `fee_payer`, `--reader-grants database` needs `grant_rows`, and duplicate signers, duplicate exit-cap mints, or `grant_rows == auditor` fail startup.
- `--localnet-kms <addr>` excludes `--kms-region`, requires a loopback `--bind`, `--rpc-url`, and KMS endpoint, and rejects mainnet, testnet, and devnet genesis hashes.
- Enrollment (`--enrollment-budget-lamports`, max `--enrollment-max-rings` default `256`) and relay budgets (`--relay-budget-lamports`, `--relay-signer-budget-lamports`) default to `0`. Zero budgets refuse `submitEnrollment` (`-32185`), `prepareRelay` / `prepareAuthorityTransfer` (`-32210`), and managed merges. Dynamic ring registration requires a persistent store, and without one `enrollment_applier` serves the rings in `--enrollment-apply-ring`.

## JSON-RPC methods

JSON fields use camelCase.

### Status, keys, audit, and enrollment

| Method | Request | Result |
| --- | --- | --- |
| `health` | none | `mode`, `servicePubkey`, role pubkeys, feature flags, `readerGrants` (`tree` or `database`) |
| `ringStatus` | `ringProgramId` | `state` (`served`, `foreignAuditor`, `uninitialized`), `configAuditorPubkey`, `servicePubkey`, `activation` |
| `createAuditorKey` | `ringProgramId`, policy or pre-init upgrade auth | `auditorPubkey`, `auditorViewTag`, `servicePubkey`, signature |
| `getDecryptedTransactions` | `ringProgramId`, page, ring-wide read auth | Decrypted transaction page |
| `getWalletActivity` | `ringProgramId`, `wallet`, page, read auth | Transactions involving `wallet` |
| `getAuditedMerges` | `ringProgramId`, optional `wallet`, page, read auth | Decrypted merge records and cursor |
| `getAuditedUtxos` | `ringProgramId`, optional `wallet`, 1 to 100 hashes, read auth | `utxos` in request order (`null` if undecrypted) |
| `getWalletStatus` | `ringProgramId`, `wallet`, optional `cursor`, read auth | `historyThrough`, `enrollment`, `balances`, `notes`, `cursor`, optional `snapshotExpiresAt` |
| `releaseWalletSnapshot` | `getWalletStatus` args + cursor + release auth | `true` |
| `getSpendCoverage` | `ring`, policy auth, optional `cursor` | `positionSlot`, `historyThrough`, `totals`, `unclassified`, `unreadable`, `integrityFaults`, `cursor` |
| `getDelegateNotes` | `ring`, `delegate`, `owner`, optional `cursor`, delegate auth | Optional `nullifierSecret` and wallet status (`ring.delegate` only) |
| `releaseDelegateSnapshot` | `getDelegateNotes` args + cursor + release auth | `true` |
| `getListSalt` | `ring`, `writer`, `owner`, writer auth | Optional `listSalt` for policy or salted-registry authority |
| `submitEnrollment` | `ring`, `owner` with live `EnrollmentIntent` PDA | `{}` once queued (`-32180`, `-32181`, `-32182`, `-32184`, `-32185` on refusal) |
| `registerEnrollmentRing` | `ring`, policy auth (`register enrollments by <writer>`) | `{}` once registered (`-32181`, `-32186`, `-32600` on refusal) |
| `setReaderGrant` | `ring`, optional `wallet`, `reader`, `grant`/`revoke`, auth | Stored action (`database` mode, `-32131` in `tree` mode) |

### Relay, co-signing, records, and merges

`serve` registers the five relay methods (`getRelayQuote`, `prepareRelay`, `submitRelay`, `coSignTransaction`, `getRelayStatus`) only when the manifest sets `fee_payer`.

| Method | Request | Result |
| --- | --- | --- |
| `getRelayQuote` | `ring`, operation (`anonymous`, `confidential`, `delegate`, `deposit`, `merge`) | `feePayer`, `validUntilSlot` (at most 150 slots ahead) |
| `prepareRelay` | `ring`, quote, signed `intent` with base64 wincode `proofInputs` | `RelayStep` (`submitted` or `signMessage` with v1 message) |
| `submitRelay` | `relayId`, `signer`, signature over returned v1 message | `RelayStatus` |
| `getRelayStatus` | `relayId` | `awaitingSignature`, `sent`, `confirmed`, `failed` |
| `coSignTransaction` | Serialized v1 `transaction` (+ optional `approvedTransfer` for CPI) | Co-signer signature or `ApproveTransfer` |
| `editCoSignList` | `ring`, policy auth, edit (`allow`/`block`/`frozen` operator lists) | Updated co-sign list state |
| `getCoSignLists` | `ring`, policy auth, optional cursor | Paged operator co-sign list entries |
| `prepareAuthorityTransfer` | `ring`, `delegate`, `transfer` (`sources`, `payments`, empty `exits`, `withdrawals`), `txViewingKey`, auth | `signMessage` (ring delegate) or `signMintTransfer` + `inputOpenings` (mint delegate) |
| `submitRecordUpdate` | `registry`, entries, `validUntilSlot`, optional `awaitedLists`, auth | `updateId` (`CRRU` Poseidon digest) |
| `getRecordUpdateStatus` | `updateId` | `pendingListApproval`, `queued`, `submitted`, `applied` (+ revision), `refused` |
| `getPendingListApprovals` | `ring`, `registry`, optional `cursor`, policy auth | Paged pending updates |
| `refuseListApproval` | `ring`, `registry`, `updateId`, policy auth | `refused` status |
| `createRecordsRegistry` | `ring`, policy or upgrade auth, v1 creation `message` | `registry`, `storageAuthority`, signature (omitted if existing) |
| `setMergeSettings` | `ring`, `owner`, `mint`, `targetNoteCount`, `minAverageAmount`, owner auth | Stored merge settings (`targetNoteCount = 0` revokes) |

## Auth, relay, writer, and co-signing

Nonce-authenticated requests bind a Unix timestamp within skew and a single-use per-ring nonce. `submitRecordUpdate` signs the genesis hash, ring, registry, entries hash, `validUntilSlot`, and awaited lists. Resubmitting the same update returns the same ID. Ed25519 keys sign raw attestation bytes. P-256 passkeys use WebAuthn with user verification and explicit origin and RP ID checks.

- Owners reading their own `wallet` need no grant, and an active Storage `OwnerGrant` grants wallet reads in both modes. `tree` mode checks `Reader` bits on the newest root of `RingPolicy.records` (`-32130` if absent, `-32131` on `setReaderGrant`). `database` mode encrypts grants with AES-256-GCM and HKDF-SHA256 (`zolana/ring-rpc-grant-rows`) HMAC scope tags and blocks `reader` tree writes (`-32230`). `getDecryptedTransactions` requires a ring-wide grant (`-32270`). `getWalletActivity` exposes all outputs, `payloadErrors`, and withdrawals to a sole spender owning all `R` inputs. Co-owners and recipients see their own outputs and withdrawals.
- `prepareRelay` accepts base64 wincode `RelayProofInputs` or `RelayMergeInputs`, fills omitted enrolled `list_salt` values via `RingListSaltResolver`, and hashes `zolana/ring-rpc-relay` plus canonical request JSON for `relayId`. Public owners verify `RelayTransferTerms` (`utxo_hash` values and SPP `externalDataHash`) before calling `submitRelay`. Pending relays drop `proofInputs`, re-broadcast every 2 seconds, and release budgets on finalized failure or blockhash expiry.
- `prepareAuthorityTransfer` requires empty `exits`, signs `zolana/ring-rpc-authority-transfer`, and decrypts holder `nullifier_secret` values from finalized tracking leaves (`getTrackingRecords`). `getDelegateNotes` serves `ring.delegate` only (`-32220` for mint delegates). Mint delegates receive `inputOpenings` from `prepareAuthorityTransfer` without raw `nullifier_secret`.
- `setMergeSettings` requires greater timestamps (`-32171`, `-32170` without store) and checks mint registration when enabling. The merge worker consolidates smallest data-free UTXOs via `OwnerMergeProof` up to `MAX_RING_MERGE_INPUTS` under the relay budget.
- Record writer enables with `--store-url`. Wallets write `ring-viewing` and `walletGrant` entries, and policy authority writes `allow`, `block`, `frozen`, `private-allow`, `private-block`, `private-frozen`, `reader` (`tree` mode), `approval`, and `MintPolicy`. Wallet updates with `awaitedLists` wait in `pendingListApproval` until policy authority approves one batch (`<= 16`), refuses, or `validUntilSlot` expires. Authority and wallet batches never mix.
- `LimitedCoSigner` decrypts v1 transfers with `auditor_sk`, reads `AssetLimits` from `RingPolicy.records`, checks operator lists (`editCoSignList`) and `--co-signer-exit-cap`, and reserves totals under `cosign_admission` locks. External `coSignTransaction` requires all other signatures upfront (`-32179`), a `confirmed` blockhash (`-32177`), and unreserved inputs and funders (`-32178`). CPI callers must execute `approvedTransfer` once in simulation (`-32176`).
- Audit projection reads finalized ring signatures from an archival Solana RPC, verifies expected SPP events in Photon, and advances `historyThrough` past verified slots. `getWalletStatus` and `getDelegateNotes` pin continuation pages to snapshots (300 s TTL, 1,024 per store, 2 per `(ring, principal, wallet)`). Release snapshots when done. Zero-key UTXOs of Ed25519 owners appear as `exposedIfSpent` outside `balances`. `getSpendCoverage` returns up to 100 entries per page without retaining snapshots.

## Error codes

| Range | Domain | Codes |
| --- | --- | --- |
| `-32009` | Service | Busy or waiting for tracking discovery |
| `-32100..-32106` | Relay | Not relayed (`00`), quote payer (`01`), expired (`02`), window (`03`), bad inputs (`04`), ring (`05`), rail (`06`) |
| `-32107..-32113` | Relay | Owner sig (`07`), refused (`08`), co-signer (`09`), unknown (`10`), extra signer (`11`), signer sig (`12`), cluster (`13`) |
| `-32130`, `-32131` | Grants | Missing records (`30`), `setReaderGrant` off in `tree` mode (`31`) |
| `-32140..-32149` | Writer | Disabled (`40`), count (`41`), entry (`42`), sig (`43`), expired (`44`), no ring (`45`), authority (`46`), unauthorized (`47`), unknown `updateId` (`49`) |
| `-32160..-32169` | Co-sign | Disabled (`60`), limit (`61`), repeat asset (`62`), unreadable (`63`), scope (`64`), class (`65`), released (`66`), `frozen` (`67`), `blocked` (`68`), `notAllowed` (`69`) |
| `-32170`, `-32171` | Merge | No store (`70`), stale settings (`71`) |
| `-32172`, `-32173` | Audit / snapshot | Snapshot expired (`72`, `InvalidCursor` is `-32600`), snapshot cap (`73`) |
| `-32175..-32179` | Co-sign | Bad subject (`75`), `approvedTransfer` (`76`), blockhash (`77`), reserved (`78`), missing sig (`79`) |
| `-32180..-32186` | Enroll | Unserved (`80`), config/writer (`81`), intent (`82`), queue full (`84`), budget (`85`), max rings (`86`) |
| `-32190` | Cluster | Genesis hash mismatch |
| `-32200..-32206` | Relay checks | ATA (`00`), depositor is payer (`01`), relay budget (`03`), signer budget (`04`), delegate sig (`06`) |
| `-32207..-32216` | Relay checks | Allowance (`07`), active relay (`08`), depositor sig (`09`), budget unset (`10`), ciphertext width (`11`, `12`), v1 ceiling (`16`) |
| `-32220..-32225` | Authority | Not delegate (`20`), foreign auditor (`21`), missing nullifier ciphertext (`22`), key mismatch (`23`), no relay (`24`), unclamped key (`25`) |
| `-32226..-32230` | Authority / grant | Not writer (`26`), foreign UTXO (`27`), unrequested input (`28`), token program (`29`), `reader` blocked in `database` (`30`) |
| `-32240..-32245` | Approval | Bad `awaitedLists` (`40`), not policy authority (`41`), batch over 16 (`42`), unknown update (`44`), window (`45`) |
| `-32250..-32254` | Limits | Public read (`50`), signed read (`51`), signed write (`52`), signer write (`53`), bad API key (`54`, HTTP 401) |
| `-32261`, `-32270` | Setup / grant | Creation message mismatch (`61`), grant scope mismatch (`70`) |
| `-32276`, `-32277`, `-32296` | Asset limits | Bad window (`76`), missing asset on update (`77`), missing asset on co-sign (`96`) |

## Operation and rate limiting

- `serve` binds loopback unless operators pass `--insecure-public-bind`. Place a TLS proxy before remote hosts, disable retries on signed `POST` calls, and keep body limits within service limits.
- `POST /<method>` or `POST /<prefix>/<method>` requires the JSON-RPC body method to match the last path segment (`HTTP 400` and `-32601`) before nonce use. `/` stays open for self-hosted clients.
- `--photon-registry-url` and `--public-url` announce methods to Photon. `GET /health` reports identity, and `GET /ready` probes Photon, Solana RPC, and auditor binding (cached 1 s).
- `health` uses no lane. `Public` serves `ringStatus`, `getRecordUpdateStatus`, `getRelayQuote`, and `getRelayStatus`. `PagedRead` (`getDecryptedTransactions`, `getWalletActivity`, `getAuditedMerges`) checks auth on `Authentication` then takes a per-reader `Read` slot. The remaining 22 methods use `Authentication`. `--max-connections` returns `503` with `retry-after`.
- Client keys derive from TCP IP (IPv6 `/64` plus shared `/48` at 16x), rightmost untrusted `x-forwarded-for` hop from `--trusted-proxy`, or `--api-key-sha256`. Public reads (`health` plus the 4 `Public` methods) use bucket 1, and signed writes use bucket 3. The 13 signed read methods use bucket 2 (`createAuditorKey`, 3 `PagedRead`, `getAuditedUtxos`, `getWalletStatus`, `releaseWalletSnapshot`, `getSpendCoverage`, `getDelegateNotes`, `releaseDelegateSnapshot`, `getListSalt`, `getPendingListApprovals`, `getCoSignLists`).
- Signed writes with a declared signer (`coSignTransaction`, `submitRelay`, record, authority, delegate, merge, and wallet grant writes) also charge that signer's bucket (`-32253`). `prepareRelay`, `submitEnrollment`, and ring-wide `setReaderGrant` charge only the client bucket. Refusals return HTTP 429 with `Retry-After` and `data.retryAfterMs`.
