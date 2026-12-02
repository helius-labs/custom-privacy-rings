# @heliuslabs/zolana-custom-rings

`@heliuslabs/zolana-custom-rings` is the TypeScript SDK for custom rings on Solana Privacy Rings. It extends `@heliuslabs/spr` with ring instructions, transaction builders, key and address codecs, wallet sync, and the Ring RPC client. See [docs/spec.md](../../docs/spec.md) for protocol rules and privacy borders.

## Install

```sh
npm install @heliuslabs/zolana-custom-rings@alpha @heliuslabs/spr@alpha @solana/kit
```

Install the exact `@heliuslabs/spr` version pinned in `peerDependencies` because both packages share binary protocol layouts.

## Client and wallet sync

`createCustomRingClient(config)` takes `CustomRingClientConfig` (like `SprClientConfig`, without `provingKeys`) and returns a `CustomRingClient`. Call `checkRingProvingKeys()` before the first proof so the client rejects any prover missing pinned ring keys or digests. `createCustomRingClient` selects the pinned Nitro Enclave prover for Helius mainnet and devnet URLs when callers omit `proverUrl`.

`syncRingWallet` runs `syncWallet`, then queries active discovery tags for each held `RingKeys` viewing key and stores verified ring UTXOs in `AnonymousWallet`. Unregistered mints wait in `pendingOpenings()` until mint registration. Persist `wallet.toJson()` after every sync so tag cursors and scan positions resume:

```ts
import {
  AnonymousWallet,
  createCustomRingClient,
  syncRingWallet,
  ViewingHistory,
} from "@heliuslabs/zolana-custom-rings";

const client = await createCustomRingClient({ solanaRpcUrl });
const history = ViewingHistory.create(wallet.identity.viewingPublicKey, createdAt);
const ring = AnonymousWallet.create(wallet, history);
await syncRingWallet({ client, wallet: ring, keys });
const stored = ring.toJson();
```

Use `AnonymousWallet.takeTransferTags()` before building anonymous spends or entries, and `AnonymousWallet.takeRequestTag()` for unlinkable `RingPaymentRequest` tags. Persist the wallet before sending so concurrent transfers never reuse a tag index. Tag sync scans `TAG_WINDOW` (64, exported from `/advanced`) indices past each stored cursor. Use `AnonymousSync.fetch` or `AnonymousSync.fullScan` for tag-free recovery against a history-capable Solana RPC.

## Relayed and direct transactions

**Relayed flow (via `RingRpc`).** `prepareRingTransferRelay`, `prepareRingExitRelay`, `prepareRingWithdrawalRelay`, `prepareRingEntryRelay` (anonymous rings only), `PreparedRingDeposit.prepareRelay`, and `prepareRingMergeRelay` build signed requests against `RingRpc.getRelayQuote`. Ring RPC fills omitted enrolled `listSalts` on private-list rings from its auditor store, and callers can supply explicit salts. Each helper signs a readable `relayRequestAttestation` (from `/advanced`) through wallet `signMessage`.

**Direct flow (via `CustomRingClient`).** `createRingTransferSubmission`, `createRingExitSubmission`, `createRingEntrySubmission`, `createRingWithdrawalSubmission`, `createRingDepositSubmission`, `createRingMergeSubmission`, and `createRingDelegateSubmission` fetch Merkle openings, prove locally or via enclave, and submit through `createKitRingSubmissionTransport`. `RingTransfer` configures payments and optional `requestTag`. On confidential rings, `inProofOwner` proves ownership inside SPP's anonymous rail so only the fee payer and required co-signers sign the Solana transaction.

## Ring setup and Ring RPC

Operators deploy and initialize a ring in five steps:

1. Deploy or upgrade with `deployRingProgram` and verify bytes with `verifyRingProgram`. A failed deploy names its buffer in `RING_DEPLOY_PROGRAM` for resume or cleanup via `closeBufferInstruction` (from `/advanced`).
2. Create an own `StorageRegistry` when using thresholds or ring-local lists.
3. Send `initializeRingInstruction` (from `/advanced`), signed by the upgrade authority, to create `RingPolicy`, `TrackingRegistry`, and SPP `RingConfig`.
4. On permissioned pools, activate the ring with `getSetRingActivationInstructionAsync` from `@heliuslabs/spr/instructions`.
5. Submit list and mint policy writes via `AuthorityRecordUpdate` and `RingRpc.submitRecordUpdate`. Deny rules accept at most one `absent` list per row, so combine multiple deny lists as separate rules.

Connect to Ring RPC with a base URL and API key (never both `apiKey` and `?api-key=`):

```ts
import { RingRpc } from "@heliuslabs/zolana-custom-rings";

const ringRpc = new RingRpc("https://gateway.example/v1/zolana/ring", {
  apiKey: "YOUR_HELIUS_API_KEY",
});
const health = await ringRpc.health({ timeoutMs: 10_000 });
```

Pass `{ allowInsecureHttp: true }` for local HTTP endpoints. Passkey audit readers use `P256ReaderKey`. See [Ring RPC operation](../../services/ring-rpc/README.md#operation-and-rate-limiting) for proxy and path rules.

## Entry points and limits

- `@heliuslabs/zolana-custom-rings` exports wallet, transfer, relay, sync, setup, and `RingRpc` APIs.
- `@heliuslabs/zolana-custom-rings/advanced` adds codecs, statement builders, `initializeRingInstruction`, `relayRequestAttestation`, `TAG_WINDOW`, `closeBufferInstruction`, and registry proofs.
- `@heliuslabs/zolana-custom-rings/client` narrows exports to prover requests, client ports, and `CustomRingClient`.
- `@heliuslabs/zolana-custom-rings/keypair` narrows exports to `RingAddress`, `RingPaymentRequest`, and `RingKeyError`.

**Limits.** UTXO selection picks largest eligible UTXOs first with no backtracking, and fragmented wallets need a merge first. Direct sends to enrolled private-list recipients require `listSalt` via `RingPaymentRequest` or out of band. Anonymous fee payment by the hidden owner requires explicit `ownerExposure` opt-in, and the SDK refuses self-paid merges unless callers set the override. Shipped SBPF v0 ring binaries target Agave 4.2 and do not load on Agave 4.1.2. See [docs/design.md](../../docs/design.md#limitations) for protocol-level limits.
