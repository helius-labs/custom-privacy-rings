# @heliuslabs/zolana-custom-rings

`@heliuslabs/zolana-custom-rings` is the TypeScript SDK for custom rings on Solana Privacy Rings. It extends `@heliuslabs/spr` with ring instructions, transaction builders, key codecs, wallet sync, and `RingRpc`. See [docs/spec.md](../../docs/spec.md) for protocol rules and privacy borders.

## Install

```sh
npm install @heliuslabs/zolana-custom-rings@alpha @heliuslabs/spr@alpha @solana/kit
```

Install the exact `@heliuslabs/spr` version pinned in `peerDependencies` because both packages share binary layouts.

## Client and wallet sync

`createCustomRingClient(config)` takes `CustomRingClientConfig` (same shape as `SprClientConfig`, without `provingKeys`). Call `checkRingProvingKeys()` before the first proof to reject provers missing pinned ring keys. Omitting `proverUrl` with a Helius mainnet or devnet URL selects the pinned Nitro Enclave prover.

`syncRingWallet` runs `syncWallet`, queries discovery tags for held `RingKeys` viewing keys, and stores verified UTXOs in `AnonymousWallet`. Unregistered mints wait in `pendingOpenings()` until mint registration. Persist `wallet.toJson()` after each sync so tag cursors resume:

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

Call `AnonymousWallet.takeTransferTags()` before anonymous spends or entries and `takeRequestTag()` for unlinkable `RingPaymentRequest` tags. Persist the wallet before sending to avoid tag index reuse. Tag sync scans `TAG_WINDOW` (64, from `/advanced`) indices past each cursor. Use `AnonymousSync.fetch` or `fullScan` for tag-free recovery on an archival Solana RPC.

## Relayed, direct, and Ring RPC calls

Relayed helpers (`prepareRing*Relay`, `PreparedRingDeposit.prepareRelay`) build signed requests against `RingRpc.getRelayQuote` using `relayRequestAttestation` (from `/advanced`) through wallet `signMessage`. On private-list rings, Ring RPC fills omitted enrolled `listSalts` from its auditor store, and callers can pass explicit salts.

Direct helpers (`createRing*Submission`, `RingTransfer`) fetch Merkle openings, prove through the configured prover, and submit through `createKitRingSubmissionTransport`. On confidential rings, `inProofOwner` proves ownership on SPP's anonymous rail so only the fee payer and co-signers sign.

Connect to Ring RPC with one auth mechanism (never both `apiKey` and `?api-key=`):

```ts
import { RingRpc } from "@heliuslabs/zolana-custom-rings";

const ringRpc = new RingRpc("https://gateway.example/v1/zolana/ring", {
  apiKey: "YOUR_HELIUS_API_KEY",
});
const health = await ringRpc.health({ timeoutMs: 10_000 });
```

Pass `{ allowInsecureHttp: true }` on local HTTP endpoints. Passkey readers use `P256ReaderKey`. See [Ring RPC operation](../../services/ring-rpc/README.md#operation-and-rate-limiting) for proxy rules.

## Entry points and limits

- `@heliuslabs/zolana-custom-rings` exports wallet, transfer, relay, sync, setup, and `RingRpc` APIs.
- `@heliuslabs/zolana-custom-rings/advanced` adds codecs, statement builders, `initializeRingInstruction`, `relayRequestAttestation`, `TAG_WINDOW`, `closeBufferInstruction`, and registry proofs.
- `@heliuslabs/zolana-custom-rings/client` exports prover requests, ports, and `CustomRingClient`.
- `@heliuslabs/zolana-custom-rings/keypair` exports `RingAddress`, `RingPaymentRequest`, and `RingKeyError`.

Greedy UTXO selection skips backtracking, so fragmented wallets can need a merge first. Direct sends to enrolled private-list recipients need `listSalt` via `RingPaymentRequest` or out of band. Anonymous self-paid transfers require `ownerExposure`, and the owner cannot pay the merge fee. Shipped SBPF v0 binaries target Agave 4.2 and fail on Agave 4.1.2. See [docs/design.md](../../docs/design.md#limitations) for protocol limits.
