# @heliuslabs/zolana-custom-rings

`@heliuslabs/zolana-custom-rings` is the TypeScript SDK for custom Rings on
Solana Privacy Rings. It builds on `@heliuslabs/spr` and adds the Ring
program instructions and transactions, the auditor and key registry, and the
Ring RPC client.

## Install

```sh
npm install @heliuslabs/zolana-custom-rings@alpha @heliuslabs/spr@alpha @solana/kit
```

`@heliuslabs/spr` is a peer dependency pinned to one version. Install the
version `peerDependencies` names, the two share the protocol layouts.

## Client

`createCustomRingClient(config)` takes the `SprClientConfig` of
`createSprClient` and returns a `CustomRingClient`. It is an `SprClient`
that also proves the Ring circuits and reads the Ring projections of the
indexer, over the same attested prover session. `checkRingProvingKeys()`
refuses a prover that does not serve a pinned Ring key or serves another
digest. Run it before the first Ring proof. A Helius mainnet or devnet RPC URL
selects the pinned Nitro Enclave prover of that cluster when `proverUrl` is
omitted.

`syncRingWallet` runs `syncWallet`, then reads the transactions under each held
viewing key's listed tags. It stores in an `AnonymousWallet` each Ring note whose
commitment `decryptTransactions` rebuilds. It makes no read by Ring, the read by
Ring is the recovery scan of `AnonymousSync`.
It takes `RingKeys` and refuses other keys with `RING_KEYS_REQUIRED` before any
read, since only they open a Ring note. A note or merge output of a
mint the registry lacks waits in `pendingOpenings()`, and the first sync that sees
the mint registered moves it to the notes. Each viewing key's
`tagPosition` resumes the next sync where the last one stopped, so store the
wallet after every sync:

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

Ring projection errors, such as a storage registry the indexer has not caught
up with, are `RingError` codes. The flows retry the transient ones.

Automatic funding selects the largest eligible notes of each asset within a shared input budget.
It rejects a selection that exceeds the tree or transaction limits without searching alternative note combinations.
An entry can return excess default-ring funds as ring change.
Consolidation requires a separate merge operation.

## Custom Rings

Besides the permissionless default Ring, regulated entities can create custom Rings.
Custom Rings are simple Solana programs for compliance and policy control. Each Ring deploys its own program. It has a program
upgrade authority, five role keys (admin, policy, pauser, co-signer admin and enrollment writer), and an auditor key. The default Ring does not have an auditor key.

The auditor key lives in a Ring RPC. The Ring's policy authority grants view access.
Helius can host that RPC; the authority can host it itself. The forester is
shared with the default Ring.

A Ring is confidential or anonymous. A Ring is audit-only or carries a
policy, a rule table over the list bits of the member records in the Ring's
storage registry. The tier is fixed when the Ring account is created.

Set a Ring up in this order.

1. `deployRingProgram` deploys or upgrades the Ring program from a
   `RingProgramBinary` and returns once the program is usable,
   `verifyRingProgram` checks the deployed bytes.
2. The records `StorageRegistry` exists in the storage program.
3. `initializeRingInstruction`, signed by the upgrade authority, stores the
   auditor key and the tier, binds the records, pins a policy Ring's rule table
   and registers the Ring with the pool.
4. On a permissioned pool the governance authority activates the Ring and
   opens its authority rail with `getSetRingActivationInstructionAsync` from
   `@heliuslabs/spr/instructions`. A permissionless pool sets both at creation.
5. `AuthorityRecordUpdate` fills the lists through `RingRpc.submitRecordUpdate`.

A wallet sends its operations through the Ring RPC relay by default, or
proves and sends them itself.

Through the relay the wallet reads no Merkle path and no record.
`prepareRingTransferRelay`, `prepareRingExitRelay` and
`prepareRingWithdrawalRelay` take the quote of `RingRpc.getRelayQuote`, the
nullifier key and the sender's signer, as `anonymous` on an anonymous Ring and
as `confidential` on any other, and `relay.send` hands the spend to Ring RPC.
`prepareRingEntryRelay` takes `anonymous` alone. The in-proof owner of a
confidential relay cannot spend a default-ring note, so an entry on a
confidential Ring proves and sends through `createRingEntrySubmission`.
`PreparedRingDeposit.prepareRelay` relays a deposit, whose request and message
the depositor signs, and `prepareRingMergeRelay` relays a merge of the wallet's
smallest notes under the owner's signed request. Each request is a readable
`relayRequestAttestation` text naming the `ringRpc` target, the signer, each
deposit leg and the request digest, which a browser wallet signs through
`signMessage`. `RingRpc` reads
decrypted Ring transactions for a granted reader.

Without Ring RPC the `CustomRingClient` reads the records and Merkle paths
from the indexer and proves, and the wallet signs and sends from a fee payer
it chooses. `createRingTransferSubmission`, `createRingExitSubmission`,
`createRingEntrySubmission`, `createRingWithdrawalSubmission`,
`createRingDepositSubmission`, `createRingMergeSubmission` and
`createRingDelegateSubmission` return a `RingTransactionSubmission`, and its
`send` takes the transport of `createKitRingSubmissionTransport`. A rejected
proof whose root left its registry proves again under the live root. A spend
with `inProofOwner` signs inside the proof, spends ring notes only, and only
the fee payer and each demanded co-signer sign the transaction. Without it each
input owner signs. A withdrawal creates its recipient's missing associated
token account in the same transaction. On an anonymous Ring a spend
takes `anonymous`, the hidden owner's signer and an explicit `reply`. The fee
payer and any co-signer must differ from the hidden owner. On every Ring they must also differ from the
owner of a merge. `CustomRingClient` proves SPP's anonymous rail, the rail of
an anonymous spend and of a spend with `inProofOwner`.
The `build*Transaction` functions return one unsigned transaction. A spend or
deposit on an anonymous Ring goes through its submission.

A rule over several `absent` lists passes when the owner is off any one of them.
To refuse owners on a public list and on a private list, write one deny rule per
list. One rule over both admits a publicly blocked owner with no private entry.

A `RingAddress` carries the recipient's shielded address and the Ring program id.
A `RingPaymentRequest` adds optional `listSalt` (`list_salt`) for self proved sends on private list rings.
A wallet holds one salt per Ring, derived from its identity viewing key. Enrollment seals
the salt to that Ring's auditor, and no other Ring's auditor can derive it. Every
reader of a published `listSalt` can compute the owner's private list key on that
Ring and read its list status there, so share a salted request only where that
disclosure is acceptable.

On a ring reading a salted list, a relayed transfer or deposit gives Ring RPC the
salt of every enrolled owner the policy screens, and Ring RPC can then read those
owners' list status on that Ring. A transfer names the sender and the other
owners in `listSalts`, since Ring RPC reads every salt it screens from the
relay. A deposit carries the recipient's.

On an anonymous Ring the transfer proof binds each live recipient slot's
ciphertext and its recipient. Each slot that is not an exit also publishes the
last 8 bytes of a view tag. The sender's wallet selects the tag. No proof binds
it. A payment takes the tag of its `RingPaymentRequest`. Without a request it
takes its recipient's bootstrap tag. The bootstrap tag is the public viewing
key. `AnonymousTransfer.withPayment` and `PublicOwnerTransfer.withPayment` take
the request's tag as `requestTag`.

`AnonymousWallet.takeTransferTags` returns the sender tag at the wallet's
counter and moves the counter past it in the same step. Two transfers prepared
at once never take one index. Store the wallet, then build the transfer. A
selection whose transfer never lands leaves its index unused.
`ViewingHistory.select` returns the same tag with the history past its index,
for a history held outside an `AnonymousWallet`. Store that history before the
transfer too. Pass the tag as `tags` on `anonymous`, on `spendPublic` or on a
deposit. The wallet's first change slot then takes the sender tag. A payment or
a deposit to the wallet's own viewing key also takes it. A frame publishes each
tag once. A slot that would repeat a tag takes random bytes.

A spend of Ring notes without `tags` publishes random bytes on its change.
`syncRingWallet` reads the transaction that spends a note the wallet holds
unspent and opens each body in it. A `syncWallet` run on the same wallet that
reads the spend first marks the Ring note spent.
No lead to that change is then left short of a recovery scan. In an entry the
sender spends default-ring notes and no Ring note of its own. The SDK refuses it
with `RING_SENDER_TAG_REQUIRED` unless its `tags` derive from the sender's
viewing key. A core sync that reads that spend before
`syncRingWallet` leaves the sender tag as the one lead to the change short of a
recovery scan.

A deposit spends no note and returns no change. It refuses a payment with no tag
or with its recipient's bootstrap tag, because a deposit publishes its funder. A
deposit to another member's `RingPaymentRequest` under its `tag` builds without
`tags`. A deposit to the wallet's own address with no request needs `tags`.

`AnonymousWallet.takeRequestTag` returns the tag of the wallet's next payment
request, the `tag` of a `RingPaymentRequest`. A payment to a bare `RingAddress`
publishes the bootstrap tag. Every reader of the address can link those
payments.

`syncRingWallet` reads through one finalized slot. Its Solana RPC must retain the transactions the wallet verifies.

It finds the wallet's notes by tag. It lists the bootstrap tag of
each held key. It also lists the sender and request tags from index 0 to
`TAG_WINDOW`, 64, past each stored counter. It reads the exact matches of the
listed tags from the indexer. A tag moves its counter only at a slot that opens
under the key that lists it. The same sync lists the next window. A wallet with stored counters lists past every unused index.
A wallet restored from its seed alone starts both counters at zero.
`TAG_WINDOW` unused sender indices in a row then hide every later sender tag.
`TAG_WINDOW` unpaid requests in a row hide every later request, until
`ViewingHistory.withRequestCount` states the count. `syncRingWallet` finds no
payment under a tag the wallet does not list.

`AnonymousSync.fetch` and `AnonymousSync.fullScan` use no tag. `fetch` reads
every Ring the `ViewingHistory` names from its stored position. `fullScan` reads
one Ring from its start. Each tries every body under every held key. A scan
keeps a note or a spend only once finalized Solana history holds its
transaction, and it reads no slot past the finalized slot. Its client needs a
history-capable `solanaRpc` or a `finalizedHistory`, as `syncRingWallet` does.
A `requireSlot` past the finalized slot fails with `RING_FINALITY_BEHIND`. Add a
Ring with `withRing` when a key enrolls. `AnonymousWallet` holds the notes,
spends, reply claims, tag counters and scan positions in one document. Absorb a
scan, then replace the stored `toJson` in one atomic write, so a position is
never saved without what it covers. Pass
`[...wallet.notes(), ...wallet.pendingOpenings()]` to `withHeldNotes` before
each scan to retain spends of pending notes.

Connect to a hosted Ring RPC with its service base URL and your API key:

```ts
import { RingRpc } from "@heliuslabs/zolana-custom-rings";

const ringRpc = new RingRpc("https://gateway.example/v1/zolana/ring", {
  apiKey: "YOUR_HELIUS_API_KEY",
});
const health = await ringRpc.health({ timeoutMs: 10_000 });
```

Use the gateway URL supplied by your operator. Pass the base URL once; calls
append `/health`, `/ringStatus`, or the other method name. A URL containing
`?api-key=...` also works, but supplying the key both ways is a
`RING_RPC_CONFIG` error. Keys must be nonempty, well-formed Unicode without
control characters and at most 4,096 UTF-16 code units. `ringRpc.url` omits
the API key, and transport errors omit credentials and response bodies.

For a local service, opt into HTTP explicitly:

```ts
const localRingRpc = new RingRpc("http://127.0.0.1:8785", {
  allowInsecureHttp: true,
});
```

Every call accepts a `RequestContext` with `signal` and `timeoutMs`. An API
key grants gateway access; reading decrypted transactions still requires a
granted reader's signature, and creating an auditor key requires the ring
authority's signature. A proxy must forward method paths and preserve the
JSON-RPC body; the server rejects a path/body mismatch with `-32601`.
See [server operation](../../services/ring-rpc/README.md#operation) for the HTTP
path and proxy requirements.

A deploy that fails after its buffer exists names the buffer in the
`RING_DEPLOY_PROGRAM` error details. Pass the same buffer keypair again to
resume, or reclaim its rent with `closeBufferInstruction`.

The deploy path is tested on Agave 4.2. The shipped Ring binaries are
SBPF v0 and do not load on Agave 4.1.2.

Passkey access to Ring audit traces uses `P256ReaderKey`.

## Entry points

`@heliuslabs/zolana-custom-rings` exports the wallet and operator surface, and
`@heliuslabs/zolana-custom-rings/advanced` adds the codecs, statements and
registry proofs the Ring circuits bind.
`@heliuslabs/zolana-custom-rings/client` narrows it to the Ring prover
requests, the client ports and `CustomRingClient`, and
`@heliuslabs/zolana-custom-rings/keypair` to `RingAddress`, `RingPaymentRequest` and `RingKeyError`.
