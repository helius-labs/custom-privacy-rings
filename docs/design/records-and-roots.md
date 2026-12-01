# Records and live roots

A ring reads two kinds of tree, each in a Storage program account with its own root and its own write path. A policy registry contains lists, mint settings and reader grants. A tracking registry contains enrollments. [Spec](../spec.md)

## Why two trees

- A storage update names a revision, and a proof made against another revision fails. One tree would make enrollment and revocation race on that revision.
- `ApplyEnrollments` touches only the tracking root, and an authority write touches only a policy root. Enrollment traffic therefore cannot fail or delay a restrictive update.
- The policy authority cannot gate enrollment, and the enrollment writer decides only when a write lands. Policy admission stays a separate list write.

## Records

- A policy record contains one member's list bits and, for an asset, its mint settings.
- A member is an owner's public key `ListKey(owner, 0)`, an owner's salted key, a reader key or an asset. It can also be the grant key of one wallet and one reader.
- Each record points to the next member in sort order. The records are the leaves of a 4-ary tree in insert order.
- A proof opens a present member by its leaf and an absent member by the record that brackets it. A prover cannot leave out the record that convicts its subject.
- A tree has a fixed number of leaves, each member keeps its leaf permanently, and a full tree takes no new member.
- Every write publishes its member and its values in instruction data, and the ring indexer serves each record with its path.

## Lists and rules

- A rule reads a list by presence or by absence. The grant lists are read by presence and the deny lists by absence.
- Presence on any grant list a rule names satisfies that rule. Absence from a deny list satisfies its rule, and rules join with AND.
- Each denial is a separate rule. The program refuses a row that reads several lists by absence, inverts a list's polarity or mixes presence with absence.
- An accepted policy can still restrict nothing.
- No rule reads the reader list or the wallet-written `ring-viewing` list. An owner therefore admits itself to nothing, and a reader grant moves no funds.
- A curator serves list bits only. Mint settings always come from the ring's own records.

## Private lists

- Private lists (`PrivateAllow`, `PrivateBlock` and `PrivateFrozen`) apply strictly to enrolled owners. A private entry is an ordinary record under `Poseidon(CRPL, owner, list_salt)`, written through the same apply path.
- The tracking row contains `list_tag = Poseidon(CRPT, list_salt)`, proven at enrollment and final.
- While a subject has an enrolled tracking row (`enrolled == 1`), the circuit asserts `ListTag(list_salt) == row.ListTag` and reads private lists at `Poseidon(CRPL, owner, list_salt)`.
- An unenrolled owner has no tracking row and reads public list keys at `Poseidon(CRPL, owner, 0)` only. A deny rule on a private list passes for an unenrolled owner, and a grant rule on a private list fails for it.
- A public list entry is keyed by owner, and later enrollment leaves it in force.
- A public and a private block are two rules. One rule over both would admit a publicly blocked owner with no private entry.
- Static `RingAddress` carries no `list_salt`, so publishing a ring address never exposes private list keys or status. Enrolled owners always self-prove exits, withdrawals, and self-transfers offline using their own `list_salt`. On a private-list ring, Ring RPC injects an enrolled recipient's `list_salt` privately inside relayed prover witnesses, and a self-proved transfer to another enrolled user receives `list_salt` through an interactive payment request.
- The wallet derives its salt per ring from its viewing key, so an auditor that holds the nullifier secret cannot derive another ring's salt.
- Private lists serve one ring. A source of a salted list must pin the ring's tracking registry, so a curator that serves several rings keeps one registry per ring.
- A list writer reads an enrolled owner's `list_salt` through `getListSalt`, verifying it against the tracking row's `list_tag` and never returning the nullifier secret.
- Every active private owner write in `PrivateApplyRecordsCircuit` opens an enrolled tracking row (`row.Present == 1`, nonzero `nullifier_pk`, `ListTag(list_salt) == row.ListTag`) under the named tracking root and writes strictly to `Poseidon(CRPL, owner, list_salt)`.
- A write that names an asset whose mint hashes to its member needs no row.

## Tracking

- A tracking leaf binds its member, successor, nullifier key, ciphertext hash, list tag and viewing key hash. A new member that follows it changes its successor, and a rotation changes its viewing key hash.
- The tree has 16 levels of four, taller than a policy tree. No tree replaces a full one. Its next index is a `u64`, and an apply past `TRACKING_CAPACITY` leaves fails.
- Enrollment uses a two-step `EnrollmentIntent` PDA flow owned by Storage at `[b"enrollment_intent", tracking_registry, owner]` with discriminator `6` and fixed 258-byte layout (`discriminator`, `kind`, `owner`, `payer`, 192-byte payload).
- Step 1 (`SubmitEnrollmentIntent`, Storage tag `11`) takes the owner's direct signature (EOA wallet, hardware wallet without `signMessage`, or Squads or Realms DAO PDA via CPI) with no live revision and no writer co-signature. Storage validates the write fields, verifies the `RegisterKey` proof on chain for `ENROLL` against `tracking_registry.{ring_id, auditor_pubkey}`, refuses zero `nullifier_pk` and duplicate pending intents, and stores the intent PDA. `CancelEnrollmentIntent` (Storage tag `12`) lets `owner` close an unapplied intent and refund rent strictly to `intent.payer`.
- A `RegisterKey` proof shows the ciphertext seals the secret of `nullifier_pk` and the salt of `list_tag` to `auditor_pubkey`. Storage supplies `ring_id`, `member`, and `auditor_pubkey` from the owner and the tracking registry, so a proof for another ring, member, or auditor fails.
- Step 2 (`ApplyEnrollments`, Storage tag `7`, forwarded by ring `EnrollBatch` tag `66` under `EnrollmentWriter` and `ring_auth`) consumes 1 to `ENROLLMENT_BATCH = 8` pending `EnrollmentIntent` PDAs (at most 19 accounts). Storage validates each intent PDA, hashes each `TrackingEntry` into `chain_end`, verifies the `apply_enrollments_{1,2,4,8}` batch proof, updates `TrackingRegistry`, closes every consumed intent PDA refunding rent to `intent.payer`, and emits `EnrollmentsApplied` without the 192-byte proof. The writer decides when pending intents land and never alters an entry's content.
- An enrollment is complete only when its leaf sits under an accepted tracking root. A pending intent grants nothing, because every check reads the root. The owner's notes under its key spend from that root on.
- Ring RPC sends the batches of each ring whose `EnrollmentWriter` role names its signer.
- A full tree takes no first enrollment and still applies a rotation.
- A ring creates its tracking registry at `Initialize` and pins its address. A forged registry with a matching ring id fails that address check.

## Viewing keys

- A tracking leaf holds the hash of the owner's current viewing key and its sequence number for one ring. The `EnrollmentsApplied` event carries the key, and the ring indexer serves it beside the leaf.
- A rotation is a later write with no proof. It names the prior viewing key and its sequence number, and the apply moves only the leaf's viewing key hash. The nullifier key, the list tag and the ciphertext hash are final. A rotation moves the tracking root as an enrollment does.
- A sender's SDK proves presence, nullifier key and list tag through the verified tracking row, then accepts a served viewing key only when it hashes to the row's viewing key hash. It refuses a recipient address whose viewing key the row does not hold.
- A rotation that lands after the read leaves the payment sealed to the key read. No program check reads a viewing key.
- A wallet keeps every replaced viewing key in its viewing history, so notes sealed to an older key still open.

## Root history

A policy batch is restrictive when one of its writes does any of these:

- clears a grant list bit (`Allow`, `Approval`, or `PrivateAllow`)
- sets a deny list bit (`Block`, `Frozen`, `PrivateBlock`, or `PrivateFrozen`)
- lowers a guard threshold
- sets or lowers a cap, co-sign or withdrawal bound, where zero means no bound
- changes an asset limit

The apply proof binds that restrictive bit, reading an absent member's old fields as zero. Purely permissive `PrivateAllow` additions set `restrictive = 0` and preserve the 32-root policy history under `grace_slots`. Restrictive private writes (setting `PrivateBlock` or `PrivateFrozen`, or clearing `PrivateAllow`) set `restrictive = 1`, retiring all 32 earlier roots at once.

- A registry keeps its newest 32 roots, each with a revision.
- A restrictive update retires every earlier root at once, and every proof under them fails and proves again.
- Any other update keeps the outgoing root valid for the grace period, so a proof in flight under it still lands. Over a full history it evicts the oldest kept root, and that root's proofs prove again.
- A kept root reads no policy field more permissively than the newest root. Rules are monotone in those fields, so a kept root admits no transfer the newest refuses.
- A tracking apply retires the outgoing root for `TRACKING_GRACE_SLOTS = 750` slots across `TRACKING_ROOT_HISTORY = 128` roots, and every retired tracking root serves its whole grace. An apply that would evict an unexpired root fails with `RootHistoryRetained`, and pending intents wait until the oldest root expires.
- Tracking throughput is capped at `128` applies per `TRACKING_GRACE_SLOTS` window (up to `128 * 8 = 1,024` enrollment or rotation intents at full `ENROLLMENT_BATCH = 8`). A single-entry apply spends one root slot just like a full batch, so enrollment waits under sustained load while enrolled owners keep their tracking witnesses.

## Tracking floor

- Every active private owner write proves its owner's enrolled tracking row under one tracking root, named by its revision. The Storage program raises the registry's `tracking_floor` to that revision with the new policy root, in one instruction, whether the private write is permissive or restrictive.
- A frame that reads salted lists names a tracking revision at or above the highest floor of the sources it reads them through. A lower revision fails with `TrackingRootBelowFloor`.
- Rows never leave the tracking tree. Every accepted root therefore holds each owner whose private entry a private write proved the row for, and no such owner proves absence to skip that entry.
- A public write leaves the floor unchanged, and the floor never falls.
- The floor is the one exception to tracking grace.

## Live roots

- The program checks each registry account against the address the ring account binds, then reads its root live.
- A proof names a root by its revision, and the program reads that root. The prover picks the revision, never the root.
- A direct sender that meets a retired root reads the newest root and proves again. Ring RPC never proves a relay again, so a relay that meets a retired root fails and the wallet sends a new request.
- A delegate transfer and a merge read no policy root, so a policy update cannot fail them. Every transfer and deposit reads the tracking root.
- A merge reads a tracking root.
- An audit-only ring with no records reads the tracking root alone.

## How fast a change binds

- A graced write is in the newest root at once. A new proof can still name the old root for the grace period.
- Ring RPC checks reader grants against the newest root, so a graced grant revocation stops reads once its batch lands.
- A curator's restrictive write stops a subscriber ring at once, since the ring reads the curator's roots at transaction time.
