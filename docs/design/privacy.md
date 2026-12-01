# Privacy by mode

The confidential mode and the anonymous mode differ at the sender and the recipients. Amounts, assets and blindings stay private from chain observers in both. [Spec](../spec.md)

## Confidential rings

- Chain observers see the sender, in the owner run or as the in-proof owner. An authority transfer shows the delegate in its place.
- Each slot publishes the last 8 bytes of its recipient's viewing key as its tag. Payments to one recipient therefore link to each other, and a dictionary of known viewing keys names that recipient.
- They see each exit owner and each public leg's account, asset and amount.
- They do not see amounts, assets, blindings or which notes a transfer spends.
- A confidential deposit's tag is the recipient's viewing key. The tag links the funder to the recipient.

## Anonymous rings

- Chain observers see the payer, the published input count, the published output count and 8 tag bytes on each non-exit slot. [Discovery](../spec/crypto/disclosure.md#discovery) fixes each slot's tag.
- By design, a payment with no request publishes the static `bootstrap_tag` (the low 8 bytes of the recipient's `viewing_u`), enabling zero-coordination discovery. Transfers that pay one recipient under it link to each other. Enrollment publishes each enrolled owner's viewing key, so every observer sees the enrolled member each such transfer pays. Recipient hiding on anonymous rings requires payment requests carrying a fresh request tag. The sender, the amount and the asset stay hidden.
- No payment pairs a sender with its recipient, so each later payment with no request publishes the bootstrap tag as the first does.
- A payment to a payment request publishes the request's tag in place of the bootstrap tag. Whoever read the request links the payment to its recipient. Transfers that pay one request publish the same tag, so every observer links them to each other.
- The SDKs publish each tag once in a frame, and a slot that would repeat one takes random bytes. The tags of one transfer therefore do not show that two of its slots share an owner.
- A public co-owner signs in the open. Its link to the transfer is public, and the hidden owner's stays hidden.
- Under `HAS_DATA` the program requires one payload width for every non-exit slot of the frame, dummies included. Data can increase that width, and observers see whether a frame carries payloads.
- A reply has one length per frame, and a slot with no reply carries an empty reply of that length, sealed like a real one. Observers see whether a frame carries reply bytes.
- They see each exit owner and each public leg.
- They do not see the hidden sender, the amounts, the assets or the spent notes. They do not see a recipient whose payment takes a request tag.
- The hiding holds only while all of these hold:
  1. The payer, each funder and each other signer do not link to the owner.
  2. The transfer spends ring notes only, none under the zero key. A default-ring spend publishes its owner, and a zero-key spend names it to anyone who holds the note's opening.
  3. No exit or withdrawal pays a key linked to the owner.
  4. A public deposit exposes its funder. On an anonymous ring, every payment in that transaction needs a tag other than the recipient's bootstrap tag.
  5. The wallet trusts its indexer, which pairs each spent leaf with its nullifier and receives every tag the wallet lists.
  6. The prover runs locally or in an attested enclave.
  7. The rules admit many owners. An allow rule bounds every sender and recipient to its list.
  8. Deposit and withdrawal amounts and timing do not single out a later spend.
- No proof holds a tag to any form. A sender can repeat a tag or encode data in one, and two slots under equal tags link to each other.
- A published `ring_data_hash` of an application value can link notes. No proof holds it to a salted commitment.

## Every mode

- Enrollment is public. `SubmitEnrollmentIntent` and `EnrollBatch` publish each owner, its nullifier key, list tag and viewing key. Anyone sees that a wallet enrolled on a ring.
- By design, a wallet holds a single global `nullifier_secret` matching the SPP specification ([Nullifier Key](../../zolana/docs/spec.md#nullifier-key)). Enrolling on a ring discloses that secret to its auditor, and a wallet requiring cross-ring unlinkability uses a distinct keypair per ring.
- By design, `auditor_pubkey` is immutable for the ring's life (rotate by deploying a new ring). On-chain co-signing uses separate Ed25519 `CoSigner` keys independent of `auditor_pubkey`, while off-chain `ring-cosigner` reads `ring-audit` decryptions to enforce per-owner caps and window limits.
- A tracking row commits the owner's viewing key for one ring. A leaked viewing secret opens the bodies sealed to that key on every ring whose row commits it. A rotation on one ring moves that ring alone to a new key.
- A transfer, deposit or merge publishes the tracking revision it reads. The revision shows that each row the proof opens existed at that revision, and names no owner.
- A private write raises the source's tracking floor to the revision its enrolled rows open under. The floor shows that each written owner was enrolled by that revision.
- A public record write names its member. A rule table is public, so observers see which lists a ring screens and who is on the public ones.
- A deposit publishes the funder, the asset and each amount.
- A merge links its input notes to one owner.
- A merge record carries the owner's nullifier secret. The auditor key and the owner's viewing key each open it. A viewing key rotation does not take back a secret already read.

## Private lists

- Private lists apply strictly to enrolled owners. A private entry is an ordinary record under `Poseidon(CRPL, owner, list_salt)`, salted per owner. The key is pseudorandom to anyone without that owner's salt.
- List bits on a salted record stay visible with no identity, so per-list counts and update timing are public.
- Static `RingAddress` carries no `list_salt`, so publishing a ring address never exposes private list keys or status. A holder of an owner's `list_salt` links the owner to its record and reads its list bits permanently, because the salt is final.
- On a private-list ring, Ring RPC injects an enrolled recipient's `list_salt` privately inside relayed prover witnesses without exposing it to the sender. Self-proved transfers to another enrolled user carry `list_salt` inside interactive payment requests. Enrolled users always self-prove exits, withdrawals, and self-transfers offline using their own `list_salt`.
- An unenrolled identity has no `list_salt` and reads public list keys only.
- A party that proves a transfer reading a salted list holds the witness and learns the `list_salt` and list status of the enrolled owners included in that proof.

## Who else sees what

- The auditor opens every output record and merge record. With an owner's sealed secret it links that owner's spends, see [nullifier secrets](audit-and-recovery.md#nullifier-secrets).
- The auditor reads each enrolled owner's list salt from the enrollment ciphertext. A curator learns the salt of each enrolled owner it writes for.
- A zero-key note's sender computes its nullifier and sees when the note is spent.
- By design, `sender_memo` carried in `reply_metadata` is unauthenticated and never establishes a verified sender identity. By default the recipient of a CLI `transfer` on an anonymous ring learns the sender's claimed viewing key, owner key and nullifier key from the reply. Enrollment publishes that viewing key with its owner, so the recipient reads it as an unauthenticated sender claim. `transfer --no-reply` leaves the reply out, and the CLI leaves it out of a transfer that does not fit with it.
- A reader sees what its grant covers, blindings included, and keeps it after a revocation.
- Ring RPC as relayer receives every secret the proofs need. It links the owner's spends and opens the outputs, so a relayed transfer is anonymous only toward a trusted Ring RPC.
- By design, off-chain `ring-cosigner` reads `ring-audit` decryptions opened under the immutable auditor key to enforce per-owner caps, window limits, and operator lists, while on-chain co-signing uses separate Ed25519 `CoSigner` accounts. Ring RPC as co-signer therefore sees each owner's charged outflow of each asset.
- An outside co-signer that reads exact totals sees each asset's totals and no sender list.
- The ring indexer sees which members a client opens, before the transfer lands.
- Photon sees which leaf each nullifier spends. A syncing wallet sends it the bootstrap tag and the listed sender and request tags of each held viewing key. Photon therefore links those tags to one wallet and learns that wallet's transfers as they land. It also sees which nullifiers a wallet follows, and which ring history a recovery scan reads and from which slot.
