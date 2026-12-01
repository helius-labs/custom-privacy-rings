# Custom rings

A custom ring enforces your own compliance rules on private transfers in the Solana Privacy Program (SPP). The ring program moves a ring note only after it verifies the proofs and approvals its settings demand. Ring RPC proves, co-signs, pays for and sends wallet operations, and a wallet can also prove and send its own. This document describes each control, who can change it, what each party is trusted with, and the decisions behind them.

The docs form one ladder from this overview down to the code. Each rung says only what the rung above cannot.

1. This spec: the controls, components, roles, trust, flows and decisions.
2. Design notes, one short file for each concept that is hard to see from here: [records and roots](design/records-and-roots.md), [owner rails](design/owner-rails.md), [the record writer](design/record-writer.md), [co-signing](design/co-signing.md), [privacy](design/privacy.md), [audit and recovery](design/audit-and-recovery.md), and [proof composition](design/proof-composition.md).
3. Exact sub-specs: [hashing](spec/crypto/hashing.md), [envelope](spec/crypto/envelope.md), [disclosure](spec/crypto/disclosure.md) and [public inputs](spec/crypto/public-inputs.md).
4. Component READMEs, the interface contracts and operator setup: [repository](../README.md), [Storage program](../programs/storage/README.md), [Ring RPC](../services/ring-rpc/README.md) and [TypeScript SDK](../sdk-libs/ts/README.md).
5. Code comments, the invariant at each check.

## Compliance Rules

1. ZK Policy
   1. Allowlist
   2. Blocklist
   3. Frozen list
   4. Asset allowlist
   5. Outflow limits per transfer
   6. Auditor
2. Ring account controls
   1. Pause
   2. Permanent delegate
   3. Co-signer approval
3. Ring RPC
   1. Readers
   2. Co-signer limits

## 1. ZK Policy

The policy defines which checks a transfer must prove. `Initialize` pins the first rule table, and the policy authority then sets the rule table and signs the list entries. A rule screens the sender, every output owner or every asset, and rules join with AND. A rule is a grant, met by presence on any of its grant lists, or a denial, met by absence from its one deny list. The program refuses three rule forms. A rule that reads several lists by absence fails with `MultiListAbsenceRule`. A rule that reads a grant list by absence or a deny list by presence fails with `InvertedListPolarity`. A rule that mixes presence with absence fails with `MixedPolarityRule`. Each denied list therefore takes its own rule. A list has no effect until a rule reads it. A new rule table binds at once, and every proof made under the old one fails. A ring created without a rule table never gets one. [Records and roots](design/records-and-roots.md)

### 1.1. Allowlist

An allowlist is a list of approved identities. A rule can require the sender, every recipient, or both, to be on it. A recipient rule screens every output, the sender's change and each exit included, and the owner of each withdrawal. A guard can exempt payments at or below a threshold, leaving only recipients above it screened. A scalar guard compares one threshold with each owner's total of each asset or an asset's total across owners. A per-asset guard applies to output owner rules only and compares each owner's total with the threshold in the asset's record. Sender rules take no guard. Change that the sender's own ring notes fund adds no receipt.

Vouching is enabled unconditionally by design on every policy ring. A listed identity signs one transfer, the proof verifies the signature without revealing the key, and its entry on `Allow` or `PrivateAllow` admits every sender and recipient of that transfer. The voucher must hold an entry on `Allow` or `PrivateAllow` and pass every sender rule itself. A vouch covers `Allow` and `PrivateAllow` only and never bypasses `Block`, `Frozen`, `PrivateBlock`, or `PrivateFrozen`. The auditor reads the voucher Ed25519 key encrypted inside the auditor stream. A wallet or a program address its user never listed transacts under the user's one listed key. See [proof composition](design/proof-composition.md#a-vouchers-allow-entry-admits-the-transfer-it-signs).

### 1.2. Blocklist

A blocklist is a list of identities or assets the ring refuses. A sender rule over it stops every transfer of a blocked identity. Its notes stay in the ring, it can still merge them, and the delegate can still move them. A blocklist refuses known members only. A fresh key passes it.

### 1.3. Frozen list

The frozen list is a second authority list, kept apart from the blocklist. A sender rule over it stops every transfer of a frozen identity. A merge and a delegate move read no rule. The private frozen list is its salted counterpart. It holds an enrolled owner under the key of its own list salt, and a rule reads it as its own deny list. Unenrolled owners read public list keys only.

### 1.4. Asset allowlist

An asset rule over the allowlist admits only listed assets to deposits and transfers. A scalar guard on an asset rule can admit small amounts of other assets. A deposit runs the owner and asset rules on each recipient and asset, and no sender rule, because a depositor spends no note.

When `ring.delegate()` is `None` (`has_delegate = false`), delisted assets allow withdrawal and exit escape. Exits and public withdrawals bypass `Subject::Asset` rules, and ring inputs skip unconditional asset rules. Ring outputs (deposits, shielded transfers, and change) and default-ring entry inputs stay screened by asset rules. Holders of a delisted asset spend ring notes strictly to exit or withdraw completely out of the ring, with no new ring outputs or default-ring entries in that asset. When `ring.delegate()` is `Some(_)` (`has_delegate = true`), asset rules screen every live input and payment, because the ring delegate moves delisted notes through `AuthorityTransfer`.

### 1.5. Outflow limits per transfer

An asset's record can hold a cap and a co-sign bound. The transfer proof keeps each owner's charged outflow of the asset at or below the cap. It sets the `OUTFLOW` approval bit when a charged outflow passes the co-sign bound. An asset with no record has neither, and a ring with no own records bounds no outflow. An owner's net outflow is its actual decrease, `debit`. Its charged outflow adds `charge`, a share of what leaves the ring beyond every owner's debit. The two differ only when an owner's spend returns to it while something else leaves in the same transaction.

Per asset `a`, over the sender rows `j` in ascending owner identity order:

```text
held_j     = row j's live inputs of a, default-ring notes included
returned_j = row j's live ring outputs of a
leaving    = every exit of a, whoever receives it, + the gross public withdrawal of a
debit_j    = max(held_j - returned_j, 0)               net outflow
kept_j     = held_j - debit_j
H = sum held_j, T = sum debit_j, K = sum kept_j
D          = min(leaving, H) - min(leaving, T)
R_j        = kept_0 + ... + kept_j
share_j    = floor(D * R_j / K), D on the last row, share_-1 = 0
charge_j   = share_j - share_(j-1)
charged_j  = debit_j + charge_j                        charged outflow
```

`D` is at most `K`, and `K = 0` forces every charge to zero. Each charge is `floor(D * kept_j / K)` or one more, the charges sum to `D` exactly, and no charge passes `kept_j`. The row order alone places a rounding unit, and no prover input picks a share. The gross public withdrawal subtracts no deposit. An asset with no live ring output is bound over its debits, since no row keeps it.

`leaving` names no payer. A transaction that composes independent payments can therefore charge an owner for an exit or a withdrawal another party funds. The charge stays within what that owner kept. Payments in separate transactions never charge each other. The SDKs report each owner's charge before signing, so a caller can split such payments.

As an example, A spends 100 of an asset and receives 100 back in a ring output. B deposits 100, and the transaction withdraws 100 in public. A's net outflow is 0 and its charged outflow is 100. A cap of 100 proves and a cap of 99 refuses. The charge is intended.

Limits over time are Ring RPC's, see 3.2. [Co-signing](design/co-signing.md)

### 1.6. Auditor

The auditor holds the ring's X25519 viewing key. By design, `auditor_pubkey` is immutable for the ring's life and pinned in both the ring account and its tracking registry. Rotating the auditor key requires deploying a new ring. The auditor reads the tokens, amounts and owners of every transfer, deposit and merge, and on an anonymous ring the hidden sender. Every operation carries a proof that the auditor can open it. The auditor cannot move funds. [Audit and recovery](design/audit-and-recovery.md)

## 2. Ring account controls

The ring account holds the keys of these controls. SPP's ring config holds the pause flag.

### 2.1. Pause

Pausing stops all activity in the ring until it's resumed: deposits, transfers, withdrawals, merges and delegate moves. Funds stay where they are. Record updates, policy changes and other controls still run.

### 2.2. Permanent delegate

A permanent delegate is a key that can move any note of the ring without its owner's signature. The admin and the delegate set `ring.delegate` with `SetDelegate` on any ring kind, and the admin can clear `ring.delegate` back to `None` with `RevokeDelegate`. A delegate move transfers within the ring and withdraws, and takes no deposit leg. SPP has no exit selector on its authority rail, so a delegate move sends no output to the default ring. It reads no rule, guard, cap or approval, so a blocked or frozen member's funds move. Its nonzero-key inputs still match their owners' tracking rows, its outputs still meet the output key rule, and its records still open to the auditor. On an anonymous ring the delegate is public, and the source stays hidden. A recipient stays hidden only under a request tag, see [privacy](design/privacy.md#anonymous-rings). SPP opens the ring's authority rail at creation on a pool with permissionless ring activation, and SPP governance opens it on any other pool.

By design, the Token-2022 `PermanentDelegate` of a mint signs `AuthorityTransfer` independently of `ring.delegate()`, bypassing ring policy rules, caps, and co-signing. The statement binds `delegate_asset` to `hash_bytes(mint)`, scoping every live input and output strictly to that mint. Clearing `ring.delegate` with `RevokeDelegate` leaves Token-2022 `PermanentDelegate` unaffected (`delegate = true` and `has_delegate = false`). Ring RPC builds its proofs and returns no holder nullifier secret.

### 2.3. Co-signer approval

A co-signer is a separate Ed25519 key that the co-signer admin designates to approve selected operations, independent of the immutable X25519 `auditor_pubkey`. Each co-signer has its own `CoSigner` account and scope. A transaction carries a co-signer for each demanded class, and one co-signer may cover several classes. The program refuses a co-signer that covers no class still uncovered, and a hidden sender cannot approve itself. The co-signer on its own cannot move funds. Off-chain `ring-cosigner` reads `ring-audit` decryptions opened under the auditor key to enforce per-owner caps, window limits, and operator lists.

A program that owns ring notes makes its transfer by CPI, see [program owners](design/owner-rails.md#program-owners). Its co-signer approves the call with a top-level `ApproveTransfer` instruction that names a position and a digest, and the transfer reads the approval from the instructions sysvar in place of the signature. The program counts no calls, and Ring RPC signs only when its simulation makes the call exactly once.

#### Operations that can require approval

- **`TRANSFERS`**: a transfer that spends a note. A frame with `no_spend` set, a merge and a delegate move never demand it.
- **`DEPOSITS`**: a deposit, and a transfer with a deposit leg.
- **`WITHDRAWALS`**: a transfer with a public withdrawal.
- **`APPROVE_OUTFLOW`**: an owner's charged outflow of an asset above the asset's co-sign bound, see 1.5.
- **`APPROVE_WITHDRAWAL`**: the gross withdrawn of an asset, with no deposit subtracted, above the asset's withdrawal threshold. It reads no owner and limits what a transaction withdraws in public, whoever funds it.

The first three demand a co-signer only when the ring configured a co-signer of that class. The proof sets the two approval bits in `approval_mask`. A set bit demands its approver whether or not the ring configured one, so it fails closed without one. A delegate move sets no bit.

## 3. Ring RPC

### 3.1. Readers

A reader accesses decrypted activity through Ring RPC without holding the auditor key. The policy authority grants access across the ring. A wallet grants access to its own activity, and its own key reads nothing without that grant. A deployment keeps every grant in one store, the ring's storage tree or Ring RPC's encrypted database.

### 3.2. Co-signer limits

Ring RPC co-signs only within limits the policy authority writes to each asset's record:

1. **Sender limit:** what one sender outputs to another owner or another ring and withdraws of the asset within a window. A deposit does not lower it.
2. **Volume limit:** what the ring transfers, takes in and pays out of the asset within a window.
3. **Deposit and withdrawal limits:** what the ring takes in and pays out in public deposits and withdrawals, each with its own window.

Ring RPC's operator can also set an exit limit per asset. It caps what one owner moves out of the ring of the asset within a window, through exits and withdrawals, and no record or proof holds it.

These limits bind only the operations the ring requires co-signing for. Ring RPC enforces them when it decides whether to co-sign, and the ring program checks only that the co-signer signed. Ring RPC refuses to co-sign an operation that moves an asset with no record. A limit binds every operation of a class, for example Transfers, only when Ring RPC is the one co-signer that covers that class. Otherwise a transfer below the co-sign bound, or one that another co-signer signs, can pass uncounted. The per-transfer cap and co-sign bound of 1.5 hold either way.

## Components and ownership

1. **Ring program:** one deployment per ring. Verifies the ring proofs and controls, then calls SPP signed by its ring PDA.
2. **Storage program:** one shared deployment. Keeps the root history of policy record trees, each under one authority, and of each ring's tracking tree. It verifies the proof of each tree update and of each first enrollment. It checks no policy.
3. **Ring RPC:** our hosted service. Holds the auditor key, writes policy records, applies enrollments, relays and pays for wallet operations, co-signs under limits, merges enrolled owners' notes and serves readers. It opens every enrolled owner's sealed secret, and each tracking row commits its seal by hash.
4. **Ring indexer:** projects every policy and tracking tree from confirmed blocks. It serves record and tracking openings, and forwards every other call to Photon. Ring RPC and the ring indexer can each announce their methods to Photon. Photon forwards them after its operator approves the service key, so either Photon or the ring indexer can be the one client endpoint.
5. **Ring prover:** the zolana prover with the ring circuits added.
6. **SDKs and CLI:** the Rust and TypeScript SDKs build ring operations. A wallet sends them through Ring RPC by default, or reads the records and Merkle paths from the ring indexer, proves and sends them itself. The operator CLI creates, deploys and governs rings.

Zolana owns SPP: its programs, its circuits and its rails. Those circuits are audited, and this repository never refactors them. The ring imports zolana gadgets unchanged and keeps its own copy of any gadget it must change. A new SPP circuit enters zolana as new files only.

The ring uses these SPP rails:

1. **Confidential signer rail:** each input owner signs the Solana transaction.
2. **Confidential in-proof rail:** the owner signs inside the proof of SPP's anonymous rail, and public co-owners can sign the transaction beside it. SPP hides the owner, and the ring statement publishes it as the sender.
3. **Anonymous rail:** a hidden owner signs inside the SPP proof, with optional public co-owners who sign the transaction. Under the frame's `PUBLIC_OWNERS` flag no hidden owner exists, every live owner is a published signer, and SPP's confidential rail settles the frame.
4. **Authority rail:** the ring PDA moves notes with no owner signature, for the delegate, on a confidential and on an anonymous ring.
5. **Ring merge.** A deposit is a transfer on the signer rail, or under `PUBLIC_OWNERS` on an anonymous ring, that spends no note.

An in-proof owner on ring transfers lets Ring RPC pay for and send a confidential transfer from one wallet signature. Zolana's own in-proof circuit serves default-ring transfers only, so the confidential in-proof rail proves on SPP's anonymous rail. Both confidential owner rails stay. [Owner rails](design/owner-rails.md)

## Accounts

1. **Ring account:** one per ring. Holds the roles, the mode, the auditor key, the delegate, the co-signer counts and the policy. It binds the addresses of the ring's tracking registry, of its records tree and of its one curator tree. A ring without a policy, anonymous included, may bind no records tree.
2. **Co-signer account:** one per co-signer, holding its key and its scope.
3. **Storage registry:** one per policy record tree, owned by the Storage program. Holds the authority, the grace period, the next leaf, the immutable ring id, the immutable tracking registry pin, the tracking floor and the root history. Record contents live in instruction data and the ring indexer. A nonzero ring id makes the tree that ring's own records. A zero ring id makes it a curator only. Any registry can serve as a curator, the ring's own records included. A nonzero pin names the one tracking registry whose enrolled owners the registry can hold salted entries for. `Initialize` and `UpdatePolicy` refuse a salted source that pins no tracking registry or another one before they store a policy. A refused write changes nothing. A frame that reads a salted list refuses such a source again.
4. **SPP ring config:** owned by SPP at the ring PDA. Holds the activation, pause and authority-rail flags.
5. **Tracking registry:** one per ring, owned by the Storage program and created by `Initialize`. Holds the immutable ring id, the immutable auditor key, the next leaf as a `u64` and the root history of the ring's enrollments. Its tree has `TRACKING_QUAD_HEIGHT = 16` levels of four, so it holds `TRACKING_CAPACITY = 2^32` leaves. A leaf holds the member, the next member, the nullifier key, the ciphertext hash, the list tag and the hash of the viewing key. No permanent account exists per owner. Each `EnrollmentsApplied` event carries the applied writes of its batch (`owner`, `kind`, and `EnrollIxData` or rotation payload, without proof bytes), with each viewing key and each ciphertext sealing a nullifier secret and a list salt to the auditor. [Tracking](design/records-and-roots.md#tracking)
6. **Owner grant:** one per owner, tracking registry and reader, owned by the Storage program. Holds whether a program owner grants that reader access to its activity.
7. **Enrollment intent:** one per pending owner and tracking registry, owned by the Storage program at `[b"enrollment_intent", tracking_registry, owner]` with discriminator `6` and fixed 258-byte layout (`discriminator`, `kind`, `owner`, `payer`, and 192-byte payload). Created by `SubmitEnrollmentIntent` after on-chain verification, closed by `CancelEnrollmentIntent` or consumed by `ApplyEnrollments` with rent refunded to `payer`.

A transfer or deposit passes the ring account and the tracking registry. It adds the records registry when it reads the policy or the thresholds, and the curator registry when the policy uses a curator source. It adds a co-signer account for each co-signer the demanded classes need. The program checks each registry against the address the ring account binds and reads its roots live. A storage tree is a root history over an indexed tree, not account compression. [Records and roots](design/records-and-roots.md)

## Authorities

Five role keys and one delegate govern a ring. Every role key is nonzero, and one key may hold several roles. The delegate holds none.

1. **Admin:** hands any of the five roles to a new key, both signing. Sets `ring.delegate` with `SetDelegate` and clears `ring.delegate` back to `None` with `RevokeDelegate`.
2. **Policy authority:** sets the policy and signs the authority record updates: authority lists, mint settings and limits, ring-wide reader grants and list approvals.
3. **Pauser:** pauses and resumes the ring.
4. **Co-signer admin:** creates, rescopes and closes co-signer accounts.
5. **Enrollment writer:** sends `EnrollBatch`, the one path into the ring's tracking tree.
6. **Delegate:** moves any note of the ring outside the rules while `ring.delegate` is set. Cleared back to `None` by the admin through `RevokeDelegate`.

The upgrade authority deploys the program. Among ring instructions it signs only `Initialize`, naming the five role keys. By design, `custom-ring` initializes its singleton ring account once under a live BPF loader-v3 upgrade authority (`upgrade_authority_address == Some(authority)`) before operators freeze the deployed binary immutable, blocking initialization front-running on a fresh program ID. Before `Initialize` it can request the auditor key and the records tree from Ring RPC.

Ring RPC signs through separate AWS KMS Ed25519 keys for service attestations, storage updates, co-signatures, relay fees and enrollment batches. It unwraps the auditor secret and the database grant key in memory. One auditor root can derive auditors for many rings on one cluster. Each wrapped secret binds the deployment, cluster and purpose. A single-ring auditor also binds the ring program ID. Ring RPC refuses to start when two signing roles pin the same address or the grant key matches the auditor secret, and its root secret yields auditor keys only.

## Trust Assumptions

1. **Storage authority:** trusted for every policy record. The tree proof verifies the update, not the record. A write the authority signs directly skips every Ring RPC check, the wallet's signature included. The enrollment writer alone submits tracking writes. It can delay an enrollment and cannot change one, since the Storage program checks each owner's consent. No write removes a row.
2. **Policy authority:** trusted to set policy rules, lists, limits and ring-wide grants, and to bind the records. Each other role is trusted for its own control.
3. **Ring RPC:** trusted to protect the auditor key and every proof input a wallet hands it. It is trusted to enforce reader grants and co-signer limits, and to write records as signed. A depositor or the delegate signs the message Ring RPC builds. The ring SDKs sign it only when the quoted fee payer pays and the one instruction is the ring operation the request asked for. Public owners and funders check the published outputs, their tags, each public leg and the SPP external data hash from the sealing wallet. The hash binds the recipient keys and encrypted delivery data to the message they sign. Ring RPC checks no non-exit tag of a frame it relays. A public signer's SDK refuses a non-exit slot under a tag its terms do not name, and item 12 states the delegate's check. With derived keys Ring RPC relays and pays only for a ring whose config names an auditor key it derives, and its rate limits bound what it pays. Replicas share the store and the same service, auditor and co-signer keys. One projection lease owns each ring, and one writer serves each storage authority. Ring RPC holds the auditor key, so it opens the nullifier secret of every enrolled owner and links that owner's spends. Only a note under the zero nullifier key carries no secret, and its sender and the auditor both compute its nullifier.
4. **Curator:** a ring trusts the authority of its one curator tree.
5. **Delegate:** trusted with every member's funds. It moves and withdraws any note of the ring outside the rules, guards, caps and approvals.
6. **Upgrade authority:** trusted to create the ring and to deploy upgrades that keep the program's guarantees. An upgrade can replace every check. Only the operator tools refuse an upgrade over a ring account the new release cannot read.
7. **Key generator:** the ring proving keys come from a single-party setup. Whoever ran it could forge every ring proof.
8. **Revocation timing:** a restrictive update binds on chain the moment the Storage program applies it. A transaction that passed Ring RPC or a relayer before then fails on chain. The apply proof marks an update restrictive when it clears a grant list bit (including `PrivateAllow`), sets a deny list bit (including `PrivateBlock` or `PrivateFrozen`), tightens a guard or bound, or changes an asset limit. Purely permissive `PrivateAllow` additions preserve the 32-root history under grace. A curator's revocation binds as fast as its authority writes it.
9. **Limits:** Ring RPC enforces co-signer limits only on what it co-signs. A co-signer outside Ring RPC enforces none.
10. **Photon, ring indexer and chain RPC:** Photon and the ring indexer that forwards to it are trusted for complete history, the chain RPC for confirmed contents. A balance read observes the service's verified finalized history. No authoritative balance or limit decision reads it, see [reading through Ring RPC](design/audit-and-recovery.md#reading-through-ring-rpc). Ring RPC verifies each record opening under the newest root. While the ring indexer lags that root, Ring RPC's tree-mode reader grant checks, its limit updates and its co-signatures on a deposit, transfer or withdrawal fail.
11. **SPP governance:** trusted to activate the ring and to open its authority rail when SPP does neither at creation.
12. **Delegate message:** before the delegate signs, the ring SDKs open the message's output records and check the move against the request. Each requested payment must match its output kind, owner key, nullifier key, mint and amount. Each ring payment also has a tag, its requested tag or with none its recipient's bootstrap tag. On a confidential frame the payment's slot must publish that tag, and on an anonymous frame some non-exit slot of the frame must. A payment to the source whose change leads the frame sits among that change, and the builder publishes its tag on a change slot. Each ring record must be sealed to its owner's viewing key. Each withdrawal must match its recipient, mint, amount and token program. Every other ring output must return to a requested source. On a confidential frame such an output must publish that source's bootstrap tag. On an anonymous frame the check holds it to no tag. The message carries no deposit, extra leg or data. For a ring delegate, the published nullifiers of notes opened for the requested sources must number `R`, the proven count of spent notes. The SDKs do not choose which of those notes the move spends. Per requested source and mint, the outputs that return to the source total at most the notes of that mint the frame spends from it. A source that spent no note of a mint gets no value of it back, so a spent note always leads a source's sync to its change. A mint's permanent delegate receives an opening for each of the `R` spent notes from the authenticated prepare call. Its SDK rebuilds the input commitments under the requested mint and sources, then checks their order and the real outputs against the SPP private transaction hash. The delegate sees the selected notes and receives no holder nullifier secret.

## Glossary

| # | Term | Type | Definition |
| --- | --- | --- | --- |
| 1 | **Ring note** | UTXO | An SPP note tagged with the ring's id. Only a transaction the ring program signs moves it. |
| 2 | **Default ring** | Note set | SPP notes outside every ring. An exit pays into it. |
| 3 | **Ring account** | Account | The one account that holds a ring's roles, settings, policy and the addresses of its record trees. |
| 4 | **Mode** | Ring setting | A `RingKind`: `AuditOnly`, `Policy`, `Anonymous` or `AnonymousPolicy`. Fixed at creation. Setting a delegate changes no mode. |
| 5 | **Policy ring** | Ring setting | A ring with a rule table. Every transfer proves it inside its one ring proof. An audit-only ring proves the same statement with the policy section switched off. |
| 6 | **Member record** | Tree leaf | One member's list bits and, for an asset, mint settings, in a policy registry. |
| 7 | **Mint settings** | Record fields | An asset's guard threshold, cap, co-sign bound, withdrawal threshold and window limits. |
| 8 | **Records** | Storage tree | The ring's own record tree. |
| 9 | **Curator** | Storage tree | A record tree of any authority that serves some of a ring's lists. A ring has at most one. |
| 10 | **Revision** | Root number | The sequence number of a storage root. A proof names its root by revision, and the program reads that root live from the registry. |
| 11 | **Rail** | Transfer form | How SPP authorizes a spend: owner signer, in-proof owner, hidden owner or delegate. |
| 12 | **Exit** | Output | An output paid to the default ring. Its owner is public. |
| 13 | **Public leg** | Transfer part | A SOL or SPL deposit or withdrawal inside a transfer. Its account, asset and amount are public. |
| 14 | **Enrollment** | Tracking row | An owner's fixed nullifier key, list tag and ciphertext hash in the tracking tree, beside the hash of its current viewing key. The `EnrollmentsApplied` event carries the viewing key and the ciphertext that seals the secret and the salt. `RegisterKey` proves the seal. It lets the auditor link that owner's spends and lets Ring RPC merge its notes and serve the delegate. |
| 15 | **Record update** | Signed request | A signed list of record writes that Ring RPC queues and applies. |
| 16 | **List approval** | Record update | A wallet's policy record update that waits for the policy authority to set the lists it needs. It is separate from enrollment. |
| 17 | **Relay** | Ring RPC operation | Ring RPC proves, co-signs, pays for and sends an operation the wallet requested. |
| 18 | **Shape** | Proof width | The input and output counts of a transfer. SPP has one proving key per shape, and a ring key serves every shape up to its input class. |
| 19 | **Wallet** | User | Holds spending keys and authorizes transfers of its ring notes. |
| 20 | **Reader** | User | Uses granted read access to query decrypted ring activity through Ring RPC. |
| 21 | **Auditor** | Authority | Holds the auditor key and decrypts ring transfers, deposits and merges. It also decrypts each enrolled owner's sealed nullifier secret and list salt. |
| 22 | **Co-signer** | Authority | Signs operations when the ring's co-signer scopes or outflow bounds demand it. |
| 23 | **Delegate** | Authority | Moves any note of the ring with no owner signature and outside the rules. |
| 24 | **Policy authority** | Authority | Sets the ring's rules, lists, mint settings and ring-wide grants. |
| 25 | **Storage authority** | Authority | Signs the updates of one record tree. Ring RPC holds it for the ring's records. |
| 26 | **Upgrade authority** | Authority | Deploys and upgrades the ring program and signs `Initialize`. |
| 27 | **Auditor stream** | Ciphertext | One AES-256-CTR stream per transfer, sealed to the auditor key and proven. It carries the transaction viewing secret, the note count, the entry records on an entry key and each published slot's recipient key. |
| 28 | **Output record** | Ciphertext | One per published slot, the slot's kind, amount, owner key, mint and blinding, sealed to the recipient key the sender supplies. A ring output's record names the zero key by a bit and publishes no other key, and an exit's record carries its key. The proof holds it to the slot's commitment. A non-exit slot's body carries it, and an exit's travels in the auditor message. |
| 29 | **Change** | Output | The output the SDK adds for the sender's remainder. It leads every frame, an SPL change ahead of the SOL change, then each dataless ring output declared to the sender, then every other output in declared order. An anonymous frame carries a zero one in a spare slot when nothing returns. [Discovery](spec/crypto/disclosure.md#discovery) fixes the tag of a change slot. Its record is sealed to the sender's own viewing key. |
| 30 | **Slot tag** | Output field | The owner tag of a published slot. A non-exit slot publishes 8 bytes the sender supplies. A confidential frame takes them from the slot's recipient key. An anonymous frame takes the bootstrap tag, a request tag, the paying wallet's sender tag or random bytes. The bootstrap tag is the recipient's viewing key. An exit publishes its owner key. No proof constrains a non-exit tag. |
| 31 | **Reply metadata** | Ciphertext | An optional unauthenticated claim about the sender, one fixed length per frame. |
| 32 | **Published slot** | Output position | An output position below the frame's count `m`. A compact frame omits every later position. |
| 33 | **Tracking registry** | Storage tree | One ring's tree of enrollments. Its authority alone applies owner-signed writes to it, and a ring's registry has the ring PDA as that authority. |
| 34 | **Tracking floor** | Registry field | The highest tracking revision a private write proved a row or an absence under. A frame that reads a salted list through the registry names no lower tracking revision. |
| 35 | **Note count** | Envelope field | The sealed count `R` of spent notes among the published inputs. The proof names no note position. |
| 36 | **Payload** | Ciphertext | A non-exit slot's application data past its record, under the frame's `HAS_DATA`. No proof constrains it. |
| 37 | **Payment request** | Off-chain text | The `zolana:` text a recipient hands a sender. It names the recipient's static ring address and can name an amount, a mint, a label, a request tag, and on a private-list ring a `list_salt` for self-proved sends. Its query part is unauthenticated. |

## Flows

1. Enrollment and list approval
2. Record updates
3. Deposit
4. Transfer (anonymous, confidential, exit to the default ring, withdrawal)
5. User merge
6. Managed merge
7. Authority transfer
8. Reader access grants and revocation
9. Co-signer limits configuration

## 1. Enrollment and list approval

Every owner that spends a ring note under a nonzero nullifier key enrolls on the ring's tracking registry, on every ring kind. A sender may pay an owner under any nonzero key, and the note spends only once that key is the owner's enrolled one. A note under the zero nullifier key needs no row for its key. By design, a wallet holds a single global `nullifier_secret` matching the SPP specification ([Nullifier Key](../zolana/docs/spec.md#nullifier-key)), so enrollment discloses it to each ring's auditor it enrolls with. An owner's nullifier key, list tag and ciphertext are final on one registry after the first enrollment.

Enrollment uses a two-step `EnrollmentIntent` PDA flow unifying EOA wallets, hardware wallets (standard Solana transaction signing without `signMessage`), and async Squads or Realms DAO PDAs via CPI, requiring no live revision and no writer co-signature.

1. **Owner (Step 1):** builds the enrollment write with its nullifier key, list tag, viewing key, ephemeral key, ciphertext sealing its nullifier secret and list salt to the ring's auditor key, and `RegisterKey` proof, then submits Storage `SubmitEnrollmentIntent`.
2. **Storage program (Step 1):** checks the owner's signature and write fields, verifies the `RegisterKey` proof on chain against the tracking registry's pinned `ring_id` and `auditor_pubkey`, refuses the zero nullifier key and duplicate pending intents, and writes the 258-byte `EnrollmentIntent` PDA at `[b"enrollment_intent", tracking_registry, owner]`. The owner can close an unapplied intent anytime through `CancelEnrollmentIntent`, refunding rent strictly to `intent.payer`.
3. **Enrollment writer (Step 2):** the holder of the ring's `EnrollmentWriter` role reads up to `ENROLLMENT_BATCH = 8` pending `EnrollmentIntent` PDAs, proves the `ApplyEnrollments` batch update (`apply_enrollments_{1,2,4,8}`), and sends ring `EnrollBatch`. Ring `EnrollBatch` calls Storage `ApplyEnrollments` signed by `ring_auth`. Ring RPC acts as writer for the rings its operator names, under a key none of its other jobs uses, within the configured fee budget.
4. **Storage program (Step 2):** validates each `EnrollmentIntent` PDA, hashes each `TrackingEntry` into `chain_end`, verifies the batch proof, updates `TrackingRegistry`, closes every consumed intent PDA refunding rent to `intent.payer`, and emits `EnrollmentsApplied` carrying each applied write without the 192-byte `RegisterKey` proof.
5. **Ring indexer:** projects the tracking tree from `EnrollmentsApplied` events and serves its openings, each with the viewing key and the seal its row commits.

An enrollment grants nothing until an apply places its row under a tracking root. The owner's notes under its key spend from the first root that holds its row. Private lists apply to enrolled owners only, and unenrolled owners read public list keys alone. The `EnrollmentWriter` alone sends `EnrollBatch`, and Storage checks each owner's signature in Step 1. [Tracking](design/records-and-roots.md#tracking)

A wallet rotates its viewing key per ring through the same two-step flow. The owner submits `SubmitEnrollmentIntent` with `kind = ROTATE`, naming the new viewing key, the prior one and the prior sequence number, with no `RegisterKey` proof. `EnrollBatch` applies the intent just like a first enrollment. The apply moves only the viewing key hash of the owner's row, and a rotation for an owner with no row changes nothing. A sender's SDK checks the viewing key of a recipient's address against that hash under the tracking root it proves with, and refuses a stale key.

List approval admits a wallet to lists, and it is separate from enrollment:

1. **Wallet:**
   1. Signs a record update for its own lists.
   2. Names the reader list, or the allow or approval list its ring's rules read from its own records, when it awaits one.
2. **Ring RPC:**
   1. Checks the cluster, the signature, the expiry, and that the wallet writes only its own record and its own grant records.
   2. Holds an update pending list approval until the **Policy authority** approves it or refuses it, or its window ends.
3. **Policy authority:** approves a pending update with its own update that sets every awaited list, and both reach the tree in one root.
4. **Ring RPC:** queues the update, proves the tree update, submits it to the **Storage Program**, and pays fees.
5. **Ring indexer:** projects the applied records and serves their openings.

## 2. Record updates

The **Wallet** writes its own viewing flag and its wallet grants. The **Policy authority** writes the authority lists, the mint settings and ring-wide grants.

1. **Wallet or Policy authority:** signs an update for one cluster, ring and tree, valid until a slot, and sends it to **Ring RPC**.
2. **Ring RPC:**
   1. Checks that the signer may write each entry.
   2. Queues wallet and authority updates in separate batches. An update its list approval joined rides first in its approver's batch.
   3. Sends an authority batch at its next pass, and a wallet batch when it is full, aged or ahead of a queued authority update.
   4. Leaves the grace to the **Storage program**. The apply proof marks a batch [restrictive](design/records-and-roots.md#root-history) when it clears a grant list bit (including `PrivateAllow`), sets a deny list bit (including `PrivateBlock` or `PrivateFrozen`), tightens a guard or bound, or changes an asset limit. Such a batch retires every earlier root. Purely permissive `PrivateAllow` additions and other non-restrictive batches keep the outgoing root valid for the grace period, evicting the oldest kept root over a full 32-root history.
   5. Proves a batch with private owner writes under the private apply key. Every active private write opens the owner's enrolled tracking row (present, nonzero nullifier key, matching list tag) under one root of the pinned tracking registry and writes strictly to `ListKey(owner, list_salt)`. The update names that root's revision. The Storage program reads the root and raises the registry's tracking floor to the revision in the same instruction. A batch naming an unenrolled owner for a private list write fails before the proof.
   6. Refuses a queued authority update once its signer no longer holds the policy role.
   7. Proves each batch and submits it, paying fees.

[The record writer](design/record-writer.md)

## 3. Deposit

A deposit moves SOL or tokens from a wallet's public balance into up to 8 ring notes. The token and amounts are public. It is a transfer that spends no note, every SPP input a dummy, funded by a deposit leg.

**Limit:** one deposit carries at most 3 distinct tokens, the public slots of a transfer key. The SDKs refuse a wider deposit before proving, and the wallet splits it.

1. **Wallet:**
   1. Chooses the token, amount and recipient.
   2. Prepares the deposit notes and seals one record per note.
   3. Sends the deposit request to **Ring RPC** on the deposit relay rail. The funder signs a text that names the cluster, the Ring RPC service, the ring, the funder, each leg's mint and amount, and `deposit_request_digest`, the SHA-256 of `"zolana/ring-rpc-relay-deposit"` and the proof input bytes. No owner signs.
2. **Ring RPC:**
   1. Checks that the ring is active. Refuses a frame with a real input, with two funders, with the fee payer as funder, or with a signature the funder did not make.
   2. Generates the transfer proof. It shows the owner and asset rules hold for each recipient and asset. It also proves each zero-key recipient absent at the accepted tracking root.
   3. Returns the transaction to the **Wallet** for signing.
3. **Wallet:** the funder signs the transaction to authorize the SOL or SPL token transfer.
4. **Ring RPC:**
   1. Co-signs when deposits demand approval.
   2. Pays fees and submits the deposit to the **Ring Program**.
   3. Follows the deposit to confirmation. The recipient's **Wallet** finds its notes by view tag.

Without Ring RPC the **Wallet** reads the records itself, generates the transfer proof, and pays for and submits the deposit.

On every ring each note's record names its owner key, and the transfer proof binds that key to the note's owner commitment. No ring instruction signs SPP's proofless ring deposit.

## 4. Transfer

A unified flow for anonymous and confidential transfers, exits and withdrawals. On every rail the transfer proof holds each live input to the rail's owner rule. It holds each live ring input under a nonzero key to its owner's tracking row. The proof seals the count `R` of spent notes and names no note position. The auditor classifies each published nullifier from its own note index, and `R` checks the count. Each output's record is sealed to the recipient key the sender supplies.

**Variants:**

1. **Anonymous:** a hidden owner signs inside the SPP proof, and public co-owners can sign beside it. The sender stays hidden from chain observers. A recipient stays hidden only when its payment takes a request tag. A payment with no request publishes the low 8 bytes of its recipient's viewing key, see [privacy](design/privacy.md#anonymous-rings). No proof constrains a payload or a non-exit tag, and SPP's external data hash binds their bytes. The discovery guarantee is [Discovery](spec/crypto/disclosure.md#discovery). A sender can attach reply metadata, and a recipient reads it as an unauthenticated claim.
2. **Confidential:** the policy screens the sender and recipients as public inputs. The wallet signs inside the proof, and the signer rail serves one or more owners who send their own transaction.
3. **Exit to the default ring:** some outputs leave the ring to a public owner.
4. **Public withdrawal:** SOL or SPL transfers to one or more accounts, optionally alongside other outputs. On the anonymous rail every withdrawal pays one key. Ring RPC can create the missing token account of an SPL withdrawal.

**Steps:**

1. **Wallet:** takes a quote that names the fee payer and builds the transfer from its own notes. It seals the **Auditor** stream, signs the SPP message hash and sends the proof inputs to **Ring RPC**. It reads no Merkle path and no record.
2. **Ring RPC:**
   1. Verifies the owner's signature.
   2. Reads the required member records and Merkle paths.
   3. Generates the SPP proof and the ring proof.
   4. Co-signs within the limits when the transfer demands a co-signer.
   5. Pays fees, submits the transaction to Solana and follows it to confirmation.

A recipient wallet finds an anonymous note by asking the indexer for its own tags, see [wallet scanning](design/audit-and-recovery.md#wallet-scanning). A payment takes the tag of its payment request, or with none its recipient's bootstrap tag. Without Ring RPC the **Wallet** does step 2 itself and pays from a fee payer it chooses. A demanded co-signer still signs. On the anonymous rail a co-signer must differ from the hidden owner. The payer, a funder, another signer or an exit may name the hidden owner, and such a party exposes it. The SDKs refuse that by default, and a caller can waive it.

A frame publishes `m` output slots up to the key's capacity, and omits the rest as a suffix. A ring output publishes no owner identity, and an exit's owner is public. Every ring program transaction is one inline v1 transaction, with no frame buffer and no lookup table. The SDKs refuse before proving a frame whose transaction passes 4,096 bytes or 64 addresses, or whose SPP CPI data passes 10 KiB. The key catalog in `program-libs/interface/src/proof/key_catalog.rs` fixes each key's input class. The SDKs refuse a wider shape as unkeyed, and the sender merges first. A relayed transfer carries withdrawals only, and a relayed deposit takes the deposit relay rail of [Deposit](#3-deposit). A transfer that spends a note beside a deposit leg goes out in the owner's own transaction, and on an anonymous ring its payer funds the leg.

The table names construction paths, subject to policy, key capacity and frame fit. Direct SDK paths build their own proofs. Hosted paths ask Ring RPC to prove and submit. Public co-owners still sign the transaction. A missing proving key refuses every path.

| Transfer combination | Direct Rust | Direct TypeScript | Hosted Ring RPC | Proof and program boundary |
|---|---|---|---|---|
| Confidential signer, ring or default-ring inputs, optional public co-owners | Yes | Yes | No signer path | SPP verifies public owner signatures. Default-ring inputs select an entry key. |
| Confidential in-proof owner, ring inputs, optional public co-owners | Yes | Yes | Yes | SPP verifies the owner's proof signature and each public co-owner's transaction signature. |
| Confidential in-proof owner with a default-ring input | Refused | Refused | Refused | The ring entry proof permits the input, but the SDK paths refuse it. |
| Anonymous hidden owner, ring inputs, optional public co-owners | Yes | Yes | Yes | Input zero belongs to the hidden owner. Its key is nonzero. Public co-owners sign. |
| Anonymous entry, one owner, default-ring inputs only, no input data | Yes | Yes | Yes | SPP publishes the default-ring owner's identity. An entry key names those inputs to the auditor in entry records. |
| Anonymous entry with public co-owners or input data | Yes | Yes | Yes | The hidden owner cannot mix its own ring and default-ring notes. Public co-owners sign. |
| Anonymous owner mixing its own ring and default-ring inputs | Refused | Refused | Refused | SPP refuses the mixture. Use the public-owner path. |
| Anonymous public owners, ring or default-ring inputs | Yes | Yes | No public-owner path | Every spending owner signs. Default-ring inputs select an entry key. A recipient stays hidden only under a request tag. |
| Delegate, ring inputs, payments or withdrawals | Yes | Yes | Yes | The delegate signs. Policy checks and co-signer demand are bypassed. |
| Delegate with default-ring inputs | Refused | Refused | Refused | The authority proof and key selector require ring inputs. |

The capacity profiles below use one input, a separate payer, one co-signer and one curator, with no application data or replies.

| Rail | Output capacity | Conditions |
|---|---|---|
| Confidential published owner | 8 total slots | Change consumes a slot, leaving at most 7 recipient payments when change is present |
| Anonymous hidden owner | 8 total slots | Change consumes a slot, leaving at most 7 recipient payments when change is present |

The transfer catalog in `program-libs/interface/src/proof/key_catalog.rs` defines 8 proving keys targeting inline 4,096-byte v1 Solana transactions, strictly ascending by `(outputs, inputs)` inside each `(entry, frame_wide)` family, with a maximum output capacity of 8 slots. Narrow non-entry rows (`2_in24`, `2_in32`, `4_in24`, `8_in16`) size tracking pools to `10`, `15`, `12`, and `16` slots (`owners + outputs + 4 withdrawals`), `wide_8_in24` serves up to 32 withdrawals and 13 owners (`42` tracking slots), and entry rows (`entry_4_in8`, `entry_8_in4`, `entry_8_in8`) cover default-ring inputs (`16`, `16`, and `41` tracking slots). The frame size can limit how many outputs fit in one transaction.

The confidential in-proof SDK rail does not accept default-ring inputs. Other combinations require their own frame-fit check. A missing proving key refuses the operation. A supported encoding does not establish that its production key is available.

The SDKs select the largest eligible notes first within the rail's input and tree limits. Selection can refuse a payment even when another note subset fits. The sender can merge notes before another attempt.

## 5. User merge

A merge combines notes of the same wallet, token and ring into one note with their total value, up to 24 at once.

1. **Wallet:** selects the notes and sends them with its nullifier secret to **Ring RPC**. It signs nothing, because the merge proves the nullifier secret. A note under the zero key has no merge.
2. **Ring RPC:**
   1. Checks that the notes are unspent and belong to the same wallet, token, ring and tree.
   2. Generates SPP's merge proof and the ring merge proof. The ring proof seals one record of the output and its seed to the owner's viewing key, and an envelope that opens it to the **Auditor**. It opens the owner's tracking row and binds SPP's output ciphertext to the output's amount and mint. It opens no input.
   3. Pays fees and submits the merge to the **Ring Program**.
   4. Indexes the result.

The SDKs refuse a merge whose payer is the owner under a nonzero key, on any ring mode, since such a payer names the owner to every chain reader. The merge proof admits it. A wallet merges in one of two ways:

- Through a second funded key, with the **Wallet** generating both proofs.
- Through **Ring RPC**, which receives the wallet's nullifier secret.

A confidential wallet with only its owner key can spend its notes through a signer rail transfer. An anonymous wallet can spend them through a public-owner rail transfer. A demanded co-signer still signs.

A merge runs no policy rule and demands no co-signer. The **Auditor** opens the merge envelope, then the record, rebuilds the output from it, and marks the inputs spent through their nullifiers.

## 6. Managed merge

Managed merge is initiated by **Ring RPC** on every ring it audits, in either mode, for a wallet whose tracking enrollment it holds. It combines one wallet's notes of one token toward the wallet's settings.

1. **Wallet:** signs its merge settings for a token: a target note count and a minimum average amount. A zero target revokes them.
2. **Ring RPC:**
   1. When the wallet holds more notes than its settings allow, selects its smallest notes in the tree that holds most of them, up to 24 so that the merge fits one transaction.
   2. Opens the wallet's nullifier secret from its tracking seal with the auditor key and prepares the merged note.
   3. Generates SPP's merge proof and the ring merge proof.
   4. Pays fees and submits the merge through its relay.
   5. Indexes the result.

Ring RPC stores merge settings on any ring, and gives no error where it cannot merge.

## 7. Authority transfer

An authority transfer moves a wallet's funds to recipients within the same ring or to withdrawals, authorized by the permanent **Delegate**.

1. **Delegate:** signs a request naming the source wallets, ring payments and withdrawals, including each mint, recipient and amount. SPL withdrawals also bind their token program when supplied.
2. **Ring RPC:**
   1. Checks that the signer is the ring's delegate, or the live permanent delegate of the one mint every leg names, and that the ring's config names the auditor key Ring RPC holds. A mint's delegate is funded from notes of that mint alone.
   2. Opens the source's nullifier secret from its tracking seal, or takes zero under the zero key, and checks it against the source's nullifier key.
   3. Funds the payments from the source's notes and returns the change to the source.
   4. Generates the SPP proof and the ring proof, the inputs' tracking rows and the outputs' key rule included.
3. **Delegate:** checks the message against its request, see trust assumption 12, then signs the transaction.
4. **Ring RPC:** pays fees, submits the transfer to the **Ring Program** and indexes the result. The delegate rail demands no co-signer.

A **Delegate** can generate the proofs and send the move without Ring RPC. It reads the source's nullifier secret and openings through `getDelegateNotes`, which Ring RPC answers only to the ring's configured delegate.

## 8. Reader access grants and revocation

The **Policy authority** grants and revokes **Reader** access across the ring. A **Wallet** grants and revokes access to its own activity.

1. **Policy authority or Wallet:** signs a grant or revocation and sends it to **Ring RPC**. It names the ring, the **Reader**'s key and, for a wallet grant, the wallet.
2. **Ring RPC:**
   1. In tree mode, writes it as a record update, see Flow 2.
   2. In database mode, verifies the signature and stores the grant sealed under its grant rows key. The grant with the newest signed timestamp holds.
3. **Reader:** signs a read request with its wallet key or passkey.
4. **Ring RPC:** verifies the signature and an active grant, then returns the permitted activity.
   1. A ring-wide grant covers every wallet.
   2. Wallet scope admits the sender of an anonymous transfer, a confidential spender and the owner of an output, and returns only that wallet's view.
   3. A confidential spender is an owner signer or the in-proof owner, and it sees every output, payload error and withdrawal of its transfer.
   4. Signing or paying the fee alone admits no wallet.

A revoked reader keeps what it already read.

## 9. Co-signer limits configuration

The **Policy authority** configures the limits applied by the **Co-signer** that Ring RPC runs.

1. **Policy authority:** sets, updates or removes each asset's sender, volume, deposit and withdrawal caps and their windows, in a record update.
2. **Ring RPC:**
   1. Refuses a cap without its window, a window without its cap, a window past its bound, and limits for an asset with no record. Limits for a new asset go in an update submitted after the one that creates its record lands.
   2. Applies the update as Flow 2 does.
3. **Ring RPC**, before each co-signature:
   1. Reads the limits under the records' newest root.
   2. Reserves the operation's flows and signs only when every limit holds.
   3. Keeps the reservation at confirmation and frees it on failure or expiry.
   4. Refuses to co-sign when it cannot read the limits.

The **Ring Program** checks only the required co-signer signature, never the limits. A limit binds only the operations the ring requires co-signing for. [Co-signing](design/co-signing.md)

## Instructions

### Ring Program

1. `Initialize`: creates the singleton ring account with the five role keys and the immutable auditor key. It creates the ring's tracking registry through the Storage program, binds the records, and on a policy ring pins the rule table. It registers the ring with SPP. It refuses a records registry whose ring id differs from the executing ring's. By design, the live BPF loader-v3 upgrade authority signs `Initialize` once before operators freeze the binary immutable.
2. `UpdatePolicy`: replaces the rule table, repoints one list's source, or rebinds the records to a registry of the executing ring. Its trailing accounts are the registries the write names, then every other registry a private list of the resulting account reads, matched by address. It refuses a salted source of another ring and stores nothing on a refusal. The policy authority signs.
3. `UpdateAuthority`: hands one role to a new key. The admin and the new key sign.
4. `SetPaused`: pauses or resumes the ring in SPP. The pauser signs.
5. `SetCoSigner`: creates a co-signer account or changes its scope. The co-signer admin and the payer sign.
6. `ClearCoSigner`: closes a co-signer account to a rent recipient. The co-signer admin signs.
7. `SetDelegate`: sets `ring.delegate` when none is set. It changes no mode and needs no policy. The admin and the delegate sign.
8. Tag 58 is unassigned. A deposit is a `Transfer` that spends no note.
9. `Transfer`: verifies the one ring proof before SPP CPI. Its statement carries the audit, `has_delegate` (`ring.delegate().is_some()`), the tracking root and the policy section under the ring's written policy hash. It also carries `approval_mask` under the thresholds of the ring's own records. The payer signs. On the signer rail each input owner also signs. On the in-proof rail the owner the frame names signs inside the SPP proof, and each other owner of the run signs the transaction. The proof holds every input to one of them. On the anonymous rail each public co-owner signs. Each co-signer the demanded classes need and each deposit leg's funder also sign. A program owner's PDA signs through its program's CPI. A co-signer pair that names `[co_signer_record, instructions_sysvar]` reads an `ApproveTransfer` of that record in place of the signature.
10. `AuthorityTransfer`: as `Transfer` on the authority rail, on a confidential or an anonymous ring. It reads no policy root, sets no approval bit, demands no co-signer and takes no deposit leg. The delegate and the payer sign. A signer other than `ring.delegate` names a Token-2022 mint whose `PermanentDelegate` it is, independently of `ring.delegate()`, and the proof binds `delegate_asset` to hold every live input and output strictly to that mint.
11. `Merge`: verifies the ring merge proof before SPP CPI. Its statement carries the output hash, the first nullifier, the ring id, the auditor and ephemeral keys and the sealed envelope and record. It also carries the payer, the tracking root and SPP's output ciphertext. The payer signs. No co-signer signs.
12. `ApproveTransfer`: tag 65, accounts `[ring, co_signer_record, co_signer]`. It approves the `Transfer` call of one position and digest, counts no calls and writes nothing. Its data names the top-level position of the instruction that makes the call, and the SHA-256 digest of the call's program id, data and ordered accounts. The program refuses it below the top level. The record's co-signer signs.
13. `EnrollBatch`: tag 66, accounts `[writer, ring, ring_auth, tracking_registry, storage_program, (intent_i, payer_i) * count]` for 1 to 8 pending intents. It forwards `[tag=7] || ApplyEnrollmentsIxData` to Storage `ApplyEnrollments` under the ring PDA's signature. It refuses a tracking registry other than the one the ring account binds. The enrollment writer signs.
14. `RevokeDelegate`: tag 67, no instruction data, accounts `[admin, ring]`. Clears `ring.delegate` back to `None` and refuses with `DelegateDisabled` when already `None`. Activates delisted-asset withdrawal and exit escape and leaves Token-2022 `PermanentDelegate` unaffected. The admin signs.

### Storage Program

1. `Initialize`: creates a policy registry at an address only its creator can take, with the empty root. Its grace, ring id and tracking registry pin are final. The creator becomes the authority.
2. `Update`: applies 1 to 16 writes with a proof of the tree update. The proof binds whether the batch is restrictive, and a restrictive batch retires every earlier root. Purely permissive `PrivateAllow` additions and other non-restrictive batches keep the outgoing root valid for the grace period and evict the oldest kept root from a full 32-root history. A write to a private list is a private write, unless it names an asset whose mint hashes to its member. A batch with a private write proves under the private apply key. That proof opens each private write's enrolled tracking row (`row.Present == 1`, nonzero `nullifier_pk`, matching `list_tag`) under the pinned tracking registry's root at the revision the update names. It holds the written key strictly to `Poseidon(CRPL, member, list_salt)`. The program refuses a private write on a registry with no tracking pin. It raises the tracking floor to that revision with the new root. The authority signs.
3. `UpdateAuthority`: hands the registry to a new authority. Both keys sign.
4. `ApplyEnrollments`: tag 7, accounts `[authority, tracking_registry, storage_program, (intent_i, payer_i) * count]` (at most 19 accounts for `ENROLLMENT_BATCH = 8`). Applies 1 to 8 `EnrollmentIntent` PDAs to the tracking tree with an `ApplyEnrollments` proof (`apply_enrollments_{1,2,4,8}`). The registry's authority signs (`ring_auth` via ring `EnrollBatch`). Validates each intent PDA, hashes each `TrackingEntry` into `chain_end`, verifies the batch proof, updates `TrackingRegistry`, closes every consumed intent PDA refunding rent to `intent.payer`, and emits `EnrollmentsApplied` without the 192-byte `RegisterKey` proof. Every retired root keeps its full grace, and an apply over 128 unexpired roots fails with `RootHistoryRetained`.
5. `OwnerGrant`: grants or revokes one reader's access to a program owner's activity. The owner signs, a program through CPI, and the payer funds the account.
6. `InitializeTracking`: creates a tracking registry under a signing creator, with its final ring id and immutable auditor key. Ring `Initialize` creates the ring's own through CPI signed by its ring PDA, and binds its address.
7. `SubmitEnrollmentIntent`: tag 11, accounts `[payer, owner, tracking_registry, intent, system_program]`. Verifies `owner` signature, write fields, and for `ENROLL` the `RegisterKey` proof on chain against `tracking_registry.{ring_id, auditor_pubkey}`, refusing zero `nullifier_pk` and duplicate pending intents, then creates the 258-byte `EnrollmentIntent` PDA at `[b"enrollment_intent", tracking_registry, owner]`. Works identically for EOA wallets, hardware wallets, and async Squads or Realms CPI.
8. `CancelEnrollmentIntent`: tag 12, accounts `[owner, payer, tracking_registry, intent]`. Verifies `owner` signature, intent PDA derivation, and `payer == intent.payer`, closes `intent`, and refunds rent strictly to `payer`.

## Design decisions

1. Records live in Storage program trees, and the ring account binds their addresses. Every root reader takes the registry accounts and reads their roots live, so a revocation binds on chain the moment storage applies it.
2. The Storage program verifies each first enrollment's `RegisterKey` proof on chain in `SubmitEnrollmentIntent` and each tree update proof in `Update` and `ApplyEnrollments`. Ring RPC checks the signatures of policy record updates off chain. No false seal reaches a tracking row.
3. No permanent account exists per enrolled owner. Pending writes live in temporary 258-byte `EnrollmentIntent` PDAs closed when `ApplyEnrollments` consumes them, refunding rent to `payer`. Each `EnrollmentsApplied` event carries the applied writes without the 192-byte proof, so the tracking tree and every sealed secret rebuild from events alone. A reader accepts a seal only when it hashes to the ciphertext hash of a row under the tracking root.
4. An enrolled nullifier key, ciphertext and list tag are final, and a later rotation moves only the viewing key hash. No later write can redirect an owner's seal, and a viewing key rotation touches one ring.
5. The program retires all 32 earlier policy roots only for a batch whose apply proof marks it restrictive (clearing a grant list bit including `PrivateAllow`, setting a deny list bit including `PrivateBlock` or `PrivateFrozen`, tightening a guard or bound, or changing an asset limit). Permissive `PrivateAllow` additions and wallet writes preserve the 32-root history under grace. A kept root reads no policy field more permissively than the newest root, so it admits no transfer the newest refuses.
6. Authority and wallet writes never share a batch, except an update its list approval joined. After proving, the writer checks each update's expiry and any required policy role before signing. An invalid member prevents submission of the batch. Later expiry or role rotation does not revoke an already signed transaction.
7. An update pending list approval waits within a bounded window under rate limits, with no cap on pending updates. A cap would let spam lock list approval out.
8. The config and the policy are one ring account. A transfer loads fewer accounts.
9. Five role keys and the delegate replace the single Config Authority, and one key may hold several roles. A stolen key other than the admin key reaches only the controls of the roles it holds.
10. Ring RPC pins a separate KMS signing address per role. A compromised signing key exposes one job. The root secret opens audit records for every ring that uses a derived auditor from that root.
11. Each co-signer has its own account. A transaction carries a co-signer for each demanded class, and one co-signer may cover several. A ring can then keep separate outflow and withdrawal approvers. The hot path loads each co-signer account by owner and discriminator.
12. Co-signer limits live per asset in the asset record, each cap with its own window. The tree already serves per-asset data under a root the program reads.
13. Co-signing fails closed when Ring RPC cannot read the limits or the asset has no record. Either would otherwise read as no limits.
14. Ring RPC relays and pays for every wallet operation except a transfer that spends a note beside a deposit leg, or an operation that needs an outside co-signer. A deposit relays on its own rail, where the funder signs the deposit request and no owner signs. A relayed wallet never fetches a Merkle path.
15. The confidential in-proof rail proves on SPP's anonymous rail, and admits signing co-owners beside the in-proof owner, as SPP does. The transfer proof holds every input to the in-proof owner or an owner of the signed run. It follows the maintainer's suggestion and keeps no new SPP circuit.
16. Both confidential owner rails stay. The program admits an entry key on every rail but the delegate's. The SDKs refuse a default-ring input on the in-proof rail, and a hidden owner's ring notes beside its own default-ring note.
17. This repository never refactors zolana circuits. They are audited, and a source change reopens the audit.
18. By design, recipient viewing keys `V_i` stay unbound to the intended recipient inside the circuit. The transfer statement binds each output record and, through the auditor stream, each slot's `V_i`. Encrypting to a wrong `V_i` strands only the sender's payment like a burn while remaining recoverable through authorized auditor fallback. One record per output serves the recipient and the auditor.
19. A deposit proves on a transfer key and opens the curator root. Curator asset lists then admit deposits.
20. The SDKs refuse a merge whose payer is the owner under a nonzero key, on every ring. The merge circuit admits it, and such a payer names the owner.
21. Every ring merge proves one record of its output and the seed, sealed to the owner's viewing key, and an envelope that opens it to the auditor. Both stay in the ring instruction, since SPP's merge data has no free output field. SPP's proof ties every input to that owner, asset and sum, so the ring proof opens no input and one ring key serves every width.
22. A deployment keeps reader grants in one store. Every read checks one source of truth.
23. A passkey reader's record is keyed by a hash of its tagged key. Ed25519 and passkey readers share one record space.
24. Wallet scope admits the anonymous sender, a confidential spender and the owner of an output. A key that only signs or pays is no party to the transfer.
25. Replicas with the same co-signer key share one store. Asset locks serialize admission, and each signature reserves once. Different signing keys have separate reservations and cannot share one message allowance. Projection writes require the ring lease. Record writers remain single per storage authority.
26. `auditor_pubkey` is immutable by design for the ring's life, and rotating an auditor requires deploying a new ring. No instruction migrates an older ring layout, and an enrolled owner's nullifier key, ciphertext and list tag stay final in its ring's one tracking registry.
27. `Initialize` creates the ring account, binds the records and registers the ring with SPP in one instruction under the live BPF loader-v3 upgrade authority. Operators freeze the binary immutable only after `Initialize` succeeds, preventing initialization front-running. No half-created ring exists.
28. The ring's authority creates and pays for the ring's records tree under Ring RPC's storage authority, Ring RPC signs that one creation as its creator, and `Initialize` binds it. The program accepts any storage registry of this ring as the records, so whoever binds them picks the records writer. A tree written outside Ring RPC skips its checks.
29. One Poseidon schedule under a 9-byte label keys every ring stream, the merge record included.
30. Every published slot has one record in its own output data, an exit's in the auditor message, and the statement chains the records. The record proves `data_hash` and `ring_data_hash`, and a clear frame bit proves that hash zero on every slot. Each chain cell is tagged with the slot's exit claim. The payload holds application data only, so a lost payload loses the data and not the commitment. The auditor stream holds the envelope and one recipient key per slot, and no counter serves two regions.
31. The transfer catalog defines 8 proving keys targeting inline 4,096-byte v1 Solana transactions, strictly ascending by `(outputs, inputs)` inside each `(entry, frame_wide)` family, with narrow tracking pools sized to `10`, `15`, `12`, and `16` slots (`owners + outputs + 4 withdrawals`) and a maximum output capacity of 8 slots.
32. Enrollment uses the two-step `EnrollmentIntent` PDA flow (`SubmitEnrollmentIntent`, `CancelEnrollmentIntent`, `ApplyEnrollments` up to `ENROLLMENT_BATCH = 8` intents per batch). EOA wallets, hardware wallets without `signMessage`, and async Squads or Realms CPI all submit `SubmitEnrollmentIntent` with no live revision and no writer co-signature. The enrollment writer decides when a pending intent lands and never alters its content. Storage verifies `RegisterKey` in Step 1 before storing an `ENROLL` intent, so every inserted tracking row reflects a verified enrollment.
33. Enrollment lives in a tracking tree apart from the policy registry, because one tree would make enrollment and revocation race on one revision. A curator reads list bits and can use the ring's own registry.
34. By design, `sender_memo` carried in `reply_metadata` is unauthenticated and never establishes a verified sender identity. On an anonymous ring the CLI's `transfer` sends the sender's reply by default where the transfer fits with it, and `transfer --no-reply` leaves it out. An SDK caller names the reply per payment, and no SDK path adds one. The mandatory record names neither sender nor memo.
35. On-chain co-signing uses separate Ed25519 `CoSigner` accounts independent of the immutable X25519 `auditor_pubkey`. By design, off-chain `ring-cosigner` reads `ring-audit` decryptions opened under the auditor key to derive each owner's debit and enforce per-owner caps and window limits. Client-sent openings would widen what the co-signer learns.
36. A note under the zero nullifier key needs no enrollment. A zero-key transfer output requires owner absence at the accepted tracking root. A retained root can prove absence during the enrollment grace period. An old zero-key note stays spendable after enrollment, and no merge takes it. Readers mark a zero-key note `exposed_if_spent`, and automatic selection leaves it out.
37. By design, a payment with no payment request publishes a static `bootstrap_tag` (the low 8 bytes of the recipient's `viewing_u`), enabling zero-coordination discovery. Recipient hiding on anonymous rings uses payment requests carrying a fresh request tag. A slot's discovery tag is an unproved hint. A wrong tag hides a note from its recipient's sync unless another read returns its transaction, and a full scan reads no tag.
38. Private lists apply strictly to enrolled owners. Every active private owner write proves the owner's enrolled row (`row.Present == 1`, nonzero `nullifier_pk`, matching `list_tag`) under one tracking root, writes strictly to `ListKey(owner, list_salt)`, and raises the source's tracking floor to that root's revision in the same instruction. Unenrolled owners read public list keys only. Static `RingAddress` carries no `list_salt`. On a private-list ring, Ring RPC injects an enrolled recipient's `list_salt` privately inside relayed prover witnesses, self-proved sends to another user carry `list_salt` inside interactive payment requests, and enrolled users always self-prove exits and withdrawals offline using their own `list_salt`.
39. The envelope seals the note count `R` and no note position. The ring's inputs hold SPP's spent notes in note order, and the proof takes the address chain as a private witness the shared `private_tx_hash` checks. The auditor classifies each nullifier from its own index, and `R` checks the count.
40. No statement element counts a signer's outputs. The SDKs sign for a relayed signer only after every published output opens to it.
41. A program owns ring notes under its PDA and spends them by CPI into `Transfer`. A policy lists the PDA as a member like a wallet, so the ring program has no hook for programs.
42. Vouching is enabled unconditionally by design on every policy ring (`Allow` and `PrivateAllow` only). The voucher passes every sender rule itself, never bypasses deny lists, and has its Ed25519 key encrypted to the auditor inside the auditor stream.
43. By design, a Token-2022 mint's `PermanentDelegate` invokes `AuthorityTransfer` independently of `ring.delegate()`, bypassing ring policy rules, caps, and co-signing, scoped strictly to its own mint through `delegate_asset`. When `ring.delegate()` is `None` (`has_delegate = false`), owner rails allow delisted-asset withdrawal and exit-only escape (exits and public withdrawals exempt from `Subject::Asset` rules, ring inputs exempt from unconditional asset rules, ring outputs and default-ring entry inputs still screened). `RevokeDelegate` lets the admin clear `ring.delegate` back to `None` without affecting Token-2022 `PermanentDelegate`.
44. By design, a wallet holds a single global `nullifier_secret` matching the SPP specification ([Nullifier Key](../zolana/docs/spec.md#nullifier-key)). A wallet seeking unlinkability across rings uses a distinct keypair per ring.

## Notes

1. Anonymity holds only under the conditions in [privacy](design/privacy.md). A confidential ring publishes its sender and each recipient's viewing key.
2. An anonymous transfer cannot create an address.
3. The admin can clear `ring.delegate` back to `None` with `RevokeDelegate`. An enrolled nullifier key, ciphertext and list tag are final.
4. A paused ring, or one SPP governance has not activated, moves no note.
5. A tracking registry keeps `TRACKING_ROOT_HISTORY = 128` roots, and every retired root serves its full `TRACKING_GRACE_SLOTS = 750` slots. That caps tracking throughput at 128 applies per `TRACKING_GRACE_SLOTS` window (up to `128 * 8 = 1,024` enrollment or rotation intents at full `ENROLLMENT_BATCH = 8`). An apply that would evict an unexpired root fails with `RootHistoryRetained` (9037), and pending intents wait until the oldest root expires. A rotation is a write of a batch and moves the root as an enrollment does. A proof under a served tracking root therefore stays valid for the grace, and enrollment waits under sustained apply load.

## Open questions for the maintainer

2. Ring RPC pays fees and token account rent with no charge. Which fees does the policy authority set, and who charges the relay fee?
3. SPP reads an output's encryption scheme byte as its exit marker. Should SPP carry an explicit exit marker in the output data instead?
5. Does this scope fit the two-week audit, and what moves out if it does not?
7. A ring reads lists from one curator. Is one enough?
10. An enrolled nullifier key cannot change once its tracking row exists. Should a wallet be able to rotate it?
11. Roots are read live from the storage registries, so a policy transfer passes the ring account plus one or two registry accounts. Do you accept this over your question 3.1, which syncs roots into the policy account?
