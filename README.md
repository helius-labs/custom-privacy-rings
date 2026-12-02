# Custom Rings

A custom ring is a Solana program that enforces compliance rules and auditability on zolana shielded UTXOs tagged with its program ID. The Solana Privacy Program (SPP) moves a ring UTXO only on an instruction the ring program signs. Every ring transfer proves that the ring auditor opens every output, and policy rings prove their pinned rule table inside the same proof. Confidential mode conceals amounts and mints, and anonymous mode conceals senders and request-tagged recipients as well.

## Split with zolana

- **SPP (`zolana/`).** Holds UTXOs, token vaults, state trees, and nullifiers, and verifies SPP proofs. Its ring instructions require `ring_auth` to sign.
- **Ring program (`programs/custom-ring`).** Checks ring proofs, role signers, and co-signers, then calls SPP as `ring_auth`. It depends on zolana libraries without modifying audited SPP circuits.
- **Storage program (`programs/storage`).** Maintains policy record trees, per-ring tracking registries, pending `EnrollmentIntent` PDAs, and `OwnerGrant` accounts.
- **Ring prover (`prover/`).** Builds the zolana prover binary with the 24 custom-ring circuits registered alongside SPP circuits.
- **Services (`services/`).** `ring-indexer` projects policy and tracking trees and forwards other JSON-RPC calls to Photon. `ring-rpc` holds `auditor_sk` and runs optional record writing, relay, co-signing, managed merges, and enrollment batching.
- **Pin updates.** Changes spanning both repositories land in `zolana` first, then `just zolana-bump <commit>` advances the submodule pin.

## Documentation

- [Protocol specification](docs/spec.md) defines normative accounts, instruction layouts, cryptography, proofs, flows, and the privacy guarantee matrix.
- [Design decisions and limitations](docs/design.md) explains architectural choices, rejected alternatives, and system boundaries.
- [Ring RPC JSON-RPC reference](services/ring-rpc/README.md) documents JSON-RPC methods, KMS custody, rate limits, and error codes.
- [TypeScript SDK](sdk-libs/ts/README.md) describes `@heliuslabs/zolana-custom-rings` setup and entry points.

## Build and test

```bash
git clone --recursive https://github.com/helius-labs/zolana-custom-rings.git
just fetch-custom-ring-keys
just check-all && just test-hermetic
```

The build requires the Rust and Solana toolchains pinned by `zolana/`, the Go version in `prover/go.mod`, and `just`. Validator suites (`just test-custom-ring-validator`) also require the Node version in `package.json`, `jq`, and `curl`.

## Operator quickstart

1. Provision one AWS KMS Ed25519 key per role (`program`, `upgrade_authority`, `admin`, `policy`, `pauser`, `cosign_admin`, `enrollment_writer`). Confirm the Ring RPC signing key out of band.
2. Run `zolana-ring new <name> --operator-manifest ./operator.json` to create `ring.toml`.
3. Fund `upgrade_authority` and run `zolana-ring deploy` to deploy the ring program.
4. Fund `policy` and run `zolana-ring init` to create `RingPolicy`, bind `auditor_pubkey` and storage registries, pin the policy, and register with SPP.
5. Transact through `zolana-ring`, `sdk-libs/client`, or `@heliuslabs/zolana-custom-rings`.

## Threat and limits

- The upgrade authority can replace every check in the ring program until operators make the binary immutable.
- The auditor can open every ring UTXO and link enrolled spends, but cannot move funds without a separate delegate role.
- `auditor_pubkey` is immutable after `Initialize` and cannot rotate on an existing ring.
- A paused ring, or a ring that SPP governance has not activated, moves no UTXO.
