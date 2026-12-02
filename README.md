# Custom rings

A custom ring is a Solana program enforcing compliance rules and mandatory audit encryption over zolana shielded UTXOs tagged with its program ID. The Solana Privacy Program (SPP) moves a ring UTXO only on instructions signed by the ring program's `ring_auth` PDA. Ring transfers prove auditor decryption of all outputs, and policy rings enforce pinned rule tables inside the same Groth16 proof. Confidential mode hides amounts and mints, and anonymous mode also hides senders and request-tagged recipients.

## Split with zolana

- `zolana/` (SPP) holds UTXOs, token vaults, state trees, and nullifiers, requiring `ring_auth` on ring instructions.
- `programs/custom-ring` checks ring proofs, roles, co-signers, and delegates, then invokes SPP as `ring_auth` over unmodified SPP circuits.
- `programs/storage` maintains policy record trees, per-ring tracking registries, `EnrollmentIntent` PDAs, and `OwnerGrant` accounts.
- `prover/` builds the zolana prover with the 24 custom-ring circuits registered beside SPP circuits.
- `services/` runs `ring-indexer` (Merkle openings + Photon forwarding) and `ring-rpc` (audit history, relaying, record and enrollment writing, co-signing, managed merges).
- Cross-repo changes land in `zolana` first, then `just zolana-bump <commit>` advances the submodule pin.

## Documentation

- [Protocol specification](docs/spec.md) defines accounts, encodings, cryptography, proofs, and the privacy guarantee matrix.
- [Design decisions and limitations](docs/design.md) explains architectural choices, rejected alternatives, and system limits.
- [Ring RPC reference](services/ring-rpc/README.md) documents JSON-RPC methods, KMS custody, rate limits, and error codes.
- [TypeScript SDK](sdk-libs/ts/README.md) documents `@heliuslabs/zolana-custom-rings` setup and entry points.

## Build and test

```bash
git clone --recursive https://github.com/helius-labs/zolana-custom-rings.git
just fetch-custom-ring-keys
just check-all && just test-hermetic
```

The build needs the Rust and Solana toolchains pinned in `zolana/`, the Go version in `prover/go.mod`, and `just`. Validator suites (`just test-custom-ring-validator`) also need Node from `package.json`, `jq`, and `curl`.

## Trust limits

- The upgrade authority can replace ring program checks until operators freeze the binary.
- The auditor decrypts ring UTXOs and links enrolled spends across rings, and cannot spend without a delegate role.
- `auditor_pubkey` stays fixed after `Initialize`.
- A paused or unactivated ring moves no UTXO.
