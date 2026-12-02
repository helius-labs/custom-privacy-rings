import type { Address, MessagePartialSigner } from "@solana/kit";

import type { Bytes32 } from "@heliuslabs/spr/interface";
import { addressBytes, copyBytes, indexerScalars, U64_MAX } from "@heliuslabs/spr/internal";

import { RingError } from "../../protocol/error.js";
import { mintPolicyWrite, type MintPolicy } from "../../protocol/membership/mint-policy.js";
import { checkMember } from "../../protocol/membership/member-opening.js";
import { memberOfTag, publicMember, type Member } from "../../protocol/membership/policy.js";
import { signRecordUpdate } from "../../protocol/ring-rpc/record-update.js";
import type {
  RecordUpdateEntry,
  SubmitRecordUpdateRequest,
} from "../../protocol/ring-rpc/ring-rpc-types.js";
import {
  checkWriter,
  listBits,
  listMask,
  listWrite,
  type ListWrite,
} from "../../protocol/membership/record-writes.js";

/** The writer refuses the update after `validUntilSlot`. */
export interface RecordUpdateTarget {
  /** The cluster the writer serves. */
  readonly genesisHash: Bytes32;
  readonly ringProgramId: Address;
  /** The ring's own `StorageRegistry`. */
  readonly registry: Address;
  readonly validUntilSlot: bigint;
}

/** Rust `WalletRecordUpdate`, signed by the wallet, every entry names the wallet. */
export class WalletRecordUpdate {
  readonly #target: RecordUpdateTarget;
  readonly #wallet: Address;
  readonly #member: Member;
  #entries: readonly RecordUpdateEntry[] = Object.freeze([]);

  constructor(input: RecordUpdateTarget & Readonly<{ wallet: Address }>) {
    this.#target = checkedTarget(input);
    const walletBytes = checkedAddressBytes(input.wallet, "wallet");
    this.#wallet = input.wallet;
    this.#member = memberOfTag(walletBytes);
  }

  withLists(write: ListWrite): WalletRecordUpdate {
    const lists = listWrite(write);
    checkWriter(lists, "member");
    return this.#with({
      kind: "write",
      mintPolicy: null,
      member: indexerScalars.hash(publicMember(this.#member)),
      mask: listMask(lists),
      value: listBits(lists.set),
    });
  }

  entries(): readonly RecordUpdateEntry[] {
    return this.#entries;
  }

  async sign(wallet: MessagePartialSigner): Promise<SubmitRecordUpdateRequest> {
    if (wallet.address !== this.#wallet) throw invalid("Signer");
    return signEntries(this.#target, this.#entries, wallet);
  }

  #with(entry: RecordUpdateEntry): WalletRecordUpdate {
    const next = new WalletRecordUpdate({ ...this.#target, wallet: this.#wallet });
    next.#entries = Object.freeze([...this.#entries, Object.freeze(entry)]);
    return next;
  }
}

/** Rust `AuthorityRecordUpdate`, signed by the policy authority, a write may name any record. */
export class AuthorityRecordUpdate {
  readonly #target: RecordUpdateTarget;
  readonly #authority: Address;
  #entries: readonly RecordUpdateEntry[] = Object.freeze([]);

  constructor(input: RecordUpdateTarget & Readonly<{ authority: Address }>) {
    this.#target = checkedTarget(input);
    checkedAddressBytes(input.authority, "authority");
    this.#authority = input.authority;
  }

  /** `member` is any record key, an owner's `publicMember` or an asset. */
  withWrite(member: Member, write: ListWrite): AuthorityRecordUpdate {
    const lists = listWrite(write);
    checkWriter(lists, "authority");
    return this.#with({
      kind: "write",
      mintPolicy: null,
      member: indexerScalars.hash(checkMember(member)),
      mask: listMask(lists),
      value: listBits(lists.set),
    });
  }

  /** Replaces all mint settings, zero values clear them. */
  withMintPolicy(member: Member, mintPolicy: MintPolicy): AuthorityRecordUpdate {
    mintPolicyWrite(mintPolicy);
    return this.#with({
      kind: "write",
      mintPolicy: Object.freeze({ ...mintPolicy, limits: Object.freeze({ ...mintPolicy.limits }) }),
      member: indexerScalars.hash(checkMember(member)),
      mask: 0n,
      value: 0n,
    });
  }

  entries(): readonly RecordUpdateEntry[] {
    return this.#entries;
  }

  /** The writer refuses a signer other than the policy authority. */
  async sign(authority: MessagePartialSigner): Promise<SubmitRecordUpdateRequest> {
    if (authority.address !== this.#authority) throw invalid("Signer");
    return signEntries(this.#target, this.#entries, authority);
  }

  #with(entry: RecordUpdateEntry): AuthorityRecordUpdate {
    const next = new AuthorityRecordUpdate({ ...this.#target, authority: this.#authority });
    next.#entries = Object.freeze([...this.#entries, Object.freeze(entry)]);
    return next;
  }
}

function signEntries(
  target: RecordUpdateTarget,
  entries: readonly RecordUpdateEntry[],
  signer: MessagePartialSigner,
): Promise<SubmitRecordUpdateRequest> {
  if (entries.length === 0) throw invalid("Empty");
  return signRecordUpdate(
    {
      registry: target.registry,
      update: Object.freeze({
        genesisHash: indexerScalars.hash(
          copyBytes(target.genesisHash, 32, "genesisHash") as Bytes32,
        ),
        ring: target.ringProgramId,
        entries,
        validUntilSlot: target.validUntilSlot,
        awaitedLists: 0n,
      }),
    },
    signer,
  );
}

function checkedTarget(input: RecordUpdateTarget): RecordUpdateTarget {
  if (
    typeof input.validUntilSlot !== "bigint" ||
    input.validUntilSlot < 0n ||
    input.validUntilSlot > U64_MAX
  )
    throw invalid("ValidUntilSlot");
  let genesisHash: Bytes32;
  try {
    genesisHash = copyBytes(input.genesisHash, 32, "genesisHash") as Bytes32;
  } catch (cause) {
    throw new RingError("RING_RECORD_UPDATE_INVALID", {
      details: { reason: "GenesisHash" },
      cause,
    });
  }
  checkedAddressBytes(input.ringProgramId, "ringProgramId");
  checkedAddressBytes(input.registry, "registry");
  return Object.freeze({
    genesisHash,
    ringProgramId: input.ringProgramId,
    registry: input.registry,
    validUntilSlot: input.validUntilSlot,
  });
}

function checkedAddressBytes(value: Address, field: string): Uint8Array {
  try {
    return addressBytes(value, field);
  } catch (cause) {
    throw new RingError("RING_RECORD_UPDATE_INVALID", { details: { reason: field }, cause });
  }
}

function invalid(reason: string): RingError {
  return new RingError("RING_RECORD_UPDATE_INVALID", { details: { reason } });
}
