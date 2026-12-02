import { ed25519 } from "@noble/curves/ed25519.js";
import { getBase58Decoder, getBase58Encoder, type MessagePartialSigner } from "@solana/kit";

import type { Address, Bytes32, Signature } from "@heliuslabs/spr/interface";
import {
  U64_MAX,
  ZERO_32,
  addressBytes,
  bigIntBytes,
  hashBytes,
  indexerScalars,
  poseidon,
} from "@heliuslabs/spr/internal";

import { RingDomain, domainField } from "../../crypto/derivation/ring-domain.js";
import { ringIdField } from "../../crypto/derivation/ring-stream.js";
import { signMessage } from "./read-signer.js";
import { AUTHORITY_WRITABLE_LISTS, MEMBER_WRITABLE_LISTS } from "../membership/record-writes.js";
import { RingError } from "../error.js";
import type { RecordWrite } from "../membership/member-registry.js";
import { checkMember, writeChain } from "../membership/member-opening.js";
import { mintPolicyWrite } from "../membership/mint-policy.js";
import { ListId, memberOfIdentity, recordBit, walletGrantMember } from "../membership/policy.js";
import type {
  RecordUpdate,
  RecordUpdateEntry,
  SubmitRecordUpdateRequest,
} from "./ring-rpc-types.js";

const base58Decoder = getBase58Decoder();
const base58Encoder = getBase58Encoder();
const encoder = new TextEncoder();

const RECORD_UPDATE_DOMAIN = "zolana/ring-rpc-record-update";

/** Rust `ListSet::STORAGE_WRITES`. */
const STORAGE_WRITE_BITS = [...AUTHORITY_WRITABLE_LISTS, ...MEMBER_WRITABLE_LISTS].reduce(
  (bits, id) => bits | recordBit(id),
  0n,
);

export interface UnsignedRecordUpdate {
  readonly registry: Address;
  readonly update: RecordUpdate;
}

/** Rust `RecordUpdateEntry::entry`, the leaf write the apply proof hashes. */
export function recordUpdateWrite(entry: RecordUpdateEntry): RecordWrite {
  if (typeof entry !== "object" || entry === null) throw invalid("Entry");
  switch (entry.kind) {
    case "write": {
      const member = checkMember(checkedHashBytes(entry.member, "Member"));
      if (typeof entry.mask !== "bigint" || typeof entry.value !== "bigint")
        throw invalid("BitMask");
      const hasMintPolicy = entry.mintPolicy !== null;
      if (hasMintPolicy) {
        if (typeof entry.mintPolicy !== "object" || entry.mintPolicy === undefined)
          throw invalid("MintPolicy");
        try {
          mintPolicyWrite(entry.mintPolicy);
        } catch (cause) {
          throw invalid("MintPolicy", cause);
        }
      }
      if (entry.mask === 0n && entry.value === 0n) {
        if (!hasMintPolicy) throw invalid("EmptyWrite");
        return { member, mask: 0n, value: 0n, mintPolicy: entry.mintPolicy };
      }
      if (entry.mask <= 0n || entry.value < 0n || (entry.value & ~entry.mask) !== 0n)
        throw invalid("ValueOutsideMask");
      if ((entry.mask & ~STORAGE_WRITE_BITS) !== 0n) throw invalid("ListBitNotWritable");
      return {
        member,
        mask: entry.mask,
        value: entry.value,
        ...(hasMintPolicy ? { mintPolicy: entry.mintPolicy } : {}),
      };
    }
    case "walletGrant": {
      if (entry.access !== "granted" && entry.access !== "revoked") throw invalid("Access");
      const bit = recordBit(ListId.reader);
      const wallet = memberOfIdentity(checkMember(checkedHashBytes(entry.wallet, "Wallet")));
      const reader = memberOfIdentity(checkMember(checkedHashBytes(entry.reader, "Reader")));
      return {
        member: checkMember(walletGrantMember(wallet, reader)),
        mask: bit,
        value: entry.access === "granted" ? bit : 0n,
      };
    }
    default:
      throw invalid("Kind");
  }
}

/**
 * Mirrored by `RecordUpdateStatement::hash` in `sdk-libs/client/src/rpc/record_update.rs`.
 *   `Poseidon(CRRU, hash_bytes(genesis_hash), hash_bytes(ring), hash_bytes(registry), entries_hash, valid_until_slot, awaited_lists)`
 */
export function recordUpdateStatementHash(input: UnsignedRecordUpdate): Bytes32 {
  if (
    typeof input !== "object" ||
    input === null ||
    typeof input.update !== "object" ||
    input.update === null
  )
    throw invalid("Update");
  const { genesisHash, ring, entries, validUntilSlot, awaitedLists } = input.update;
  if (typeof validUntilSlot !== "bigint" || validUntilSlot < 0n || validUntilSlot > U64_MAX)
    throw invalid("ValidUntilSlot");
  if (typeof awaitedLists !== "bigint" || awaitedLists < 0n || awaitedLists > U64_MAX)
    throw invalid("AwaitedLists");
  if (!Array.isArray(entries)) throw invalid("Entries");
  const genesis = checkedHashBytes(genesisHash, "GenesisHash");
  const ringField = checkedRingField(ring);
  const registryBytes = checkedAddressBytes(input.registry, "Registry");
  return poseidon([
    domainField(RingDomain.recordUpdate),
    hashBytes(genesis) as Bytes32,
    ringField,
    hashBytes(registryBytes) as Bytes32,
    entries.map(recordUpdateWrite).reduce(writeChain, ZERO_32),
    bigIntBytes(validUntilSlot) as Bytes32,
    // The signature binds the wait, a pending update never verifies as a plain one.
    bigIntBytes(awaitedLists) as Bytes32,
  ]);
}

/** Rust `RecordUpdateStatement::message`, the text `signer` signs. */
export function recordUpdateMessage(input: UnsignedRecordUpdate, signer: Address): Uint8Array {
  checkedAddressBytes(signer, "Signer");
  return messageText(input, signer, recordUpdateStatementHash(input));
}

/** Rust `RecordUpdate::sign`, the writer refuses a signer that does not hold every entry. */
export async function signRecordUpdate(
  input: UnsignedRecordUpdate,
  signer: MessagePartialSigner,
): Promise<SubmitRecordUpdateRequest> {
  const signature = await signMessage(signer, recordUpdateMessage(input, signer.address));
  return Object.freeze({
    registry: input.registry,
    update: input.update,
    signer: signer.address,
    signature: base58Decoder.decode(signature) as Signature,
  });
}

/** Rust `SubmitRecordUpdateRequest::verify`, signature only, the writer checks what the signer may write. */
export function verifyRecordUpdate(request: SubmitRecordUpdateRequest): Bytes32 {
  const hash = recordUpdateStatementHash(request);
  const signerBytes = checkedAddressBytes(request.signer, "Signer");
  if (typeof request.signature !== "string") throw invalid("Signature");
  let signature: Uint8Array;
  try {
    signature = new Uint8Array(base58Encoder.encode(request.signature));
  } catch (cause) {
    throw invalid("Signature", cause);
  }
  const message = messageText(request, request.signer, hash);
  let verified = false;
  try {
    verified =
      signature.length === 64 &&
      ed25519.verify(signature, message, signerBytes, {
        zip215: false,
      });
  } catch (cause) {
    throw invalid("Signature", cause);
  }
  if (!verified) throw invalid("Signature");
  return hash;
}

function messageText(input: UnsignedRecordUpdate, signer: Address, hash: Bytes32): Uint8Array {
  return encoder.encode(
    [
      RECORD_UPDATE_DOMAIN,
      `cluster: ${base58Decoder.decode(checkedHashBytes(input.update.genesisHash, "GenesisHash"))}`,
      `ring: ${input.update.ring}`,
      `registry: ${input.registry}`,
      `signer: ${signer}`,
      `update: ${base58Decoder.decode(hash)}`,
      `valid until slot: ${input.update.validUntilSlot}`,
    ].join("\n"),
  );
}

function checkedHashBytes(
  value: Parameters<typeof indexerScalars.hashBytes>[0],
  reason: string,
): Bytes32 {
  try {
    return indexerScalars.hashBytes(value);
  } catch (cause) {
    throw invalid(reason, cause);
  }
}

function checkedAddressBytes(value: Address, reason: string): Uint8Array {
  try {
    return addressBytes(value, reason);
  } catch (cause) {
    throw invalid(reason, cause);
  }
}

function checkedRingField(ring: Address): Bytes32 {
  checkedAddressBytes(ring, "Ring");
  try {
    return ringIdField(ring);
  } catch (cause) {
    throw invalid("Ring", cause);
  }
}

function invalid(reason: string, cause?: unknown): RingError {
  return new RingError("RING_RECORD_UPDATE_INVALID", { details: { reason }, cause });
}
