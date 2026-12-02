import { copyBytes, equalBytes, isZero, poseidon } from "@heliuslabs/spr/internal";
import { InterfaceError, type Bytes32 } from "@heliuslabs/spr/interface";

import { domainField, RingDomain } from "../../crypto/derivation/ring-domain.js";
import { listTagOf } from "../../crypto/keys/list-salt.js";
import { RingError } from "../error.js";

/**
 * `Poseidon(CRPL, owner_pk_hash, 0)`, the key of an owner's public lists, Rust `Member::public`.
 * Registration refuses a zero salt, so no private record shares it.
 */
export function publicListKey(ownerPkHash: Bytes32): Bytes32 {
  return lookupKey(copyBytes(ownerPkHash, 32, "ownerPkHash"), ZERO_SALT);
}

/** `Poseidon(CRPL, owner_pk_hash, list_salt)`, the key of a private entry, Rust `Member::salted`. */
export function privateListKey(ownerPkHash: Bytes32, listSalt: Bytes32): Bytes32 {
  const checkedOwner = copyBytes(ownerPkHash, 32, "ownerPkHash") as Bytes32;
  const checkedSalt = checkedListSalt(listSalt);
  if (isZero(checkedSalt)) throw refused("zeroSalt");
  return lookupKey(checkedOwner, checkedSalt);
}

/** Owner salt as served by Ring RPC, opened against the tracking row tag. */
export type OwnerListSalts = Readonly<{
  listSalt?: Bytes32;
}>;

/** On chain tag an enrolled owner private list key opens against. */
export type OwnerListTags = Readonly<{
  ownerPkHash: Bytes32;
  /** The tag of the owner's tracking row, absent while it holds none. */
  listTag?: Bytes32;
}>;

export type PrivateListTarget = Readonly<{
  member: Bytes32;
  kind: "owner";
}>;

/** Rust `OwnerListSalts::revocation_members`, returns the enrolled owner key when present. */
export function privateRevocationKeys(
  salts: OwnerListSalts,
  tags: OwnerListTags,
): readonly PrivateListTarget[] {
  const ownerPkHash = copyBytes(tags.ownerPkHash, 32, "ownerPkHash") as Bytes32;
  if (tags.listTag === undefined) return Object.freeze([]);
  if (salts.listSalt === undefined) throw refused("missingListSalt");
  const listSalt = checkedListSalt(salts.listSalt);
  if (!equalBytes(listTagOf(listSalt), copyBytes(tags.listTag, 32, "listTag")))
    throw refused("listSaltMismatch");
  return Object.freeze([
    Object.freeze({ member: privateListKey(ownerPkHash, listSalt), kind: "owner" }),
  ]);
}

function refused(reason: string): RingError {
  return new RingError("RING_ENTRY_INVALID", { details: { reason } });
}

const ZERO_SALT = new Uint8Array(32) as Bytes32;

function checkedListSalt(salt: Bytes32): Bytes32 {
  if (!(salt instanceof Uint8Array) || salt.length !== 32)
    throw new InterfaceError("INTERFACE_INVALID_LENGTH", { name: "listSalt", expected: 32 });
  return salt;
}

function lookupKey(ownerPkHash: Uint8Array, listSalt: Bytes32): Bytes32 {
  return poseidon([domainField(RingDomain.listPosition), ownerPkHash, listSalt]) as Bytes32;
}
