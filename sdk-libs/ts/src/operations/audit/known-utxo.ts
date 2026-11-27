import type { Address, Bytes32 } from "@heliuslabs/spr/interface";
import { equalBytes, solanaOwnerIdentity } from "@heliuslabs/spr/internal";
import { ownerHash } from "@heliuslabs/spr/keypair";
import { fieldUtxoHash } from "../../protocol/membership/utxo-hash.js";

export interface AuditedUtxo {
  /** The raw Solana key whose owner identity the commitment binds. */
  readonly ownerKey: Bytes32;
  /** Absent on a ring output until its owner's tracking key rebuilds the commitment. */
  readonly nullifierPk?: Bytes32;
  /** `hashBytes(mint)`. */
  readonly asset: Bytes32;
  /** Absent until the asset registry knows the asset. */
  readonly mint?: Address;
  readonly amount: bigint;
  readonly blinding: Bytes32;
  /** The record's proven hash, absent with `ringDataHash` on a record that rebuilt no commitment. */
  readonly dataHash?: Bytes32;
  readonly ringDataHash?: Bytes32;
}

export type UtxoOwner =
  | Readonly<{ kind: "keyed"; nullifierPk: Bytes32 }>
  /** A ring record publishes no nonzero key, `resolveKnownUtxo` keys it under the owner's registered key. */
  | Readonly<{ kind: "unresolved" }>;

/** A UTXO an earlier audit opened, a later disclosure names it by its hash. */
export interface KnownUtxo extends Omit<AuditedUtxo, "nullifierPk"> {
  readonly owner: UtxoOwner;
  readonly treeId: number;
}

const UNRESOLVED_OWNER: UtxoOwner = Object.freeze({ kind: "unresolved" });

export function openedUtxo(utxo: AuditedUtxo, treeId: number): KnownUtxo {
  const { nullifierPk, ...fields } = utxo;
  return Object.freeze({
    ...fields,
    owner:
      nullifierPk === undefined ? UNRESOLVED_OWNER : Object.freeze({ kind: "keyed", nullifierPk }),
    treeId,
  });
}

export function auditedUtxo(utxo: KnownUtxo): AuditedUtxo {
  const { owner, treeId: _treeId, ...fields } = utxo;
  return Object.freeze({
    ...fields,
    ...(owner.kind === "keyed" ? { nullifierPk: owner.nullifierPk } : {}),
  });
}

export function resolveKnownUtxo(
  input: Readonly<{ utxo: KnownUtxo; nullifierPk: Bytes32; ringId: Bytes32; commitment: Bytes32 }>,
): KnownUtxo | undefined {
  const { utxo, nullifierPk } = input;
  if (utxo.owner.kind !== "unresolved") return utxo;
  const keyed: KnownUtxo = Object.freeze({
    ...utxo,
    owner: Object.freeze({ kind: "keyed", nullifierPk }),
  });
  const rebuilt = knownUtxoHash(keyed, input.ringId);
  return rebuilt !== undefined && equalBytes(rebuilt, input.commitment) ? keyed : undefined;
}

export function unrebuiltUtxo(utxo: KnownUtxo): KnownUtxo {
  const { dataHash: _dataHash, ringDataHash: _ringDataHash, ...fields } = utxo;
  return Object.freeze({ ...fields, owner: UNRESOLVED_OWNER });
}

export function knownUtxoHash(utxo: KnownUtxo, ringId: Bytes32): Bytes32 | undefined {
  const owner = knownUtxoOwnerHash(utxo);
  if (owner === undefined || utxo.dataHash === undefined || utxo.ringDataHash === undefined)
    return undefined;
  return fieldUtxoHash({
    owner,
    assetField: utxo.asset,
    amount: utxo.amount,
    blinding: utxo.blinding,
    treeId: utxo.treeId,
    dataHash: utxo.dataHash,
    ringDataHash: utxo.ringDataHash,
    ringId,
  });
}

export function knownUtxoOwnerHash(
  utxo: Pick<KnownUtxo, "ownerKey" | "owner">,
): Bytes32 | undefined {
  switch (utxo.owner.kind) {
    case "keyed":
      return ownerHash(solanaOwnerIdentity(utxo.ownerKey), utxo.owner.nullifierPk) as Bytes32;
    case "unresolved":
      return undefined;
  }
}
