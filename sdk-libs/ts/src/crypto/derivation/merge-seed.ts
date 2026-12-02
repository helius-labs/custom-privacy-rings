/** Rust `zolana_ring_transaction::MergeSeed`, the owner's nullifier secret as a merge record carries it. */
import type { Bytes32 } from "@heliuslabs/spr";
import {
  DOMAIN_MERGE_DUMMY_NULLIFIER,
  DOMAIN_MERGE_OUTPUT_BLINDING_V1,
  fieldU32,
  poseidon,
} from "@heliuslabs/spr/internal";

import { borrowedBytes } from "../error.js";

export function seededMergeOutputBlinding(seed: Bytes32, firstNullifier: Bytes32): Bytes32 {
  return poseidon([
    fieldU32(DOMAIN_MERGE_OUTPUT_BLINDING_V1),
    ...mergeInputs(seed, firstNullifier),
  ]) as Bytes32;
}

export function seededMergeDummyNullifier(
  seed: Bytes32,
  firstNullifier: Bytes32,
  slotIndex: number,
): Bytes32 {
  if (!Number.isInteger(slotIndex) || slotIndex < 0 || slotIndex > 0xff)
    throw new RangeError("merge dummy slot index must fit in u8");
  return poseidon([
    fieldU32(DOMAIN_MERGE_DUMMY_NULLIFIER),
    ...mergeInputs(seed, firstNullifier),
    fieldU32(slotIndex),
  ]) as Bytes32;
}

function mergeInputs(seed: Bytes32, firstNullifier: Bytes32): readonly Bytes32[] {
  return [
    borrowedBytes(seed, 32, "merge seed"),
    borrowedBytes(firstNullifier, 32, "first nullifier"),
  ];
}
