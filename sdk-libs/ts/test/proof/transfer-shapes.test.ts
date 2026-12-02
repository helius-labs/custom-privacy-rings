import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { RING_KEYS, type RingKeyCircuit } from "../../src/protocol/proof/proving-keys.js";

import {
  fittedSpend,
  ringTransferCircuit,
  TRANSFER_SHAPES,
  transferCircuitType,
  transferPoolCapacity,
  transferKeys,
  type TransferShape,
  type TransferSpend,
} from "../../src/protocol/proof/transfer-shapes.js";

const NO_POOLS = { own: 0, curator: 0, tracking: 0 };

function loaded(entry: TransferShape, pools = NO_POOLS): TransferSpend {
  return {
    rail: "confidential",
    inputs: entry.inputs,
    outputs: entry.outputs,
    spendsDefaultRing: entry.entry,
    legs: entry.withdrawals,
    owners: entry.owners,
    pools,
    wide: false,
  };
}

function row(outputs: number, inputs: number, entry: boolean): TransferShape {
  const rows = TRANSFER_SHAPES.filter(
    (shape) => shape.outputs === outputs && shape.inputs === inputs && shape.entry === entry,
  );
  const [first] = rows;
  if (first === undefined) throw new Error(`no ${inputs}x${outputs} row`);
  return first;
}

describe("the entry keys", () => {
  it("serves four inputs at an eight output entry and eight on the wide entry key", () => {
    const four = ringTransferCircuit(fittedSpend(loaded(row(8, 4, true))));
    expect(four).toMatchObject({
      outputs: 8,
      class: 4,
      withdrawals: 4,
      owners: 4,
      entry: true,
    });
    expect(transferPoolCapacity(four!)).toEqual({ own: 47, curator: 47, tracking: 16 });
    const wide = ringTransferCircuit(fittedSpend(loaded(row(8, 8, true))));
    expect(wide).toMatchObject({
      outputs: 8,
      class: 8,
      withdrawals: 32,
      owners: 8,
      entry: true,
      wide: true,
    });
    expect(transferPoolCapacity(wide!)).toEqual({ own: 94, curator: 94, tracking: 41 });
    expect(transferKeys()).toHaveLength(8);
  });

  it("refuses an entry past the wide entry key", () => {
    const past = { ...loaded(row(8, 8, true)), inputs: 9 };
    expect(ringTransferCircuit(fittedSpend(past))).toBeUndefined();
  });
});

describe("the wide and 32-input keys", () => {
  it("serves 2x32 consolidation and 8x16/wide 8x24 transfers and refuses 16 outputs", () => {
    const consolidation = loaded(row(2, 32, false));
    const circuit32 = ringTransferCircuit(fittedSpend(consolidation));
    expect(circuit32).toMatchObject({
      outputs: 2,
      class: 32,
      withdrawals: 4,
      owners: 9,
      entry: false,
      wide: false,
    });
    expect(transferCircuitType(circuit32!)).toBe("custom-ring-transfer-2-in32-w4-s9");
    expect(transferPoolCapacity(circuit32!)).toEqual({ own: 61, curator: 61, tracking: 15 });
    expect(ringTransferCircuit(fittedSpend({ ...consolidation, inputs: 33 }))).toBeUndefined();

    const eight = loaded(row(8, 16, false));
    const circuit8 = ringTransferCircuit(fittedSpend(eight));
    expect(transferCircuitType(circuit8!)).toBe("custom-ring-transfer-8-in16-w4-s4");
    expect(transferPoolCapacity(circuit8!)).toEqual({ own: 45, curator: 45, tracking: 16 });

    const wide = loaded(row(8, 24, false));
    const wideCircuit = ringTransferCircuit(fittedSpend(wide));
    expect(transferCircuitType(wideCircuit!)).toBe("custom-ring-transfer-wide-8-in24-w32-s13");
    expect(transferPoolCapacity(wideCircuit!)).toEqual({ own: 99, curator: 99, tracking: 42 });

    expect(ringTransferCircuit(fittedSpend({ ...eight, outputs: 16 }))).toBeUndefined();
  });
});

/** Rust `RING_KEYS` as TS circuits, a transfer's `inputs` is the TS `class`. */
function rustRingKeys(): readonly Readonly<{ circuit: RingKeyCircuit; name: string }>[] {
  const source = readFileSync(
    new URL("../../../client/src/codec/ring_keys.rs", import.meta.url),
    "utf8",
  );
  return [
    ...source.matchAll(/circuit: RingCircuit::(\w+)(?: \{([^}]*)\})?,\s*name: "([a-z0-9-]+)"/gu),
  ].map(([, variant = "", body = "", name = ""]) => {
    const fields = [...body.matchAll(/(\w+): ([\w:]+)/gu)].map(([, field = "", value = ""]) => {
      if (field === "mode") return ["private", value.endsWith("::Private")];
      return [
        field === "inputs" ? "class" : field,
        value === "true" || value === "false" ? value === "true" : Number(value),
      ];
    });
    const family = `${variant.slice(0, 1).toLowerCase()}${variant.slice(1)}`;
    return { circuit: { family, ...Object.fromEntries(fields) } as RingKeyCircuit, name };
  });
}

describe("the ring key catalog", () => {
  it("lists every key of ring_keys.rs in its order and no other", () => {
    const rust = rustRingKeys();
    expect(rust.map((key) => key.circuit.family)).toContain("applyEnrollments");
    expect(RING_KEYS).toEqual(rust);
  });
});
