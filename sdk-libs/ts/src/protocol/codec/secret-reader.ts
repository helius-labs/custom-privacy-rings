import { fail } from "@heliuslabs/spr/internal";
import { Data, TransactionError, type DataRecord } from "@heliuslabs/spr/transaction";

export class SecretReader {
  readonly #input: Uint8Array;
  #offset = 0;

  constructor(input: Uint8Array) {
    if (!(input instanceof Uint8Array))
      fail("INTERFACE_CODEC", { name: "input", actual: typeof input });
    // Plain Uint8Array view prevents Node Buffer.prototype.slice aliasing caller bytes.
    this.#input = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }

  /** Borrowed slice of `input`, caller never retains or mutates it. */
  view(length: number, name: string): Uint8Array {
    const end = this.#offset + length;
    if (!Number.isSafeInteger(length) || length < 0 || end > this.#input.length) {
      fail("INTERFACE_CODEC", {
        name,
        offset: this.#offset,
        expected: length,
        remaining: this.#input.length - this.#offset,
      });
    }
    const slice = this.#input.subarray(this.#offset, end);
    this.#offset = end;
    return slice;
  }

  bytes(length: number, name: string): Uint8Array {
    return this.view(length, name).slice();
  }

  u8(name: string): number {
    return byteAt(this.view(1, name), 0);
  }

  bool(name: string): boolean {
    const value = this.u8(name);
    if (value !== 0 && value !== 1) fail("INTERFACE_CODEC", { name, actual: value });
    return value === 1;
  }

  u16(name: string): number {
    const slice = this.view(2, name);
    return byteAt(slice, 0) | (byteAt(slice, 1) << 8);
  }

  u64(name: string): bigint {
    const slice = this.view(8, name);
    let result = 0n;
    for (let index = 7; index >= 0; index -= 1)
      result = (result << 8n) | BigInt(byteAt(slice, index));
    return result;
  }

  option<T>(name: string, read: (reader: this) => T): T | undefined {
    return this.bool(name) ? read(this) : undefined;
  }

  readData(name: string): Data {
    const count = this.u8(`${name}.length`);
    const records: DataRecord[] = [];
    for (let index = 0; index < count; index += 1) {
      const kind = dataRecordKind(this.u8(`${name}.tag`));
      const length = this.u16(`${name}.bytes.length`);
      records.push({ kind, bytes: this.view(length, `${name}.bytes`) });
    }
    return new Data(records);
  }

  remaining(): Uint8Array {
    return this.#input.subarray(this.#offset);
  }

  done(): void {
    if (this.#offset !== this.#input.length) {
      fail("INTERFACE_CODEC", {
        reason: "trailing bytes",
        offset: this.#offset,
        length: this.#input.length,
      });
    }
  }
}

function byteAt(slice: Uint8Array, index: number): number {
  const value = slice[index];
  if (value === undefined) fail("INTERFACE_CODEC", { reason: "index out of bounds", index });
  return value;
}

function dataRecordKind(tag: number): DataRecord["kind"] {
  switch (tag) {
    case 1:
      return "ringData";
    case 2:
      return "utxoData";
    case 3:
      return "memo";
    default:
      throw new TransactionError("TRANSACTION_DESERIALIZE", { field: "dataRecordTag", tag });
  }
}
