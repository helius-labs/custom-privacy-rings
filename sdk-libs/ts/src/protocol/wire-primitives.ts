import { U64_MAX, indexerCodec, indexerScalars } from "@heliuslabs/spr/internal";
import type { Bytes32 } from "@heliuslabs/spr/interface";

export type WireFault = "type" | "integer";
export type WireRefusal = (path: string, fault: WireFault, value: unknown) => never;

export interface WirePrimitives {
  text(value: unknown, path: string): string;
  /** A JSON number, or the decimal text the transport quotes past `Number.MAX_SAFE_INTEGER`. */
  u64(value: unknown, path: string): bigint;
  /** A JSON number from zero through `maximum`. */
  count(value: unknown, path: string, maximum: number): number;
  /** The decimal text a wallet document stores. */
  decimalU64(value: unknown, path: string): bigint;
  /** 32 bytes in their one base58 spelling. */
  hash(value: unknown, path: string): Bytes32;
}

const DECIMAL = /^(?:0|[1-9][0-9]*)$/;
const SAFE_MAX = BigInt(Number.MAX_SAFE_INTEGER);

const { schemaFailure } = indexerScalars;
const U64_DIGITS = U64_MAX.toString().length;

export function isUnsignedBigint(value: unknown, maximum = U64_MAX): value is bigint {
  return typeof value === "bigint" && value >= 0n && value <= maximum;
}

function decimalU64(value: unknown, path: string): bigint {
  if (typeof value === "string" && value.length <= U64_DIGITS && DECIMAL.test(value)) {
    const parsed = BigInt(value);
    if (parsed <= U64_MAX) return parsed;
  }
  return schemaFailure("INDEXER_SCHEMA_INVALID_INTEGER", path, "a decimal u64", value);
}

export const schemaWire: WirePrimitives = Object.freeze({
  text(value: unknown, path: string): string {
    return typeof value === "string"
      ? value
      : schemaFailure("INDEXER_SCHEMA_INVALID_TYPE", path, "a string", value);
  },
  count(value: unknown, path: string, maximum: number): number {
    return Number(indexerCodec.wireInteger(value, path, 0n, BigInt(maximum)));
  },
  u64(value: unknown, path: string): bigint {
    if (typeof value !== "string") return indexerCodec.wireInteger(value, path, 0n, U64_MAX);
    const parsed = decimalU64(value, path);
    return parsed > SAFE_MAX
      ? parsed
      : schemaFailure("INDEXER_SCHEMA_INVALID_INTEGER", path, "a safe JSON integer", value);
  },
  decimalU64,
  hash(value: unknown, path: string): Bytes32 {
    return indexerScalars.hashBytes(indexerScalars.checkedHash(value, path));
  },
});

export function wirePrimitives(refuse: WireRefusal): WirePrimitives {
  function atBoundary<Args extends unknown[], Result>(
    decode: (value: unknown, path: string, ...args: Args) => Result,
    fault: WireFault,
  ) {
    return (value: unknown, path: string, ...args: Args): Result => {
      try {
        return decode(value, path, ...args);
      } catch (cause) {
        if (!(cause instanceof indexerScalars.IndexerSchemaError)) throw cause;
        return refuse(path, fault, value);
      }
    };
  }
  return Object.freeze({
    text: atBoundary(schemaWire.text, "type"),
    count: atBoundary(schemaWire.count, "integer"),
    u64: atBoundary(schemaWire.u64, "integer"),
    decimalU64: atBoundary(decimalU64, "integer"),
    hash: atBoundary(schemaWire.hash, "type"),
  });
}

export function invalidObjectField(
  value: Readonly<Record<string, unknown>>,
  allowed: ReadonlySet<string>,
  required: Iterable<string> = [],
): string | undefined {
  if (Reflect.ownKeys(value).some((key) => typeof key !== "string" || !allowed.has(key)))
    return "shape";
  for (const key of required) if (!Object.hasOwn(value, key)) return key;
  return undefined;
}

/** JSON text `JSON.stringify` writes in place. */
export type RawJson = Readonly<{ rawJSON: string }>;

interface EngineJson {
  rawJSON(text: string): RawJson;
  parse(
    text: string,
    reviver: (key: string, value: unknown, context: Readonly<{ source?: string }>) => unknown,
  ): unknown;
}

function isEngineJson(value: object): value is EngineJson {
  return (
    "rawJSON" in value &&
    typeof value.rawJSON === "function" &&
    "parse" in value &&
    typeof value.parse === "function"
  );
}

function engineJson(): EngineJson {
  if (!isEngineJson(JSON)) throw new TypeError("JSON.rawJSON unavailable");
  return JSON;
}

/** A request `u64` in its exact digits, the number Rust serde reads. */
export function toU64(value: bigint, path: string): RawJson {
  if (!isUnsignedBigint(value))
    return indexerScalars.schemaFailure(
      "INDEXER_SCHEMA_INVALID_INTEGER",
      path,
      `an integer from 0 through ${U64_MAX}`,
      value,
    );
  return engineJson().rawJSON(value.toString());
}

const INTEGER_LITERAL = /^(?:0|-?[1-9][0-9]*)$/;

/** `JSON.parse` that hands `integer` each integer literal's digits and refuses any other number. */
export function parseExactJson(text: string, integer: (digits: string) => unknown): unknown {
  return engineJson().parse(text, (_key, value, context) => {
    if (typeof value !== "number") return value;
    const digits = context.source;
    if (digits === undefined || !INTEGER_LITERAL.test(digits))
      throw new SyntaxError("a number is not an integer literal");
    return integer(digits);
  });
}
