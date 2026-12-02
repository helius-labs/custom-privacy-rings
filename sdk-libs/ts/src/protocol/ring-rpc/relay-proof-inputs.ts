/** The sealed transfer `RelayIntent.proofInputs` carries, Rust `RelayProofInputs` in wincode. */
import { canonicalViewingKey, checkedViewingKey } from "../../crypto/keys/x25519.js";
import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";
import {
  BLINDING_LENGTH,
  SALT_LENGTH,
  SHIELDED_ADDRESS_LENGTH,
  Writer,
  X25519_PUBLIC_KEY_LENGTH,
  ZERO_NULLIFIER_PK,
  addressBytes,
  encodeBase58,
  encodeData,
  equalBytes,
  fail,
  isZero,
  splInterfaceWithBump,
  unsigned,
  unsignedBigint,
  writeTransactOutput,
} from "@heliuslabs/spr/internal";
import {
  TransactWithdrawal,
  type Address,
  type Bytes16,
  type Bytes31,
  type Bytes32,
  type OwnerTag,
  type TransactOutput,
} from "@heliuslabs/spr/interface";
import {
  NullifierKey,
  ShieldedAddress,
  type ViewingKey,
  ShieldedPublicKey,
} from "@heliuslabs/spr/keypair";
import {
  ProofInputUtxo,
  SOL_MINT,
  Utxo,
  createExternalData,
  createProofOutput,
  type AssetRegistry,
  type Data,
  type ExternalData,
  type ProofOutputUtxo,
  type SettlementTransfer,
} from "@heliuslabs/spr/transaction";

import { SecretReader } from "../codec/secret-reader.js";
import { AnonymousPlan } from "../transaction/anonymous-plan.js";
import type { RingListSalt } from "../membership/policy.js";
import { RingError } from "../error.js";
import { defined } from "../defined.js";

/** Rust `RelayRail`. */
export type RelayRail =
  | Readonly<{
      kind: "anonymous";
      plan: AnonymousPlan;
      exitTokenOwner?: Address;
      ownerExposed: boolean;
    }>
  | Readonly<{ kind: "confidential" }>
  | Readonly<{ kind: "delegate"; delegate: Address; plan?: AnonymousPlan }>
  /** Spends no note, `plan` exactly on an anonymous ring. */
  | Readonly<{ kind: "deposit"; plan?: AnonymousPlan }>;

/** One interface transfer's accounts, Rust `TransactInterfaceTransferAccounts`, a SOL deposit's `recipient` is its funder. */
export type RelayLegAccounts =
  | TransactWithdrawal
  | Readonly<{
      kind: "splDeposit";
      mint: Address;
      splTokenInterface: Address;
      tokenAuthority: Address;
      userTokenAccount: Address;
      tokenProgram: Address;
    }>;

/** A public co-owner of later inputs, it signs the transaction and one prover holds its secret. */
export interface CoOwner {
  readonly owner: Address;
  readonly nullifierKey: NullifierKey;
}

/** Rust `RelayProofInputs`. */
export interface RelayProofInputs {
  readonly rail: RelayRail;
  readonly ringProgramId: Address;
  /** Owns every real input `coOwners` does not. */
  readonly sender: ShieldedAddress;
  readonly nullifierKey: NullifierKey;
  readonly txViewingKey: ViewingKey;
  readonly inputs: readonly ProofInputUtxo[];
  /** One per input slot, read on spends only. */
  readonly leafIndexes: readonly bigint[];
  readonly outputs: readonly ProofOutputUtxo[];
  readonly externalData: ExternalData;
  /** One per interface transfer. */
  readonly interfaceTransferAccounts: readonly RelayLegAccounts[];
  readonly blindingSeed: Bytes32;
  readonly outputTreeId: number;
  /** The owner sealed under the wide key, the relayer proves on it. */
  readonly wideOwners: boolean;
  readonly assets: AssetRegistry;
  /** The sender's among them, Ring RPC reads the salts it screens from these alone. */
  readonly listSalts: readonly RingListSalt[];
  /** The public co-owners whose keys the seal holds, encoding sends only those a spend names. */
  readonly coOwners: readonly CoOwner[];
  /** The relayer rebuilds the totals and proves their digest under it, Rust `approval_blinder`. */
  readonly approvalBlinder?: Bytes32;
}

interface ByteWriter {
  bytes(value: Uint8Array, length?: number, name?: string): this;
  u8(value: number, name: string): this;
  bool(value: boolean, name: string): this;
  u16(value: number, name: string): this;
  u64(value: bigint, name: string): this;
  option<T>(value: T | undefined, write: (writer: this, value: T) => void): this;
}

class SecretWriter implements ByteWriter {
  #buffer = new Uint8Array(1024);
  #length = 0;

  #reserve(extra: number): void {
    const needed = this.#length + extra;
    if (needed <= this.#buffer.length) return;
    let capacity = this.#buffer.length;
    while (capacity < needed) capacity *= 2;
    const grown = new Uint8Array(capacity);
    grown.set(this.#buffer.subarray(0, this.#length));
    this.#buffer.fill(0);
    this.#buffer = grown;
  }

  bytes(value: Uint8Array, length?: number, name = "bytes"): this {
    if (!(value instanceof Uint8Array))
      fail("INTERFACE_INVALID_LENGTH", { name, expected: length, actual: "non-bytes" });
    if (length !== undefined && value.length !== length)
      fail("INTERFACE_INVALID_LENGTH", { name, expected: length, actual: value.length });
    this.#reserve(value.length);
    this.#buffer.set(value, this.#length);
    this.#length += value.length;
    return this;
  }

  u8(value: number, name: string): this {
    const checked = unsigned(value, 0xff, name);
    this.#reserve(1);
    this.#buffer[this.#length] = checked;
    this.#length += 1;
    return this;
  }

  bool(value: boolean, name: string): this {
    if (typeof value !== "boolean") fail("INTERFACE_CODEC", { name, actual: value });
    return this.u8(value ? 1 : 0, name);
  }

  u16(value: number, name: string): this {
    const checked = unsigned(value, 0xffff, name);
    this.#reserve(2);
    this.#buffer[this.#length] = checked & 255;
    this.#buffer[this.#length + 1] = checked >>> 8;
    this.#length += 2;
    return this;
  }

  u64(value: bigint, name: string): this {
    const checked = unsignedBigint(value, (1n << 64n) - 1n, name);
    this.#reserve(8);
    let remaining = checked;
    for (let index = 0; index < 8; index += 1) {
      this.#buffer[this.#length + index] = Number(remaining & 255n);
      remaining >>= 8n;
    }
    this.#length += 8;
    return this;
  }

  option<T>(value: T | undefined, write: (writer: this, value: T) => void): this {
    this.bool(value !== undefined, "option");
    if (value !== undefined) write(this, value);
    return this;
  }

  finish(): Uint8Array {
    return this.#buffer.slice(0, this.#length);
  }

  wipe(): void {
    this.#buffer.fill(0);
    this.#length = 0;
  }
}

export function writeRelayListSalts<W extends Pick<ByteWriter, "u8" | "bytes">>(
  writer: W,
  salts: readonly RingListSalt[],
): W {
  const sent = salts.filter(({ salt }) => !isZero(salt));
  writer.u8(sent.length, "listSalts.length");
  for (const { owner, salt } of sent)
    writer.bytes(owner, 32, "listSalts.owner").bytes(salt, 32, "listSalts.salt");
  return writer;
}

/** The caller wipes the returned bytes, they hold every secret of the transfer. */
export function encodeRelayProofInputs(value: RelayProofInputs): Uint8Array {
  const writer = new SecretWriter();
  try {
    writeRail(writer, value.rail);
    if (!equalBytes(value.nullifierKey.publicKey(), value.sender.nullifierPublicKey))
      throw refused("nullifierKey");
    let nullifierSecret: Uint8Array | undefined;
    let txViewingSecret: Uint8Array | undefined;
    try {
      nullifierSecret = value.nullifierKey.secretBytes();
      txViewingSecret = value.txViewingKey.secretBytes();
      writer
        .bytes(addressBytes(value.ringProgramId), 32, "ringProgramId")
        .bytes(value.sender.toBytes(), undefined, "sender")
        .bytes(nullifierSecret, BLINDING_LENGTH, "nullifierSecret")
        .bytes(txViewingSecret, 32, "txViewingSecret");
    } finally {
      nullifierSecret?.fill(0);
      txViewingSecret?.fill(0);
    }
    writer.u8(value.inputs.length, "inputs.length");
    // 1. Each spend matches its owner by address and nullifier key, the co-owner secrets below follow the match.
    const spending = new Set(
      value.inputs.map((input, index) => writeInput(writer, { input, index, value })),
    );
    writer.u8(value.outputs.length, "outputs.length");
    value.outputs.forEach((output, index) => writeOutput(writer, output, index, value.assets));
    writeExternalData(writer, value.externalData, value.interfaceTransferAccounts);
    writer.bytes(value.blindingSeed, 32, "blindingSeed").u16(value.outputTreeId, "outputTreeId");
    // 2. A held co-owner no spend names keeps its nullifier secret from the relayer.
    const disclosed = value.coOwners.filter((coOwner) => spending.has(coOwner));
    writeRelayListSalts(writer, value.listSalts)
      .u8(value.wideOwners ? 1 : 0, "wideOwners")
      .u8(disclosed.length, "coOwners.length");
    for (const { owner, nullifierKey } of disclosed) {
      let secret: Uint8Array | undefined;
      try {
        secret = nullifierKey.secretBytes();
        writer
          .bytes(addressBytes(owner), 32, "coOwner.owner")
          .bytes(secret, BLINDING_LENGTH, "coOwner.nullifierSecret");
      } finally {
        secret?.fill(0);
      }
    }
    if (value.approvalBlinder === undefined) writer.u8(0, "approvalBlinder");
    else writer.u8(1, "approvalBlinder").bytes(value.approvalBlinder, 32, "approvalBlinder");
    return writer.finish();
  } finally {
    writer.wipe();
  }
}

/** Rust `RelayMergeInputs`, Ring RPC derives the merged note from the nullifier key. */
export interface RelayMergeInputs {
  readonly ringProgramId: Address;
  /** Owns every input. */
  readonly sender: ShieldedAddress;
  readonly nullifierKey: NullifierKey;
  readonly inputs: readonly ProofInputUtxo[];
  /** One per input. */
  readonly leafIndexes: readonly bigint[];
  readonly assets: AssetRegistry;
}

/** Rust `RelayLeg`, one interface transfer of a deposit frame. */
export interface RelayLeg {
  readonly isDeposit: boolean;
  readonly mint: Address;
  readonly amount: bigint;
}

/** Rust `RelayProofInputs::relay_legs`, in leg order. */
export function relayLegs(transfers: readonly SettlementTransfer[]): readonly RelayLeg[] {
  return transfers.map((transfer) =>
    Object.freeze({
      isDeposit: transfer.isDeposit,
      mint: transfer.kind === "sol" ? SOL_MINT : transfer.mint,
      amount: transfer.amount,
    }),
  );
}

const DEPOSIT_REQUEST_DOMAIN = new TextEncoder().encode("zolana/ring-rpc-relay-deposit");

/** Rust `ProofInputBytes::deposit_request_digest`, the `request` line of the funder's text. */
export function depositRequestDigest(encoded: Uint8Array): Bytes32 {
  return nobleSha256.create().update(DEPOSIT_REQUEST_DOMAIN).update(encoded).digest() as Bytes32;
}

const MERGE_REQUEST_DOMAIN = new TextEncoder().encode("zolana/ring-rpc-relay-merge");

/** Rust `ProofInputBytes::merge_request_digest`, the `request` line of the owner's text. */
export function mergeRequestDigest(encoded: Uint8Array): Bytes32 {
  return nobleSha256.create().update(MERGE_REQUEST_DOMAIN).update(encoded).digest() as Bytes32;
}

/** The caller wipes the returned bytes, they hold the nullifier secret. */
export function encodeRelayMergeInputs(value: RelayMergeInputs): Uint8Array {
  if (equalBytes(value.sender.nullifierPublicKey, ZERO_NULLIFIER_PK)) throw refused("nullifierKey");
  if (!equalBytes(value.nullifierKey.publicKey(), value.sender.nullifierPublicKey))
    throw refused("nullifierKey");
  const writer = new SecretWriter();
  try {
    let nullifierSecret: Uint8Array | undefined;
    try {
      nullifierSecret = value.nullifierKey.secretBytes();
      writer
        .bytes(addressBytes(value.ringProgramId), 32, "ringProgramId")
        .bytes(value.sender.toBytes(), undefined, "sender")
        .bytes(nullifierSecret, BLINDING_LENGTH, "nullifierSecret");
    } finally {
      nullifierSecret?.fill(0);
    }
    writer.u8(value.inputs.length, "inputs.length");
    value.inputs.forEach((input, index) =>
      writeSpend(writer, {
        input,
        index,
        leafIndex: value.leafIndexes[index],
        sender: value.sender,
        coOwners: [],
        assets: value.assets,
      }),
    );
    return writer.finish();
  } finally {
    writer.wipe();
  }
}

/** @internal Rust `RelayProofInputs::decode`, every input hash and nullifier derived again from its opening. */
export async function decodeRelayProofInputs(
  bytes: Uint8Array,
  assets: AssetRegistry,
): Promise<RelayProofInputs> {
  const reader = new WireReader(bytes);
  const rail = readRail(reader);
  const ringProgramId = reader.address("ringProgramId");
  const sender = ShieldedAddress.fromBytes(reader.bytes(SHIELDED_ADDRESS_LENGTH, "sender"));
  let nullifierKey: NullifierKey | undefined;
  let txViewingKey: ViewingKey | undefined;
  const coOwners: CoOwner[] = [];
  try {
    const nullifierBytes = reader.bytes(BLINDING_LENGTH, "nullifierSecret") as Bytes31;
    try {
      nullifierKey = NullifierKey.fromSecret(nullifierBytes);
    } finally {
      nullifierBytes.fill(0);
    }
    txViewingKey = canonicalViewingKey(reader.hash("txViewingSecret"));
    if (!equalBytes(nullifierKey.publicKey(), sender.nullifierPublicKey))
      throw refused("nullifierKey");
    const senderKey = nullifierKey;
    const leafIndexes: bigint[] = [];
    const unresolved = reader.list("inputs", () => {
      const { input, leafIndex } = readInput(reader, sender, senderKey);
      leafIndexes.push(leafIndex);
      return input;
    });
    const outputs = reader.list("outputs", () => readOutput(reader));
    const external = readExternalData(reader);
    const blindingSeed = reader.hash("blindingSeed", reader.returned);
    const outputTreeId = reader.u16("outputTreeId");
    const listSalts = reader.list("listSalts", () =>
      Object.freeze({
        owner: reader.hash("listSalts.owner"),
        salt: reader.hash("listSalts.salt", reader.returned),
      }),
    );
    const wideOwnersByte = reader.u8("wideOwners");
    if (wideOwnersByte > 1) throw refused("wideOwners", wideOwnersByte);
    const wideOwners = wideOwnersByte === 1;
    reader.list("coOwners", () => {
      const owner = reader.address("coOwner.owner");
      const coOwnerBytes = reader.bytes(BLINDING_LENGTH, "coOwner.nullifierSecret") as Bytes31;
      try {
        const key = NullifierKey.fromSecret(coOwnerBytes);
        coOwners.push(Object.freeze({ owner, nullifierKey: key }));
      } finally {
        coOwnerBytes.fill(0);
      }
    });
    const approvalBlinder = readApprovalBlinder(reader);
    reader.done();
    const inputs = unresolved.map((input) => input(coOwners));
    const legs = await Promise.all(external.legs.map(settlementLeg));
    const externalData = createExternalData({
      ...external.fields,
      interfaceTransfers: legs.map((leg) => leg.transfer),
    });
    return Object.freeze({
      rail,
      ringProgramId,
      sender,
      nullifierKey,
      txViewingKey,
      inputs,
      leafIndexes,
      outputs,
      externalData,
      interfaceTransferAccounts: legs.map((leg) => leg.accounts),
      blindingSeed,
      outputTreeId,
      wideOwners,
      assets,
      listSalts,
      coOwners: Object.freeze(coOwners),
      ...defined({ approvalBlinder }),
    });
  } catch (error) {
    nullifierKey?.destroy();
    txViewingKey?.destroy();
    for (const { nullifierKey: coOwnerKey } of coOwners) coOwnerKey.destroy();
    for (const bytes of reader.returned) bytes.fill(0);
    throw error;
  } finally {
    for (const bytes of reader.temporary) bytes.fill(0);
  }
}

/** A wincode `Option`, any tag past one is not a canonical frame. */
function readApprovalBlinder(reader: WireReader): Bytes32 | undefined {
  const tag = reader.u8("approvalBlinder");
  if (tag > 1) throw refused("approvalBlinder", tag);
  return tag === 1 ? reader.hash("approvalBlinder", reader.returned) : undefined;
}

function writeRail(writer: ByteWriter, rail: RelayRail): void {
  switch (rail.kind) {
    case "anonymous": {
      writer.u8(0, "rail");
      writePlan(writer, rail.plan);
      writer.option(rail.exitTokenOwner, (output, owner) =>
        output.bytes(addressBytes(owner), 32, "exitTokenOwner"),
      );
      writer.u8(rail.ownerExposed ? 1 : 0, "ownerExposed");
      return;
    }
    case "confidential":
      writer.u8(1, "rail");
      return;
    case "delegate":
      writer.u8(2, "rail").bytes(addressBytes(rail.delegate), 32, "delegate");
      writer.option(rail.plan, writePlan);
      return;
    case "deposit":
      writer.u8(3, "rail").option(rail.plan, writePlan);
      return;
  }
}

function writePlan(writer: ByteWriter, plan: AnonymousPlan): void {
  writer.u8(plan.payments.length, "plan.payments.length");
  for (const payment of plan.payments)
    writer.bytes(payment.recipient.toBytes(), X25519_PUBLIC_KEY_LENGTH, "plan.payment.recipient");
}

/** A spend of the sender or a held co-owner, a dummy or compact padding, the service derives hash and nullifier. */
function writeInput(
  writer: ByteWriter,
  slot: Readonly<{ input: ProofInputUtxo; index: number; value: RelayProofInputs }>,
): CoOwner | undefined {
  const { input, index, value } = slot;
  if (input.isAddress() || input.cacheSlot !== undefined) throw refused("input", index);
  if (input.isCompact()) {
    writer.u8(2, "input").u16(input.treeId, "input.treeId");
    return undefined;
  }
  if (input.isDummy()) {
    writer.u8(1, "input").bytes(input.utxo.blinding, 32, "input.blinding");
    writer.u16(input.treeId, "input.treeId");
    return undefined;
  }
  writer.u8(0, "input");
  return writeSpend(writer, {
    input,
    index,
    leafIndex: value.leafIndexes[index],
    sender: value.sender,
    coOwners: value.coOwners,
    assets: value.assets,
  });
}

/** Rust `SpendWire`, refused unless the sender or a held co-owner spends it at a named leaf. */
function writeSpend(
  writer: ByteWriter,
  spend: Readonly<{
    input: ProofInputUtxo;
    index: number;
    leafIndex: bigint | undefined;
    sender: ShieldedAddress;
    coOwners: readonly CoOwner[];
    assets: AssetRegistry;
  }>,
): CoOwner | undefined {
  const { input, index, leafIndex, sender, assets } = spend;
  if (
    input.isAddress() ||
    input.cacheSlot !== undefined ||
    input.isCompact() ||
    input.isDummy() ||
    leafIndex === undefined
  )
    throw refused("input", index);
  const spentBySender =
    input.utxo.owner.equals(sender.signingPublicKey) &&
    equalBytes(input.nullifierPublicKey, sender.nullifierPublicKey);
  const coOwner = spentBySender
    ? undefined
    : spend.coOwners.find(
        ({ owner, nullifierKey }) =>
          equalBytes(addressBytes(owner), input.utxo.owner.confidentialViewTag()) &&
          equalBytes(nullifierKey.publicKey(), input.nullifierPublicKey),
      );
  if (!spentBySender && coOwner === undefined) throw refused("input", index);
  const { utxo } = input;
  writer
    .bytes(addressBytes(utxo.asset), 32, "input.asset")
    .u64(assets.assetId(utxo.asset), "input.assetId")
    .u64(utxo.amount, "input.amount")
    .bytes(utxo.blinding, 32, "input.blinding");
  optionalAddress(writer, utxo.ringProgramId, "input.ringProgramId");
  writeEncodedData(writer, utxo.data);
  optionalHash(writer, input.dataHash, "input.dataHash");
  optionalHash(writer, input.ringDataHash, "input.ringDataHash");
  writer.u16(input.treeId, "input.treeId").u64(leafIndex, "input.leafIndex");
  optionalAddress(writer, coOwner?.owner, "input.coOwner");
  return coOwner;
}

function writeOutput(
  writer: ByteWriter,
  output: ProofOutputUtxo,
  index: number,
  assets: AssetRegistry,
): void {
  if (output.cacheSlot !== undefined) throw refused("cachedOutput", index);
  writer
    .bytes(addressBytes(output.asset), 32, "output.asset")
    .u64(assets.assetId(output.asset), "output.assetId")
    .u64(output.amount, "output.amount")
    .bytes(output.blinding, 32, "output.blinding");
  optionalAddress(writer, output.ringProgramId, "output.ringProgramId");
  optionalHash(writer, output.ringDataHash, "output.ringDataHash");
  optionalHash(writer, output.dataHash, "output.dataHash");
  writer.option(output.ownerAddress, (out, owner) => out.bytes(owner.toBytes()));
  optionalHash(writer, output.ownerTag, "output.ownerTag");
  writeEncodedData(writer, output.data);
  writer.bool(output.compact === true, "output.compact");
}

function writeEncodedData(writer: ByteWriter, data: Data): void {
  const encoded = encodeData(data);
  try {
    writer.bytes(encoded);
  } finally {
    encoded.fill(0);
  }
}

function writeExternalData(
  writer: ByteWriter,
  external: ExternalData,
  accounts: readonly RelayLegAccounts[],
): void {
  if (external.interfaceTransfers.length !== accounts.length)
    throw refused("settlement", Math.min(external.interfaceTransfers.length, accounts.length));
  writer
    .u8(external.instructionDiscriminator, "instructionDiscriminator")
    .u64(external.expiryUnixTs, "expiryUnixTs")
    .u8(external.interfaceTransfers.length, "legs.length");
  external.interfaceTransfers.forEach((transfer, index) =>
    writeLeg(writer, { transfer, index, accounts: accounts[index] }),
  );
  optionalHash(writer, external.dataHash, "dataHash");
  optionalHash(writer, external.ringDataHash, "ringDataHash");
  writer
    .bytes(external.txViewingPublicKey.toBytes(), X25519_PUBLIC_KEY_LENGTH, "txViewingPk")
    .bytes(external.salt, SALT_LENGTH, "salt")
    .u8(external.outputs.length, "outputs.length");
  const publicOutputs = new Writer();
  for (const output of external.outputs) writeTransactOutput(publicOutputs, output);
  writer.bytes(publicOutputs.finish());
  writer.u8(external.resolvedOwnerTags.length, "resolvedOwnerTags.length");
  for (const tag of external.resolvedOwnerTags) writer.bytes(tag, 32, "resolvedOwnerTag");
  writer.u8(external.messages.length, "messages.length");
  for (const message of external.messages) {
    writer
      .bytes(message.viewTag, 32, "message.viewTag")
      .u16(message.data.length, "message.data.length")
      .bytes(message.data);
  }
}

/** Each leg carries the accounts the decoder derives again, Rust `legs`. */
function writeLeg(
  writer: ByteWriter,
  leg: Readonly<{
    transfer: SettlementTransfer;
    index: number;
    accounts: RelayLegAccounts | undefined;
  }>,
): void {
  const { transfer, index, accounts } = leg;
  if (transfer.kind === "sol") {
    if (accounts?.kind !== "sol" || accounts.recipient !== transfer.userSolAccount)
      throw refused("settlement", index);
    writer
      .u8(transfer.isDeposit ? LegTag.solDeposit : LegTag.sol, "leg")
      .u64(transfer.amount, "leg.amount")
      .bytes(addressBytes(transfer.userSolAccount), 32, "leg.user");
    return;
  }
  if (transfer.isDeposit) {
    if (
      accounts?.kind !== "splDeposit" ||
      accounts.mint !== transfer.mint ||
      accounts.userTokenAccount !== transfer.tokenAccount
    )
      throw refused("settlement", index);
    writer
      .u8(LegTag.splDeposit, "leg")
      .bytes(addressBytes(transfer.mint), 32, "leg.mint")
      .u64(transfer.amount, "leg.amount")
      .bytes(addressBytes(accounts.tokenAuthority), 32, "leg.tokenAuthority")
      .bytes(addressBytes(transfer.tokenAccount), 32, "leg.userTokenAccount")
      .bytes(addressBytes(accounts.tokenProgram), 32, "leg.tokenProgram");
    return;
  }
  if (
    accounts?.kind !== "spl" ||
    accounts.mint !== transfer.mint ||
    accounts.recipientTokenAccount !== transfer.tokenAccount
  )
    throw refused("settlement", index);
  writer
    .u8(LegTag.spl, "leg")
    .bytes(addressBytes(transfer.mint), 32, "leg.mint")
    .u64(transfer.amount, "leg.amount")
    .bytes(addressBytes(transfer.tokenAccount), 32, "leg.userTokenAccount")
    .bytes(addressBytes(accounts.tokenProgram), 32, "leg.tokenProgram");
}

function optionalHash(writer: ByteWriter, hash: Bytes32 | undefined, name: string): void {
  writer.option(hash, (out, value) => out.bytes(value, 32, name));
}

function optionalAddress(writer: ByteWriter, address: Address | undefined, name: string): void {
  writer.option(address, (out, value) => out.bytes(addressBytes(value), 32, name));
}

function refused(reason: string, index?: number): RingError {
  return new RingError("RING_RELAY_PROOF_INPUTS", {
    details: { reason, ...defined({ index }) },
  });
}

class WireReader extends SecretReader {
  readonly temporary: Bytes32[] = [];
  readonly returned: Bytes32[] = [];

  hash(name: string, secrets?: Bytes32[]): Bytes32 {
    const bytes = this.bytes(32, name) as Bytes32;
    secrets?.push(bytes);
    return bytes;
  }

  address(name: string): Address {
    return encodeBase58(this.view(32, name));
  }

  byteVector(name: string): Uint8Array {
    return this.bytes(this.u16(`${name}.length`), name);
  }

  list<T>(name: string, read: () => T): T[] {
    return Array.from({ length: this.u8(`${name}.length`) }, read);
  }
}

/** A reply and every tag already sit sealed in the external data, the wire carries neither. */
function readPlan(reader: WireReader): AnonymousPlan {
  return AnonymousPlan.fromRecipients(
    reader.list("plan.payments", () =>
      checkedViewingKey(reader.bytes(X25519_PUBLIC_KEY_LENGTH, "plan.payment.recipient")),
    ),
  );
}

function readRail(reader: WireReader): RelayRail {
  const tag = reader.u8("rail");
  switch (tag) {
    case 0: {
      const plan = readPlan(reader);
      const exitTokenOwner = reader.option("exitTokenOwner", () =>
        reader.address("exitTokenOwner"),
      );
      const ownerExposed = reader.u8("ownerExposed");
      if (ownerExposed > 1) throw refused("ownerExposed", ownerExposed);
      return Object.freeze({
        kind: "anonymous",
        plan,
        ...defined({ exitTokenOwner }),
        ownerExposed: ownerExposed === 1,
      });
    }
    case 1:
      return Object.freeze({ kind: "confidential" });
    case 2: {
      const delegate = reader.address("delegate");
      const plan = reader.option("plan", () => readPlan(reader));
      return Object.freeze({ kind: "delegate", delegate, ...defined({ plan }) });
    }
    case 3: {
      const plan = reader.option("plan", () => readPlan(reader));
      return Object.freeze({ kind: "deposit", ...defined({ plan }) });
    }
    default:
      throw refused("rail", tag);
  }
}

/** A co-owner's key follows the inputs on the wire, each spend resolves once the keys are read. */
function readInput(
  reader: WireReader,
  sender: ShieldedAddress,
  nullifierKey: NullifierKey,
): Readonly<{ input: (coOwners: readonly CoOwner[]) => ProofInputUtxo; leafIndex: bigint }> {
  const tag = reader.u8("input");
  if (tag === 2) {
    const compact = ProofInputUtxo.compact(reader.u16("input.treeId"));
    return { input: () => compact, leafIndex: 0n };
  }
  if (tag === 1) {
    const blinding = reader.hash("input.blinding", reader.temporary);
    const dummy = ProofInputUtxo.dummy(blinding, reader.u16("input.treeId"));
    reader.returned.push(dummy.utxo.blinding);
    return { input: () => dummy, leafIndex: 0n };
  }
  if (tag !== 0) throw refused("input", tag);
  const asset = reader.address("input.asset");
  reader.u64("input.assetId");
  const amount = reader.u64("input.amount");
  const blinding = reader.hash("input.blinding", reader.temporary);
  const ringProgramId = reader.option("input.ringProgramId", () =>
    reader.address("input.ringProgramId"),
  );
  const data = reader.readData("input.data");
  const dataHash = reader.option("input.dataHash", () => reader.hash("input.dataHash"));
  const ringDataHash = reader.option("input.ringDataHash", () => reader.hash("input.ringDataHash"));
  const treeId = reader.u16("input.treeId");
  const leafIndex = reader.u64("input.leafIndex");
  const named = reader.option("input.coOwner", () => reader.address("input.coOwner"));
  const input = (coOwners: readonly CoOwner[]): ProofInputUtxo => {
    const held = coOwners.find((coOwner) => coOwner.owner === named);
    if (named !== undefined && held === undefined) throw refused("input", tag);
    const key = held?.nullifierKey ?? nullifierKey;
    const utxo = new Utxo({
      owner:
        named === undefined
          ? sender.signingPublicKey
          : ShieldedPublicKey.fromEd25519(addressBytes(named) as Bytes32),
      asset,
      amount,
      blinding,
      data,
      ...defined({ ringProgramId }),
    });
    reader.temporary.push(utxo.blinding);
    const nullifierPublicKey = key.publicKey();
    const utxoHash = utxo.proofInput(nullifierPublicKey, treeId, dataHash, ringDataHash).hash();
    const spent = new ProofInputUtxo({
      utxo,
      nullifierPublicKey,
      nullifier: utxo.nullifier(utxoHash, key),
      treeId,
      ...defined({ dataHash, ringDataHash }),
    });
    reader.returned.push(spent.utxo.blinding);
    return spent;
  };
  return { input, leafIndex };
}

function readOutput(reader: WireReader): ProofOutputUtxo {
  const asset = reader.address("output.asset");
  reader.u64("output.assetId");
  const amount = reader.u64("output.amount");
  const blinding = reader.hash("output.blinding", reader.temporary);
  const ringProgramId = reader.option("output.ringProgramId", () =>
    reader.address("output.ringProgramId"),
  );
  const ringDataHash = reader.option("output.ringDataHash", () =>
    reader.hash("output.ringDataHash"),
  );
  const dataHash = reader.option("output.dataHash", () => reader.hash("output.dataHash"));
  const ownerAddress = reader.option("output.ownerAddress", () =>
    ShieldedAddress.fromBytes(reader.bytes(SHIELDED_ADDRESS_LENGTH, "output.ownerAddress")),
  );
  const ownerTag = reader.option("output.ownerTag", () => reader.hash("output.ownerTag"));
  const data = reader.readData("output.data");
  const compact = reader.bool("output.compact");
  const output = createProofOutput({
    asset,
    amount,
    blinding,
    data,
    ...defined({ ringProgramId, ringDataHash, dataHash, ownerAddress, ownerTag }),
    ...(compact ? { compact } : {}),
  });
  reader.returned.push(output.blinding);
  return output;
}

/** Every field but the interface transfers, whose SPL legs derive their interface account. */
function readExternalData(reader: WireReader): Readonly<{
  fields: Omit<Parameters<typeof createExternalData>[0], "interfaceTransfers">;
  legs: readonly LegWire[];
}> {
  const instructionDiscriminator = reader.u8("instructionDiscriminator");
  const expiryUnixTs = reader.u64("expiryUnixTs");
  const legs = reader.list("legs", () => readLeg(reader));
  const dataHash = reader.option("dataHash", () => reader.hash("dataHash"));
  const ringDataHash = reader.option("ringDataHash", () => reader.hash("ringDataHash"));
  const txViewingPublicKey = checkedViewingKey(
    reader.bytes(X25519_PUBLIC_KEY_LENGTH, "txViewingPk"),
  );
  const salt = reader.bytes(SALT_LENGTH, "salt") as Bytes16;
  const outputs = reader.list("outputs", (): TransactOutput => {
    const utxoHash = reader.hash("output.utxoHash");
    const ownerTag = readOwnerTag(reader);
    const data = reader.option("output.data", () => reader.byteVector("output.data"));
    return { utxoHash, ownerTag, ...defined({ data }) };
  });
  const resolvedOwnerTags = reader.list("resolvedOwnerTags", () => reader.hash("resolvedOwnerTag"));
  const messages = reader.list("messages", () => ({
    viewTag: reader.hash("message.viewTag"),
    data: reader.byteVector("message.data"),
  }));
  return {
    fields: {
      instructionDiscriminator,
      expiryUnixTs,
      ...defined({ dataHash, ringDataHash }),
      txViewingPublicKey,
      salt,
      outputs,
      resolvedOwnerTags,
      messages,
    },
    legs,
  };
}

function readOwnerTag(reader: WireReader): OwnerTag {
  const kind = reader.u8("ownerTag");
  if (kind === 0) return { kind: "inline", value: reader.hash("ownerTag.value") };
  if (kind === 1) return { kind: "account", index: reader.u8("ownerTag.index") };
  throw refused("ownerTag", kind);
}

/** Rust `LegWire` in tag order. */
const LegTag = Object.freeze({ sol: 0, spl: 1, solDeposit: 2, splDeposit: 3 } as const);

/** Rust `LegWire`. */
type LegWire =
  | Readonly<{ kind: "sol"; isDeposit: boolean; amount: bigint; user: Address }>
  | Readonly<{
      kind: "spl";
      mint: Address;
      amount: bigint;
      userTokenAccount: Address;
      tokenProgram: Address;
    }>
  | Readonly<{
      kind: "splDeposit";
      mint: Address;
      amount: bigint;
      tokenAuthority: Address;
      userTokenAccount: Address;
      tokenProgram: Address;
    }>;

function readLeg(reader: WireReader): LegWire {
  const tag = reader.u8("leg");
  switch (tag) {
    case LegTag.sol:
    case LegTag.solDeposit:
      return {
        kind: "sol",
        isDeposit: tag === LegTag.solDeposit,
        amount: reader.u64("leg.amount"),
        user: reader.address("leg.user"),
      };
    case LegTag.spl:
      return {
        kind: "spl",
        mint: reader.address("leg.mint"),
        amount: reader.u64("leg.amount"),
        userTokenAccount: reader.address("leg.userTokenAccount"),
        tokenProgram: reader.address("leg.tokenProgram"),
      };
    case LegTag.splDeposit:
      return {
        kind: "splDeposit",
        mint: reader.address("leg.mint"),
        amount: reader.u64("leg.amount"),
        tokenAuthority: reader.address("leg.tokenAuthority"),
        userTokenAccount: reader.address("leg.userTokenAccount"),
        tokenProgram: reader.address("leg.tokenProgram"),
      };
    default:
      throw refused("leg", tag);
  }
}

/** Rust `LegWire::settlement`. */
async function settlementLeg(
  wire: LegWire,
): Promise<Readonly<{ transfer: SettlementTransfer; accounts: RelayLegAccounts }>> {
  if (wire.kind === "sol")
    return {
      transfer: {
        kind: "sol",
        isDeposit: wire.isDeposit,
        amount: wire.amount,
        userSolAccount: wire.user,
      },
      accounts: TransactWithdrawal.sol({ recipient: wire.user }),
    };
  const [splTokenInterface, splInterfaceBump] = await splInterfaceWithBump(wire.mint);
  const transfer: SettlementTransfer = {
    kind: "spl",
    mint: wire.mint,
    isDeposit: wire.kind === "splDeposit",
    amount: wire.amount,
    tokenAccount: wire.userTokenAccount,
    splInterfaceBump,
  };
  return {
    transfer,
    accounts:
      wire.kind === "splDeposit"
        ? Object.freeze({
            kind: "splDeposit",
            mint: wire.mint,
            splTokenInterface,
            tokenAuthority: wire.tokenAuthority,
            userTokenAccount: wire.userTokenAccount,
            tokenProgram: wire.tokenProgram,
          })
        : TransactWithdrawal.spl({
            mint: wire.mint,
            splTokenInterface,
            recipientTokenAccount: wire.userTokenAccount,
            tokenProgram: wire.tokenProgram,
          }),
  };
}
