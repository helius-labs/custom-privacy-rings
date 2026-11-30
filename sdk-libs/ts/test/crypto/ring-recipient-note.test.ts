import { beforeAll, describe, expect, it } from "vitest";

import { initializePoseidon, SOL_MINT } from "@heliuslabs/spr";
import { ZERO_32, ZERO_NULLIFIER_PK } from "@heliuslabs/spr/internal";
import type { Bytes32 } from "@heliuslabs/spr/interface";
import { ShieldedPublicKey } from "@heliuslabs/spr/keypair";
import { AssetRegistry, Data, Utxo } from "@heliuslabs/spr/transaction";
import { address, type Address } from "@solana/kit";

import {
  openRecipientBody,
  openRecipientNote,
  type RingOutputReader,
} from "../../src/crypto/derivation/blinding.js";
import { encryptOutputSlot, type OpenedOutput } from "../../src/crypto/audit/ring-disclosure.js";
import {
  RecordKind,
  UNPUBLISHED_RECORD_KEY,
  ZERO_RECORD_KEY,
} from "../../src/protocol/codec/audit-stream.js";
import {
  recipientBodyForms,
  type RecordForm,
} from "../../src/protocol/codec/ring-disclosure-layout.js";

const RING = address("11111111111111111111111111111112");
const UNREGISTERED: Address = address("So11111111111111111111111111111111111111112");
const ENROLLED_KEY = new Uint8Array(32).fill(7) as Bytes32;
const OTHER_KEY = new Uint8Array(32).fill(8) as Bytes32;
const TREE = 3;

/** The slot plaintext a recipient opens, its record and the application data past it. */
interface Body {
  readonly blinding: Bytes32;
  readonly amount: bigint;
  readonly mint: Address;
  readonly dataHash?: Bytes32;
  readonly ringDataHash?: Bytes32;
  readonly data?: Uint8Array;
}

function field(byte: number): Bytes32 {
  const value = new Uint8Array(32);
  value[31] = byte;
  return value as Bytes32;
}

describe("openRecipientNote", () => {
  let owner: ShieldedPublicKey;
  let assets: AssetRegistry;

  beforeAll(async () => {
    await initializePoseidon();
    owner = ShieldedPublicKey.fromEd25519(new Uint8Array(32).fill(5) as Bytes32);
    assets = new AssetRegistry();
  });

  const plain = (mint: Address = SOL_MINT): Body => ({
    blinding: field(11),
    amount: 42n,
    mint,
  });

  /** A published ring record, its key unpublished unless the bit names zero, the reader's own owner key unless told otherwise. */
  const opened = (
    body: Body,
    zeroKey = false,
    record: Partial<OpenedOutput["record"]> = {},
  ): OpenedOutput => ({
    record: {
      kind: RecordKind.ring,
      key: zeroKey ? ZERO_RECORD_KEY : UNPUBLISHED_RECORD_KEY,
      amount: body.amount,
      ownerKey: owner.confidentialViewTag() as Bytes32,
      mint: body.mint,
      blinding: body.blinding,
      dataHash: body.dataHash ?? ZERO_32,
      ringDataHash: body.ringDataHash ?? ZERO_32,
      ...record,
    },
    payload: { kind: "opened", payload: { data: body.data ?? new Uint8Array() } },
  });

  function commitment(
    body: Body,
    nullifierPk: Bytes32,
    extra: Readonly<{ dataHash?: Bytes32; ringDataHash?: Bytes32; appData?: Uint8Array }> = {},
  ): Bytes32 {
    return new Utxo({
      owner,
      asset: body.mint,
      amount: body.amount,
      blinding: body.blinding,
      data:
        extra.appData === undefined
          ? new Data()
          : new Data([{ kind: "utxoData", bytes: extra.appData }]),
      ringProgramId: RING,
    }).hash(nullifierPk, TREE, extra.dataHash, extra.ringDataHash);
  }

  const reader = (published: Bytes32): RingOutputReader => ({
    owner: { signingPublicKey: owner, nullifierPublicKey: ENROLLED_KEY },
    ring: RING,
    treeId: TREE,
    commitment: published,
    assets,
  });

  it("accepts the exact match under the wallet's own key, no registry read", () => {
    const note = openRecipientNote(reader(commitment(plain(), ENROLLED_KEY)), opened(plain()));
    expect(note?.nullifierPublicKey).toEqual(ENROLLED_KEY);
    expect(note?.utxo.amount).toBe(42n);
    expect(note?.registered).toBe(true);
  });

  it("accepts the exact match under the zero key its bit names", () => {
    const note = openRecipientNote(
      reader(commitment(plain(), ZERO_NULLIFIER_PK as Bytes32)),
      opened(plain(), true),
    );
    expect(note?.nullifierPublicKey).toEqual(ZERO_NULLIFIER_PK);
  });

  it("refuses a commitment under a key the reader holds no part of", () => {
    const published = commitment(plain(), OTHER_KEY);
    expect(openRecipientNote(reader(published), opened(plain()))).toBeUndefined();
    expect(openRecipientNote(reader(published), opened(plain(), true))).toBeUndefined();
  });

  it("refuses a false zero-key bit either way, the commitment decides", () => {
    expect(
      openRecipientNote(reader(commitment(plain(), ENROLLED_KEY)), opened(plain(), true)),
    ).toBeUndefined();
    expect(
      openRecipientNote(
        reader(commitment(plain(), ZERO_NULLIFIER_PK as Bytes32)),
        opened(plain(), false),
      ),
    ).toBeUndefined();
  });

  it("refuses a record naming another owner key or another kind than a ring note", () => {
    const published = commitment(plain(), ENROLLED_KEY);
    expect(
      openRecipientNote(
        reader(published),
        opened(plain(), false, { ownerKey: new Uint8Array(32).fill(6) as Bytes32 }),
      ),
    ).toBeUndefined();
    expect(
      openRecipientNote(reader(published), opened(plain(), false, { kind: RecordKind.exit })),
    ).toBeUndefined();
  });

  it("refuses a record off the commitment by amount, mint or blinding", () => {
    const published = commitment(plain(), ENROLLED_KEY);
    expect(
      openRecipientNote(reader(published), opened({ ...plain(), amount: 43n })),
    ).toBeUndefined();
    expect(
      openRecipientNote(reader(published), opened({ ...plain(), blinding: field(12) })),
    ).toBeUndefined();
    expect(openRecipientNote(reader(published), opened(plain(UNREGISTERED)))).toBeUndefined();
  });

  it("opens under a mint the registry does not name and says so", () => {
    const body = plain(UNREGISTERED);
    const note = openRecipientNote(reader(commitment(body, ENROLLED_KEY)), opened(body));
    expect(note?.registered).toBe(false);
  });

  it("rebuilds from the hashes the record carries and keeps the payload's application data", () => {
    const ringDataHash = field(21);
    const dataHash = field(22);
    const appData = Uint8Array.of(1, 2, 3);
    const body: Body = { ...plain(), dataHash, ringDataHash, data: appData };
    const published = commitment(body, ENROLLED_KEY, { dataHash, ringDataHash, appData });
    const note = openRecipientNote(reader(published), opened(body));
    expect(note?.dataHash).toEqual(dataHash);
    expect(note?.ringDataHash).toEqual(ringDataHash);
    expect(note?.utxo.data.utxoData()).toEqual(appData);
    expect(
      openRecipientNote(reader(published), opened({ ...plain(), ringDataHash })),
    ).toBeUndefined();
  });

  it("rebuilds a data note from its record when the payload is dropped or malformed", () => {
    const dataHash = field(22);
    const body: Body = { ...plain(), dataHash, data: Uint8Array.of(1, 2, 3) };
    const published = commitment(body, ENROLLED_KEY, { dataHash });
    for (const payload of [{ kind: "absent" }, { kind: "malformed" }] as const) {
      const note = openRecipientNote(reader(published), { ...opened(body), payload });
      expect(note?.utxoHash).toEqual(published);
      expect(note?.dataHash).toEqual(dataHash);
      expect(note?.utxo.data.utxoData()).toBeUndefined();
    }
  });

  it("keeps no application bytes under a zero hash, the commitment reads no data", () => {
    const published = commitment(plain(), ENROLLED_KEY);
    const note = openRecipientNote(
      reader(published),
      opened({ ...plain(), data: new Uint8Array(7).fill(9) }),
    );
    expect(note?.utxoHash).toEqual(published);
    expect(note).not.toHaveProperty("dataHash");
    expect(note?.utxo.data.utxoData()).toBeUndefined();
  });

  it("refuses a blinding off the field", () => {
    const published = commitment(plain(), ENROLLED_KEY);
    expect(
      openRecipientNote(
        reader(published),
        opened({ ...plain(), blinding: new Uint8Array(32).fill(0xff) as Bytes32 }),
      ),
    ).toBeUndefined();
  });

  describe("a body with no frame at hand", () => {
    const SECRET = new Uint8Array(32).fill(0x11) as Bytes32;
    const dataHash = field(22);
    const ringDataHash = field(21);
    const appData = Uint8Array.of(1, 2, 3);
    const FORMS: readonly RecordForm[] = [false, true].flatMap((data) =>
      [false, true].map((ringData) => ({ data, ringData })),
    );

    /** A note under the hashes `form` publishes, sealed at `payloadLength` on a data frame. */
    const sealed = (form: RecordForm, payloadLength = 9) => {
      const body: Body = {
        ...plain(),
        ...(form.data ? { dataHash, data: appData } : {}),
        ...(form.ringData ? { ringDataHash } : {}),
      };
      return {
        published: commitment(body, ENROLLED_KEY, {
          ...(form.data ? { dataHash, appData } : {}),
          ...(form.ringData ? { ringDataHash } : {}),
        }),
        ciphertext: encryptOutputSlot(SECRET, {
          record: opened(body).record,
          form,
          ...(form.data ? { payload: { data: appData }, payloadLength } : {}),
        }),
      };
    };

    it("opens each form to the hashes its record publishes", () => {
      for (const form of FORMS) {
        const { published, ciphertext } = sealed(form);
        const note = openRecipientBody(reader(published), SECRET, ciphertext);
        expect(note?.utxoHash).toEqual(published);
        expect(note?.dataHash).toEqual(form.data ? dataHash : undefined);
        expect(note?.ringDataHash).toEqual(form.ringData ? ringDataHash : undefined);
        expect(note?.utxo.data.utxoData()).toEqual(form.data ? appData : undefined);
      }
    });

    it("takes the form whose record rebuilds the commitment at a length two forms admit", () => {
      const data = { data: true, ringData: false };
      const both = { data: true, ringData: true };
      // One body length, the payload of one form 32 bytes wider than the other's.
      const narrow = sealed(both, 9);
      const wide = sealed(data, 41);
      expect(wide.ciphertext).toHaveLength(narrow.ciphertext.length);
      expect(recipientBodyForms(wide.ciphertext.length)).toEqual([data, both]);
      const underData = openRecipientBody(reader(wide.published), SECRET, wide.ciphertext);
      expect(underData?.dataHash).toEqual(dataHash);
      expect(underData).not.toHaveProperty("ringDataHash");
      expect(underData?.utxo.data.utxoData()).toEqual(appData);
      const underBoth = openRecipientBody(reader(narrow.published), SECRET, narrow.ciphertext);
      expect(underBoth?.ringDataHash).toEqual(ringDataHash);
      expect(underBoth?.utxo.data.utxoData()).toEqual(appData);
      // A commitment under other hashes rebuilds under no form.
      expect(openRecipientBody(reader(narrow.published), SECRET, wide.ciphertext)).toBeUndefined();
    });

    it("yields the note without its data when the payload is malformed", () => {
      const form = { data: true, ringData: false };
      const { published, ciphertext } = sealed(form);
      const malformed = ciphertext.slice();
      malformed[malformed.length - 1] = (malformed.at(-1) ?? 0) ^ 1;
      const note = openRecipientBody(reader(published), SECRET, malformed);
      expect(note?.dataHash).toEqual(dataHash);
      expect(note?.utxo.data.utxoData()).toBeUndefined();
      expect(openRecipientBody(reader(published), SECRET, ciphertext.subarray(1))).toBeUndefined();
    });
  });
});
