import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";
import { compressProof, parseProof } from "@heliuslabs/spr/client";
import { customRingProof } from "../../../src/rpc/prover/proof.js";
import { CUSTOM_RING_PROOF_LENGTH } from "../../../src/protocol/codec/ring-codecs.js";
import {
  RING_PROVING_KEY_SHA256S,
  ringProvingKey,
} from "../../../src/protocol/proof/proving-keys.js";
import { RingError, wrapRingError } from "../../../src/protocol/error.js";
import { ShieldedKeypair } from "@heliuslabs/spr/keypair";
import { AssetRegistry, Wallet } from "@heliuslabs/spr/transaction";
import { AuditSchedule } from "../../../src/crypto/audit/audit.js";
import { AnonymousPlan } from "../../../src/protocol/transaction/anonymous-plan.js";
import { RingWallet } from "../../../src/state/ring-wallet.js";
import { RingViewingKeyEntry, StreamCounter } from "../../../src/state/viewing-history.js";
import { AllowedNullifiers, SourceSpends } from "../../../src/rpc/relay-message.js";
import * as entry from "../../../src/index.js";
import * as advanced from "../../../src/ring-advanced.js";

const ZERO_POINT = ["0x0", "0x0"];
const ZERO_PROOF = {
  ar: ZERO_POINT,
  bs: [ZERO_POINT, ZERO_POINT],
  krs: ZERO_POINT,
};

type Lockfile = { keys: Record<string, { sha256: string }> };

// The file the ring prover verifies every ring key it loads against.
const lock = JSON.parse(
  readFileSync(new URL("../../../../../prover/ring/proving-keys.lock", import.meta.url), "utf8"),
) as Lockfile;

describe("relayer-free wallet surface", () => {
  it("exports a path that builds, proves and sends every wallet operation without Ring RPC", () => {
    const direct = [
      "createCustomRingClient",
      "syncRingWallet",
      "AnonymousSync",
      "AnonymousWallet",
      "readMemberRecords",
      "buildRingDepositTransaction",
      "createRingDepositSubmission",
      "PreparedRingDeposit",
      "buildRingTransferTransaction",
      "createRingTransferSubmission",
      "buildRingExitTransaction",
      "createRingExitSubmission",
      "buildRingEntryTransaction",
      "createRingEntrySubmission",
      "buildRingWithdrawalTransaction",
      "createRingWithdrawalSubmission",
      "buildRingMergeTransaction",
      "createRingMergeSubmission",
      "buildRingDelegateTransferTransaction",
      "createRingDelegateSubmission",
      "RingTransfer",
      "RingTransactionSubmission",
      "createKitRingSubmissionTransport",
      "reconcileRingSubmissions",
    ] as const satisfies readonly (keyof typeof entry)[];
    for (const name of direct) expect(typeof entry[name], name).toBe("function");
    for (const factory of ["confidential", "anonymous", "publicOwner", "delegate"] as const)
      expect(typeof entry.RingTransfer[factory], factory).toBe("function");
  });

  it("leaves no caller tag surface on a transfer", () => {
    for (const name of [
      "TransferTagging",
      "applyAnonymousScan",
      "recoverAnonymousNotes",
      "confirmReplyClaim",
    ])
      expect(entry, name).not.toHaveProperty(name);
  });

  it("opens a sealed nullifier key only against its tracking record", () => {
    expect(entry).not.toHaveProperty("openNullifierKey");
    expect(entry).not.toHaveProperty("decryptNullifierKey");
    expect(typeof advanced.decryptNullifierKey).toBe("function");
  });
});

describe("holder merge seal surface", () => {
  it("lets a holder seal its own merge from the advanced entry", () => {
    for (const name of [
      "nullifierKeyMergeSealer",
      "completeRingMerge",
      "seededMergeOutputBlinding",
    ] as const)
      expect(typeof advanced[name], name).toBe("function");
  });

  it("names the Storage program from the main entry", () => {
    expect(entry.STORAGE_PROGRAM_ID).toBe("rnGSTosTQ9gToNQP44THEZph8xtBtuGa5FEwzhKrWjL");
  });
});

describe("ring error envelope", () => {
  it("keeps the cause reachable but out of serialization", () => {
    const cause = new Error("inner");
    const error = new RingError("RING_RPC", { cause });
    expect(error.cause).toBe(cause);
    expect(JSON.stringify(error)).not.toContain("inner");
    expect(JSON.parse(JSON.stringify(error))).toEqual({ name: "RingError", code: "RING_RPC" });
  });

  it("returns a same-code wrap unchanged", () => {
    const inner = new RingError("RING_BUILD_TRANSFER");
    expect(wrapRingError("RING_BUILD_TRANSFER", inner)).toBe(inner);
  });
});

describe("custom ring proof layout", () => {
  it("needs the BSB22 commitment pair and lays out the custom-ring proof", () => {
    const generator = ["0x1", "0x2"];
    expect(() => customRingProof(parseProof(ZERO_PROOF))).toThrow(
      expect.objectContaining({ code: "CLIENT_PROOF_PARSE" }),
    );
    const proof = parseProof({
      ...ZERO_PROOF,
      ar: generator,
      proofCommitment: generator,
      proofCommitmentPok: ZERO_POINT,
    });
    const compressed = compressProof(proof);
    const audit = customRingProof(proof);
    expect(audit).toHaveLength(CUSTOM_RING_PROOF_LENGTH);
    expect(audit.subarray(0, 32)).toEqual(compressed.a);
    expect(audit.subarray(32, 96)).toEqual(new Uint8Array(64));
    expect(audit.subarray(96, 128)).toEqual(compressed.c);
    expect(audit.subarray(128, 160)).toEqual(compressed.commitment);
    expect(audit.subarray(160, 192)).toEqual(compressed.commitmentPok);
  });
});

describe("RING_PROVING_KEY_SHA256S", () => {
  it("equals proving-keys.lock, no key missing or extra", () => {
    const locked = Object.fromEntries(
      Object.entries(lock.keys).map(([name, entry]) => [name, entry.sha256]),
    );
    expect({ ...RING_PROVING_KEY_SHA256S }).toEqual(locked);
  });

  it("names the key file the prover proves each ring circuit with", () => {
    expect([
      ringProvingKey({ family: "registerKey" }),
      ringProvingKey({ family: "merge" }),
    ]).toEqual(
      ["custom_ring_register_key.key", "custom_ring_merge.key"].map((name) => ({
        name,
        sha256: lock.keys[name]?.sha256,
      })),
    );
  });
});

describe("public package surface", () => {
  it("serves the ring surface from its entry points", async () => {
    const [root, client, keypair, advanced] = await Promise.all([
      import("../../../src/index.js"),
      import("../../../src/client/index.js"),
      import("../../../src/keypair/index.js"),
      import("../../../src/ring-advanced.js"),
    ]);
    for (const name of [
      "RingTransfer",
      "buildRingUpdatePolicyTransaction",
      "deployRingProgram",
      "enrollmentRequest",
      "proveEnrollment",
      "recoverRingMemberNotes",
      "createCustomRingClient",
      "buildRingDepositTransaction",
      "RingProgramBinary",
      "RingMergeSettingsRequest",
      "updateViewingKey",
    ] as const) {
      expect(root[name]).toBeTypeOf("function");
    }
    for (const name of [
      "ringPolicyAddress",
      "initializeRingInstruction",
      "ringTransactInstruction",
      "updateRingPolicyInstruction",
      "updateRingAuthorityInstruction",
      "publicListKey",
      "delegateNoteKey",
    ] as const) {
      expect(root).not.toHaveProperty(name);
      expect(advanced[name]).toBeTypeOf("function");
    }
    for (const name of [
      "wrapRingError",
      "RING_ERROR_CODES",
      "SourceSpends",
      "RING_KEYS",
      "RING_PROVING_KEY_SHA256S",
      "ringCircuitType",
      "ringProvingKey",
      "CUSTOM_RING_PROOF_LENGTH",
      "RING_RULE_SLOTS",
      "RING_SOURCE_SLOTS",
      "customRingProof",
      "ringInputOpening",
      "ringOutputOpening",
    ]) {
      expect(root, name).not.toHaveProperty(name);
    }
    for (const name of ["CUSTOM_RING_PROOF_LENGTH", "RING_RULE_SLOTS", "RING_SOURCE_SLOTS"]) {
      expect(client, name).not.toHaveProperty(name);
      expect(advanced, name).toHaveProperty(name);
    }
    for (const name of [
      "RING_KEY_ERROR_RUST_VARIANT",
      "RING_ADDRESS_CHECKSUM_DOMAIN",
      "RING_ADDRESS_PAYLOAD_LENGTH",
      "RING_PAYMENT_SCHEME",
      "parseAuditorMessage",
      "auditorMessageData",
      "auditorViewTag",
    ]) {
      expect(keypair, name).not.toHaveProperty(name);
    }
    expect(advanced).not.toHaveProperty("StreamCounter");
    expect(advanced).not.toHaveProperty("RingViewingKeyEntry");
    expect(client.createCustomRingClient).toBe(root.createCustomRingClient);
    expect(client.ringInputOpening).toBeTypeOf("function");
    expect(keypair.RingAddress).toBeTypeOf("function");
    expect(advanced.encryptRingDisclosure).toBeTypeOf("function");
    expect(advanced.encryptOutputSlot).toBeTypeOf("function");
    expect(advanced.publicMember).toBeTypeOf("function");
  });

  it("refuses direct runtime construction of sealed internal classes", () => {
    const sealed = [
      ["UnsignedRelay", entry.UnsignedRelay],
      ["PreparedRelay", entry.PreparedRelay],
      ["PendingRelaySignature", entry.PendingRelaySignature],
      ["SourceSpends", SourceSpends],
      ["TransferTags", entry.TransferTags],
      ["VerifiedRelayMessage", entry.VerifiedRelayMessage],
      ["ProgramPlan", advanced.ProgramPlan],
      ["ProvenRingTransfer", entry.ProvenRingTransfer],
      ["AnonymousWallet", entry.AnonymousWallet],
      ["RingWallet", RingWallet],
      ["ViewingHistory", entry.ViewingHistory],
      ["RingViewingKeyEntry", RingViewingKeyEntry],
      ["StreamCounter", StreamCounter],
      ["PreparedRingDeposit", entry.PreparedRingDeposit],
      ["RingTransfer", entry.RingTransfer],
      ["RingTransactionSubmission", entry.RingTransactionSubmission],
      ["RingRecoveryProgress", entry.RingRecoveryProgress],
      ["AnonymousSync", entry.AnonymousSync],
      ["LocalRingKeys", entry.LocalRingKeys],
      ["MemberOpeningRead", advanced.MemberOpeningRead],
      ["ApprovalTotals", advanced.ApprovalTotals],
      ["P256ReaderKey", entry.P256ReaderKey],
      ["AnonymousPlan", AnonymousPlan],
      ["RingProgramBinary", entry.RingProgramBinary],
      ["AuditSchedule", AuditSchedule],
      ["RingReadRequest", entry.RingReadRequest],
      ["RingAuditedUtxosRequest", entry.RingAuditedUtxosRequest],
      ["RingAuditorKeyRequest", entry.RingAuditorKeyRequest],
      ["RingAuthorityTransferRequest", entry.RingAuthorityTransferRequest],
      ["RingListSaltRequest", entry.RingListSaltRequest],
      ["RingReaderGrantRequest", entry.RingReaderGrantRequest],
      ["RingMergeSettingsRequest", entry.RingMergeSettingsRequest],
    ] as const;
    for (const [name, ctor] of sealed) {
      const target = ctor as unknown as new (...args: unknown[]) => unknown;
      expect(() => new target(), `${name} empty`).toThrow();
      expect(() => new target(Symbol(name), {}), `${name} forged symbol`).toThrow();
    }
  });

  it("exposes no underscore mutators or leaked internal helpers on sealed classes and barrels", async () => {
    const owner = ShieldedKeypair.generate();
    const assets = new AssetRegistry();
    const history = entry.ViewingHistory.create(owner.viewingKey().publicKey(), 1n);
    const wallet = entry.AnonymousWallet.create(
      new Wallet({ identity: owner.shieldedAddress(), registry: assets }),
      history,
    );
    const ringWallet = RingWallet.create(
      new Wallet({ identity: owner.shieldedAddress(), registry: assets }),
    );
    const spends = new AllowedNullifiers().checkSpends(0, []);

    const instances: readonly [string, object, Function][] = [
      ["AnonymousWallet", wallet, entry.AnonymousWallet],
      ["RingWallet", ringWallet, RingWallet],
      ["ViewingHistory", history, entry.ViewingHistory],
      ["RingViewingKeyEntry", history.current(), RingViewingKeyEntry],
      ["StreamCounter", history.current().tx, StreamCounter],
      ["SourceSpends", spends, SourceSpends],
    ];
    for (const [name, instance, ctor] of instances) {
      const ownNames = [
        ...Object.getOwnPropertyNames(instance),
        ...Object.getOwnPropertyNames(ctor.prototype),
        ...Object.getOwnPropertyNames(ctor),
      ];
      expect(
        ownNames.filter((key) => key.startsWith("_")),
        name,
      ).toEqual([]);
      expect(Object.getOwnPropertySymbols(instance), name).toEqual([]);
      expect(Object.getOwnPropertySymbols(ctor.prototype), name).toEqual([]);
      expect(Object.getOwnPropertySymbols(ctor), name).toEqual([]);
    }

    for (const forbidden of [
      "_absorbSync",
      "_mergeRetries",
      "_recoveryState",
      "_recoveryMinimumSlot",
    ])
      expect(forbidden in wallet, forbidden).toBe(false);
    for (const forbidden of ["_absorb", "_documentFields"])
      expect(forbidden in ringWallet, forbidden).toBe(false);
    expect("_fromDocument" in RingWallet).toBe(false);
    for (const forbidden of [
      "_ringReads",
      "_withRingCheckpoint",
      "_withTagPosition",
      "_withScanProgress",
      "_withFound",
      "_progressMatches",
      "_takeSender",
      "_takeRequest",
    ])
      expect(forbidden in history, forbidden).toBe(false);
    expect("_fromValue" in entry.ViewingHistory).toBe(false);
    for (const forbidden of ["credit", "debit", "checkChange"])
      expect(forbidden in spends, forbidden).toBe(false);
    for (const forbidden of [
      "withOutputTree",
      "withOutput",
      "proveApproved",
      "prepareRelayApproved",
      "depositRelay",
    ])
      expect(forbidden in entry.RingTransfer.prototype, forbidden).toBe(false);
    for (const forbidden of ["proveTransfer", "intent"])
      expect(forbidden in entry.PreparedRingDeposit.prototype, forbidden).toBe(false);
    expect("fromBuilder" in entry.RingTransactionSubmission).toBe(false);

    const barrels = await Promise.all([
      import("../../../src/index.js"),
      import("../../../src/ring-advanced.js"),
      import("../../../src/client/index.js"),
      import("../../../src/keypair/index.js"),
    ]);
    const internalExports = [
      "anonymousWalletInternal",
      "ringWalletInternal",
      "viewingHistoryInternal",
      "streamCounterInternal",
      "viewingKeyEntryInternal",
      "sourceSpendsInternal",
      "ringTransferInternal",
      "createUnsignedRelay",
      "createPreparedRelay",
      "createPendingRelaySignature",
      "createProgramPlan",
      "createRingTransactionSubmission",
      "createSubmissionFromBuilder",
      "wrapRingError",
    ];
    for (const barrel of barrels) {
      for (const name of internalExports) expect(barrel, name).not.toHaveProperty(name);
    }
  });
});
