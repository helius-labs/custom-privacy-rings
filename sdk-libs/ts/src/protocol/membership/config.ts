import { getProgramDerivedAddress, type Address, type ProgramDerivedAddress } from "@solana/kit";

import type { ChainReader, RpcAccount } from "@heliuslabs/spr/client";
import { decodeRingConfig, SHIELDED_POOL_PROGRAM_ID } from "@heliuslabs/spr/interface";
import { addressBytes, SYSTEM_PROGRAM } from "@heliuslabs/spr/internal";
import type { RequestContext } from "@heliuslabs/spr/interface";
import {
  ringAuthAddress,
  ringCoSignerPda,
  ringPolicyPda,
  STORAGE_PROGRAM_ID,
} from "../pda/index.js";

import {
  decodeRingCoSigner,
  decodeRingPolicy,
  decodeStorageRegistry,
  type RingCoSigner,
  type RingPolicy,
  type StorageRegistry,
} from "../codec/ring-codecs.js";
import { RingError, type RingErrorCode } from "../error.js";

export const BPF_LOADER_UPGRADEABLE_ID = "BPFLoaderUpgradeab1e11111111111111111111111" as Address;

/** Mirrors Rust `CustomRing::program_data_pda`. */
export async function ringProgramDataAddress(ringProgramId: Address): Promise<Address> {
  const [address] = await getProgramDerivedAddress({
    programAddress: BPF_LOADER_UPGRADEABLE_ID,
    seeds: [addressBytes(ringProgramId, "ringProgramId")],
  });
  return address;
}

export function fetchRingPolicy(
  client: Pick<ChainReader, "getAccount">,
  ringProgramId: Address,
  context?: RequestContext,
): Promise<RingPolicy> {
  return readRingAccount(client, ringProgramId, context, {
    pda: ringPolicyPda,
    decode: decodeRingPolicy,
    missing: "RING_POLICY_MISSING",
    invalid: "RING_POLICY_INVALID",
  });
}

/** The storage program's registry at `registry`, the live roots a ring instruction reads. */
export async function fetchStorageRegistry(
  client: Pick<ChainReader, "getAccount">,
  registry: Address,
  context?: RequestContext,
): Promise<StorageRegistry> {
  const state = await findStorageRegistry(client, registry, context);
  if (state === undefined)
    throw new RingError("RING_MEMBER_REGISTRY_MISSING", { details: { registry } });
  return state;
}

export function presentAccount(account: RpcAccount | undefined): RpcAccount | undefined {
  return account === undefined || (account.owner === SYSTEM_PROGRAM && account.data.length === 0)
    ? undefined
    : account;
}

export async function findStorageRegistry(
  client: Pick<ChainReader, "getAccount">,
  registry: Address,
  context?: RequestContext,
): Promise<StorageRegistry | undefined> {
  const stored = presentAccount(await client.getAccount(registry, context));
  if (stored === undefined) return undefined;
  if (stored.owner !== STORAGE_PROGRAM_ID)
    throw new RingError("RING_MEMBER_REGISTRY_INVALID", {
      details: { registry, owner: stored.owner },
    });
  return decodeStorageRegistry(stored.data);
}

/** Mirrors Rust `CustomRing::co_signer`, `undefined` when `signer` holds no record. */
export async function fetchRingCoSignerRecord(
  client: Pick<ChainReader, "getAccount">,
  ringProgramId: Address,
  signer: Address,
  context?: RequestContext,
): Promise<RingCoSigner | undefined> {
  const [address, bump] = await ringCoSignerPda(ringProgramId, signer);
  const stored = presentAccount(await client.getAccount(address, context));
  if (stored === undefined) return undefined;
  const record = stored.owner === ringProgramId ? decodeRingCoSigner(stored.data) : undefined;
  if (record?.bump !== bump || record.signer !== signer)
    throw new RingError("RING_CO_SIGNER_INVALID", { details: { ringProgramId, address } });
  return record;
}

/** The flags of SPP's `RingConfig`, the account at the ring's `ring_auth` address. */
export interface SppRingConfig {
  /** Set at creation on a pool with permissionless activation, by governance on any other pool. */
  readonly activated: boolean;
  /** The pauser stopped every operational ring instruction. */
  readonly paused: boolean;
  /** The ring authority rail is open, set with `activated` at creation and by governance after. */
  readonly ringAuthorityTransactIsEnabled: boolean;
}

/** `undefined` while the pool holds no config for the ring. */
export async function fetchSppRingConfig(
  rpc: Pick<ChainReader, "getAccount">,
  ringProgramId: Address,
  context?: RequestContext,
): Promise<SppRingConfig | undefined> {
  const address = await ringAuthAddress(ringProgramId);
  const account = presentAccount(await rpc.getAccount(address, context));
  if (account === undefined) return undefined;
  if (account.owner !== SHIELDED_POOL_PROGRAM_ID)
    throw new RingError("RING_CONFIG_INVALID", { details: { ringProgramId, address } });
  let registration;
  try {
    registration = decodeRingConfig(account.data);
  } catch (cause) {
    throw new RingError("RING_CONFIG_INVALID", { details: { ringProgramId, address }, cause });
  }
  if (registration.programId !== ringProgramId)
    throw new RingError("RING_CONFIG_INVALID", { details: { ringProgramId, address } });
  return Object.freeze({
    activated: registration.activated,
    paused: registration.paused,
    ringAuthorityTransactIsEnabled: registration.ringAuthorityTransactIsEnabled,
  });
}

/** Rust `CustomRing::require_active`, every SPP call through the ring refuses one unregistered, inactive or paused. */
export async function requireActiveRing(
  client: Pick<ChainReader, "getAccount">,
  ringProgramId: Address,
  context?: RequestContext,
): Promise<void> {
  const registration = await fetchSppRingConfig(client, ringProgramId, context);
  if (registration === undefined)
    throw new RingError("RING_NOT_REGISTERED", { details: { ringProgramId } });
  if (!registration.activated)
    throw new RingError("RING_NOT_ACTIVATED", { details: { ringProgramId } });
  if (registration.paused) throw new RingError("RING_PAUSED", { details: { ringProgramId } });
}

/** Mirrors Rust `CustomRing::read`, a foreign owner or a non-canonical bump is invalid. */
async function readRingAccount<A extends Readonly<{ bump: number }>>(
  client: Pick<ChainReader, "getAccount">,
  ringProgramId: Address,
  context: RequestContext | undefined,
  account: Readonly<{
    pda: (ringProgramId: Address) => Promise<ProgramDerivedAddress>;
    decode: (data: Uint8Array) => A;
    missing: RingErrorCode;
    invalid: RingErrorCode;
  }>,
): Promise<A> {
  const [address, bump] = await account.pda(ringProgramId);
  const stored = presentAccount(await client.getAccount(address, context));
  if (stored === undefined)
    throw new RingError(account.missing, {
      details: { ringProgramId, address },
    });
  if (stored.owner !== ringProgramId)
    throw new RingError(account.invalid, {
      details: { ringProgramId, owner: stored.owner },
    });
  const decoded = account.decode(stored.data);
  if (decoded.bump !== bump)
    throw new RingError(account.invalid, {
      details: { ringProgramId, address },
    });
  return decoded;
}
