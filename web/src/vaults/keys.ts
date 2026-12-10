import { teamsApi, vaultsApi } from "@/api/endpoints";
import type { PendingVaultKey, Team, Vault, VaultMember } from "@/api/types";
import { requireUnlocked } from "@/auth/unlock";
import { tr } from "@/i18n";
import {
  generateVaultKey,
  loadCrypto,
  openVaultKey,
  ownKemPublicKey,
  sealVaultKey,
  sealVaultKeySelfFor,
  sealVaultKeyTo,
  sealedKeyIsSelf,
  vaultKeyCommitment,
} from "@/crypto";

/** A member's account keys: X25519 and, once they have suite 2 keys, ML-KEM-1024. */
export interface MemberKeys {
  user_id: string;
  public_key: string;
  kem_public_key?: string | null;
}

/** Suite 2 (ML-KEM-1024) when every member has suite 2 keys, else 1 (docs/CNSA2.md). */
function suiteFor(members: MemberKeys[]): number {
  return members.every((m) => m.kem_public_key) ? 2 : 1;
}

function sealTo(m: MemberKeys, vaultId: string, suite: number, key: string): string {
  return sealVaultKeyTo(m.public_key, m.kem_public_key ?? undefined, vaultId, suite, key);
}

/** Opens the caller's copy of a vault key; throws when the key is still pending. */
export async function openMyVaultKey(vault: Vault): Promise<string> {
  if (!vault.sealed_key)
    throw new Error("Your copy of this vault key is still pending; ask a vault manager.");
  const privateKey = await requireUnlocked();
  await loadCrypto();
  const vaultKey = openVaultKey(privateKey, vault.id, vault.sealed_key);
  if (vault.kind === "personal" && !sealedKeyIsSelf(privateKey, vault.id, vault.sealed_key)) {
    // An anonymous envelope needs only our public key, which the server holds,
    // so this tab cannot tell it from a key the server made up. Native clients
    // that already hold the key re-seal it on their next sync.
    throw new Error(
      "Your personal vault key is still in the old format. Open Labterm on a device that already has this vault to upgrade it, then try again.",
    );
  }
  return vaultKey;
}

/**
 * A new team vault: a fresh key sealed to each member, in suite 2 when all of them have suite 2
 * keys. The vault id is chosen here because suite 2 keys are bound to it.
 */
export async function newTeamVault(members: (MemberKeys & { role: VaultMember["role"] })[]) {
  await loadCrypto();
  const vaultId = crypto.randomUUID();
  const vaultKey = generateVaultKey();
  const suite = suiteFor(members);
  return {
    vaultId,
    members: members.map((m) => ({
      user_id: m.user_id,
      role: m.role,
      sealed_key: sealTo(m, vaultId, suite, vaultKey),
    })),
  };
}

/**
 * Creates a team's first vault, named after the team, with the creator as its
 * only manager. The vault key is generated here and sealed to the creator's
 * keys; the server marks the team's first vault as the default one.
 */
export async function createDefaultTeamVault(
  team: Team,
  me: { user_id: string; public_key: string },
): Promise<Vault> {
  const privateKey = await requireUnlocked();
  await loadCrypto();
  const own = {
    ...me,
    kem_public_key: ownKemPublicKey(privateKey) ?? null,
    role: "manager" as const,
  };
  const v = await newTeamVault([own]);
  return teamsApi.createVault(team.id, team.name, v.members, v.vaultId);
}

/** Our own keys as a vault member, from the unlocked account secret. */
export async function ownMemberKeys(me: { user_id: string; public_key: string }) {
  const privateKey = await requireUnlocked();
  await loadCrypto();
  return { ...me, kem_public_key: ownKemPublicKey(privateKey) ?? null };
}

/** Seals the vault key for a member who joined without one (e.g. via invite). */
export async function grantPendingKey(vault: Vault, pending: PendingVaultKey): Promise<void> {
  const vaultKey = await openMyVaultKey(vault);
  await vaultsApi.upsertMember(
    vault.id,
    pending.user_id,
    pending.role,
    sealTo(pending, vault.id, vault.suite ?? 1, vaultKey),
  );
}

/** Adds or re-roles a member, sealing the current vault key to them. */
export async function upsertMemberWithKey(
  vault: Vault,
  member: MemberKeys,
  role: VaultMember["role"],
): Promise<void> {
  const vaultKey = await openMyVaultKey(vault);
  await vaultsApi.upsertMember(
    vault.id,
    member.user_id,
    role,
    sealTo(member, vault.id, vault.suite ?? 1, vaultKey),
  );
}

/**
 * Vaults an API bridge can be given: the caller can write to them and holds the current key.
 * Bridges have only an X25519 key so far, so suite 2 vaults are left out.
 */
/**
 * Vaults an API bridge can write: ones we can write ourselves and hold the key of. Suite 2 vaults
 * need a bridge with an ML-KEM-1024 key (`withKem`); bridges made before that get suite 1 only.
 */
export function bridgeEligible(vaults: Vault[], withKem = true): Vault[] {
  return vaults.filter(
    (v) => v.my_role !== "viewer" && !!v.sealed_key && (withKem || (v.suite ?? 1) === 1),
  );
}

/** Vaults a `labterm keyd` device can read: suite 2 team vaults the caller manages and holds. */
export function keydEligible(vaults: Vault[]): Vault[] {
  return vaults.filter(
    (v) => v.kind === "team" && v.my_role === "manager" && !!v.sealed_key && (v.suite ?? 1) >= 2,
  );
}

/**
 * Seals the caller's copy of `vault`'s key to a keyd device's ML-KEM-1024 key and
 * commits to it, in this tab. The device later refuses any other key for the vault.
 */
export async function sealForKeyd(
  kemPublicKey: string,
  vault: Vault,
): Promise<{ vault_id: string; sealed_key: string; key_commitment: string }> {
  await requireUnlocked();
  const vaultKey = await openMyVaultKey(vault);
  return {
    vault_id: vault.id,
    sealed_key: sealVaultKeyTo("", kemPublicKey, vault.id, 2, vaultKey),
    key_commitment: vaultKeyCommitment(vault.id, vault.key_version, vaultKey),
  };
}

/**
 * Seals the caller's copy of each vault key to a bridge: to its X25519 key for a suite 1 vault,
 * to its ML-KEM-1024 key (bound to the vault) for a suite 2 vault. Runs entirely in this tab:
 * the server receives sealed keys only.
 */
export async function sealVaultKeysFor(
  bridge: { public_key: string; kem_public_key?: string },
  vaults: Vault[],
): Promise<{ vault_id: string; sealed_key: string }[]> {
  await requireUnlocked();
  const out = [];
  for (const v of vaults) {
    const vaultKey = await openMyVaultKey(v);
    const suite2 = (v.suite ?? 1) >= 2;
    if (suite2 && !bridge.kem_public_key) {
      throw new Error(
        tr("“{name}” uses CNSA 2.0 keys: make a new bridge, which gets an ML-KEM-1024 key", {
          name: v.name,
        }),
      );
    }
    out.push({
      vault_id: v.id,
      sealed_key:
        suite2 && bridge.kem_public_key
          ? sealVaultKeyTo("", bridge.kem_public_key, v.id, 2, vaultKey)
          : sealVaultKey(bridge.public_key, vaultKey),
    });
  }
  return out;
}

/**
 * Rotates the vault key: generates a new one locally and seals it to every
 * member who currently holds a key (pending members stay pending). Entities
 * still encrypted under the old version are re-encrypted by clients as they sync.
 */
export async function rotateVaultKey(vault: Vault, members: VaultMember[]): Promise<number> {
  const privateKey = await requireUnlocked();
  await loadCrypto();
  const holders = members.filter((m) => !m.pending);
  const vaultKey = generateVaultKey();
  // Suite 2 once everyone who holds the key has suite 2 keys; never back to suite 1.
  const suite = Math.max(vault.suite ?? 1, suiteFor(holders));
  const sealed = holders.map((m) => ({
    user_id: m.user_id,
    sealed_key:
      vault.kind === "personal"
        ? sealVaultKeySelfFor(privateKey, vault.id, vaultKey)
        : sealTo(m, vault.id, suite, vaultKey),
  }));
  const r = await vaultsApi.rotateKey(vault.id, vault.key_version, sealed);
  return r.key_version;
}
