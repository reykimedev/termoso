// Teams in the browser: the desktop's team_* commands (apps/desktop/src-tauri/src/team.rs) on the
// web backend. Most are the account REST API as is. Vault keys are made, sealed and rotated here
// with labterm-wasm, so the server only ever sees sealed copies, as with the desktop.
import * as account from "./account";
import { fail } from "./errors";
import { s, type Uuid, type VaultRec } from "./state";
import { w, loadWasm } from "./wasm";

type Role = "owner" | "admin" | "member";
type VaultRole = "viewer" | "editor" | "manager";

interface Team {
  id: Uuid;
  name: string;
  [k: string]: unknown;
}

interface Member {
  user_id: Uuid;
  email: string;
  display_name: string | null;
  avatar?: string | null;
  role: Role;
  joined_at: string;
  mfa_enabled?: boolean | null;
  managed?: boolean;
  public_key: string;
  kem_public_key?: string | null;
}

const api = account.authed;
const enc = encodeURIComponent;
const id = (v: unknown, what: string): string => {
  if (typeof v !== "string" || !v) fail("invalid", "{what} is required", { what });
  return enc(v);
};
const team = (a: Record<string, unknown>) => `teams/${id(a.teamId, "team")}`;

const text = (v: unknown): string => (typeof v === "string" ? v : "");

function cleanName(name: unknown): string {
  const n = text(name).trim();
  // Counted in code points, like the desktop's chars().count().
  if (!n || Array.from(n).length > 80) fail("invalid", "name must be 1–80 characters");
  return n;
}

/** As the desktop after a vault change: new vault list, then a sync pass. */
async function refresh(): Promise<void> {
  await account.refreshVaults();
  void account.syncNow();
}

function me() {
  const a = s().account;
  if (!a) fail("not_signed_in", "Sign in to your Labterm account first");
  return a;
}

// ── teams ───────────────────────────────────────────────────────────────────

export async function list(): Promise<Team[]> {
  if (!s().account) return [];
  return (await api<{ teams: Team[] }>("GET", "teams")).teams;
}

/** A team and its first vault (named after the team) with us as manager. */
export async function create(name: unknown): Promise<Team> {
  const n = cleanName(name);
  await loadWasm();
  const t = await api<Team>("POST", "teams", { name: n });
  try {
    await api("POST", `teams/${enc(t.id)}/vaults`, newVault(n, []));
  } catch {
    // Like the desktop: the team stands, a vault can be added from the Team page.
  }
  await refresh();
  return t;
}

async function update(a: Record<string, unknown>, patch: Record<string, unknown>): Promise<Team> {
  const t = await api<Team>("PATCH", team(a), patch);
  await refresh();
  return t;
}

export const rename = (a: Record<string, unknown>) => update(a, { name: cleanName(a.name) });

export const setSecurity = (a: Record<string, unknown>) =>
  update(a, {
    multiplayer_enabled: a.multiplayerEnabled ?? undefined,
    require_mfa: a.requireMfa ?? undefined,
    presence_enabled: a.presenceEnabled ?? undefined,
  });

/** Tile colour and icon; the server checks them and an empty string clears. */
export async function setStyle(a: Record<string, unknown>): Promise<Team> {
  const color = (a.color as string | null) ?? "";
  const icon = (a.icon as string | null) ?? "";
  const t = await update(a, { color, icon });
  if ((t.color ?? "") !== color || (t.icon ?? "") !== icon)
    fail("invalid", "The server did not keep the colour or icon. Update the server and try again.");
  return t;
}

export async function remove(a: Record<string, unknown>): Promise<null> {
  await api("DELETE", team(a));
  await refresh();
  return null;
}

export async function leave(a: Record<string, unknown>): Promise<null> {
  await api("POST", `${team(a)}/leave`, null);
  await refresh();
  return null;
}

/** Token from an invitation link (`…/invite/<token>`) or a bare token, as the desktop. */
export function inviteToken(link: string): string {
  const path = link.trim().split(/[?#]/)[0] ?? "";
  return path.replace(/\/+$/, "").split("/").pop() ?? "";
}

export async function acceptInvite(link: unknown): Promise<Team> {
  const token = inviteToken(text(link));
  if (!/^[A-Za-z0-9_-]+$/.test(token)) fail("invalid", "malformed invitation token");
  const t = await api<Team>("POST", `invites/${token}/accept`, null);
  await refresh();
  return t;
}

// ── members and invites ─────────────────────────────────────────────────────

async function membersRaw(teamId: Uuid): Promise<Member[]> {
  return (await api<{ members: Member[] }>("GET", `teams/${enc(teamId)}/members`)).members;
}

/** Members as the Team page shows them; public keys stay in the backend. */
export async function members(a: Record<string, unknown>) {
  return (await membersRaw(String(a.teamId))).map((m) => ({
    user_id: m.user_id,
    email: m.email,
    display_name: m.display_name,
    avatar: m.avatar ?? null,
    role: m.role,
    joined_at: m.joined_at,
    mfa_enabled: m.mfa_enabled ?? null,
    managed: m.managed ?? false,
  }));
}

export async function setMemberRole(a: Record<string, unknown>): Promise<null> {
  await api("PATCH", `${team(a)}/members/${id(a.userId, "user")}`, { role: a.role });
  return null;
}

/** Remove a teammate, then rotate every team vault we manage, so their old copy stops working. */
export async function removeMember(a: Record<string, unknown>): Promise<null> {
  await api("DELETE", `${team(a)}/members/${id(a.userId, "user")}`);
  await rotateAfterRemoval(String(a.teamId));
  return null;
}

/** Owner only: delete an account this team created; the server asks for a fresh re-auth. */
export async function deleteMemberAccount(a: Record<string, unknown>): Promise<null> {
  await api("DELETE", `${team(a)}/members/${id(a.userId, "user")}/account`);
  await rotateAfterRemoval(String(a.teamId));
  return null;
}

async function rotateAfterRemoval(teamId: Uuid): Promise<void> {
  for (const v of s().vaults.filter((x) => x.team_id === teamId && x.key && x.role === "manager")) {
    try {
      await rotateWith(v);
    } catch {
      // The removal stands; a manager can rotate that vault by hand.
    }
  }
  await refresh();
}

export async function invite(a: Record<string, unknown>) {
  if (a.role === "owner") fail("invalid", "cannot invite as owner");
  const seen = new Set<string>();
  const out: { email: string; invite: unknown; url: string | null; error: string | null }[] = [];
  for (const raw of (a.emails as string[] | undefined) ?? []) {
    const email = raw.trim().toLowerCase();
    if (!email || seen.has(email)) continue;
    seen.add(email);
    try {
      const c = await api<{ invite: unknown; url: string }>("POST", `${team(a)}/invites`, {
        email,
        role: a.role,
        vault_ids: a.vaultIds ?? [],
      });
      out.push({ email, invite: c.invite, url: c.url, error: null });
    } catch (e) {
      out.push({ email, invite: null, url: null, error: (e as Error).message });
    }
  }
  if (out.length === 0) fail("invalid", "enter at least one email address");
  return out;
}

// ── team vaults ─────────────────────────────────────────────────────────────

/** A member's account keys: X25519 and, once they have suite 2 keys, ML-KEM-1024. */
interface Keys {
  public_key: string;
  kem_public_key?: string | null;
}

async function publicKeys(teamId: Uuid): Promise<Map<Uuid, Keys>> {
  return new Map((await membersRaw(teamId)).map((m) => [m.user_id, m]));
}

/** The key suite of a team vault (docs/CNSA2.md); servers before suites only have suite 1. */
async function vaultSuite(vaultId: Uuid): Promise<number> {
  return (await api<{ suite?: number }>("GET", `vaults/${enc(vaultId)}`)).suite ?? 1;
}

function sealTo(k: Keys, vaultId: Uuid, suite: number, key: string): string {
  return w.seal_vault_key_to(k.public_key, k.kem_public_key ?? undefined, vaultId, suite, key);
}

/**
 * A new team vault request with us as manager: suite 2 (ML-KEM-1024) when every member has suite
 * 2 keys, else suite 1, like labterm_core::vault_seal. The id is ours because suite 2 keys are
 * bound to it.
 */
function newVault(name: string, others: { userId: Uuid; role: VaultRole; keys: Keys }[]) {
  const mine = me();
  const own: Keys = {
    public_key: mine.publicKey,
    kem_public_key: w.own_kem_public_key(mine.privateKey) ?? null,
  };
  const suite = [own, ...others.map((o) => o.keys)].every((k) => k.kem_public_key) ? 2 : 1;
  const vaultId = crypto.randomUUID();
  const key = w.generate_vault_key();
  return {
    id: vaultId,
    name,
    members: [
      { user_id: mine.userId, role: "manager", sealed_key: sealTo(own, vaultId, suite, key) },
      ...others.map((o) => ({
        user_id: o.userId,
        role: o.role,
        sealed_key: sealTo(o.keys, vaultId, suite, key),
      })),
    ],
  };
}

/** A team vault; we are always in it as a manager. Returns its id. */
export async function createVault(a: Record<string, unknown>): Promise<Uuid> {
  const name = cleanName(a.name);
  await loadWasm();
  const mine = me();
  const teamId = String(a.teamId);
  const keys = await publicKeys(teamId);
  const others: { userId: Uuid; role: VaultRole; keys: Keys }[] = [];
  for (const x of (a.access as { userId: Uuid; role: VaultRole }[] | undefined) ?? []) {
    if (x.userId === mine.userId) continue;
    const k = keys.get(x.userId);
    if (!k) fail("not_found", "user is not a member of this team");
    others.push({ userId: x.userId, role: x.role, keys: k });
  }
  const v = await api<{ id: Uuid }>("POST", `${team(a)}/vaults`, newVault(name, others));
  await refresh();
  return v.id;
}

export async function renameVault(a: Record<string, unknown>): Promise<null> {
  await api("PATCH", `vaults/${id(a.vaultId, "vault")}`, { name: cleanName(a.name) });
  await refresh();
  return null;
}

export async function deleteVault(a: Record<string, unknown>): Promise<null> {
  await api("DELETE", `vaults/${id(a.vaultId, "vault")}`);
  await refresh();
  return null;
}

function teamVault(vaultId: unknown): VaultRec {
  const v = s().vaults.find((x) => x.id === vaultId);
  if (!v) fail("not_found", "vault not found");
  return v;
}

/** Grant or change a teammate's access: our copy of the vault key, sealed to their account key. */
export async function setVaultAccess(a: Record<string, unknown>): Promise<null> {
  await loadWasm();
  const v = teamVault(a.vaultId);
  if (!v.team_id) fail("invalid", "not a team vault");
  if (!v.key) fail("invalid", "you need the vault key to share it");
  const k = (await publicKeys(v.team_id)).get(String(a.userId));
  if (!k) fail("not_found", "user is not a member of this team");
  const suite = await vaultSuite(v.id);
  await api("PUT", `vaults/${enc(v.id)}/members/${id(a.userId, "user")}`, {
    user_id: a.userId,
    role: a.role,
    sealed_key: sealTo(k, v.id, suite, v.key),
  });
  return null;
}

/** Revoke access, then rotate the vault key for everyone who stays. */
export async function removeVaultAccess(a: Record<string, unknown>): Promise<null> {
  const v = teamVault(a.vaultId);
  await api("DELETE", `vaults/${enc(v.id)}/members/${id(a.userId, "user")}`);
  if (a.userId !== s().account?.userId) await rotateWith(v);
  await refresh();
  return null;
}

export async function rotateVaultKey(a: Record<string, unknown>): Promise<null> {
  await rotateWith(teamVault(a.vaultId));
  await refresh();
  return null;
}

/**
 * A new vault key sealed to every member who holds one; pending members wait for a manager. The
 * vault refresh that follows installs it and marks the vault's rows to be pushed under it.
 */
async function rotateWith(v: VaultRec, onlyToSuite2 = false): Promise<void> {
  if (!v.key) fail("invalid", "you need the vault key to rotate it");
  await loadWasm();
  const mine = me();
  const list = (
    await api<{ members: (Keys & { user_id: Uuid; pending?: boolean })[] }>(
      "GET",
      `vaults/${enc(v.id)}/members`,
    )
  ).members.filter((m) => !m.pending);
  const key = w.generate_vault_key();
  // Suite 2 once everyone who holds the key has suite 2 keys; a vault never goes back.
  const suite = Math.max(
    v.kind === "personal" ? 1 : await vaultSuite(v.id),
    list.every((m) => m.kem_public_key) ? 2 : 1,
  );
  const target = v.kind === "personal" ? (w.own_kem_public_key(mine.privateKey) ? 2 : 1) : suite;
  if (onlyToSuite2 && target < 2) {
    fail("invalid", "every member needs an updated Labterm app before this vault can be upgraded");
  }
  // A personal vault only takes a key sealed with the account key itself.
  const seal = (m: Keys) =>
    v.kind === "personal"
      ? w.seal_vault_key_self_for(mine.privateKey, v.id, key)
      : sealTo(m, v.id, suite, key);
  await api("POST", `vaults/${enc(v.id)}/rotate-key`, {
    base_key_version: v.key_version,
    members: list.map((m) => ({ user_id: m.user_id, sealed_key: seal(m) })),
  });
}

// ── CNSA 2.0 upgrade (docs/CNSA2.md), as labterm_core::vault_seal::upgrades / upgrade ──────────

interface RemoteVault {
  id: Uuid;
  kind: "personal" | "team";
  name: string;
  my_role: VaultRole;
  sealed_key?: string | null;
  suite?: number;
}

/** Our suite 1 vaults that we may move to suite 2: the personal vault and team vaults we manage. */
async function vaultUpgrades(): Promise<
  { vaultId: Uuid; name: string; personal: boolean; waitingFor: string[] }[]
> {
  if (!s().account) return [];
  await loadWasm();
  const mine = me();
  const out = [];
  for (const v of (await api<{ vaults: RemoteVault[] }>("GET", "vaults")).vaults) {
    if ((v.suite ?? 1) >= 2 || !v.sealed_key) continue;
    const personal = v.kind === "personal";
    if (!personal && v.my_role !== "manager") continue;
    let waitingFor: string[] = [];
    if (personal) {
      if (!w.own_kem_public_key(mine.privateKey)) waitingFor = ["you"];
    } else {
      const list = (
        await api<{
          members: (Keys & { email: string; display_name?: string | null; pending?: boolean })[];
        }>("GET", `vaults/${enc(v.id)}/members`)
      ).members;
      waitingFor = list
        .filter((m) => !m.pending && !m.kem_public_key)
        .map((m) => (m.display_name?.trim() ? m.display_name : m.email));
    }
    out.push({ vaultId: v.id, name: v.name, personal, waitingFor });
  }
  return out;
}

/** Move a vault to suite 2: sync first so every row is here, rotate, then re-encrypt and push. */
async function upgradeVault(a: Record<string, unknown>): Promise<null> {
  const v = teamVault(a.vaultId);
  await account.syncNow();
  await rotateWith(v, true);
  await refresh();
  return null;
}

// ── the rest is the REST API as is ──────────────────────────────────────────
// Calls without a body send JSON `null`, as labterm-core's client does.

/** `GET` that answers 404 when there is nothing (a team without a CA or break-glass setup). */
async function maybe<T>(path: string): Promise<T | null> {
  try {
    return await api<T>("GET", path);
  } catch (e) {
    if ((e as { kind?: string }).kind === "not_found") return null;
    throw e;
  }
}

const query = (q: Record<string, unknown>) => {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q))
    if (typeof v === "string" || typeof v === "number") if (v !== "") p.set(k, String(v));
  const t = p.toString();
  return t ? `?${t}` : "";
};

const unwrap =
  <K extends string>(k: K) =>
  async (p: Promise<Record<K, unknown>>) =>
    (await p)[k];

type Args = Record<string, unknown>;
type Handler = (a: Args) => unknown;

export const handlers: Record<string, Handler> = {
  teams_list: () => list(),
  team_create: (a) => create(a.name),
  team_rename: rename,
  team_set_security: setSecurity,
  team_style_set: setStyle,
  team_delete: remove,
  team_leave: leave,
  team_accept_invite: (a) => acceptInvite(a.link),
  team_members: members,
  team_member_set_role: setMemberRole,
  team_member_remove: removeMember,
  team_member_delete_account: deleteMemberAccount,
  team_invites: (a) => unwrap("invites")(api("GET", `${team(a)}/invites`)),
  team_invite: invite,
  team_invite_revoke: async (a) => {
    await api("DELETE", `${team(a)}/invites/${id(a.inviteId, "invite")}`);
    return null;
  },
  team_pending_keys: async (a) =>
    (
      await api<{ items: { vault_id: Uuid; user_id: Uuid; role: VaultRole }[] }>(
        "GET",
        `${team(a)}/pending-keys`,
      )
    ).items.map((p) => ({ vault_id: p.vault_id, user_id: p.user_id, role: p.role })),
  team_presence: (a) => api("GET", `${team(a)}/presence`),
  team_audit: async (a) => {
    const f = (a.filter as Args | undefined) ?? {};
    const page = await api<{ events: unknown[]; next_before?: number | null }>(
      "GET",
      `${team(a)}/audit${query({ before: f.before, limit: f.limit, action: f.action, actor: f.actor, vault: f.vault })}`,
    );
    return { events: page.events, next_before: page.next_before ?? null };
  },
  team_audit_verify: (a) => api("GET", `${team(a)}/audit/verify`),

  team_vault_create: createVault,
  team_vault_rename: renameVault,
  team_vault_delete: deleteVault,
  team_vault_set_access: setVaultAccess,
  team_vault_remove_access: removeVaultAccess,
  team_vault_rotate_key: rotateVaultKey,
  vault_upgrades: vaultUpgrades,
  vault_upgrade: upgradeVault,

  team_devices: (a) => api("GET", `${team(a)}/devices`),
  team_approve_device: async (a) => {
    await api("POST", `${team(a)}/devices/${id(a.deviceId, "device")}/approve`, null);
    return null;
  },
  team_reject_device: async (a) => {
    await api("POST", `${team(a)}/devices/${id(a.deviceId, "device")}/reject`, null);
    return null;
  },

  team_access_requests: (a) => api("GET", `${team(a)}/access-requests`),
  team_create_access_request: (a) => api("POST", `${team(a)}/access-requests`, a.req),
  team_cancel_access_request: async (a) => {
    await api("DELETE", `${team(a)}/access-requests/${id(a.rid, "request")}`);
    return null;
  },
  team_decide_access_request: (a) =>
    api(
      "POST",
      `${team(a)}/access-requests/${id(a.rid, "request")}/${id(a.action, "action")}`,
      a.req ?? {},
    ),

  team_permissions: (a) => api("GET", `${team(a)}/permissions`),
  team_roles: (a) => api("GET", `${team(a)}/roles`),
  team_role_create: (a) => api("POST", `${team(a)}/roles`, a.req),
  team_role_update: (a) => api("PATCH", `${team(a)}/roles/${id(a.roleId, "role")}`, a.req),
  team_role_delete: async (a) => {
    await api(
      "DELETE",
      `${team(a)}/roles/${id(a.roleId, "role")}${query({ reassign_to: a.reassignTo })}`,
    );
    return null;
  },
  team_set_default_role: async (a) => {
    await api("PUT", `${team(a)}/default-role`, { role_id: a.roleId });
    return null;
  },
  team_role_mappings: (a) => unwrap("mappings")(api("GET", `${team(a)}/role-mappings`)),
  team_set_role_mappings: (a) =>
    unwrap("mappings")(api("PUT", `${team(a)}/role-mappings`, { mappings: a.mappings })),

  team_policies: (a) => api("GET", `${team(a)}/policies`),
  team_update_policies: async (a) => {
    const r = await api("PUT", `${team(a)}/policies`, a.patch);
    await refresh(); // the policies travel with the vault list
    return r;
  },

  team_webhooks: (a) => unwrap("webhooks")(api("GET", `${team(a)}/webhooks`)),
  team_webhook_create: (a) => api("POST", `${team(a)}/webhooks`, a.req),
  team_webhook_update: (a) => api("PATCH", `${team(a)}/webhooks/${id(a.hookId, "webhook")}`, a.req),
  team_webhook_delete: async (a) => {
    await api("DELETE", `${team(a)}/webhooks/${id(a.hookId, "webhook")}`);
    return null;
  },
  team_webhook_test: (a) =>
    unwrap("deliveries")(api("POST", `${team(a)}/webhooks/${id(a.hookId, "webhook")}/test`, null)),
  team_webhook_deliveries: (a) =>
    unwrap("deliveries")(api("GET", `${team(a)}/webhooks/${id(a.hookId, "webhook")}/deliveries`)),

  team_idp: (a) => api("GET", `${team(a)}/idp`),
  team_update_idp: (a) => api("PUT", `${team(a)}/idp`, a.patch),
  team_test_idp: (a) => api("POST", `${team(a)}/idp/test`, a.patch),
  team_delete_idp: async (a) => {
    await api("DELETE", `${team(a)}/idp`);
    return null;
  },

  team_acl: (a) => unwrap("rules")(api("GET", `${team(a)}/vaults/${id(a.vaultId, "vault")}/acl`)),
  team_upsert_acl: async (a) => {
    const r = await unwrap("rules")(
      api("PUT", `${team(a)}/vaults/${id(a.vaultId, "vault")}/acl`, a.rule),
    );
    await refresh(); // our own rules (acl/me) may have changed
    return r;
  },
  team_delete_acl: async (a) => {
    await api("DELETE", `${team(a)}/vaults/${id(a.vaultId, "vault")}/acl/${id(a.ruleId, "rule")}`);
    await refresh();
    return null;
  },

  team_ca: (a) => maybe(`${team(a)}/ca`),
  team_update_ca: (a) => api("PUT", `${team(a)}/ca`, a.patch),
  team_delete_ca: async (a) => {
    await api("DELETE", `${team(a)}/ca`);
    return null;
  },
  team_rotate_ca: (a) => api("POST", `${team(a)}/ca/rotate`, { grace_hours: a.graceHours ?? null }),
  team_ca_certificates: (a) => api("GET", `${team(a)}/ca/certificates`),
  team_ca_revoke: (a) =>
    api("POST", `${team(a)}/ca/certificates/${id(a.certificateId, "certificate")}/revoke`, null),

  team_logs: (a) => api("GET", `${team(a)}/logs${query({ vault_id: a.vaultId })}`),
  team_logs_export: (a) => account.authedText(`${team(a)}/logs/export`),

  team_rotation: (a) => api("GET", `${team(a)}/rotation`),
  team_create_rotation_jobs: (a) => unwrap("jobs")(api("POST", `${team(a)}/rotation/jobs`, a.req)),
  rotation_jobs: () => unwrap("jobs")(api("GET", "rotation/jobs")),
  rotation_update_job: (a) => api("PATCH", `rotation/jobs/${id(a.jobId, "job")}`, a.req),
  rotation_cancel_job: async (a) => {
    await api("DELETE", `rotation/jobs/${id(a.jobId, "job")}`);
    return null;
  },

  team_data: (a) => api("GET", `${team(a)}/data`),
  team_export: (a) => account.authedText(`${team(a)}/export`),
  team_schedule_deletion: (a) =>
    api("POST", `${team(a)}/deletion`, { confirm_name: a.confirmName }),
  team_cancel_deletion: (a) => api("DELETE", `${team(a)}/deletion`),

  team_access_reviews: (a) => api("GET", `${team(a)}/access-reviews`),
  team_access_review: (a) => api("GET", `${team(a)}/access-reviews/${id(a.reviewId, "review")}`),
  team_access_review_open: (a) => api("POST", `${team(a)}/access-reviews`, null),
  team_access_review_decide: (a) =>
    api(
      "POST",
      `${team(a)}/access-reviews/${id(a.reviewId, "review")}/items/${id(a.itemId, "item")}`,
      a.req,
    ),
  team_access_review_complete: (a) =>
    api("POST", `${team(a)}/access-reviews/${id(a.reviewId, "review")}/complete`, a.req ?? {}),
  team_access_review_cancel: (a) =>
    api("POST", `${team(a)}/access-reviews/${id(a.reviewId, "review")}/cancel`, null),

  team_break_glass: (a) => maybe(`${team(a)}/break-glass`),
  team_break_glass_configure: (a) => api("PUT", `${team(a)}/break-glass`, a.req),
  team_break_glass_delete: async (a) => {
    await api("DELETE", `${team(a)}/break-glass`);
    return null;
  },
  team_break_glass_use: (a) => api("POST", `${team(a)}/break-glass/use`, a.req),
  team_break_glass_end: (a) => api("POST", `${team(a)}/break-glass/end`, null),
};
