// Labterm account on this browser: sign-in (OPAQUE, second factor, new-device code), the vault
// keys, and sync. The password only feeds OPAQUE in labterm-wasm; the server sees OPAQUE messages,
// public keys and ciphertext, as with every Labterm device.
import { emit } from "@tauri-apps/api/event";
import { ApiError, call, normalizeServer } from "./api";
import { fail } from "./errors";
import { tr } from "@/i18n";
import { w, loadWasm } from "./wasm";
import * as db from "./db";
import * as acl from "./acl";
import * as policy from "./policy";
import { hostColor } from "./model";
import {
  type Account,
  type Ent,
  type Uuid,
  type VaultRec,
  changed,
  drop,
  localVault,
  s,
} from "./state";

import { LABTERM_VERSION as APP_VERSION } from "../build";
import * as debuglog from "./debuglog";

// Matches labterm_proto::sync::SYNC_PROTOCOL; servers refuse older clients.
const SYNC_PROTOCOL = 1;

interface Session {
  token: string;
  expires_at: string;
  device_id: Uuid;
  user: { id: Uuid; email: string; display_name: string | null; is_admin: boolean };
  keys: {
    public_key: string;
    wrapped_private_key: string;
    key_version: number;
    suite2_fingerprint?: string | null;
    /** The same key under the OPAQUE suite 2 (P-384) account KEK, once the password has a suite 2 record. */
    wrapped_private_key2?: string | null;
  };
}

/** Export keys this sign-in holds: suite 1 and, after a suite 2 proof or registration, suite 2. */
interface ExportKeys {
  v1?: string;
  v2?: string;
}

interface Suite2Keys {
  privateKey: string;
  added: boolean;
  fingerprint: string;
  shortFingerprint: string;
  signingKey: unknown;
  suite2: unknown;
}

/**
 * Gives the account its CNSA 2.0 (suite 2) keys and publishes them, as the
 * desktop does at sign-in (docs/CNSA2.md). A new seed goes into every copy of
 * the account key the server keeps (both, once the password has a suite 2
 * record); without the export keys for them it waits. Best effort: a failure
 * leaves the account as it was and the next sign-in tries again.
 */
async function ensureSuite2(
  a: Account,
  exportKeys: ExportKeys,
  published: string | null,
  hasCopy2: boolean,
) {
  try {
    if (!w.has_suite2_seed(a.privateKey) && (!exportKeys.v1 || (hasCopy2 && !exportKeys.v2)))
      return;
    const k = w.account_suite2_keys(
      a.privateKey,
      a.userId,
      exportKeys.v1,
      hasCopy2 ? exportKeys.v2 : undefined,
    ) as Suite2Keys;
    if (published && published !== k.fingerprint) return; // only a recovery reset replaces them
    if (!published) {
      await authed("PUT", "account/signing-key", k.signingKey);
      await authed("PUT", "account/suite2-keys", k.suite2);
    }
    const now = s().account;
    if (now?.token !== a.token) return;
    now.privateKey = k.privateKey;
    now.suite2Fingerprint = k.shortFingerprint;
    if (k.added) now.suite2Nudge = true;
    changed();
  } catch (e) {
    console.warn("CNSA 2.0 account keys not published yet", e);
  }
}

/** The account's CNSA 2.0 fingerprint for the account page; `null` before it has one. */
export function suite2Status(): { shortFingerprint: string; recoveryNudge: boolean } | null {
  const a = s().account;
  if (!a?.suite2Fingerprint) return null;
  return { shortFingerprint: a.suite2Fingerprint, recoveryNudge: a.suite2Nudge === true };
}

/**
 * After a suite 1 sign-in: register the same password in OPAQUE suite 2 and
 * give the server the account key under the suite 2 KEK, as the desktop does
 * (#391). Wraps the server's current suite 1 copy, and only if it is the key
 * this browser holds. Best effort; the next sign-in tries again.
 */
async function moveToSuite2(a: Account, password: string, exportKey: string) {
  const state = new w.OpaqueRegistration2(password);
  try {
    const cur = await authed<{ keys: Session["keys"] }>("GET", "account");
    if (cur.keys.wrapped_private_key2) return;
    const onServer = w.unlock_account(exportKey, cur.keys.wrapped_private_key, cur.keys.public_key);
    if (onServer !== s().account?.privateKey) return;
    const start = await authed<{ opaque_response: string }>("POST", "account/opaque-suite2/start", {
      opaque_request: state.request,
    });
    const out = state.finish(password, a.email.trim().toLowerCase(), start.opaque_response);
    const upload = out.upload;
    const exportKey2 = out.export_key;
    out.free();
    await authed("POST", "account/opaque-suite2/finish", {
      opaque_upload: upload,
      wrapped_private_key2: w.rewrap_private_key2(onServer, exportKey2),
      wrapped_private_key: cur.keys.wrapped_private_key,
    });
  } catch (e) {
    console.warn("Password not moved to OPAQUE suite 2 yet", e);
  } finally {
    state.free();
  }
}

export function suite2DismissNudge() {
  const a = s().account;
  if (a?.suite2Nudge) {
    a.suite2Nudge = false;
    changed();
  }
}

type AuthResponse =
  | ({ status: "authenticated" } & Session)
  | { status: "mfa_required"; mfa_token: string; methods: string[] }
  | { status: "device_approval_required"; approval_token: string; email_hint: string }
  | { status: "reauthenticated" };

export type LoginOutcome =
  | { step: "done"; account: AccountCard }
  | { step: "mfaRequired"; methods: string[] }
  | { step: "deviceApprovalRequired"; emailHint: string };

export interface AccountCard {
  serverUrl: string;
  userId: Uuid;
  email: string;
  displayName: string | null;
  avatar: string | null;
  isAdmin: boolean;
  deviceId: Uuid;
  signedInAt: string;
}

interface Pending {
  server: string;
  email: string;
  /** Export key of the suite the password was proven in. */
  exportKey: string;
  suite: 1 | 2;
  /** Registration only: the suite 2 export key next to the suite 1 one. */
  exportKey2?: string;
  /** Suite 1 sign-in only: to register the password in suite 2 afterwards. */
  password?: string;
  mfaToken?: string;
  approvalToken?: string;
  outcome: LoginOutcome;
}

let pending: Pending | null = null;

function browserName(): string {
  const ua = navigator.userAgent;
  const b = ua.includes("Edg/")
    ? "Edge"
    : ua.includes("Firefox/")
      ? "Firefox"
      : ua.includes("Chrome/")
        ? "Chrome"
        : ua.includes("Safari/")
          ? "Safari"
          : "Browser";
  const os = ua.includes("Windows")
    ? "Windows"
    : ua.includes("Mac OS X")
      ? "macOS"
      : ua.includes("Android")
        ? "Android"
        : /iPhone|iPad/.test(ua)
          ? "iOS"
          : ua.includes("Linux")
            ? "Linux"
            : "";
  return `Labterm Web · ${b}${os ? ` on ${os}` : ""}`;
}

function device() {
  return {
    name: browserName(),
    platform: "web",
    app_version: APP_VERSION,
    client_device_id: db.deviceId(),
  };
}

export function card(a: Account): AccountCard {
  return {
    serverUrl: a.serverUrl,
    userId: a.userId,
    email: a.email,
    displayName: a.displayName,
    avatar: null,
    isAdmin: a.isAdmin,
    deviceId: a.deviceId,
    signedInAt: a.signedInAt,
  };
}

function apiFail(e: unknown): never {
  if (e instanceof ApiError) {
    const kind = e.code === "invalid_credentials" ? "invalid_credentials" : e.code;
    fail(kind, e.message);
  }
  throw e;
}

async function finish(resp: AuthResponse): Promise<LoginOutcome> {
  const p = pending;
  if (!p) fail("invalid", "No sign-in in progress");
  switch (resp.status) {
    case "mfa_required":
      p.mfaToken = resp.mfa_token;
      p.outcome = { step: "mfaRequired", methods: resp.methods };
      return p.outcome;
    case "device_approval_required":
      p.approvalToken = resp.approval_token;
      p.outcome = { step: "deviceApprovalRequired", emailHint: resp.email_hint };
      return p.outcome;
    case "authenticated": {
      let privateKey: string;
      if (p.suite === 2) {
        if (!resp.keys.wrapped_private_key2) fail("invalid", "The server sent no suite 2 key copy");
        privateKey = w.unlock_account2(
          p.exportKey,
          resp.keys.wrapped_private_key2,
          resp.keys.public_key,
        );
      } else {
        privateKey = w.unlock_account(
          p.exportKey,
          resp.keys.wrapped_private_key,
          resp.keys.public_key,
        );
      }
      pending = null;
      sso = null;
      const a: Account = {
        serverUrl: p.server,
        userId: resp.user.id,
        email: resp.user.email,
        displayName: resp.user.display_name,
        isAdmin: resp.user.is_admin,
        deviceId: resp.device_id,
        signedInAt: new Date().toISOString(),
        token: resp.token,
        publicKey: resp.keys.public_key,
        privateKey,
      };
      s().account = a;
      changed();
      const exportKeys: ExportKeys =
        p.suite === 2 ? { v2: p.exportKey } : { v1: p.exportKey, v2: p.exportKey2 };
      await ensureSuite2(
        a,
        exportKeys,
        resp.keys.suite2_fingerprint ?? null,
        resp.keys.wrapped_private_key2 != null,
      );
      if (p.suite === 1 && p.password && !resp.keys.wrapped_private_key2)
        await moveToSuite2(a, p.password, p.exportKey);
      await refreshVaults();
      void syncNow();
      // Make and publish this browser's SSH ID keys when the account has an SSH ID, as the
      // desktop does after sign-in; a step-up it may need waits for the SSH ID page.
      void import("./sshid").then((m) => m.view()).catch(() => undefined);
      void emit("sync", { kind: "accountChanged" });
      return { step: "done", account: card(a) };
    }
    default:
      pending = null;
      fail("invalid", "Unexpected answer from the server");
  }
}

export async function login(form: {
  serverUrl: string;
  email: string;
  password: string;
  /** Hand the verified single sign-on to this login (skips the new-device email code). */
  sso?: boolean;
}): Promise<LoginOutcome> {
  await loadWasm();
  const server = normalizeServer(form.serverUrl);
  const email = form.email.trim().toLowerCase();
  const ssoSession = form.sso ? takeSsoSession(server, email) : undefined;
  const state = new w.OpaqueLogin(form.password);
  const state2 = new w.OpaqueLogin2(form.password);
  try {
    const start = await call<{
      login_id: string;
      opaque_response: string;
      opaque_suite?: number | null;
    }>(server, "POST", "auth/login/start", {
      email,
      opaque_request: state.request,
      opaque_request_v2: state2.request,
      device: device(),
      sso_session: ssoSession,
    }).catch(apiFail);
    const suite = start.opaque_suite ?? 1;
    if (suite !== 1 && suite !== 2) fail("invalid", "Unexpected answer from the server");
    const out = (suite === 2 ? state2 : state).finish(form.password, email, start.opaque_response);
    pending = {
      server,
      email,
      exportKey: out.export_key,
      suite,
      password: suite === 1 ? form.password : undefined,
      outcome: { step: "mfaRequired", methods: [] },
    };
    const finalization = out.finalization;
    out.free();
    const resp = await call<AuthResponse>(server, "POST", "auth/login/finish", {
      login_id: start.login_id,
      opaque_finalization: finalization,
    }).catch(apiFail);
    return await finish(resp);
  } catch (e) {
    if (!pending?.mfaToken && !pending?.approvalToken) pending = null;
    // OPAQUE fails locally when the password is wrong: say so, not "protocol error".
    if (!(e && typeof e === "object" && "kind" in e))
      fail("invalid_credentials", "Wrong email or password.");
    throw e;
  } finally {
    state.free();
    state2.free();
    // The server takes the SSO session once, so the flow ends with this attempt either way.
    if (ssoSession) sso = null;
  }
}

/** A new Labterm account from this browser, as Labterm's own web app creates one. */
export async function register(form: {
  serverUrl: string;
  email: string;
  password: string;
  displayName: string | null;
  inviteToken: string | null;
  sso?: boolean;
}): Promise<{ account: AccountCard; recoveryPhrase: string }> {
  await loadWasm();
  const server = normalizeServer(form.serverUrl);
  const email = form.email.trim().toLowerCase();
  const ssoSession = form.sso ? takeSsoSession(server, email) : undefined;
  const state = new w.OpaqueRegistration(form.password);
  const state2 = new w.OpaqueRegistration2(form.password);
  try {
    const start = await call<{ opaque_response: string; opaque_response_v2?: string | null }>(
      server,
      "POST",
      "auth/register/start",
      { email, opaque_request: state.request, opaque_request_v2: state2.request },
    ).catch(apiFail);
    const out = state.finish(form.password, email, start.opaque_response);
    const upload = out.upload;
    const exportKey = out.export_key;
    out.free();
    // A server without suite 2 sends no second response; the account then stays on suite 1.
    let upload2: string | undefined;
    let exportKey2: string | undefined;
    if (start.opaque_response_v2) {
      const out2 = state2.finish(form.password, email, start.opaque_response_v2);
      upload2 = out2.upload;
      exportKey2 = out2.export_key;
      out2.free();
    }
    const keys = w.create_account_keys(exportKey, crypto.randomUUID()) as {
      publicKey: string;
      wrappedPrivateKey: string;
      recoveryWrappedPrivateKey: string;
      recoveryVerifier: string;
      personalVaultSealedKey: string;
      personalVaultId: string;
      recoveryPhrase: string;
      privateKey: string;
    };
    const name = form.displayName?.trim();
    pending = {
      server,
      email,
      exportKey,
      suite: 1,
      exportKey2,
      outcome: { step: "mfaRequired", methods: [] },
    };
    const resp = await call<AuthResponse>(server, "POST", "auth/register/finish", {
      email,
      opaque_upload: upload,
      opaque_upload_v2: upload2,
      display_name: name || undefined, // eslint-disable-line @typescript-eslint/prefer-nullish-coalescing -- "" means none
      device: device(),
      keys: {
        public_key: keys.publicKey,
        wrapped_private_key: keys.wrappedPrivateKey,
        wrapped_private_key2: exportKey2
          ? w.rewrap_private_key2(keys.privateKey, exportKey2)
          : undefined,
        recovery_wrapped_private_key: keys.recoveryWrappedPrivateKey,
        recovery_verifier: keys.recoveryVerifier,
        personal_vault_sealed_key: keys.personalVaultSealedKey,
        personal_vault_id: keys.personalVaultId,
      },
      invite_token: form.inviteToken ?? undefined,
      sso_session: ssoSession,
    }).catch(apiFail);
    const outcome = await finish(resp);
    if (outcome.step !== "done") fail("invalid", "Unexpected answer from the server");
    return { account: outcome.account, recoveryPhrase: keys.recoveryPhrase };
  } catch (e) {
    pending = null;
    throw e;
  } finally {
    state.free();
    state2.free();
    if (ssoSession) sso = null;
  }
}

export async function mfa(credential: unknown): Promise<LoginOutcome> {
  if (!pending?.mfaToken) fail("invalid", "No second factor pending");
  const resp = await call<AuthResponse>(pending.server, "POST", "auth/mfa/verify", {
    mfa_token: pending.mfaToken,
    credential,
  }).catch(apiFail);
  return finish(resp);
}

/** WebAuthn request options for the pending sign-in (`{ publicKey: … }`, base64url fields). */
export async function webauthnChallenge(): Promise<unknown> {
  if (!pending?.mfaToken) fail("invalid", "No second factor pending");
  return call<unknown>(pending.server, "POST", "auth/mfa/webauthn/challenge", {
    mfa_token: pending.mfaToken,
  }).catch(apiFail);
}

export async function mfaEmailSend(): Promise<null> {
  if (!pending?.mfaToken) fail("invalid", "No second factor pending");
  await call(pending.server, "POST", "auth/mfa/email/send", { mfa_token: pending.mfaToken }).catch(
    apiFail,
  );
  return null;
}

export async function approveDevice(code: string): Promise<LoginOutcome> {
  if (!pending?.approvalToken) fail("invalid", "No device approval pending");
  const resp = await call<AuthResponse>(pending.server, "POST", "auth/device/approve", {
    approval_token: pending.approvalToken,
    code: code.trim(),
  }).catch(apiFail);
  return finish(resp);
}

export async function resendDeviceCode(): Promise<null> {
  if (!pending?.approvalToken) fail("invalid", "No device approval pending");
  await call(pending.server, "POST", "auth/device/approve/resend", {
    approval_token: pending.approvalToken,
  }).catch(apiFail);
  return null;
}

export function cancelLogin(): null {
  pending = null;
  return null;
}

export function pendingOutcome(): LoginOutcome | null {
  return pending?.outcome ?? null;
}

export async function signOut(): Promise<null> {
  const a = s().account;
  if (a) await call(a.serverUrl, "POST", "auth/logout", undefined, a.token).catch(() => undefined);
  const st = s();
  st.account = null;
  // This browser's SSH ID keys belong to the session: the server unlists them at sign-out.
  delete st.sshId;
  policy.clear();
  acl.clear();
  const keep = new Set(st.vaults.filter((v) => v.kind === "local").map((v) => v.id));
  st.vaults = st.vaults.filter((v) => keep.has(v.id));
  if (st.vaults.length === 0) st.vaults.push(localVault());
  for (const [id, e] of Object.entries(st.entities)) if (!keep.has(e.vaultId)) drop(id);
  changed();
  setStatus({ state: "idle", lastError: null });
  void emit("sync", { kind: "signedOut" });
  return null;
}

// ── server calls on behalf of the signed-in account ────────────────────────

export async function authed<T>(method: string, path: string, body?: unknown): Promise<T> {
  const a = s().account;
  if (!a) fail("not_signed_in", "Sign in to your Labterm account first");
  try {
    return await call<T>(a.serverUrl, method, path, body, a.token);
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) {
      // Session revoked or expired: the vault data stays until the user signs in again.
      setStatus({ state: "error", lastError: "Your Labterm session ended. Sign in again." });
      fail("unauthorized", "Your Labterm session ended. Sign in again.");
    }
    return apiFail(e);
  }
}

/** A signed-in `GET` whose answer is text, not JSON (team and log exports). */
export async function authedText(path: string): Promise<string> {
  const a = s().account;
  if (!a) fail("not_signed_in", "Sign in to your Labterm account first");
  let res: Response;
  try {
    res = await fetch(`${a.serverUrl}/api/v1/${path}`, {
      headers: { authorization: `Bearer ${a.token}` },
      credentials: "omit",
    });
  } catch {
    fail("network", "Cannot reach {server}.", { server: a.serverUrl });
  }
  if (!res.ok) {
    const b = (await res.json().catch(() => ({}))) as { code?: string; message?: string };
    return apiFail(
      new ApiError(res.status, b.code ?? "http_error", b.message ?? `HTTP ${res.status}`),
    );
  }
  return res.text();
}

interface ServerVault {
  id: Uuid;
  kind: "personal" | "team";
  team_id: Uuid | null;
  name: string;
  my_role: "viewer" | "editor" | "manager";
  sealed_key: string | null;
  key_version: number;
  session_logging: boolean;
  is_default: boolean;
  color?: string | null;
  icon?: string | null;
}

export async function refreshVaults(): Promise<void> {
  const a = s().account;
  if (!a) return;
  const list = await authed<{ vaults: ServerVault[] } | ServerVault[]>("GET", "vaults");
  const vaults = Array.isArray(list) ? list : list.vaults;
  // Team policies travel with the vault list; a failed fetch keeps the last copy.
  await authed<{ teams: { id: Uuid; policies?: policy.TeamPolicies | null }[] }>("GET", "teams")
    .then((r) => policy.remember(r.teams))
    .catch(() => undefined);
  await authed<{ rules: acl.MyAclRule[] }>("GET", "acl/me")
    .then((r) => acl.remember(r.rules))
    .catch(() => undefined);
  const st = s();
  const old = new Map(st.vaults.map((v) => [v.id, v]));
  const next: VaultRec[] = st.vaults.filter((v) => v.kind === "local");
  let refusedPersonal = false;
  const rotated = new Set<Uuid>();
  for (const v of vaults) {
    let offered: string | null = null;
    let offeredSelf = false;
    if (v.sealed_key) {
      try {
        offered = w.open_vault_key(a.privateKey, v.id, v.sealed_key);
        offeredSelf = w.sealed_key_is_self(a.privateKey, v.id, v.sealed_key);
      } catch {
        offered = null;
      }
    }
    const prev = old.get(v.id);
    // A vault never changes kind (as labterm-core's account.rs). The server names the kind, so a
    // personal vault it relabels as a team vault would otherwise take a key from an anonymous
    // envelope, which the server can make, and every row would be pushed again under that key.
    if (prev && prev.kind !== v.kind) {
      next.push(prev);
      continue;
    }
    const personal = v.kind === "personal";
    // A personal vault key the server could have made up (an anonymous box to our public key) is
    // never used, not even on a new device: everything in that vault would be the server's
    // choice, its pinned host keys too. Labterm seals personal keys with the account key.
    if (personal && offered && !offeredSelf) {
      offered = null;
      refusedPersonal = true;
    }
    const held =
      prev?.key && (!personal || prev.key_self)
        ? { key: prev.key, version: prev.key_version }
        : null;
    // As labterm-core's account.rs: a key we hold is replaced only by a newer version; the
    // server offering another key for the same version, or an older one, is ignored.
    let key = held?.key ?? offered;
    let keyVersion = held?.version ?? v.key_version;
    let keySelf = held ? (prev?.key_self ?? false) : offeredSelf;
    if (held && offered && v.key_version > held.version) {
      key = offered;
      keyVersion = v.key_version;
      keySelf = offeredSelf;
      rotated.add(v.id);
    }
    next.push({
      id: v.id,
      kind: v.kind,
      name: v.kind === "personal" ? "Personal" : v.name,
      team_id: v.team_id,
      role: v.my_role,
      key_version: keyVersion,
      key,
      key_self: keySelf,
      // A rotated key means a full pull, so everything is read with the new one.
      cursor: prev?.key_version === keyVersion ? prev.cursor : 0,
      is_default: v.kind === "personal",
      session_logging: v.session_logging,
      color: v.color ?? null,
      icon: v.icon ?? null,
    });
  }
  // As labterm-core's reencrypt_vault: after a rotation every row is pushed again under the new
  // key, so the server stops holding rows that only the old key opens.
  for (const e of Object.values(st.entities)) if (rotated.has(e.vaultId)) e.dirty = true;
  // As labterm-core: our personal vault never goes on the server's word alone (unpushed edits,
  // and the server could offer a vault of its own instead). It goes once another personal vault
  // opened with a key our account sealed (a new account after starting over).
  const newPersonal = next.some(
    (v) => v.kind === "personal" && v.key && v.key_self && old.get(v.id)?.kind !== "personal",
  );
  for (const prev of old.values())
    if (prev.kind === "personal" && !newPersonal && !next.some((v) => v.id === prev.id))
      next.push(prev);
  const gone = new Set([...old.keys()].filter((id) => !next.some((v) => v.id === id)));
  for (const [id, e] of Object.entries(st.entities)) if (gone.has(e.vaultId)) drop(id);
  if (next.some((v) => v.kind === "personal"))
    for (const v of next) if (v.kind === "local") v.is_default = false;
  st.vaults = next;
  changed();
  if (refusedPersonal)
    setStatus({
      state: "error",
      lastError:
        "The server offered a personal vault key that your account did not seal, so Labterm Web did not open it. Open Labterm on a device you trust and sync, then try again.",
    });
  void emit("sync", { kind: "vaultsChanged" });
}

// ── sync ─────────────────────────────────────────────────────────────────────

interface SyncEntity {
  id: Uuid;
  kind: string;
  vault_id: Uuid;
  version: number;
  seq: number;
  deleted: boolean;
  key_version: number;
  data: string;
  updated_at: string;
}

type PushResult =
  | { status: "ok"; id: Uuid; version: number; seq: number }
  | { status: "conflict"; id: Uuid; server: SyncEntity }
  | { status: "error"; id: Uuid; code: string };

export interface SyncStatus {
  state: "idle" | "syncing" | "offline" | "error";
  realtime: boolean;
  lastSyncAt: string | null;
  lastError: string | null;
  pushed: number;
  pulled: number;
  conflicts: number;
}

let status: SyncStatus = {
  state: "idle",
  realtime: false,
  lastSyncAt: null,
  lastError: null,
  pushed: 0,
  pulled: 0,
  conflicts: 0,
};

export function syncStatus(): SyncStatus {
  return status;
}

function setStatus(p: Partial<SyncStatus>) {
  status = { ...status, ...p };
  void emit("sync", { kind: "status", status });
}

function decrypt(v: VaultRec, e: SyncEntity): Record<string, unknown> | null {
  if (!v.key || e.key_version !== v.key_version) return null;
  try {
    return JSON.parse(w.decrypt_entity(v.key, e.kind, e.id, e.data)) as Record<string, unknown>;
  } catch {
    return null;
  }
}

function apply(v: VaultRec, e: SyncEntity, changedVaults: Set<Uuid>): boolean {
  const st = s();
  const mine = st.entities[e.id];
  if (e.deleted) {
    if (mine) {
      drop(e.id);
      changedVaults.add(v.id);
    }
    return true;
  }
  const data = decrypt(v, e);
  if (!data) return false;
  if (mine?.dirty && mine.version < e.version) {
    // Both sides changed it: newest wins, like the desktop's default.
    if (new Date(mine.updatedAt) > new Date(e.updated_at)) {
      mine.version = e.version;
      return true;
    }
  } else if (mine?.dirty) return true;
  st.entities[e.id] = {
    id: e.id,
    kind: e.kind,
    vaultId: v.id,
    version: e.version,
    updatedAt: e.updated_at,
    dirty: false,
    data,
  };
  changedVaults.add(v.id);
  return true;
}

async function pull(changedVaults: Set<Uuid>): Promise<number> {
  let n = 0;
  for (let round = 0; round < 50; round++) {
    const vaults = s().vaults.filter((v) => v.kind !== "local" && v.key);
    if (vaults.length === 0) return n;
    const cursors = Object.fromEntries(vaults.map((v) => [v.id, v.cursor]));
    const r = await authed<{
      entities: SyncEntity[];
      cursors: Record<Uuid, number>;
      has_more: boolean;
    }>("POST", "sync/pull", { cursors, limit: 500, protocol: SYNC_PROTOCOL });
    for (const e of r.entities) {
      const v = vaults.find((x) => x.id === e.vault_id);
      if (v && apply(v, e, changedVaults)) n++;
    }
    for (const v of vaults) {
      const c = r.cursors[v.id];
      if (c !== undefined) v.cursor = c;
    }
    changed();
    if (!r.has_more) break;
  }
  return n;
}

async function push(changedVaults: Set<Uuid>): Promise<{ pushed: number; conflicts: number }> {
  const st = s();
  const dirty = Object.values(st.entities).filter(
    (e) => e.dirty && st.vaults.find((v) => v.id === e.vaultId)?.key,
  );
  if (dirty.length === 0) return { pushed: 0, conflicts: 0 };
  const changes: unknown[] = [];
  const deletes: unknown[] = [];
  const order: Ent[] = [];
  for (const e of dirty.filter((x) => !x.deleted)) {
    const v = st.vaults.find((x) => x.id === e.vaultId);
    if (!v?.key) continue;
    changes.push({
      id: e.id,
      kind: e.kind,
      vault_id: e.vaultId,
      base_version: e.version > 0 ? e.version : undefined,
      key_version: v.key_version,
      data: w.encrypt_entity(v.key, e.kind, e.id, JSON.stringify(e.data)),
      updated_at: e.updatedAt,
    });
    order.push(e);
  }
  for (const e of dirty.filter((x) => x.deleted)) {
    deletes.push({ id: e.id, base_version: e.version });
    order.push(e);
  }
  const r = await authed<{ results: PushResult[] }>("POST", "sync/push", {
    changes,
    deletes,
    protocol: SYNC_PROTOCOL,
  });
  let pushed = 0;
  let conflicts = 0;
  r.results.forEach((res, i) => {
    const e = order[i];
    if (!e) return;
    if (res.status === "ok") {
      pushed++;
      if (e.deleted) drop(e.id);
      else {
        e.version = res.version;
        e.dirty = false;
      }
    } else if (res.status === "conflict") {
      conflicts++;
      const v = st.vaults.find((x) => x.id === e.vaultId);
      if (!v) return;
      if (new Date(e.updatedAt) > new Date(res.server.updated_at) && !res.server.deleted)
        e.version = res.server.version;
      else if (apply(v, res.server, changedVaults)) {
        const mine = st.entities[e.id];
        if (mine) mine.dirty = false;
      }
    }
  });
  changed();
  return { pushed, conflicts };
}

let running: Promise<void> | null = null;

export function syncNow(): Promise<void> {
  running ??= (async () => {
    if (!s().account) return;
    setStatus({ state: "syncing" });
    const changedVaults = new Set<Uuid>();
    const t = performance.now();
    try {
      const p = await push(changedVaults);
      const pushMs = Math.round(performance.now() - t);
      const pulled = await pull(changedVaults);
      // A second push sends what lost a conflict on the first.
      if (p.conflicts) await push(changedVaults);
      debuglog.info(
        "sync",
        `pass done in ${Math.round(performance.now() - t)} ms (push ${pushMs} ms): ` +
          `pushed ${p.pushed}, pulled ${pulled}, conflicts ${p.conflicts}`,
      );
      setStatus({
        state: "idle",
        lastSyncAt: new Date().toISOString(),
        lastError: null,
        pushed: p.pushed,
        pulled,
        conflicts: p.conflicts,
      });
    } catch (e) {
      const offline =
        e && typeof e === "object" && "kind" in e && (e as { kind: string }).kind === "network";
      debuglog.warn(
        "sync",
        `pass failed after ${Math.round(performance.now() - t)} ms: ${debuglog.errorText(e)}`,
      );
      setStatus({
        state: offline ? "offline" : "error",
        lastError: (e as { message?: string }).message ?? String(e),
      });
    } finally {
      running = null;
      for (const v of changedVaults) void emit("sync", { kind: "entitiesChanged", vaultId: v });
    }
  })();
  return running;
}

let pushTimer: ReturnType<typeof setTimeout> | null = null;

/** After a local change: push soon, so other devices see it. */
export function schedulePush(): void {
  if (pushTimer) clearTimeout(pushTimer);
  pushTimer = setTimeout(() => void syncNow(), 1500);
}

let interval: ReturnType<typeof setInterval> | null = null;

/**
 * A sync pass that first reads the vault list again. The browser has no realtime channel, so a
 * vault shared with us, a key rotation or a removal shows up here rather than by a server push.
 */
export async function refreshAndSync(): Promise<void> {
  try {
    await refreshVaults();
  } catch {
    /* the sync pass reports what is wrong */
  }
  await syncNow();
}

export function startSync(): void {
  stopSync();
  const every = Math.max(15, Number(s().settings.syncIntervalSeconds ?? 60)) * 1000;
  interval = setInterval(() => {
    if (document.visibilityState === "visible") void refreshAndSync();
  }, every);
  void (async () => {
    try {
      await refreshVaults();
    } catch {
      /* status already says why */
    }
    await syncNow();
  })();
}

export function stopSync(): void {
  if (interval) clearInterval(interval);
  interval = null;
}

export function accountStatus() {
  const st = s();
  return {
    account: st.account ? card(st.account) : null,
    pending: pendingOutcome(),
    sync: status,
    vaults: vaultsView(),
    localCredentials: 0,
  };
}

export function vaultsView() {
  return s().vaults.map((v) => ({
    id: v.id,
    kind: v.kind,
    name: v.name,
    team_id: v.team_id,
    role: v.role,
    unlocked: v.kind === "local" || v.key !== null,
    key_version: v.key_version,
    cursor: v.cursor,
    session_logging: v.session_logging,
    logs_cursor: 0,
    is_default: v.is_default,
    color: v.color ?? null,
    icon: v.icon ?? null,
  }));
}

/**
 * Set a vault's tile colour and icon. Synced vaults keep them next to the name on the server
 * (manager only, validated there); this browser's own vault keeps them here.
 */
export async function setVaultStyle(id: Uuid, color: string | null, icon: string | null) {
  const v = s().vaults.find((x) => x.id === id);
  if (!v) fail("not_found", "Vault not found");
  if (v.kind === "local") {
    v.color = hostColor(color);
    v.icon = icon?.trim() ? icon.trim() : null;
    changed();
    return null;
  }
  const r = await authed<ServerVault>("PATCH", `vaults/${id}`, {
    color: color ?? "",
    icon: icon ?? "",
  });
  // A server from before vault styles drops both fields and answers without them.
  if ((icon?.trim() && !r.icon) || (color?.trim() && !r.color)) {
    fail("invalid", "The server did not save the colour or icon; it may need an update");
  }
  v.color = r.color ?? null;
  v.icon = r.icon ?? null;
  changed();
  return null;
}

// ── step-up (re-authentication) for sensitive account changes ───────────────

type ReauthAnswer =
  | { status: "reauthenticated"; reauth_expires_at: string }
  | { status: "mfa_required"; mfa_token: string; methods: string[] };

export type ReauthOutcome =
  | { step: "done"; expiresAt: string }
  | { step: "mfaRequired"; methods: string[] }
  | { step: "emailCodeRequired"; emailHint: string };

let reauth: { id: string; mfaToken?: string } | null = null;

function reauthStep(r: ReauthAnswer): ReauthOutcome {
  if (r.status === "reauthenticated") {
    reauth = null;
    return { step: "done", expiresAt: r.reauth_expires_at };
  }
  if (!reauth) fail("invalid", "No re-authentication in progress");
  reauth.mfaToken = r.mfa_token;
  return { step: "mfaRequired", methods: r.methods };
}

async function reauthFinish(body: { opaque_finalization?: string; code?: string }) {
  if (!reauth) fail("invalid", "No re-authentication in progress");
  const r = await authed<ReauthAnswer>("POST", "auth/reauth/finish", {
    reauth_id: reauth.id,
    ...body,
  });
  return reauthStep(r);
}

/** Proves the password again (OPAQUE) like the desktop; accounts without one get an emailed code. */
export async function reauthStart(password: string): Promise<ReauthOutcome> {
  const a = s().account;
  if (!a) fail("not_signed_in", "Sign in to your Labterm account first");
  reauth = null;
  await loadWasm();
  const state = new w.OpaqueLogin(password);
  const state2 = new w.OpaqueLogin2(password);
  try {
    const start = await authed<{
      reauth_id: string;
      method: "password" | "email" | "none";
      opaque_response?: string;
      opaque_suite?: number | null;
      email_hint?: string;
    }>("POST", "auth/reauth/start", {
      opaque_request: state.request,
      opaque_request_v2: state2.request,
    });
    reauth = { id: start.reauth_id };
    if (start.method === "email")
      return { step: "emailCodeRequired", emailHint: start.email_hint ?? "" };
    if (start.method === "none") return await reauthFinish({});
    if (!start.opaque_response) fail("invalid", "The server sent no OPAQUE response");
    let finalization: string;
    try {
      const suite = start.opaque_suite ?? 1;
      if (suite !== 1 && suite !== 2) throw new Error("unknown OPAQUE suite");
      const out = (suite === 2 ? state2 : state).finish(
        password,
        a.email.trim().toLowerCase(),
        start.opaque_response,
      );
      finalization = out.finalization;
      out.free();
    } catch {
      // OPAQUE fails locally when the password is wrong.
      reauth = null;
      fail("invalid_credentials", "Wrong password.");
    }
    return await reauthFinish({ opaque_finalization: finalization });
  } finally {
    state.free();
    state2.free();
  }
}

export const reauthEmailCode = (code: string) => reauthFinish({ code: code.trim() });

export async function reauthMfa(credential: unknown): Promise<ReauthOutcome> {
  if (!reauth?.mfaToken) fail("invalid", "No second factor pending");
  const r = await authed<ReauthAnswer>("POST", "auth/mfa/verify", {
    mfa_token: reauth.mfaToken,
    credential,
  });
  return reauthStep(r);
}

export async function reauthMfaEmailSend(): Promise<null> {
  if (!reauth?.mfaToken) fail("invalid", "No second factor pending");
  await authed("POST", "auth/mfa/email/send", { mfa_token: reauth.mfaToken });
  return null;
}

export async function reauthWebauthnChallenge(): Promise<unknown> {
  if (!reauth?.mfaToken) fail("invalid", "No second factor pending");
  return authed("POST", "auth/mfa/webauthn/challenge", { mfa_token: reauth.mfaToken });
}

export function reauthCancel(): null {
  reauth = null;
  return null;
}

/** Signs another device out; this browser signs out with Sign out, like the desktop. */
export async function revokeDevice(id: Uuid): Promise<null> {
  if (s().account?.deviceId === id) fail("invalid", "use sign out to remove the current device");
  await authed("DELETE", `account/devices/${id}`);
  return null;
}

// ── single sign-on to the Labterm account ───────────────────────────────────
// As on the desktop: the identity provider only proves the email; the Labterm password still
// unlocks the account's keys. The provider opens in a new tab and the server's flow is polled, so
// no redirect back to this site is needed (the server only redirects to its own cabinet or apps).

type SsoResult =
  | { status: "pending" }
  | { status: "login_required"; sso_session: string; email: string }
  | {
      status: "registration_required";
      sso_session: string;
      email: string;
      display_name?: string | null;
    }
  | { status: "linked"; provider: string; email: string }
  | { status: "failed"; message: string };

export type SsoOutcome =
  | { step: "pending" }
  | { step: "loginRequired"; email: string }
  | { step: "registrationRequired"; email: string; displayName: string | null }
  | { step: "failed"; message: string };

let sso: { server: string; flowId: string; outcome?: SsoOutcome; session?: string } | null = null;

export async function ssoDiscover(serverUrl: string, email: string): Promise<unknown> {
  const server = normalizeServer(serverUrl);
  const q = encodeURIComponent(email.trim());
  return call(server, "GET", `auth/sso/discover?email=${q}`).catch(apiFail);
}

export async function ssoStart(form: { serverUrl: string; provider: string }): Promise<string> {
  if (s().account) fail("invalid", "already signed in");
  const provider = form.provider.trim();
  if (!provider) fail("invalid", "provider is required");
  const server = normalizeServer(form.serverUrl);
  // Open the tab before any network wait, while the click still counts as a user gesture.
  const tab = window.open("about:blank", "_blank");
  if (!tab)
    fail("popup_blocked", "The browser blocked the sign-in tab. Allow pop-ups for this site.");
  // The provider's page gets no handle on this tab.
  tab.opener = null;
  try {
    const info = await call<{ sso_providers?: { id: string }[] }>(
      server,
      "GET",
      "server/info",
    ).catch(apiFail);
    if (!info.sso_providers?.some((p) => p.id === provider))
      fail("invalid", "this server has no such sign-in provider");
    const started = await call<{ authorization_url: string; flow_id: string }>(
      server,
      "GET",
      `auth/sso/${encodeURIComponent(provider)}/start`,
    ).catch(apiFail);
    if (!/^https?:\/\//.test(started.authorization_url))
      fail("invalid", "server returned a non-web authorization URL");
    if (!started.flow_id) fail("invalid", "server returned an empty SSO flow");
    sso = { server, flowId: started.flow_id };
    tab.location.href = started.authorization_url;
    return started.flow_id;
  } catch (e) {
    tab.close();
    throw e;
  }
}

/** Where the round trip stands; the final answer is fetched once and then kept. */
export async function ssoPoll(): Promise<SsoOutcome> {
  const flow = sso;
  if (!flow) fail("invalid", "no single sign-on in progress");
  if (flow.outcome) return flow.outcome;
  const r = await call<SsoResult>(
    flow.server,
    "GET",
    `auth/sso/flow/${encodeURIComponent(flow.flowId)}`,
  ).catch(apiFail);
  if (sso !== flow) fail("invalid", "single sign-on was cancelled");
  let out: SsoOutcome;
  switch (r.status) {
    case "pending":
      return { step: "pending" };
    case "login_required":
      flow.session = r.sso_session;
      out = { step: "loginRequired", email: r.email };
      break;
    case "registration_required":
      flow.session = r.sso_session;
      out = { step: "registrationRequired", email: r.email, displayName: r.display_name ?? null };
      break;
    case "linked":
      out = {
        step: "failed",
        message: tr("This was an account-linking flow; finish it in the web cabinet"),
      };
      break;
    default:
      out = { step: "failed", message: r.message };
  }
  flow.outcome = out;
  return out;
}

export function ssoCancel(): null {
  sso = null;
  return null;
}

/**
 * The verified session for a login or registration on the same server with the same email. The
 * attempt that uses it drops the flow when it settles; a mismatch drops it here, like the desktop.
 */
function takeSsoSession(server: string, email: string): string {
  const flow = sso;
  try {
    if (!flow) fail("invalid", "no single sign-on in progress");
    if (flow.server !== server)
      fail("invalid", "single sign-on was started against a different server");
    const o = flow.outcome;
    if (o?.step !== "loginRequired" && o?.step !== "registrationRequired")
      fail("invalid", "single sign-on has not completed yet");
    if (o.email.trim().toLowerCase() !== email)
      fail("invalid", "email does not match the single sign-on identity");
    if (!flow.session) fail("invalid", "single sign-on session is missing");
    return flow.session;
  } catch (e) {
    sso = null;
    throw e;
  }
}
