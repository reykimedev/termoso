import { accountApi, authApi } from "@/api/endpoints";
import type { AuthResponse, MfaCredential, MfaMethod, Session } from "@/api/types";
import { ApiError } from "@/api/client";
import { REAUTH_REQUIRED } from "@/api/types";
import {
  accountSuite2Keys,
  beginLogin,
  beginRegistration,
  beginSuite2Registration,
  createAccountKeys,
  hasSuite2Seed,
  loadCrypto,
  recoveryVerifier,
  rewrapPrivateKey,
  rewrapPrivateKey2,
  rotateRecovery,
  type LoginOutput,
  unlockAccount,
  unlockAccount2,
  unlockWithRecovery,
} from "@/crypto";
import { authStore, deviceInfo } from "./store";

export type LoginOutcome =
  | { kind: "done"; session: Session }
  | { kind: "mfa"; mfaToken: string; methods: MfaMethod[] }
  | { kind: "approval"; approvalToken: string; emailHint: string };

interface PendingLogin {
  email: string;
  /** OPAQUE export key (base64) and its suite; needed to unwrap the private key once the server authenticates us. */
  exportKey: string;
  suite: 1 | 2;
  /** Kept after a suite 1 sign-in only, to register the password in suite 2 once signed in. */
  password: string | null;
}

/** The export keys this tab holds for the account KEKs (suite 1 and suite 2). */
export interface ExportKeys {
  v1?: string;
  v2?: string;
}

function exportKeysOf(out: Pick<LoginOutput, "exportKey" | "suite">): ExportKeys {
  return out.suite === 2 ? { v2: out.exportKey } : { v1: out.exportKey };
}

/** Open the account key copy that matches the suite the password was proven in. */
function unlockWith(out: Pick<LoginOutput, "exportKey" | "suite">, keys: Session["keys"]): string {
  if (out.suite === 2) {
    if (!keys.wrapped_private_key2) throw new Error("The server sent no suite 2 key copy");
    return unlockAccount2(out.exportKey, keys.wrapped_private_key2, keys.public_key);
  }
  return unlockAccount(out.exportKey, keys.wrapped_private_key, keys.public_key);
}

let pending: PendingLogin | null = null;

const SUITE2_NUDGE_KEY = "labterm.suite2RecoveryNudge";

/** True after this browser gave the account its CNSA 2.0 seed: the recovery copy still lacks it. */
export function suite2RecoveryNudge(): boolean {
  return localStorage.getItem(SUITE2_NUDGE_KEY) === "1";
}

export function clearSuite2RecoveryNudge() {
  localStorage.removeItem(SUITE2_NUDGE_KEY);
}

/**
 * Gives the signed-in account its CNSA 2.0 (suite 2) keys and publishes them
 * (docs/CNSA2.md). An account without a seed gets one, wrapped with every
 * export key the server keeps a copy for (both when the password has a
 * suite 2 record); without them the upgrade waits for the next password
 * sign-in. Best effort: sign-in never fails because of this.
 */
export async function ensureSuite2(exportKeys: ExportKeys | null): Promise<void> {
  const { session, privateKey } = authStore.get();
  if (!session || !privateKey) return;
  try {
    await loadCrypto();
    if (!hasSuite2Seed(privateKey)) {
      const needsCopy2 = session.keys.wrapped_private_key2 != null;
      if (!exportKeys?.v1 || (needsCopy2 && !exportKeys.v2)) return;
    }
    const keys = accountSuite2Keys(
      privateKey,
      session.user.id,
      exportKeys?.v1,
      session.keys.wrapped_private_key2 != null ? exportKeys?.v2 : undefined,
    );
    const published = session.keys.suite2_fingerprint;
    if (published === keys.fingerprint) return;
    // Different keys on the server: only a recovery reset replaces them.
    if (published) return;
    await accountApi.putSigningKey(keys.signingKey);
    await accountApi.putSuite2Keys(keys.suite2);
    const now = authStore.get();
    if (now.session?.token !== session.token) return;
    authStore.signIn(
      {
        ...now.session,
        keys: {
          ...now.session.keys,
          wrapped_private_key:
            keys.suite2.wrapped_private_key ?? now.session.keys.wrapped_private_key,
          wrapped_private_key2:
            keys.suite2.wrapped_private_key2 ?? now.session.keys.wrapped_private_key2,
          suite2_fingerprint: keys.fingerprint,
        },
      },
      keys.privateKey,
    );
    if (keys.added) localStorage.setItem(SUITE2_NUDGE_KEY, "1");
  } catch (e) {
    console.warn("CNSA 2.0 account keys not published yet", e);
  }
}

/**
 * After a suite 1 sign-in: register the same password in OPAQUE suite 2
 * (P-384) and give the server the account key wrapped under the suite 2 KEK,
 * so the next sign-in uses suite 2 (#391). The new session is the step-up.
 * Wraps exactly what the server's suite 1 copy holds now, and only if that is
 * the key this tab holds. Best effort; the next sign-in tries again.
 */
async function moveToSuite2(email: string, password: string, exportKey: string): Promise<void> {
  const { session, privateKey } = authStore.get();
  if (!session || !privateKey) return;
  try {
    const current = (await accountApi.get()).keys;
    if (current.wrapped_private_key2) return;
    const onServer = unlockAccount(exportKey, current.wrapped_private_key, current.public_key);
    if (onServer !== privateKey) return;
    const step = beginSuite2Registration(password, email);
    const start = await accountApi.opaqueSuite2Start(step.request);
    const reg = step.finish(start.opaque_response);
    const wrapped2 = rewrapPrivateKey2(privateKey, reg.exportKey);
    await accountApi.opaqueSuite2Finish({
      opaque_upload: reg.upload,
      wrapped_private_key2: wrapped2,
      wrapped_private_key: current.wrapped_private_key,
    });
    const now = authStore.get();
    if (now.session?.token !== session.token) return;
    authStore.signIn(
      { ...now.session, keys: { ...now.session.keys, wrapped_private_key2: wrapped2 } },
      now.privateKey,
    );
  } catch (e) {
    console.warn("Password not moved to OPAQUE suite 2 yet", e);
  }
}

export function hasPendingLogin(): boolean {
  return pending !== null;
}

export function clearPendingLogin() {
  pending = null;
}

function finishAuth(resp: AuthResponse): LoginOutcome {
  switch (resp.status) {
    case "mfa_required":
      return { kind: "mfa", mfaToken: resp.mfa_token, methods: resp.methods };
    case "device_approval_required":
      return { kind: "approval", approvalToken: resp.approval_token, emailHint: resp.email_hint };
    case "authenticated": {
      const { status: _status, ...session } = resp;
      const p = pending;
      pending = null;
      const privateKey = p ? unlockWith(p, session.keys) : null;
      authStore.signIn(session, privateKey);
      // The seed first (it may re-wrap the suite 1 copy), then the move.
      void ensureSuite2(p ? exportKeysOf(p) : null).then(() =>
        p?.suite === 1 && p.password ? moveToSuite2(p.email, p.password, p.exportKey) : undefined,
      );
      return { kind: "done", session };
    }
    case "reauthenticated":
      pending = null;
      throw new Error("Unexpected server response: not a sign-in");
  }
}

// ── step-up (re-authentication inside the current session) ──────────────

export type ReauthOutcome =
  | { kind: "done"; expiresAt: string }
  | { kind: "mfa"; mfaToken: string; methods: MfaMethod[] }
  | { kind: "email"; emailHint: string };

export function isReauthRequired(e: unknown): boolean {
  return e instanceof ApiError && e.code === REAUTH_REQUIRED;
}

interface PendingReauth {
  reauthId: string;
  /** OPAQUE output: also unlocks the private key for this tab when it is missing. */
  proof: Pick<LoginOutput, "exportKey" | "suite"> | null;
}

let pendingReauth: PendingReauth | null = null;

function finishReauth(resp: AuthResponse): ReauthOutcome {
  switch (resp.status) {
    case "mfa_required":
      return { kind: "mfa", mfaToken: resp.mfa_token, methods: resp.methods };
    case "reauthenticated": {
      const { session, privateKey } = authStore.get();
      const proof = pendingReauth?.proof ?? null;
      pendingReauth = null;
      if (session && !privateKey && proof) {
        authStore.unlock(unlockWith(proof, session.keys));
        void ensureSuite2(exportKeysOf(proof));
      }
      authStore.stepUp(resp.reauth_expires_at);
      return { kind: "done", expiresAt: resp.reauth_expires_at };
    }
    case "authenticated":
    case "device_approval_required":
      pendingReauth = null;
      throw new Error("Unexpected server response during re-authentication");
  }
}

/**
 * Confirms the current session with the password (OPAQUE) — or, for accounts
 * without one, with a code mailed to the verified address. The password never
 * leaves the browser; on success the tab also holds the account private key.
 */
export async function reauthenticate(password: string): Promise<ReauthOutcome> {
  const { session } = authStore.get();
  if (!session) throw new Error("Not signed in");
  await loadCrypto();
  const step = password.length > 0 ? beginLogin(password, session.user.email) : null;
  const start = await authApi.reauthStart(step?.request, step?.request2);
  switch (start.method) {
    case "password": {
      if (!step || !start.opaque_response) throw new Error("Enter your password");
      const out = step.finish(start.opaque_response, start.opaque_suite);
      pendingReauth = { reauthId: start.reauth_id, proof: out };
      try {
        return finishReauth(
          await authApi.reauthFinish(start.reauth_id, { opaque_finalization: out.finalization }),
        );
      } catch (e) {
        pendingReauth = null;
        throw e;
      }
    }
    case "email":
      pendingReauth = { reauthId: start.reauth_id, proof: null };
      return { kind: "email", emailHint: start.email_hint ?? "" };
    case "none":
      pendingReauth = { reauthId: start.reauth_id, proof: null };
      return finishReauth(await authApi.reauthFinish(start.reauth_id, {}));
  }
}

export async function reauthenticateWithEmailCode(code: string): Promise<ReauthOutcome> {
  const p = pendingReauth;
  if (!p) throw new Error("No re-authentication in progress");
  return finishReauth(await authApi.reauthFinish(p.reauthId, { code }));
}

export async function reauthenticateMfa(
  mfaToken: string,
  credential: MfaCredential,
): Promise<ReauthOutcome> {
  return finishReauth(await authApi.mfaVerify(mfaToken, credential));
}

export function clearPendingReauth() {
  pendingReauth = null;
}

export async function login(
  email: string,
  password: string,
  ssoSession?: string,
  turnstileToken?: string,
): Promise<LoginOutcome> {
  await loadCrypto();
  const step = beginLogin(password, email);
  const start = await authApi.loginStart(
    email,
    step.request,
    step.request2,
    deviceInfo(),
    ssoSession,
    turnstileToken,
  );
  const out = step.finish(start.opaque_response, start.opaque_suite);
  pending = {
    email,
    exportKey: out.exportKey,
    suite: out.suite,
    password: out.suite === 1 ? password : null,
  };
  try {
    const resp = await authApi.loginFinish(start.login_id, out.finalization);
    return finishAuth(resp);
  } catch (e) {
    pending = null;
    throw e;
  }
}

export async function verifyMfa(
  mfaToken: string,
  credential: MfaCredential,
): Promise<LoginOutcome> {
  return finishAuth(await authApi.mfaVerify(mfaToken, credential));
}

export async function approveDevice(approvalToken: string, code: string): Promise<LoginOutcome> {
  return finishAuth(await authApi.deviceApprove(approvalToken, code));
}

export interface RegisterInput {
  email: string;
  password: string;
  displayName?: string;
  inviteToken?: string;
  ssoSession?: string;
  turnstileToken?: string;
}

export interface RegisterOutput {
  session: Session;
  recoveryPhrase: string;
}

export async function register(input: RegisterInput): Promise<RegisterOutput> {
  await loadCrypto();
  const step = beginRegistration(input.password, input.email);
  const start = await authApi.registerStart(
    input.email,
    step.request,
    step.request2,
    input.turnstileToken,
  );
  const reg = step.finish(start.opaque_response, start.opaque_response_v2);
  const keys = createAccountKeys(reg.exportKey, crypto.randomUUID());
  const displayName = input.displayName?.trim();
  const resp = await authApi.registerFinish({
    email: input.email,
    opaque_upload: reg.upload,
    opaque_upload_v2: reg.upload2,
    display_name: displayName === undefined || displayName === "" ? undefined : displayName,
    device: deviceInfo(),
    keys: {
      public_key: keys.publicKey,
      wrapped_private_key: keys.wrappedPrivateKey,
      wrapped_private_key2: reg.exportKey2
        ? rewrapPrivateKey2(keys.privateKey, reg.exportKey2)
        : undefined,
      recovery_wrapped_private_key: keys.recoveryWrappedPrivateKey,
      recovery_verifier: keys.recoveryVerifier,
      personal_vault_sealed_key: keys.personalVaultSealedKey,
      personal_vault_id: keys.personalVaultId,
    },
    invite_token: input.inviteToken,
    sso_session: input.ssoSession,
  });
  if (resp.status !== "authenticated") {
    throw new Error("Unexpected server response during registration");
  }
  const { status: _status, ...session } = resp;
  authStore.signIn(session, keys.privateKey);
  await ensureSuite2({ v1: reg.exportKey, v2: reg.exportKey2 });
  return { session, recoveryPhrase: keys.recoveryPhrase };
}

/**
 * Completes a scheduled "start over": registers a new password and a brand-new
 * key set for `email`. Everything encrypted with the old keys is gone for good.
 */
export async function startOverFinish(
  token: string,
  email: string,
  password: string,
): Promise<RegisterOutput> {
  await loadCrypto();
  const step = beginRegistration(password, email);
  const start = await authApi.startOverPasswordStart(token, step.request, step.request2);
  const reg = step.finish(start.opaque_response, start.opaque_response_v2);
  const keys = createAccountKeys(reg.exportKey, crypto.randomUUID());
  const resp = await authApi.startOverFinish({
    token,
    opaque_upload: reg.upload,
    opaque_upload_v2: reg.upload2,
    device: deviceInfo(),
    keys: {
      public_key: keys.publicKey,
      wrapped_private_key: keys.wrappedPrivateKey,
      wrapped_private_key2: reg.exportKey2
        ? rewrapPrivateKey2(keys.privateKey, reg.exportKey2)
        : undefined,
      recovery_wrapped_private_key: keys.recoveryWrappedPrivateKey,
      recovery_verifier: keys.recoveryVerifier,
      personal_vault_sealed_key: keys.personalVaultSealedKey,
      personal_vault_id: keys.personalVaultId,
    },
  });
  if (resp.status !== "authenticated") {
    throw new Error("Unexpected server response while starting over");
  }
  const { status: _status, ...session } = resp;
  authStore.signIn(session, keys.privateKey);
  await ensureSuite2({ v1: reg.exportKey, v2: reg.exportKey2 });
  return { session, recoveryPhrase: keys.recoveryPhrase };
}

export interface RecoverOutput {
  session: Session;
  /** Fresh recovery phrase (the old one is invalidated). */
  recoveryPhrase: string;
}

export async function recoverAccount(
  email: string,
  phrase: string,
  newPassword: string,
  turnstileToken?: string,
): Promise<RecoverOutput> {
  await loadCrypto();
  const verifier = recoveryVerifier(phrase);
  const start = await authApi.recoveryStart(email, verifier, turnstileToken);
  let privateKey = unlockWithRecovery(phrase, start.recovery_wrapped_private_key, start.public_key);
  // The recovery copy may predate the CNSA 2.0 seed: make one now, and
  // replace the published keys when there are any (only a reset may).
  const suite2 = accountSuite2Keys(privateKey, start.user_id, undefined);
  privateKey = suite2.privateKey;
  const replaceSuite2 =
    start.suite2_fingerprint != null && start.suite2_fingerprint !== suite2.fingerprint;
  const step = beginRegistration(newPassword, email);
  const pw = await authApi.passwordStart(step.request, step.request2, start.recovery_token);
  const reg = step.finish(pw.opaque_response, pw.opaque_response_v2);
  const rotation = rotateRecovery(privateKey);
  const resp = await authApi.passwordFinish({
    suite2: replaceSuite2 ? suite2.suite2 : undefined,
    recovery_token: start.recovery_token,
    opaque_upload: reg.upload,
    wrapped_private_key: rewrapPrivateKey(privateKey, reg.exportKey),
    opaque_upload_v2: reg.upload2,
    wrapped_private_key2: reg.exportKey2
      ? rewrapPrivateKey2(privateKey, reg.exportKey2)
      : undefined,
    new_recovery: {
      recovery_wrapped_private_key: rotation.recoveryWrappedPrivateKey,
      recovery_verifier: rotation.recoveryVerifier,
    },
    revoke_other_sessions: true,
    device: deviceInfo(),
  });
  if (resp.status !== "authenticated") {
    throw new Error("Unexpected server response during recovery");
  }
  const { status: _status, ...session } = resp;
  authStore.signIn(session, privateKey);
  // The new recovery copy holds the seed, so no nudge; publish if the server had no keys yet.
  clearSuite2RecoveryNudge();
  await ensureSuite2({ v1: reg.exportKey, v2: reg.exportKey2 });
  return { session, recoveryPhrase: rotation.recoveryPhrase };
}

/** Authenticated password change; requires the private key to be unlocked in this tab. */
export async function changePassword(
  newPassword: string,
  revokeOtherSessions: boolean,
): Promise<void> {
  const { session, privateKey } = authStore.get();
  if (!session || !privateKey) throw new Error("Unlock your account first");
  await loadCrypto();
  const step = beginRegistration(newPassword, session.user.email);
  const pw = await authApi.passwordStart(step.request, step.request2);
  const reg = step.finish(pw.opaque_response, pw.opaque_response_v2);
  const resp = await authApi.passwordFinish({
    opaque_upload: reg.upload,
    wrapped_private_key: rewrapPrivateKey(privateKey, reg.exportKey),
    opaque_upload_v2: reg.upload2,
    wrapped_private_key2: reg.exportKey2
      ? rewrapPrivateKey2(privateKey, reg.exportKey2)
      : undefined,
    revoke_other_sessions: revokeOtherSessions,
  });
  if (resp.status !== "authenticated") {
    throw new Error("Unexpected server response during password change");
  }
  const { status: _status, ...next } = resp;
  authStore.signIn(next, privateKey);
}

export async function logout(): Promise<void> {
  try {
    await authApi.logout();
  } finally {
    pending = null;
    authStore.signOut();
  }
}
