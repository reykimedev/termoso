// SSH ID in the browser, as on the desktop (apps/desktop/src-tauri/src/sshid.rs): this browser makes
// its own Ed25519, ECDSA and RSA device keys, keeps them in its encrypted state only (never synced),
// and publishes their public halves under the account's handle. Security keys come from WebAuthn
// (sk-ecdsa keys for this Labterm Web address) and are kept in the personal vault like the desktop's.
import { authed } from "./account";
import * as account from "./account";
import { config } from "./config";
import { fail } from "./errors";
import { call, normalizeServer } from "./api";
import { type SshKey } from "./model";
import { type SshIdDeviceKey, type Uuid, changed, list, remove as removeEntity, s } from "./state";
import { loadWasm, w } from "./wasm";
import * as webauthn from "./webauthn";

type KeyType = "ed25519" | "ecdsa" | "rsa" | "ecdsa_sk" | "ed25519_sk";
const DEVICE_TYPES = ["ed25519", "ecdsa", "rsa"] as const;

interface ProfileKey {
  id: Uuid;
  key_type: KeyType;
  public_key: string;
  device_id: Uuid | null;
  label: string;
  current_device: boolean;
}

interface Profile {
  handle: string;
  url: string;
  keys: ProfileKey[];
}

function local() {
  const st = s();
  st.sshId ??= { handle: null, deviceKeys: [] };
  return st.sshId;
}

/** The handle last seen from the server: the login name of an SSH ID identity. */
export const handle = (): string | null => s().sshId?.handle ?? null;

/** Compare `authorized_keys` lines by type and blob, ignoring the comment. */
export function sameKey(a: string, b: string) {
  const head = (x: string) => x.trim().split(/\s+/).slice(0, 2).join(" ");
  return head(a) === head(b);
}

async function generate(t: (typeof DEVICE_TYPES)[number], h: string): Promise<SshIdDeviceKey> {
  await loadWasm();
  const g = w.generateKey(`${h}@labterm`, null, t) as {
    privateKey: string;
    publicKey: string;
    fingerprint: string;
  };
  return {
    keyType: t,
    privateKey: g.privateKey,
    publicKey: g.publicKey,
    fingerprint: g.fingerprint,
    createdAt: new Date().toISOString(),
  };
}

/** Every device type present, generating the missing ones (RSA takes a moment). */
async function ensureDeviceKeys(h: string): Promise<SshIdDeviceKey[]> {
  const l = local();
  let added = false;
  for (const t of DEVICE_TYPES) {
    if (l.deviceKeys.some((k) => k.keyType === t)) continue;
    l.deviceKeys.push(await generate(t, h));
    added = true;
  }
  if (added) changed();
  return l.deviceKeys;
}

const upload = (keys: SshIdDeviceKey[]) => ({
  keys: keys.map((k) => ({ key_type: k.keyType, public_key: k.publicKey })),
});

const isReauth = (e: unknown) =>
  typeof e === "object" && e !== null && (e as { kind?: string }).kind === "reauth_required";

/**
 * Publish this browser's keys when the server doesn't list exactly them. Outside the step-up window
 * the server wants a re-authentication; the keys then stay unpublished until the user confirms
 * (Publish runs `publishNow` through the re-auth dialog), as on the desktop.
 */
async function publish(p: Profile): Promise<Profile> {
  const keys = await ensureDeviceKeys(p.handle);
  const mine = p.keys.filter((k) => k.current_device).map((k) => k.public_key);
  const inSync =
    mine.length === keys.length && keys.every((k) => mine.some((m) => sameKey(m, k.publicKey)));
  if (inSync) return p;
  try {
    return await authed<Profile>("PUT", "account/sshid/keys/device", upload(keys));
  } catch (e) {
    if (isReauth(e)) return p;
    throw e;
  }
}

function setHandle(h: string | null) {
  if (local().handle === h) return;
  local().handle = h;
  changed();
}

async function load(): Promise<Profile | null> {
  const p = await authed<Profile | null>("GET", "account/sshid");
  const out = p ? await publish(p) : null;
  setHandle(out?.handle ?? null);
  return out;
}

/** A handle to offer before one is claimed: display name first, else the email's local part. */
export function suggestHandle(displayName: string | null, email: string): string | null {
  const slug = (input: string) => {
    const folded = input
      .toLowerCase()
      .replace(/[äæ]/g, "ae")
      .replace(/[öøœ]/g, "oe")
      .replace(/ü/g, "ue")
      .replace(/ß/g, "ss")
      .normalize("NFD")
      .replace(/[̀-ͯ]/g, "")
      .replace(/ł/g, "l");
    const out = folded
      .replace(/[^a-z0-9_]+/g, "-")
      .replace(/^-+/, "")
      .slice(0, 32)
      .replace(/^[-_]+|[-_]+$/g, "");
    return normalizeHandle(out);
  };
  return (displayName ? slug(displayName) : null) ?? slug(email.split("@")[0] ?? "");
}

/** 3–32 characters: lowercase letters, digits, `-` and `_`, starting with a letter or digit. */
export function normalizeHandle(input: string): string | null {
  const h = input.trim().replace(/^@+/, "").toLowerCase();
  return /^[a-z0-9][a-z0-9_-]{2,31}$/.test(h) ? h : null;
}

function viewOf(profile: Profile | null) {
  const a = s().account;
  return {
    signedIn: !!a,
    profile,
    deviceKeys: (s().sshId?.deviceKeys ?? []).map((k) => ({
      keyType: k.keyType,
      fingerprint: k.fingerprint,
      publicKey: k.publicKey,
      published: !!profile?.keys.some(
        (p) => p.current_device && sameKey(p.public_key, k.publicKey),
      ),
    })),
    provisionCommand: profile ? `curl -fs ${profile.url} >> ~/.ssh/authorized_keys` : null,
    baseUrl: profile ? profile.url.slice(0, profile.url.lastIndexOf("/")) : null,
    suggestedHandle: profile || !a ? null : suggestHandle(a.displayName, a.email),
  };
}

export async function view() {
  const a = s().account;
  if (!a) return viewOf(null);
  const profile = await load();
  const v = viewOf(profile);
  if (!profile) {
    const info = await call<{ sshid_url?: string }>(
      normalizeServer(a.serverUrl || config().labtermServer),
      "GET",
      "server/info",
    ).catch(() => null);
    v.baseUrl = info?.sshid_url || null; // eslint-disable-line @typescript-eslint/prefer-nullish-coalescing -- "" means none
  }
  return v;
}

export async function create(input: string) {
  const h = normalizeHandle(input);
  if (!h) fail("invalid", "username must be 3–32 characters: lowercase letters, digits, - or _");
  const created = await authed<Profile>("POST", "account/sshid", { handle: h });
  const p = await publish(created);
  setHandle(p.handle);
  return viewOf(p);
}

/** Publish this browser's keys now (the page runs this after a step-up). */
export async function publishNow() {
  const p = await authed<Profile | null>("GET", "account/sshid");
  if (!p) fail("invalid", "SSH ID is not set up");
  const keys = await ensureDeviceKeys(p.handle);
  return viewOf(await authed<Profile>("PUT", "account/sshid/keys/device", upload(keys)));
}

/** Fresh device keys, kept only once the server took them, so a refused rotation changes nothing. */
export async function rotate() {
  const p = await authed<Profile | null>("GET", "account/sshid");
  if (!p) fail("invalid", "SSH ID is not set up");
  const keys: SshIdDeviceKey[] = [];
  for (const t of DEVICE_TYPES) keys.push(await generate(t, p.handle));
  const out = await authed<Profile>("PUT", "account/sshid/keys/device", upload(keys));
  local().deviceKeys = keys;
  changed();
  return viewOf(out);
}

/** The SSH ID's security keys kept here (personal vault), by their public line. */
const hardwareKeys = () => list<SshKey>("ssh_key").filter((k) => k.data.ssh_id);

export async function remove() {
  await authed("DELETE", "account/sshid");
  delete s().sshId;
  for (const k of hardwareKeys()) removeEntity(k.id);
  changed();
  account.schedulePush();
  return viewOf(null);
}

export async function addPublicKey(label: string, publicKey: string) {
  if (!label.trim()) fail("invalid", "key label is required");
  if (!publicKey.trim()) fail("invalid", "public key is required");
  await authed("POST", "account/sshid/keys", { label: label.trim(), public_key: publicKey.trim() });
  return viewOf(await authed<Profile | null>("GET", "account/sshid"));
}

/**
 * A security key made with the browser's own dialog. WebAuthn has no Ed25519-SK for SSH here, so
 * only ECDSA-SK; the key works for SSH from this Labterm Web address (decision 0013).
 */
export async function addFido2(form: {
  label: string;
  algorithm?: string;
  resident?: boolean;
  userVerification?: boolean;
  comment?: string;
}) {
  const p = await authed<Profile | null>("GET", "account/sshid");
  if (!p) fail("invalid", "SSH ID is not set up");
  const label = form.label.trim();
  if (!label) fail("invalid", "key label is required");
  if (form.algorithm && form.algorithm !== "ecdsa_p256")
    fail("unsupported", "The browser makes ECDSA security keys only");
  const vault = s().vaults.find((v) => v.kind === "personal");
  if (!vault) fail("invalid", "Your personal vault has not synced yet");
  const material = await webauthn.createSecurityKey({
    label,
    resident: !!form.resident,
    userVerification: !!form.userVerification,
    comment: form.comment?.trim() || `${p.handle}@labterm`, // eslint-disable-line @typescript-eslint/prefer-nullish-coalescing -- "" means the default
  });
  await authed("POST", "account/sshid/keys/fido2", {
    label,
    key_type: "ecdsa_sk",
    public_key: material.publicKey,
  });
  webauthn.saveSecurityKey(vault.id, label, material, null, { ssh_id: true });
  account.schedulePush();
  return viewOf(await authed<Profile | null>("GET", "account/sshid"));
}

export async function removeKey(id: Uuid) {
  const before = await authed<Profile | null>("GET", "account/sshid");
  const removed = before?.keys.find((k) => k.id === id)?.public_key;
  await authed("DELETE", `account/sshid/keys/${id}`);
  if (removed)
    for (const k of hardwareKeys())
      if (k.data.public_key && sameKey(k.data.public_key, removed)) removeEntity(k.id);
  changed();
  account.schedulePush();
  return viewOf(await authed<Profile | null>("GET", "account/sshid"));
}

/** Another device's keys go by signing that device out (it would publish them again otherwise). */
export async function removeDevice(deviceId: Uuid) {
  await account.revokeDevice(deviceId);
  return viewOf(await authed<Profile | null>("GET", "account/sshid"));
}

/**
 * Sign-in methods for an identity that logs in with SSH ID: this browser's device keys (preferred
 * type first), then the SSH ID's security keys made for this address. Keys of other devices or
 * made for another address can't sign here and are left out.
 */
export function authMethods(preferred: string | null): Record<string, unknown>[] {
  const order = (t: string) => (t === preferred ? -1 : DEVICE_TYPES.indexOf(t as never));
  const device = [...(s().sshId?.deviceKeys ?? [])]
    .sort((a, b) => order(a.keyType) - order(b.keyType))
    .map((k) => ({ type: "publicKey", privateKey: k.privateKey, label: `SSH ID ${k.keyType}` }));
  const hardware = hardwareKeys()
    .filter((k) => webauthn.usableHere(k.data.private_key))
    .map((k) => ({ type: "publicKey", privateKey: k.data.private_key, label: k.data.label }));
  return preferred === "ecdsa_sk" || preferred === "ed25519_sk"
    ? [...hardware, ...device]
    : [...device, ...hardware];
}
