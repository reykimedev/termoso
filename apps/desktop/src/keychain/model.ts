import type {
  CertificateCard,
  HostKeyCandidate,
  HostKeyPick,
  IdentityCard,
  KeyCard,
} from "@/ipc/types";
import { tr } from "@/i18n";

/** Card subtitle as Termius prints it: `Type ED25519`, `Type RSA 4096`. */
/** FIDO2-backed keys (`sk-*`) are picked through the FIDO2 row, not Key. */
export const isHardwareKey = (k: Pick<KeyCard, "keyType">) => k.keyType.startsWith("sk-");

export function keyTypeLabel(k: Pick<KeyCard, "keyType" | "bits" | "unreadable">): string {
  if (k.keyType === "opkssh") return tr("OpenID (opkssh)");
  if (k.unreadable || !k.keyType) return tr("Type unknown");
  const t = k.keyType.toLowerCase();
  const sk = t.startsWith("sk-");
  const base = t.includes("ed25519")
    ? "ED25519"
    : t.includes("rsa")
      ? "RSA"
      : t.includes("ecdsa")
        ? "ECDSA"
        : k.keyType.toUpperCase();
  const name = sk ? `${base}-SK` : base;
  return sk || base === "ED25519" || k.bits === 0
    ? tr("Type {name}", { name })
    : tr("Type {name} {bits}", { name, bits: k.bits });
}

export type CertificateState = "valid" | "not_yet" | "expired" | "unreadable";

export function certificateState(
  c: CertificateCard | null,
  unreadable: boolean,
  now: Date = new Date(),
): CertificateState | null {
  if (unreadable) return "unreadable";
  if (!c) return null;
  if (c.validAfter && new Date(c.validAfter) > now) return "not_yet";
  if (c.validBefore && new Date(c.validBefore) <= now) return "expired";
  return "valid";
}

/** Short human name for a certificate: its key ID, else its principals, else the CA. */
export function certificateName(c: CertificateCard): string {
  if (c.keyId.trim()) return c.keyId;
  if (c.principals.length > 0) return c.principals.join(", ");
  return tr("signed by {fingerprint}", { fingerprint: c.caFingerprint });
}

/** One-line human summary of a certificate for chips and hints. */
export function certificateSummary(c: CertificateCard, now: Date = new Date()): string {
  const who = c.principals.length > 0 ? c.principals.join(", ") : tr("any principal");
  const state = certificateState(c, false, now);
  const until = c.validBefore
    ? state === "expired"
      ? tr("expired {date}", { date: new Date(c.validBefore).toLocaleDateString() })
      : tr("until {date}", { date: new Date(c.validBefore).toLocaleDateString() })
    : tr("no expiry");
  const from =
    state === "not_yet" && c.validAfter
      ? tr("from {date}", { date: new Date(c.validAfter).toLocaleDateString() })
      : null;
  return [c.kind === "host" ? tr("host certificate") : tr("user certificate"), who, from ?? until]
    .filter(Boolean)
    .join(" · ");
}

/** What a dropped/picked file is, judged by its name only (contents stay in Rust). */
export function droppedKind(path: string): "certificate" | "public" | "private" {
  const name = path.split(/[\\/]/).pop() ?? path;
  if (/-cert\.pub$/i.test(name)) return "certificate";
  if (/\.pub$/i.test(name)) return "public";
  return "private";
}

/** Default label for a key picked from disk: file name without extension. */
export function labelFromPath(path: string): string {
  const name = path.split(/[\\/]/).pop() ?? path;
  return name.replace(/\.(ppk|pem|key)$/i, "");
}

const norm = (s: string) => s.trim().toLowerCase();

export function filterKeys(keys: KeyCard[], query: string): KeyCard[] {
  const q = norm(query);
  if (!q) return keys;
  return keys.filter(
    (k) =>
      norm(k.label).includes(q) ||
      norm(k.comment).includes(q) ||
      norm(k.fingerprint).includes(q) ||
      norm(k.keyType).includes(q) ||
      (k.agentBacked && "ssh agent".includes(q)) ||
      (k.certificate !== null &&
        (norm(k.certificate.keyId).includes(q) ||
          k.certificate.principals.some((p) => norm(p).includes(q)))),
  );
}

export function filterIdentities(ids: IdentityCard[], query: string): IdentityCard[] {
  const q = norm(query);
  if (!q) return ids;
  return ids.filter(
    (i) =>
      norm(i.label).includes(q) ||
      norm(i.username).includes(q) ||
      (i.sshKeyLabel !== null && norm(i.sshKeyLabel).includes(q)),
  );
}

/** Second line of an identity card. */
export function identitySubtitle(i: IdentityCard): string {
  if (i.perMember) {
    const linked = i.linkedLabel
      ? tr("Member credential · linked to your {label}", { label: i.linkedLabel })
      : tr("Member credential · not linked by you");
    return i.username ? `${i.username} · ${linked}` : linked;
  }
  const own = identityAuth(i);
  const links = i.linkedTo ?? [];
  return links.length > 0
    ? `${own} · ${tr("Linked to {logins}", { logins: links.join(", ") })}`
    : own;
}

function identityAuth(i: IdentityCard): string {
  const auth = [
    i.sshKeyLabel
      ? i.hasCertificate
        ? tr("Certificate · {sshKeyLabel}", { sshKeyLabel: i.sshKeyLabel })
        : tr("Key · {sshKeyLabel}", { sshKeyLabel: i.sshKeyLabel })
      : null,
    i.hasPassword ? tr("Password") : null,
  ].filter((s): s is string => s !== null);
  const via = auth.length > 0 ? auth.join(" + ") : tr("No auth method");
  return i.username ? `${i.username} · ${via}` : via;
}

/** Pseudo-device for the Windows Security dialog (webauthn.dll): Windows
 *  picks the key and asks for the PIN itself, and cannot list resident keys. */
export const WINDOWS_DIALOG_DEVICE = "windows://hello";
/** Pseudo-device for the browser's WebAuthn dialog in Labterm Web. */
export const BROWSER_DEVICE = "webauthn://browser";

export function isWindowsDialog(d: { path: string } | null | undefined): boolean {
  return d?.path === WINDOWS_DIALOG_DEVICE;
}

export function isBrowserDevice(d: { path: string } | null | undefined): boolean {
  return d?.path === BROWSER_DEVICE;
}

/** The operating system or browser shows its own dialog: it asks for the PIN, and there is no
 *  way to list resident keys. */
export function isSystemDialog(d: { path: string } | null | undefined): boolean {
  return isWindowsDialog(d) || isBrowserDevice(d);
}

/** One row of the "Import from host" list: the scan result plus the user's choices. */
export interface HostKeyRow {
  key: HostKeyCandidate;
  checked: boolean;
  label: string;
  passphrase: string;
  remember: boolean;
}

/** Rows for a fresh scan: keys already in the vault or unreadable start unchecked. */
export function hostKeyRows(keys: HostKeyCandidate[], hostLabel: string): HostKeyRow[] {
  return keys.map((key) => ({
    key,
    checked: !key.error && !key.existingLabel,
    label: `${key.name} (${hostLabel})`,
    passphrase: "",
    remember: false,
  }));
}

/** What gets sent for import: checked rows, passphrase only for encrypted keys. */
export function hostKeyPicks(rows: HostKeyRow[]): HostKeyPick[] {
  return rows
    .filter((r) => r.checked && !r.key.error)
    .map((r) => ({
      name: r.key.name,
      label: r.label.trim() || r.key.name,
      passphrase: r.key.encrypted && r.passphrase ? r.passphrase : null,
      rememberPassphrase: r.key.encrypted && r.remember,
    }));
}
