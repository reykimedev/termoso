// Keychain tools the desktop runs in Rust: change a key's passphrase, export the private key
// (clipboard or download) and copy the public key to a host (ssh-copy-id). Same rules as the
// desktop: access rules and the team's export policy apply, and OpenID or agent keys have no
// private half to work on.
import * as acl from "./acl";
import { fail } from "./errors";
import * as files from "./files";
import { type SshKey, keyCard, keyPublic } from "./model";
import { isOpkssh } from "./opkssh";
import { denyExport } from "./policy";
import { resolveToConnect as resolveHost } from "./overlays";
import { execOnHost } from "./snippets";
import { type Uuid, put, require } from "./state";
import { w } from "./wasm";

/** Same as the desktop's AGENT_KEY_TYPE: a key the system SSH agent signs for. */
const AGENT_KEY_TYPE = "agent";

const filled = (s: string | null | undefined) => (s && s.length > 0 ? s : null);

function withPrivate(id: Uuid) {
  const k = require<SshKey>(id, "ssh_key");
  if (isOpkssh(k.data))
    fail("invalid", "this is an OpenID key; it gets a fresh key at each sign-in and stores none");
  if (k.data.key_type === AGENT_KEY_TYPE || !k.data.private_key)
    fail("invalid", "this key is signed by the SSH agent; its private half is not in the vault");
  return k;
}

function reencrypt(pem: string, current: string | null, next: string | null): string {
  try {
    return w.reencryptKey(pem, current, next);
  } catch (e) {
    const msg = String(e);
    if (msg.includes("passphrase") || msg.includes("decrypt"))
      fail("wrong_passphrase", "Wrong passphrase");
    fail("invalid", msg);
  }
}

/** Re-encrypt the key; `current` only when it is encrypted and no passphrase is stored, `next`
 *  null removes the passphrase. */
export function keyChangePassphrase(a: {
  id: Uuid;
  current?: string | null;
  next?: string | null;
  remember?: boolean;
}) {
  const k = withPrivate(a.id);
  acl.checkItem(k.vaultId, a.id, "edit");
  const current = filled(a.current) ?? filled(k.data.passphrase);
  const next = filled(a.next);
  const pem = reencrypt(k.data.private_key, current, next);
  put<SshKey>("ssh_key", k.vaultId, a.id, {
    ...k.data,
    private_key: pem,
    passphrase: a.remember ? next : null,
  });
  return keyCard(a.id);
}

/** The private key in OpenSSH format, re-encrypted with `exportPassphrase` when given. Only on an
 *  explicit user action. */
export function keyExport(a: {
  id: Uuid;
  passphrase?: string | null;
  exportPassphrase?: string | null;
}): string {
  const k = withPrivate(a.id);
  denyExport(k.vaultId);
  acl.checkItem(k.vaultId, a.id, "read");
  const current = filled(a.passphrase) ?? filled(k.data.passphrase);
  return reencrypt(k.data.private_key, current, filled(a.exportPassphrase));
}

/** `key_export_file`: the export as a download under the name the save dialog returned. */
export function keyExportFile(a: {
  id: Uuid;
  path: string;
  passphrase?: string | null;
  exportPassphrase?: string | null;
}) {
  const text = keyExport(a);
  files.write(a.path, new TextEncoder().encode(text), "application/x-pem-file");
  return null;
}

/** Same script as the desktop's keychain::EXPORT_COMMAND (keep them in step): appends the line on
 *  stdin to ~/.ssh/authorized_keys unless its type and blob are there already. */
const AUTHORIZED_KEYS_SCRIPT =
  'umask 077; d="${HOME:?}/.ssh"; f="$d/authorized_keys"; ' +
  'mkdir -p "$d" && chmod 700 "$d" && touch "$f" && chmod 600 "$f" || exit 2; ' +
  'k=$(head -n 1); set -f; set -- $k; [ -n "$2" ] || exit 3; blob="$1 $2"; ' +
  'if grep -qF -- "$blob" "$f"; then echo EXISTS; else ' +
  '{ [ -s "$f" ] && [ -n "$(tail -c 1 "$f")" ] && echo >> "$f"; ' +
  'printf "%s\\n" "$k" >> "$f" && echo ADDED; }; fi';

/** What the script reported, as the desktop reads it. */
export function exportOutcome(code: number | null, stdout: string, stderr: string) {
  const out = stdout.trim();
  if (code === 0 && out === "ADDED") return "added" as const;
  if (code === 0 && out === "EXISTS") return "already_present" as const;
  if (code === 2)
    fail("invalid", "could not create ~/.ssh/authorized_keys on the host (permissions?)");
  if (code === 3) fail("invalid", "the host did not receive the key (stdin was empty)");
  const detail = stderr.trim();
  if (code !== null)
    fail(
      "invalid",
      detail
        ? `remote command failed (exit ${code}): ${detail}`
        : `remote command failed (exit ${code})`,
    );
  fail(
    "invalid",
    detail ? `remote command failed: ${detail}` : "remote command failed without an exit status",
  );
}

/** ssh-copy-id: connect to the host with its own credentials and add the key's public half. The
 *  key goes in as base64 on stdin of the script, so the login shell never parses it. */
export async function keyExportToHost(id: Uuid, hostId: Uuid) {
  const line = keyPublic(id).trim();
  if (!line) fail("invalid", "key has no public half");
  const b64 = btoa(String.fromCharCode(...new TextEncoder().encode(line + "\n")));
  const out = await execOnHost(
    hostId,
    `echo ${b64} | base64 -d | exec sh -c '${AUTHORIZED_KEYS_SCRIPT}'`,
  );
  const dec = new TextDecoder();
  const text = (chunks: Uint8Array[]) =>
    chunks.map((c) => dec.decode(c, { stream: true })).join("");
  const outcome = exportOutcome(out.exitCode, text(out.stdout), text(out.stderr));
  return { outcome, hostLabel: resolveHost(hostId).host.data.label, target: out.target };
}
