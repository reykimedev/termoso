// Copy or move hosts, keys and identities into another vault, as labterm-client does
// (hosts.rs `copy_to_vault`, keychain.rs `copy_to_vault` / `copy_identity_to_vault`): what a copy
// needs comes along (its key, certificate and shared identity, deduplicated in the target), and
// references the target vault cannot see are dropped.
import * as acl from "./acl";
import * as policy from "./policy";
import { tagsInVault } from "./keyorg";
import { fail } from "./errors";
import {
  type Identity,
  type SshCertificate,
  type SshConfig,
  type SshKey,
  identityCards,
  keyCard,
  keyDelete,
} from "./model";
import { type Ent, type Uuid, list, put, remove, require, vault } from "./state";

function writableTarget(vaultId: Uuid) {
  const v = vault(vaultId);
  if (v.kind !== "local" && v.key === null) fail("invalid", "target vault is locked");
  if (v.role === "viewer") fail("invalid", "you can only view this vault");
}

const certificateOf = (k: Ent<SshKey>) =>
  list<SshCertificate>("ssh_certificate", k.vaultId).find((c) => c.data.ssh_key_id === k.id) ??
  null;

/** The public key blob, for agent-backed keys that carry no private key. */
const blob = (k: SshKey) => (k.public_key ?? "").trim().split(/\s+/)[1] ?? "";

export function keyCopyToVault(id: Uuid, vaultId: Uuid, mv: boolean) {
  const e = require<SshKey>(id, "ssh_key");
  if (e.vaultId === vaultId) fail("invalid", "key is already in this vault");
  policy.denyExportTo(e.vaultId, vaultId);
  acl.checkItem(e.vaultId, id, mv ? "edit" : "read");
  writableTarget(vaultId);
  const agent = e.data.key_type === "agent";
  // The very same key already there (brought along by a shared host, say): use it.
  // OpenID keys hold no material to compare: each copy is its own key.
  const opk = e.data.key_type === "opkssh";
  const existing = opk
    ? undefined
    : list<SshKey>("ssh_key", vaultId).find((k) =>
        agent
          ? k.data.key_type === "agent" && blob(k.data) !== "" && blob(k.data) === blob(e.data)
          : k.data.private_key === e.data.private_key,
      );
  if (existing) {
    if (mv) keyDelete(id);
    return keyCard(existing.id);
  }
  const cert = certificateOf(e);
  // Providers are per vault: the copy uses the target vault's default.
  const oidc = e.data.oidc as Record<string, unknown> | undefined;
  const tagIds = tagsInVault(e.data.tag_ids as Uuid[] | undefined, vaultId);
  const copy = put<SshKey>("ssh_key", vaultId, null, {
    ...e.data,
    ...(oidc ? { oidc: { ...oidc, provider_id: null } } : {}),
    ...(e.data.tag_ids ? { tag_ids: tagIds } : {}),
  });
  if (cert)
    put<SshCertificate>("ssh_certificate", vaultId, null, {
      ...cert.data,
      ssh_key_id: copy.id,
    });
  if (mv) keyDelete(id);
  return keyCard(copy.id);
}

/** Hosts that used `ident` get their own hidden copy, so they keep working after it goes. */
function detachIdentity(ident: Ent<Identity>) {
  for (const kind of ["ssh_config", "telnet_config"]) {
    for (const c of list<SshConfig>(kind, ident.vaultId)) {
      if (c.data.identity_id !== ident.id) continue;
      const inline = put<Identity>("identity", ident.vaultId, null, {
        ...ident.data,
        is_visible: false,
      });
      put(kind, c.vaultId, c.id, { ...c.data, identity_id: inline.id });
    }
  }
}

export function identityCopyToVault(id: Uuid, vaultId: Uuid, mv: boolean) {
  const e = require<Identity>(id, "identity");
  if (!e.data.is_visible) fail("invalid", "inline credentials are managed by their host");
  if (e.vaultId === vaultId) fail("invalid", "credential is already in this vault");
  policy.denyExportTo(e.vaultId, vaultId);
  acl.checkItem(e.vaultId, id, mv ? "edit" : "read");
  writableTarget(vaultId);
  const srcKey = e.data.ssh_key_id ? require<SshKey>(e.data.ssh_key_id, "ssh_key") : null;
  const newKey = srcKey ? keyCopyToVault(srcKey.id, vaultId, false).id : null;
  const newCert =
    e.data.ssh_certificate_id && newKey
      ? (certificateOf(require<SshKey>(newKey, "ssh_key"))?.id ?? null)
      : null;
  const same = list<Identity>("identity", vaultId).find(
    (o) =>
      o.data.is_visible &&
      o.data.label === e.data.label &&
      o.data.username === e.data.username &&
      (o.data.password ?? null) === (e.data.password ?? null) &&
      (o.data.ssh_key_id ?? null) === newKey,
  );
  const newId =
    same?.id ??
    put<Identity>("identity", vaultId, null, {
      ...e.data,
      ssh_key_id: newKey,
      ssh_certificate_id: newCert,
    }).id;
  if (mv) {
    detachIdentity(e);
    remove(id);
    if (
      srcKey &&
      !list<Identity>("identity", srcKey.vaultId).some((i) => i.data.ssh_key_id === srcKey.id)
    )
      keyDelete(srcKey.id);
  }
  return (
    identityCards(vaultId).find((c) => c.id === newId) ??
    fail("not_found", "Not found: {kind}", { kind: "identity" })
  );
}

/** keychain.rs `transfer`: several keys and credentials into one vault, checked as a whole first. */
export function keychainTransfer(req: {
  keyIds?: Uuid[];
  identityIds?: Uuid[];
  vaultId: Uuid;
  move: boolean;
}) {
  const { vaultId, move: mv } = req;
  const keyIds = [...new Set(req.keyIds ?? [])];
  const identityIds = [...new Set(req.identityIds ?? [])];
  if (keyIds.length === 0 && identityIds.length === 0) fail("invalid", "nothing selected");
  const keys = keyIds.map((id) => require<SshKey>(id, "ssh_key"));
  const idents = identityIds.map((id) => require<Identity>(id, "identity"));
  for (const e of keys) {
    if (e.vaultId === vaultId) fail("invalid", "key is already in this vault");
    policy.denyExportTo(e.vaultId, vaultId);
    acl.checkItem(e.vaultId, e.id, mv ? "edit" : "read");
  }
  for (const e of idents) {
    if (!e.data.is_visible) fail("invalid", "inline credentials are managed by their host");
    if (e.vaultId === vaultId) fail("invalid", "credential is already in this vault");
    policy.denyExportTo(e.vaultId, vaultId);
    acl.checkItem(e.vaultId, e.id, mv ? "edit" : "read");
  }
  writableTarget(vaultId);
  const kinds = ["ssh_key", "ssh_certificate", "identity"];
  const inTarget = () => new Set(kinds.flatMap((k) => list(k, vaultId).map((e) => e.id)));
  const before = inTarget();
  try {
    for (const e of idents) identityCopyToVault(e.id, vaultId, false);
    for (const e of keys) keyCopyToVault(e.id, vaultId, false);
  } catch (err) {
    for (const id of inTarget()) if (!before.has(id)) remove(id);
    throw err;
  }
  if (mv) {
    // Credentials first, so a key moved along with its credential is detached once.
    for (const e of idents) {
      detachIdentity(e);
      remove(e.id);
      const k = e.data.ssh_key_id;
      if (
        k &&
        list<SshKey>("ssh_key", e.vaultId).some((x) => x.id === k) &&
        !list<Identity>("identity", e.vaultId).some((i) => i.data.ssh_key_id === k)
      )
        keyDelete(k);
    }
    for (const e of keys) keyDelete(e.id);
  }
  return { keys: keys.length, identities: idents.length };
}
