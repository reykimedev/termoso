// Organising keys: uses, tags, colour, icon and notes, plus the Keychain's
// search tokens and grouping. Mirrors labterm_client::keyorg; keep the two in step.

import * as acl from "./acl";
import { fail } from "./errors";
import { type Ent, type Uuid, get, list, put, require } from "./state";
import type { SshKey, Tag } from "./model";
import { hostColor, keyCard, keyCards } from "./model";

/** Built-in uses, in display order. Anything else is a label the user added. */
export const KEY_USES = ["ssh", "git", "sign", "auto"] as const;
export const MAX_USES = 8;
export const MAX_USE_LEN = 32;
export const MAX_NOTES_LEN = 4000;

/** Fields the core added to `ssh_key`; older payloads have none of them. */
export interface KeyOrgFields {
  uses?: string[];
  tag_ids?: Uuid[];
  color?: string | null;
  icon?: string | null;
  notes?: string;
}

const builtin = (u: string) => (KEY_USES as readonly string[]).includes(u);

export function labelOfUse(u: string): string {
  switch (u) {
    case "ssh":
      return "SSH login";
    case "git":
      return "Git hosting";
    case "sign":
      return "Signing";
    case "auto":
      return "Automation";
    default:
      return u;
  }
}

/** Stored uses as clients show them: never empty. */
export const effectiveUses = (stored: string[] | undefined): string[] =>
  stored && stored.length > 0 ? [...stored] : ["ssh"];

export const forLogin = (stored: string[] | undefined): boolean =>
  !stored || stored.length === 0 || stored.includes("ssh");

/** Same rules as `keyorg::clean_uses`. */
export function cleanUses(uses: string[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const raw of uses) {
    const t = raw.trim();
    if (!t) continue;
    const lower = t.toLowerCase();
    const value = KEY_USES.find((b) => b === lower || labelOfUse(b).toLowerCase() === lower) ?? t;
    if (!builtin(value)) {
      if (Array.from(value).length > MAX_USE_LEN)
        fail("invalid", "a use can be at most {n} characters", {
          n: MAX_USE_LEN,
        });
      // eslint-disable-next-line no-control-regex
      if (/[\u0000-\u001f\u007f]/.test(value))
        fail("invalid", "a use can't contain control characters");
    }
    if (!seen.has(value.toLowerCase())) {
      seen.add(value.toLowerCase());
      out.push(value);
    }
  }
  if (out.length > MAX_USES) fail("invalid", "a key can have at most {n} uses", { n: MAX_USES });
  return out.length === 1 && out[0] === "ssh" ? [] : out;
}

function cleanIcon(icon: string | null | undefined): string | null {
  const v = (icon ?? "").trim();
  if (!v || v === "auto") return null;
  if (v.startsWith("custom:") && !/^custom:data:image\/(png|jpeg|webp|svg\+xml);base64,/.test(v))
    fail("invalid", "invalid custom icon");
  return v;
}

export interface KeyOrganizeForm {
  uses?: string[];
  tagIds?: Uuid[];
  color?: string | null;
  icon?: string | null;
  notes?: string;
}

/** Save a key's uses, tags, colour, icon and notes. */
export function organize(id: Uuid, form: KeyOrganizeForm) {
  const k = require<SshKey & KeyOrgFields>(id, "ssh_key");
  acl.checkItem(k.vaultId, id, "edit");
  const tagIds: Uuid[] = [];
  for (const t of form.tagIds ?? []) {
    const tag = get<Tag>(t, "tag");
    if (!tag) fail("invalid", "that tag no longer exists");
    if (tag.vaultId !== k.vaultId) fail("invalid", "the tag is in another vault");
    if (!tagIds.includes(t)) tagIds.push(t);
  }
  const notes = (form.notes ?? "").trimEnd();
  if (Array.from(notes).length > MAX_NOTES_LEN)
    fail("invalid", "notes can be at most {n} characters", {
      n: MAX_NOTES_LEN,
    });
  const data: SshKey & KeyOrgFields = {
    ...k.data,
    uses: cleanUses(form.uses ?? []),
    tag_ids: tagIds,
    color: hostColor(form.color),
    icon: cleanIcon(form.icon),
    notes,
  };
  // Empty values stay out of the payload, as the core leaves them out.
  if (!data.uses?.length) delete data.uses;
  if (!data.tag_ids?.length) delete data.tag_ids;
  if (data.color == null) delete data.color;
  if (data.icon == null) delete data.icon;
  if (!data.notes) delete data.notes;
  put<SshKey>("ssh_key", k.vaultId, id, data);
  return keyCard(id);
}

/** Tag delete and merge: drop `from` tags from every key of the vault, or replace them with `to`. */
export function retag(vaultId: Uuid, from: Uuid[], to: Uuid | null) {
  for (const k of list<SshKey & KeyOrgFields>("ssh_key", vaultId)) {
    const ids = k.data.tag_ids ?? [];
    if (!ids.some((t) => from.includes(t))) continue;
    const next = [...new Set(ids.flatMap((t) => (from.includes(t) ? (to ? [to] : []) : [t])))];
    const data: SshKey & KeyOrgFields = { ...k.data, tag_ids: next };
    if (next.length === 0) delete data.tag_ids;
    put<SshKey>("ssh_key", k.vaultId, k.id, data);
  }
}

/** Tags of a key copied to another vault: the tag of the same name there, created if missing. */
export function tagsInVault(tagIds: Uuid[] | undefined, vaultId: Uuid): Uuid[] {
  const out: Uuid[] = [];
  const existing = list<Tag>("tag", vaultId);
  for (const id of tagIds ?? []) {
    const src = get<Tag>(id, "tag");
    if (!src) continue;
    if (src.vaultId === vaultId) {
      out.push(src.id);
      continue;
    }
    let t: Ent<Tag> | undefined = existing.find(
      (x) => x.data.label.toLowerCase() === src.data.label.toLowerCase(),
    );
    if (!t) {
      t = put<Tag>("tag", vaultId, null, { ...src.data, ssh_config_id: null });
      existing.push(t);
    }
    if (!out.includes(t.id)) out.push(t.id);
  }
  return out;
}

type Card = ReturnType<typeof keyCard>;

type Kind = "security_key" | "openid" | "agent" | "stored";
const kindOf = (k: Card): Kind =>
  k.opkssh
    ? "openid"
    : k.agentBacked
      ? "agent"
      : k.keyType.startsWith("sk-")
        ? "security_key"
        : "stored";

function useMatches(u: string, want: string) {
  const l = labelOfUse(u.toLowerCase()).toLowerCase();
  return u.toLowerCase() === want || l === want || l.startsWith(want);
}

function typeMatches(k: Card, want: string) {
  const t = k.keyType.toLowerCase();
  switch (want) {
    case "sk":
    case "fido2":
    case "security":
    case "securitykey":
      return kindOf(k) === "security_key";
    case "openid":
    case "opkssh":
    case "oid":
      return kindOf(k) === "openid";
    case "agent":
      return kindOf(k) === "agent";
    case "ed25519":
    case "ed":
      return t.includes("ed25519");
    case "ecdsa":
    case "ec":
      return t.includes("ecdsa");
    case "p256":
      return t.includes("nistp256");
    case "p384":
      return t.includes("nistp384");
    case "p521":
      return t.includes("nistp521");
    default:
      return t.includes(want);
  }
}

/** `use:git tag:work #home type:sk words`, as `keyorg::filter`. */
export function filter(keys: Card[], query: string, tags: Map<Uuid, string>): Card[] {
  const uses: string[] = [];
  const tagWants: string[] = [];
  const types: string[] = [];
  const words: string[] = [];
  for (const w of query.split(/\s+/).filter(Boolean)) {
    const l = w.toLowerCase();
    if (l.startsWith("use:") && l.length > 4) uses.push(l.slice(4));
    else if (l.startsWith("tag:") && l.length > 4) tagWants.push(l.slice(4));
    else if (l.startsWith("#") && l.length > 1) tagWants.push(l.slice(1));
    else if (l.startsWith("type:") && l.length > 5) types.push(l.slice(5));
    else words.push(l);
  }
  return keys.filter((k) => {
    const labels = k.tagIds.flatMap((t) => {
      const l = tags.get(t);
      return l ? [l.toLowerCase()] : [];
    });
    return (
      uses.every((w) => k.uses.some((u) => useMatches(u, w))) &&
      tagWants.every((w) => labels.includes(w)) &&
      types.every((w) => typeMatches(k, w)) &&
      words.every(
        (w) =>
          k.label.toLowerCase().includes(w) ||
          k.comment.toLowerCase().includes(w) ||
          k.fingerprint.toLowerCase().includes(w) ||
          k.keyType.toLowerCase().includes(w) ||
          k.notes.toLowerCase().includes(w) ||
          k.uses.some((u) => useMatches(u, w)) ||
          labels.some((l) => l.includes(w)) ||
          (k.certificate !== null &&
            (k.certificate.keyId.toLowerCase().includes(w) ||
              k.certificate.principals.some((p) => p.toLowerCase().includes(w)))),
      )
    );
  });
}

export interface KeyGroup {
  key: string;
  title: string;
  color: string | null;
  ids: Uuid[];
}

export type GroupBy = "use" | "tag" | "type" | "none";

/** As `keyorg::group`. */
export function group(
  keys: Card[],
  by: GroupBy,
  tags: { id: Uuid; label: string; color: string | null }[],
): KeyGroup[] {
  const out: KeyGroup[] = [];
  const push = (key: string, title: string, color: string | null, id: Uuid) => {
    const g = out.find((x) => x.key === key);
    if (g) g.ids.push(id);
    else out.push({ key, title, color, ids: [id] });
  };
  if (by === "none") {
    for (const k of keys) push("none", "Keys", null, k.id);
  } else if (by === "use") {
    for (const k of keys) {
      const u = k.uses[0] ?? "ssh";
      push(`use:${u}`, labelOfUse(u), null, k.id);
    }
    const rank = (g: KeyGroup): [number, number, string] => {
      const u = g.key.slice(4);
      const i = (KEY_USES as readonly string[]).indexOf(u);
      return i >= 0 ? [0, i, ""] : [1, 0, u.toLowerCase()];
    };
    out.sort((a, b) => {
      const [x, y] = [rank(a), rank(b)];
      return x[0] - y[0] || x[1] - y[1] || x[2].localeCompare(y[2]);
    });
  } else if (by === "tag") {
    for (const k of keys) {
      const t = k.tagIds.map((id) => tags.find((x) => x.id === id)).find(Boolean);
      if (t) push(`tag:${t.id}`, `#${t.label}`, t.color, k.id);
      else push("tag:", "No tag", null, k.id);
    }
    out.sort(
      (a, b) =>
        Number(a.key === "tag:") - Number(b.key === "tag:") ||
        a.title.toLowerCase().localeCompare(b.title.toLowerCase()),
    );
  } else {
    const titles: Record<Kind, [string, string, number]> = {
      security_key: ["type:security_key", "Security keys", 0],
      openid: ["type:openid", "OpenID keys", 1],
      agent: ["type:agent", "SSH agent keys", 2],
      stored: ["type:stored", "Keys in the vault", 3],
    };
    for (const k of keys) {
      const [key, title] = titles[kindOf(k)];
      push(key, title, null, k.id);
    }
    const order = (g: KeyGroup) => Object.values(titles).find(([key]) => key === g.key)?.[2] ?? 3;
    out.sort((a, b) => order(a) - order(b));
  }
  return out;
}

export function countUses(keys: Card[]) {
  const out: {
    value: string;
    label: string;
    count: number;
    builtin: boolean;
  }[] = KEY_USES.map((b) => ({
    value: b,
    label: labelOfUse(b),
    count: keys.filter((k) => k.uses.includes(b)).length,
    builtin: true,
  }));
  const custom = new Map<string, { value: string; count: number }>();
  for (const k of keys)
    for (const u of k.uses.filter((u) => !builtin(u))) {
      const e = custom.get(u.toLowerCase()) ?? { value: u, count: 0 };
      e.count += 1;
      custom.set(u.toLowerCase(), e);
    }
  const rest = [...custom.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([, e]) => ({
      value: e.value,
      label: e.value,
      count: e.count,
      builtin: false,
    }));
  return [...out, ...rest];
}

/** `keychain_view`: matching keys grouped, plus the use chips over all keys. */
export function view(vaultId: Uuid | null, query: string, by: GroupBy) {
  const keys = keyCards(vaultId);
  const tagRows = list<Tag>("tag", vaultId).map((t) => ({
    id: t.id,
    label: t.data.label,
    color: t.data.color ?? null,
  }));
  const labels = new Map(tagRows.map((t) => [t.id, t.label]));
  const shown = filter(keys, query, labels);
  return {
    groups: group(shown, by, tagRows),
    uses: countUses(keys),
    matched: shown.length,
  };
}
