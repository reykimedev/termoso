// Vault secrets in the browser: the desktop's `secrets_*` commands (labterm-client's `secrets`
// module, docs/KEYD.md section 3). Lists never carry the value; `secrets_reveal` does, for Copy.
import type { SecretCard, SecretForm } from "@/ipc/types";
import { fail } from "./errors";
import { type Ent, type Uuid, list, put, remove, require } from "./state";

const KIND = "secret";
const MAX_VALUE = 64 * 1024;
const WARN_DAYS = 14;
const NAME = /^[A-Za-z0-9._@-]{1,128}$/;
const DATE = /^(\d{4})-(\d{2})-(\d{2})$/;

interface Secret {
  name: string;
  value: string;
  expires_on?: string | null;
  group_id?: Uuid | null;
  notes?: string;
  sort_order?: number;
}

/** Days from today (UTC) to `date`, or null for none or a malformed one. */
function daysLeft(date: string | null | undefined): number | null {
  const m = date ? DATE.exec(date) : null;
  if (!m) return null;
  const at = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]));
  const now = new Date();
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  return Math.round((at - today) / 86_400_000);
}

function validDate(date: string): boolean {
  const m = DATE.exec(date);
  if (!m) return false;
  const d = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])));
  return d.getUTCMonth() === Number(m[2]) - 1 && d.getUTCDate() === Number(m[3]);
}

function card(e: Ent<Secret>): SecretCard {
  const days = daysLeft(e.data.expires_on);
  return {
    id: e.id,
    vault_id: e.vaultId,
    name: e.data.name,
    expires_on: e.data.expires_on ?? null,
    expiring: days !== null && days >= 0 && days <= WARN_DAYS,
    expired: days !== null && days < 0,
    notes: e.data.notes ?? "",
  };
}

export function secretsList(vaultId: Uuid): SecretCard[] {
  return list<Secret>(KIND, vaultId)
    .sort((a, b) => (a.data.name < b.data.name ? -1 : a.data.name > b.data.name ? 1 : 0))
    .map(card);
}

export function secretsSave(form: SecretForm): SecretCard {
  const name = form.name.trim();
  if (!NAME.test(name))
    fail("invalid", "Use a name of letters, digits, dots, dashes, underscores or @ (at most 128).");
  const value = form.value && form.value.length > 0 ? form.value : null;
  if (value && value.length > MAX_VALUE) fail("invalid", "The value is too long (64 KB at most).");
  const expires = form.expires_on?.trim() ? form.expires_on.trim() : null;
  if (expires && !validDate(expires)) fail("invalid", "Use YYYY-MM-DD for the expiry date.");
  const inVault = list<Secret>(KIND, form.vault_id);
  if (inVault.some((e) => e.data.name === name && e.id !== form.id))
    fail("invalid", "This vault already has a secret with that name.");
  const prev = form.id ? inVault.find((e) => e.id === form.id) : undefined;
  if (form.id && !prev) fail("not_found", "unknown secret");
  if (!prev && !value) fail("invalid", "Enter the value.");
  const e = put<Secret>(KIND, form.vault_id, prev?.id ?? null, {
    group_id: null,
    sort_order: 0,
    ...(prev?.data ?? {}),
    name,
    value: value ?? prev?.data.value ?? "",
    expires_on: expires,
    notes: form.notes.trim(),
  });
  return card(e);
}

export function secretsDelete(id: Uuid): null {
  require<Secret>(id, KIND);
  remove(id);
  return null;
}

export function secretsReveal(id: Uuid): string {
  return require<Secret>(id, KIND).data.value;
}
