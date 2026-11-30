// Teams in Labterm Web, in two headless Chromium browsers against a Labterm server: an owner makes a
// team, invites a teammate by link and shares a team vault with them (the vault key sealed in the
// browser), the teammate reads a host from it, then the owner removes them and the vault key is
// rotated so the owner's rows are pushed again under the new key. Also checks roles, an access
// request and the admin calls the Team page makes.
// Needs a Labterm server and the built app (see README.md, "Teams"), then
//   node apps/web/e2e/teams.mjs
import { execSync } from "node:child_process";
import { createRequire } from "node:module";

const require = createRequire(`${execSync("npm root -g").toString().trim()}/`);
const { chromium } = require("playwright");
const APP = process.env.HATCH_E2E_APP ?? "http://localhost:5173/";

const stamp = Date.now().toString(36);
const password = "account-pass-1234";

let failed = 0;
const check = (ok, what, detail) => {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
  if (!ok) {
    failed++;
    if (detail !== undefined) console.log("     ", JSON.stringify(detail).slice(0, 600));
  }
};

const browser = await chromium.launch();

// A browser with its own account, signed in through the real form.
async function person(name) {
  const page = await (await browser.newContext({ viewport: { width: 1280, height: 800 } })).newPage();
  page.on("pageerror", (e) => console.log(`${name} pageerror:`, e.message));
  const email = `${name}-${stamp}@example.com`;
  await page.goto(APP);
  await page.getByLabel("Lock password", { exact: true }).fill("lock-pass-123");
  await page.getByLabel("Repeat the lock password").fill("lock-pass-123");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByText("No hosts yet").waitFor();
  await page.getByRole("button", { name: "Account", exact: true }).click();
  await page.getByRole("menuitem", { name: /Sign in/ }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Create a free account" }).click();
  const boxes = dialog.getByRole("textbox"); // server (preset), email, name, password
  await boxes.nth(1).fill(email);
  await boxes.nth(2).fill(name);
  await boxes.nth(3).fill(password);
  await dialog.getByRole("button", { name: "Create account" }).click();
  await page.getByRole("button", { name: "I have stored it safely" }).click();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Close settings" }).click();
  const invoke = (cmd, args = {}) =>
    page.evaluate(
      ([c, a]) =>
        window.__TAURI_INTERNALS__.invoke(c, a).then(
          (v) => ({ ok: true, v }),
          (e) => ({ ok: false, e: { kind: e?.kind, message: e?.message ?? String(e) } }),
        ),
      [cmd, args],
    );
  const userId = (await invoke("account_status")).v.account.userId;
  return { page, email, invoke, userId };
}

// The desktop's emptyHostForm with an address.
const hostForm = (vaultId, label, address) => ({
  id: null, vaultId, label, address, groupId: null, ssh: true, port: 22, username: "ops", password: null,
  totpSecret: null, sshKeyId: null, sshCertificateId: null, identityId: null, sshId: false, sshIdKeyType: null,
  tagIds: [], notes: "", osName: null, icon: null, color: null, ipVersion: "auto", agentForwarding: false,
  forwardX11: false, startupSnippetId: null, shellIntegration: null, hostChainId: null, proxyId: null,
  gatewayId: null, macAddress: null, telnet: null, webdav: null, s3: null, envVariables: [],
  keepAliveInterval: null, timeout: null, oidcKeyId: null, transportId: null, colorScheme: null,
  useMosh: false, moshServerCommand: null,
});
const vaultOf = async (p, id) => (await p.invoke("vaults_list")).v.find((v) => v.id === id);
const hostsIn = async (p, vaultId) => ((await p.invoke("hosts_list", { vaultId })).v ?? []).map((h) => h.label);

try {
  const owner = await person("owner");
  const mate = await person("mate");

  // 1. A team with its first vault, made in the browser.
  check((await owner.invoke("teams_list")).v?.length === 0, "no teams yet");
  const created = await owner.invoke("team_create", { name: `Team ${stamp}` });
  check(created.ok && created.v.name === `Team ${stamp}`, "team created", created);
  const teamId = created.v?.id;
  let vaults = (await owner.invoke("vaults_list")).v;
  const first = vaults.find((v) => v.team_id === teamId);
  check(!!first, "the team's first vault shows", vaults);
  const listed = await owner.invoke("teams_list");
  check(listed.ok && listed.v.some((t) => t.id === teamId), "teams_list lists it", listed);
  check((await owner.invoke("team_create", { name: "  " })).e?.kind === "invalid", "an empty name is refused");

  // 2. A second team vault with a host in it.
  const vaultId = (await owner.invoke("team_vault_create", { teamId, name: "Shared", access: [] })).v;
  check(typeof vaultId === "string", "team vault created", vaultId);
  const host = await owner.invoke("host_save", { form: hostForm(vaultId, "web-1", "192.0.2.10") });
  check(host.ok, "host saved in the team vault", host);
  await owner.invoke("account_sync_now");

  // 3. Invite by link; the teammate accepts.
  const inv = await owner.invoke("team_invite", { teamId, emails: [mate.email, mate.email.toUpperCase()], role: "member", vaultIds: [] });
  check(inv.ok && inv.v.length === 1 && inv.v[0].url, "one invite for a repeated address, with a link", inv);
  check((await owner.invoke("team_invites", { teamId })).v?.length === 1, "the invite is listed");
  const bad = await mate.invoke("team_accept_invite", { link: "https://example.com/invite/not a token" });
  check(!bad.ok && bad.e.kind === "invalid", "a malformed link is refused", bad);
  const joined = await mate.invoke("team_accept_invite", { link: inv.v?.[0]?.url });
  check(joined.ok && joined.v.id === teamId, "the teammate joined", joined);
  let members = await owner.invoke("team_members", { teamId });
  const mateCard = members.v?.find((m) => m.user_id === mate.userId);
  check(members.ok && members.v.length === 2 && mateCard?.role === "member", "two members", members);
  check(mateCard && !("public_key" in mateCard), "member cards leave out public keys", mateCard);

  // 4. Roles: make the teammate an admin and back.
  check((await owner.invoke("team_member_set_role", { teamId, userId: mate.userId, role: "admin" })).ok, "role changed to admin");
  members = await owner.invoke("team_members", { teamId });
  check(members.v.find((m) => m.user_id === mate.userId)?.role === "admin", "the new role shows");
  await owner.invoke("team_member_set_role", { teamId, userId: mate.userId, role: "member" });

  // 5. Share the vault: the key is sealed to the teammate's public key here.
  check(!(await hostsIn(mate, vaultId)).includes("web-1"), "the teammate can't read the vault before it is shared");
  const shared = await owner.invoke("team_vault_set_access", { teamId, vaultId, userId: mate.userId, role: "viewer" });
  check(shared.ok, "vault shared as viewer", shared);
  await mate.invoke("account_sync_now");
  await mate.invoke("account_sync_now");
  check((await hostsIn(mate, vaultId)).includes("web-1"), "the teammate reads the shared host");

  // 6. Access request: the teammate asks for the team's first vault for an hour, the owner approves.
  const req = await mate.invoke("team_create_access_request", {
    teamId,
    req: { vault_id: first.id, role: "viewer", hours: 1, reason: "e2e" },
  });
  check(req.ok && req.v.id, "access request made", req);
  const reqs = await owner.invoke("team_access_requests", { teamId });
  check(reqs.ok && JSON.stringify(reqs.v).includes(req.v?.id), "the owner sees it", reqs);
  const decided = await owner.invoke("team_decide_access_request", { teamId, rid: req.v?.id, action: "approve", req: {} });
  check(decided.ok, "the owner approves it", decided);
  // Approval adds the teammate to the vault without a key; a manager seals one for them.
  const pending = await owner.invoke("team_pending_keys", { teamId });
  check(pending.ok && pending.v.some((p) => p.vault_id === first.id && p.user_id === mate.userId), "the teammate waits for a key", pending);
  check((await owner.invoke("team_vault_set_access", { vaultId: first.id, userId: mate.userId, role: "viewer" })).ok, "the owner grants the key");
  await mate.invoke("account_sync_now");
  check((await vaultOf(mate, first.id))?.unlocked === true, "the teammate opens the vault");

  // 7. Admin calls the Team page makes.
  const roles = await owner.invoke("team_roles", { teamId });
  check(roles.ok && Array.isArray(roles.v.roles ?? roles.v), "roles listed", roles);
  check((await owner.invoke("team_permissions", { teamId })).ok, "permission catalog");
  check((await owner.invoke("team_policies", { teamId })).ok, "policies");
  check(Array.isArray((await owner.invoke("team_webhooks", { teamId })).v), "webhooks list");
  check(Array.isArray((await owner.invoke("team_role_mappings", { teamId })).v), "role mappings list");
  check((await owner.invoke("team_ca", { teamId })).v === null, "no SSH CA yet answers null");
  check((await owner.invoke("team_break_glass", { teamId })).v === null, "no break-glass answers null");
  const audit = await owner.invoke("team_audit", { teamId, filter: { limit: 50 } });
  check(audit.ok && audit.v.events.length > 0, "activity log has events", audit);
  check((await owner.invoke("team_devices", { teamId })).ok, "team devices");
  check((await owner.invoke("team_data", { teamId })).ok, "team data status");
  const exported = await owner.invoke("team_export", { teamId });
  check(exported.ok && typeof exported.v === "string" && exported.v.length > 0, "team export is text", exported);
  check((await owner.invoke("team_presence", { teamId })).ok, "presence");

  // 8. Remove the teammate: the owner's vaults get a new key and the rows go up under it.
  const before = (await vaultOf(owner, vaultId))?.key_version;
  const removed = await owner.invoke("team_member_remove", { teamId, userId: mate.userId });
  check(removed.ok, "teammate removed", removed);
  await owner.invoke("account_sync_now");
  const after = (await vaultOf(owner, vaultId))?.key_version;
  check(after !== undefined && before !== undefined && after > before, "the vault key was rotated", { before, after });
  check((await hostsIn(owner, vaultId)).includes("web-1"), "the owner still reads the host");
  await mate.invoke("account_sync_now");
  check(!(await mate.invoke("vaults_list")).v.some((v) => v.id === vaultId), "the teammate lost the vault");

  // 9. Leave and delete.
  check((await owner.invoke("team_vault_rename", { vaultId, name: "Shared 2" })).ok, "vault renamed");
  check((await owner.invoke("team_vault_delete", { vaultId })).ok, "vault deleted");
  const gone = await owner.invoke("team_delete", { teamId });
  check(gone.ok || gone.e?.kind, "team delete answered", gone);
} catch (e) {
  console.log("FAIL", e.message);
  failed++;
}
await browser.close();
console.log(failed ? `${failed} check(s) failed` : "all checks passed");
process.exit(failed ? 1 : 0);
