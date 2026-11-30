// Duplicate a group in Labterm Web: the copy sits next to the original with " copy" on its name, and
// takes the group's SSH defaults (inline password included), its hosts and its sub-groups along.
// Needs only the built app, no server (see README.md):
//   node apps/web/e2e/serve.mjs apps/web/dist <config.json> 5173 & node apps/web/e2e/group-duplicate.mjs
import { execSync } from "node:child_process";
import { createRequire } from "node:module";

const require = createRequire(`${execSync("npm root -g").toString().trim()}/`);
const { chromium } = require("playwright");
const APP = process.env.HATCH_E2E_APP ?? "http://localhost:5173/";

let failed = 0;
const check = (ok, what, detail) => {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
  if (!ok) {
    failed++;
    if (detail !== undefined) console.log("     ", JSON.stringify(detail).slice(0, 600));
  }
};

const browser = await chromium.launch();
const page = await (await browser.newContext({ viewport: { width: 1280, height: 800 } })).newPage();
page.on("pageerror", (e) => console.log("pageerror:", e.message));
await page.goto(APP);
await page.getByLabel("Lock password", { exact: true }).fill("lock-pass-123");
await page.getByLabel("Repeat the lock password").fill("lock-pass-123");
await page.getByRole("button", { name: "Continue" }).click();
await page.getByText("No hosts yet").waitFor();

const invoke = (cmd, args = {}) =>
  page.evaluate(
    ([c, a]) =>
      window.__TAURI_INTERNALS__.invoke(c, a).then(
        (v) => ({ ok: true, v }),
        (e) => ({ ok: false, e: { kind: e?.kind, message: e?.message ?? String(e) } }),
      ),
    [cmd, args],
  );

// The desktop's emptyHostForm with an address.
const hostForm = (vaultId, groupId, label, address) => ({
  id: null, vaultId, label, address, groupId, ssh: true, port: 22, username: "ops", password: null,
  totpSecret: null, sshKeyId: null, sshCertificateId: null, identityId: null, sshId: false, sshIdKeyType: null,
  tagIds: [], notes: "", osName: null, icon: null, color: null, ipVersion: "auto", agentForwarding: false,
  forwardX11: false, startupSnippetId: null, shellIntegration: null, hostChainId: null, proxyId: null,
  gatewayId: null, macAddress: null, telnet: null, webdav: null, s3: null, envVariables: [],
  keepAliveInterval: null, timeout: null, oidcKeyId: null, transportId: null, colorScheme: null,
  useMosh: false, moshServerCommand: null,
});

const vaultId = (await invoke("vaults_list")).v[0].id;
const lab = (await invoke("group_save", { vaultId, id: null, label: "Lab", parentId: null })).v;
const labForm = (await invoke("group_form", { id: lab.id })).v;
const saved = await invoke("group_save_form", {
  form: { ...labForm, port: 2222, username: "admin", password: "group-pw-1", color: "#3366cc" },
});
check(saved.ok, "group defaults saved", saved);
const rack = (await invoke("group_save", { vaultId, id: null, label: "Rack", parentId: lab.id })).v;
for (const [g, label, addr] of [[lab.id, "web", "192.0.2.10"], [lab.id, "db", "192.0.2.11"], [rack.id, "switch", "192.0.2.20"]]) {
  const r = await invoke("host_save", { form: hostForm(vaultId, g, label, addr) });
  check(r.ok, `host ${label} saved`, r);
}

const dup = await invoke("group_duplicate", { id: lab.id });
check(dup.ok, "group_duplicate answers", dup);
const copy = dup.v;
check(copy?.label === "Lab copy" && copy.parentId === null, "copy is named 'Lab copy' and sits next to the original", copy);
check(copy?.hostCount === 2 && copy.groupCount === 1, "copy holds the two hosts and the sub-group", copy);

const form = (await invoke("group_form", { id: copy.id })).v;
check(form.port === 2222 && form.username === "admin" && form.color === "#3366cc", "copy keeps the SSH defaults and colour", form);
const groups = (await invoke("groups_list", { vaultId })).v;
const rackCopy = groups.find((g) => g.parentId === copy.id);
check(rackCopy?.label === "Rack" && rackCopy.hostCount === 1, "sub-group copied with its host under its own name", rackCopy);
const inherited = (await invoke("host_inherited", { groupId: copy.id, vaultId, tagIds: [] })).v;
check(JSON.stringify(inherited).includes("admin"), "hosts in the copy inherit its login", inherited);
const hosts = (await invoke("hosts_list", { vaultId })).v;
check(hosts.length === 6, "three new hosts, originals untouched", hosts.map((h) => `${h.label}@${h.groupId}`));
const orig = groups.find((g) => g.id === lab.id);
check(orig?.hostCount === 2 && orig.groupCount === 1 && orig.label === "Lab", "original group unchanged", orig);

await browser.close();
console.log(failed ? `${failed} check(s) failed` : "all checks passed");
process.exit(failed ? 1 : 0);
