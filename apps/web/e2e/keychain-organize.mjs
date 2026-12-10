// Organise keys in Labterm Web: uses, tags, colour and notes on a key, the Keychain's use chips,
// Group by and search tokens, and tags that follow tag delete and merge.
// Needs only the built app, no server (see README.md):
//   node apps/web/e2e/serve.mjs apps/web/dist <config.json> 5173 & node apps/web/e2e/keychain-organize.mjs
import { execSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(`${execSync("npm root -g").toString().trim()}/`);
const { chromium } = require("playwright");
const APP = process.env.HATCH_E2E_APP ?? "http://localhost:5173/";
const SHOTS = process.env.HATCH_E2E_SHOTS ?? "/tmp/hatch-e2e/shots";
mkdirSync(SHOTS, { recursive: true });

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

const vaults = (await invoke("vaults_list")).v;
const vaultId = vaults[0].id;
const gen = async (label) =>
  (
    await invoke("key_generate", {
      form: { vaultId, label, algorithm: "ed25519", comment: "", passphrase: null, rememberPassphrase: false },
    })
  ).v;
const tag = async (label) =>
  (await invoke("entity_save", { kind: "tag", vaultId, id: null, data: { label } })).v.id;

const login = await gen("Lab login");
const github = await gen("GitHub");
const signing = await gen("Release signing");
const backup = await gen("Backup robot");
check(login.uses.join() === "ssh" && login.forLogin, "a new key is a login key", login);

const work = await tag("work");
const home = await tag("home");
const form = (uses, tagIds, extra = {}) => ({ uses, tagIds, color: null, icon: null, notes: "", ...extra });
let r = await invoke("key_organize", { id: github.id, form: form(["git", "sign"], [work], { color: "#5aa9ff" }) });
check(r.ok && r.v.uses.join() === "git,sign" && !r.v.forLogin && r.v.color === "#5aa9ff", "uses and colour saved", r);
r = await invoke("key_organize", { id: signing.id, form: form(["Signing", "Release"], [home], { notes: "CI only" }) });
check(r.ok && r.v.uses.join() === "sign,Release" && r.v.notes === "CI only", "built-in matched by name, custom use kept", r);
await invoke("key_organize", { id: backup.id, form: form(["auto"], [work]) });
r = await invoke("key_organize", { id: login.id, form: form(["ssh"], [], { color: "red" }) });
check(!r.ok && r.e.kind === "invalid", "a bad colour is refused", r);

let view = (await invoke("keychain_view", { vaultId, query: "", groupBy: "use" })).v;
check(view.matched === 4, "view shows all four keys", view);
check(
  view.groups.map((g) => g.key).join() === "use:ssh,use:git,use:sign,use:auto",
  "grouped by first use, built-ins in their order",
  view.groups.map((g) => g.key),
);
check(view.uses.find((u) => u.value === "sign")?.count === 2, "use chips count over all keys", view.uses);
view = (await invoke("keychain_view", { vaultId, query: "use:git tag:work", groupBy: "none" })).v;
check(view.matched === 1 && view.groups[0].ids[0] === github.id, "use: and tag: narrow the list", view);
view = (await invoke("keychain_view", { vaultId, query: "", groupBy: "tag" })).v;
check(view.groups.some((g) => g.title === "#work" && g.ids.length === 2), "grouped by tag", view.groups);

await invoke("tags_merge", { sources: [home], target: work });
let cards = (await invoke("keys_list", { vaultId })).v;
check(cards.find((k) => k.id === signing.id)?.tagIds.join() === work, "merged tag moves to the key", cards);
await invoke("tag_delete", { id: work });
cards = (await invoke("keys_list", { vaultId })).v;
check(cards.every((k) => k.tagIds.length === 0), "deleted tag leaves every key", cards);

// The page itself, with a tag back on for the picture.
const lab = await tag("lab");
await invoke("key_organize", { id: login.id, form: form(["ssh"], [lab], { color: "#3ecf8e" }) });
// The keys came in through invoke, past the page's query cache: open the vault afresh.
// Local changes reach IndexedDB a moment after the write.
await page.waitForTimeout(3000);
await page.reload();
await page.getByRole("button", { name: "Unlock" }).waitFor();
await page.getByLabel("Master password").fill("lock-pass-123");
await page.getByRole("button", { name: "Unlock" }).click();
await page.getByText("Keychain", { exact: true }).first().waitFor();
await page.getByText("Keychain", { exact: true }).first().click();
await page.getByText("Release signing").first().waitFor().catch(async (e) => {
  await page.screenshot({ path: `${SHOTS}/keychain-failed.png` });
  throw e;
});
await page.screenshot({ path: `${SHOTS}/keychain-by-use.png` });
await page.getByRole("button", { name: "Add" }).first().click();
await page.waitForTimeout(300);
await page.screenshot({ path: `${SHOTS}/keychain-add-menu.png` });
await page.keyboard.press("Escape");

await browser.close();
console.log(failed ? `${failed} failed` : "all passed");
process.exit(failed ? 1 : 0);
