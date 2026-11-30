// Single sign-on to a Labterm account in headless Chromium: the provider opens in a new tab, the
// sign-in form picks up the verified email, and the Labterm password still unlocks the keys. Then
// sign in again the same way, and check that a different email, an unknown provider and a
// cancelled flow are refused.
// Needs a Labterm server with the dev issuer as provider "dev" and the built app (see README.md,
// "Single sign-on"), then
//   node apps/web/e2e/sso.mjs
import { execSync } from "node:child_process";
import { createRequire } from "node:module";

const require = createRequire(`${execSync("npm root -g").toString().trim()}/`);
const { chromium } = require("playwright");
const APP = process.env.HATCH_E2E_APP ?? "http://localhost:5173/";
const ISSUER = process.env.HATCH_E2E_ISSUER ?? "http://localhost:9400/";

const stamp = Date.now().toString(36);
const email = `sso-${stamp}@example.com`;
const accountPassword = "account-pass-1234";

let failed = 0;
const check = (ok, what, detail) => {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
  if (!ok) {
    failed++;
    if (detail !== undefined) console.log("     ", JSON.stringify(detail).slice(0, 600));
  }
};

// The dev issuer signs the next visitor in as this identity.
const identity = (who) => fetch(`${ISSUER}dev/next?${new URLSearchParams(who)}`);

const browser = await chromium.launch();
const page = await (await browser.newContext({ viewport: { width: 1280, height: 800 } })).newPage();
page.on("pageerror", (e) => console.log("pageerror:", e.message));
page.on("console", (m) => m.type() === "error" && console.log("console:", m.text()));

const invoke = (cmd, args = {}) =>
  page.evaluate(
    ([c, a]) =>
      window.__TAURI_INTERNALS__.invoke(c, a).then(
        (v) => ({ ok: true, v }),
        (e) => ({ ok: false, e: { kind: e?.kind, message: e?.message ?? String(e) } }),
      ),
    [cmd, args],
  );
const serverUrl = async () => (await page.evaluate(() => fetch("config.json").then((r) => r.json()))).labtermServer;

// Click "Continue with Dev" and let the provider's tab run through to the server's done page.
async function continueWithDev(dialog) {
  // The preset server's sign-in options load without typing.
  await dialog.getByRole("button", { name: "Continue with Dev" }).waitFor();
  const [tab] = await Promise.all([
    page.waitForEvent("popup"),
    dialog.getByRole("button", { name: "Continue with Dev" }).click(),
  ]);
  await tab.waitForURL(/\/auth\/sso\/callback/);
  const opener = await tab.evaluate(() => window.opener === null);
  await tab.close();
  return opener;
}

try {
  await page.goto(APP);
  await page.getByLabel("Lock password", { exact: true }).fill("lock-pass-123");
  await page.getByLabel("Repeat the lock password").fill("lock-pass-123");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByText("No hosts yet").waitFor();
  const server = await serverUrl();

  // 1. A new identity: the provider verifies the email and the form switches to creating an account.
  await identity({ email, sub: `sub-${stamp}`, name: "SSO E2E" });
  await page.getByRole("button", { name: "Account", exact: true }).click();
  await page.getByRole("menuitem", { name: /Sign in/ }).click();
  let dialog = page.getByRole("dialog");
  check(await continueWithDev(dialog), "the provider's tab has no handle on the app");
  await dialog.getByText(email).waitFor();
  check(await dialog.getByRole("button", { name: "Create account" }).isVisible(), "a new identity is asked to create an account");
  await dialog.locator("input[type=password]").fill(accountPassword);
  await dialog.getByRole("button", { name: "Create account" }).click();
  await page.getByRole("button", { name: "I have stored it safely" }).click();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Close settings" }).click();
  let status = await invoke("account_status");
  check(status.ok && status.v.account?.email === email, "account created through single sign-on", status);

  // 2. Sign out, then the same identity signs in: the form asks for the Labterm password only.
  await invoke("account_sign_out");
  await page.getByRole("button", { name: "Account", exact: true }).click();
  await page.getByRole("menuitem", { name: /Sign in/ }).click();
  dialog = page.getByRole("dialog");
  await continueWithDev(dialog);
  await dialog.getByText(email).waitFor();
  await dialog.locator("input[type=password]").fill(accountPassword);
  await dialog.getByRole("button", { name: "Sign in", exact: true }).click();
  await dialog.waitFor({ state: "hidden" }).catch(() => {});
  status = await invoke("account_status");
  check(status.ok && status.v.account?.email === email, "signed in again through single sign-on", status);
  await invoke("account_sign_out");

  // 3. Commands directly: the verified session only goes with the same email.
  const unknown = await invoke("account_sso_start", { form: { serverUrl: server, provider: "nope" } });
  check(!unknown.ok && unknown.e.kind === "invalid", "an unknown provider is refused", unknown);

  const run = async () => {
    const tab = page.waitForEvent("popup");
    const started = await invoke("account_sso_start", { form: { serverUrl: server, provider: "dev" } });
    const t = await tab;
    await t.waitForURL(/\/auth\/sso\/callback/);
    await t.close();
    let out;
    for (let i = 0; i < 20; i++) {
      out = await invoke("account_sso_poll");
      if (!out.ok || out.v.step !== "pending") break;
      await page.waitForTimeout(250);
    }
    return { started, out };
  };
  let r = await run();
  check(r.started.ok && r.out.ok && r.out.v.step === "loginRequired" && r.out.v.email === email, "a known identity needs a login", r);
  const again = await invoke("account_sso_poll");
  check(again.ok && again.v.step === "loginRequired", "the outcome is kept for the form", again);
  const other = await invoke("account_login", {
    form: { serverUrl: server, email: `other-${stamp}@example.com`, password: accountPassword, sso: true },
  });
  check(!other.ok && /does not match/.test(other.e.message), "a different email is refused", other);
  const dropped = await invoke("account_sso_poll");
  check(!dropped.ok && /no single sign-on/.test(dropped.e.message), "a mismatch drops the flow", dropped);

  // 4. A cancelled flow can't be used.
  r = await run();
  await invoke("account_sso_cancel");
  const late = await invoke("account_login", { form: { serverUrl: server, email, password: accountPassword, sso: true } });
  check(!late.ok && /no single sign-on/.test(late.e.message), "a cancelled flow can't sign in", late);

  // 5. The Labterm password is still checked, and the server takes the verified session once.
  r = await run();
  const wrong = await invoke("account_login", { form: { serverUrl: server, email, password: "not-the-password", sso: true } });
  check(!wrong.ok && wrong.e.kind === "invalid_credentials", "the Labterm password is still checked", wrong);
  const reuse = await invoke("account_login", { form: { serverUrl: server, email, password: accountPassword, sso: true } });
  check(!reuse.ok && /no single sign-on/.test(reuse.e.message), "a used flow can't be tried again", reuse);
  r = await run();
  const ok = await invoke("account_login", { form: { serverUrl: server, email, password: accountPassword, sso: true } });
  check(ok.ok && ok.v.step === "done", "a new single sign-on and the right password sign in", ok);
} catch (e) {
  console.log("FAIL", e.message);
  if (process.env.HATCH_E2E_SHOT) await page.screenshot({ path: process.env.HATCH_E2E_SHOT });
  failed++;
}
await browser.close();
console.log(failed ? `${failed} check(s) failed` : "all checks passed");
process.exit(failed ? 1 : 0);
