// Signing in to the Labterm server with a security key from Labterm Web, in headless Chromium
// with a virtual authenticator (a key with a PIN, as account sign-in asks for user verification).
// Needs a Labterm server and the built app (see README.md, "Security key sign-in"), then
//   node apps/web/e2e/security-key-signin.mjs
// It creates an account, adds the key to it through the server's own WebAuthn endpoints (the web
// app has no settings page for that yet), signs out, signs in again with the key, and checks that
// a key the account doesn't know is refused.
import { execSync } from "node:child_process";
import { createRequire } from "node:module";

// Playwright from the machine (npm i -g playwright), like app.mjs.
const require = createRequire(`${execSync("npm root -g").toString().trim()}/`);
const { chromium } = require("playwright");
const APP = process.env.HATCH_E2E_APP ?? "http://localhost:5173/";
const SERVER = process.env.HATCH_E2E_SERVER ?? "http://127.0.0.1:8080";

const email = `key-${Date.now()}@example.com`;
const accountPassword = "account-pass-1234";

let failed = 0;
const check = (ok, what) => {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
  if (!ok) failed++;
};

const browser = await chromium.launch();
const page = await (
  await browser.newContext({ viewport: { width: 1280, height: 800 } })
).newPage();
page.on("pageerror", (e) => console.log("pageerror:", e.message));
const cdp = await page.context().newCDPSession(page);
await cdp.send("WebAuthn.enable");
const addKey = async () =>
  (
    await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        ctap2Version: "ctap2_1",
        transport: "usb",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    })
  ).authenticatorId;

// The app's bearer token, read off its own requests to the server.
let token = null;
page.on("request", (r) => {
  const auth = r.headers()["authorization"];
  if (r.url().startsWith(SERVER) && auth?.startsWith("Bearer "))
    token = auth.slice(7);
});
const invoke = (cmd, args = {}) =>
  page.evaluate(
    ([c, a]) =>
      window.__TAURI_INTERNALS__.invoke(c, a).then(
        (v) => ({ ok: true, v }),
        (e) => ({
          ok: false,
          e: { kind: e?.kind, message: e?.message ?? String(e) },
        }),
      ),
    [cmd, args],
  );

async function openSignIn() {
  await page.getByRole("button", { name: "Account", exact: true }).click();
  await page.getByRole("menuitem", { name: /Sign in/ }).click();
  return page.getByRole("dialog");
}

try {
  await page.goto(APP);
  await page.getByLabel("Lock password", { exact: true }).fill("lock-pass-123");
  await page.getByLabel("Repeat the lock password").fill("lock-pass-123");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByText("No hosts yet").waitFor();

  const signUp = await openSignIn();
  await signUp.getByRole("button", { name: "Create a free account" }).click();
  const boxes = signUp.getByRole("textbox"); // server (preset from config.json), email, name, password
  await boxes.nth(1).fill(email);
  await boxes.nth(2).fill("Key E2E");
  await boxes.nth(3).fill(accountPassword);
  await signUp.getByRole("button", { name: "Create account" }).click();
  await page.getByRole("button", { name: "I have stored it safely" }).click();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Close settings" }).click();
  await invoke("account_profile");
  check(!!token, "account created");

  // Enrol the key, as the server's account page does.
  const key = await addKey();
  const enrolled = await page.evaluate(
    async ([server, bearer]) => {
      const b64u = (b) =>
        btoa(String.fromCharCode(...new Uint8Array(b)))
          .replace(/\+/g, "-")
          .replace(/\//g, "_")
          .replace(/=+$/, "");
      const unb64u = (s) =>
        Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) =>
          c.charCodeAt(0),
        );
      const api = (path, body) =>
        fetch(`${server}/api/v1/${path}`, {
          method: "POST",
          headers: {
            authorization: `Bearer ${bearer}`,
            "content-type": "application/json",
          },
          body: JSON.stringify(body ?? {}),
        }).then(async (r) => ({
          status: r.status,
          body: await r.json().catch(() => null),
        }));
      const start = await api("account/mfa/webauthn/register/start");
      if (start.status !== 200) return start;
      const pk = start.body.publicKey;
      const cred = await navigator.credentials.create({
        publicKey: {
          ...pk,
          challenge: unb64u(pk.challenge),
          user: { ...pk.user, id: unb64u(pk.user.id) },
          excludeCredentials: (pk.excludeCredentials ?? []).map((c) => ({
            ...c,
            id: unb64u(c.id),
          })),
        },
      });
      return api("account/mfa/webauthn/register/finish", {
        name: "YubiKey (virtual)",
        credential: {
          id: cred.id,
          rawId: b64u(cred.rawId),
          type: cred.type,
          response: {
            attestationObject: b64u(cred.response.attestationObject),
            clientDataJSON: b64u(cred.response.clientDataJSON),
          },
          extensions: {},
        },
      });
    },
    [SERVER, token],
  );
  check(
    enrolled.status === 200,
    `key added to the account (${JSON.stringify(enrolled)})`,
  );

  await invoke("account_sign_out");

  // Sign in again: password, then the key.
  let dialog = await openSignIn();
  await dialog.getByRole("textbox").nth(1).fill(email);
  await dialog.getByRole("textbox").nth(2).fill(accountPassword);
  await dialog.getByRole("button", { name: "Sign in", exact: true }).click();
  const useKey = dialog.getByRole("button", { name: "Use security key" });
  await useKey.waitFor({ timeout: 20_000 });
  check(true, "sign-in asks for the security key first");

  // A key the account doesn't know: the browser finds no credential and the sign-in stays open.
  await cdp.send("WebAuthn.setAutomaticPresenceSimulation", {
    authenticatorId: key,
    enabled: false,
  });
  const stranger = await addKey();
  const refused = await (async () => {
    const options = await invoke("account_webauthn_challenge");
    if (!options.ok) return options;
    return invoke("account_security_key_assert", {
      options: options.v,
      pin: null,
    });
  })();
  check(!refused.ok, `an unknown key is refused (${refused.e?.kind})`);
  await cdp.send("WebAuthn.removeVirtualAuthenticator", {
    authenticatorId: stranger,
  });
  await cdp.send("WebAuthn.setAutomaticPresenceSimulation", {
    authenticatorId: key,
    enabled: true,
  });

  await useKey.click();
  await dialog
    .getByRole("button", { name: "Sign out" })
    .waitFor({ timeout: 20_000 });
  check(true, "signed in with the security key");
  const status = await invoke("account_status");
  check(
    status.ok && status.v?.account?.email === email,
    "the account is the one we made",
  );
  await page.screenshot({ path: "/tmp/hatch-e2e-security-key.png" });
} catch (e) {
  console.log("FAIL", e.message);
  await page
    .screenshot({ path: "/tmp/hatch-e2e-security-key-fail.png" })
    .catch(() => {});
  failed++;
} finally {
  await browser.close();
}
console.log(failed ? `${failed} failed` : "all passed");
process.exit(failed ? 1 : 0);
