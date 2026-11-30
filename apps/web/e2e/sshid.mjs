// SSH ID in Labterm Web, in headless Chromium against a Labterm server: claim a handle, publish this
// browser's device keys (through the re-authentication the server asks for), check the public
// provisioning URL, add and remove a public key, add a security key with a virtual authenticator,
// rotate, delete, and check that sign-out forgets the device keys.
// Needs a Labterm server and the built app (see README.md, "SSH ID"), then
//   node apps/web/e2e/sshid.mjs
import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(`${execSync("npm root -g").toString().trim()}/`);
const { chromium } = require("playwright");
const APP = process.env.HATCH_E2E_APP ?? "http://localhost:5173/";

const stamp = Date.now().toString(36);
const email = `sshid-${stamp}@example.com`;
const accountPassword = "account-pass-1234";
const handle = `e2e-${stamp}`;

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
const cdp = await page.context().newCDPSession(page);
await cdp.send("WebAuthn.enable");

const invoke = (cmd, args = {}) =>
  page.evaluate(
    ([c, a]) =>
      window.__TAURI_INTERNALS__.invoke(c, a).then(
        (v) => ({ ok: true, v }),
        (e) => ({ ok: false, e: { kind: e?.kind, message: e?.message ?? String(e) } }),
      ),
    [cmd, args],
  );
// The default URL serves Ed25519 keys only; `/all` lists every type.
const provisioned = async (url) => (await fetch(`${url}/all`)).text();
const blob = (line) => line.trim().split(/\s+/).slice(0, 2).join(" ");

try {
  await page.goto(APP);
  await page.getByLabel("Lock password", { exact: true }).fill("lock-pass-123");
  await page.getByLabel("Repeat the lock password").fill("lock-pass-123");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByText("No hosts yet").waitFor();

  await page.getByRole("button", { name: "Account", exact: true }).click();
  await page.getByRole("menuitem", { name: /Sign in/ }).click();
  const signUp = page.getByRole("dialog");
  await signUp.getByRole("button", { name: "Create a free account" }).click();
  const boxes = signUp.getByRole("textbox"); // server (preset from config.json), email, name, password
  await boxes.nth(1).fill(email);
  await boxes.nth(2).fill("SSH ID E2E");
  await boxes.nth(3).fill(accountPassword);
  await signUp.getByRole("button", { name: "Create account" }).click();
  await page.getByRole("button", { name: "I have stored it safely" }).click();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Close settings" }).click();

  // 1. Nothing claimed yet: a handle is suggested from the display name.
  let v = await invoke("sshid_view");
  check(v.ok && v.v.signedIn && v.v.profile === null, "no SSH ID yet", v);
  check(v.v?.suggestedHandle === "ssh-id-e2e", "handle suggested from the display name", v.v);
  check((await invoke("sshid_create", { handle: "x" })).e?.kind === "invalid", "a short handle is refused");

  // 2. Claim the handle: three device keys are made in this browser.
  v = await invoke("sshid_create", { handle });
  check(v.ok && v.v.profile?.handle === handle, "handle claimed", v);
  const types = (v.v?.deviceKeys ?? []).map((k) => k.keyType).sort();
  check(types.join() === "ecdsa,ed25519,rsa", "Ed25519, ECDSA and RSA device keys made", types);

  // 3. Publishing is a sensitive change: re-authenticate, then publish.
  const wrong = await invoke("account_reauth_start", { password: "not-the-password" });
  check(!wrong.ok && wrong.e.kind === "invalid_credentials", "re-auth with a wrong password is refused", wrong);
  const re = await invoke("account_reauth_start", { password: accountPassword });
  check(re.ok && re.v.step === "done", "re-auth with the password", re);
  v = await invoke("sshid_publish");
  check(v.ok && v.v.deviceKeys.every((k) => k.published), "device keys published", v);
  const url = v.v?.profile?.url;
  let lines = await provisioned(url);
  check(
    v.v.deviceKeys.every((k) => lines.includes(blob(k.publicKey))),
    "the provisioning URL lists this browser's keys",
    lines,
  );
  check(v.v.provisionCommand === `curl -fs ${url} >> ~/.ssh/authorized_keys`, "provision command shown");

  // 4. A public key from elsewhere, then removed.
  const outside = (() => {
    const f = `/tmp/hatch-e2e-sshid-${stamp}`;
    execSync(`ssh-keygen -q -t ed25519 -N "" -C outside -f ${f}`);
    return readFileSync(`${f}.pub`, "utf8").trim();
  })();
  v = await invoke("sshid_add_public_key", { label: "Laptop", publicKey: outside });
  const added = v.v?.profile?.keys.find((k) => blob(k.public_key) === blob(outside));
  check(v.ok && !!added, "public key added", v);
  v = await invoke("sshid_remove_key", { id: added?.id });
  check(v.ok && !v.v.profile.keys.some((k) => blob(k.public_key) === blob(outside)), "public key removed", v);

  // 5. A security key made with the browser's dialog (virtual authenticator).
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
  });
  v = await invoke("sshid_add_fido2", {
    form: { label: "YubiKey", algorithm: "ecdsa_p256", resident: false, userVerification: false },
  });
  const sk = v.v?.profile?.keys.find((k) => k.key_type === "ecdsa_sk");
  check(v.ok && !!sk, "security key added as ECDSA-SK", v);
  const keysList = await invoke("keys_list", { vaultId: null });
  check(
    keysList.ok && keysList.v.some((k) => k.label === "YubiKey"),
    "the security key is kept in the vault",
    keysList,
  );
  const ed = await invoke("sshid_add_fido2", { form: { label: "Ed", algorithm: "ed25519" } });
  check(!ed.ok && ed.e.kind === "unsupported", "Ed25519-SK is refused in the browser", ed);

  // 6. Rotate: new device keys replace the old ones on the server.
  const before = v.v.deviceKeys.map((k) => k.fingerprint);
  v = await invoke("sshid_rotate");
  check(
    v.ok && v.v.deviceKeys.every((k) => k.published && !before.includes(k.fingerprint)),
    "rotated keys are new and published",
    v,
  );
  lines = await provisioned(url);
  check(
    v.v.deviceKeys.every((k) => lines.includes(blob(k.publicKey))) && lines.includes(blob(sk.public_key)),
    "the provisioning URL lists the new keys and the security key",
  );

  // 7. Device revoke: this browser can't revoke itself.
  const me = (await invoke("account_status")).v.account.deviceId;
  const self = await invoke("account_device_revoke", { id: me });
  check(!self.ok && self.e.kind === "invalid", "revoking this browser asks for sign out instead", self);

  // 8. Delete the SSH ID: the security key goes from the vault too.
  v = await invoke("sshid_delete");
  check(v.ok && v.v.profile === null && v.v.deviceKeys.length === 0, "SSH ID deleted", v);
  const after = await invoke("keys_list", { vaultId: null });
  check(after.ok && !after.v.some((k) => k.label === "YubiKey"), "the SSH ID's security key is gone");
  check((await fetch(url)).status === 404, "the provisioning URL is gone");

  // 9. A new SSH ID, then sign-out: this browser's device keys go with the session.
  await invoke("sshid_create", { handle: `${handle}-2` });
  await invoke("account_sign_out");
  v = await invoke("sshid_view");
  check(v.ok && !v.v.signedIn && v.v.deviceKeys.length === 0, "sign-out forgets the device keys", v);
} catch (e) {
  console.log("FAIL", e.message);
  failed++;
}
await browser.close();
console.log(failed ? `${failed} check(s) failed` : "all checks passed");
process.exit(failed ? 1 : 0);
