// Jump hosts in labterm-web-wasm, in headless Chromium against two local sshd: the "relay" (a
// Playwright WebSocket route piping to TCP) only ever reaches the jump host, and the target is
// reached through a direct-tcpip channel of it. Checks a shell command and SFTP through the chain,
// that each leg's host key is checked against its own pins before anything is sent, and that a
// jump host refusing to forward stops the connection.
//
// Needs the wasm module and an OpenSSH server (run as root, it starts its own sshd):
//   ./apps/web/build-wasm.sh /tmp/hatch-e2e/pkg
//   node apps/web/e2e/jump-hosts.mjs /tmp/hatch-e2e/pkg
import { execFileSync, execSync, spawn } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import net from "node:net";
import { join, resolve } from "node:path";
import { userInfo } from "node:os";

const require = createRequire(`${execSync("npm root -g").toString().trim()}/`);
const { chromium } = require("playwright");

const PKG = resolve(process.argv[2] ?? "/tmp/hatch-e2e/pkg");
const DIR = process.env.HATCH_E2E_JUMP_DIR ?? "/tmp/hatch-e2e/jump";
const SSHD = process.env.HATCH_E2E_SSHD ?? "/usr/sbin/sshd";
const USER = userInfo().username;
const JUMP = { host: "127.0.0.1", port: 2201 };
const TARGET = { host: "127.0.0.1", port: 2202 };
const NOT_FORWARDED = { host: "127.0.0.1", port: 2203 };

rmSync(DIR, { recursive: true, force: true });
mkdirSync(DIR, { recursive: true });
mkdirSync("/run/sshd", { recursive: true });
const keygen = (file) =>
  execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "", "-f", file]);
keygen(join(DIR, "client"));
writeFileSync(join(DIR, "authorized_keys"), readFileSync(join(DIR, "client.pub")));

const servers = [];
function sshd(name, port, extra) {
  const key = join(DIR, `${name}_host`);
  keygen(key);
  const conf = join(DIR, `${name}.conf`);
  writeFileSync(
    conf,
    [
      `Port ${port}`,
      "ListenAddress 127.0.0.1",
      `HostKey ${key}`,
      `PidFile ${join(DIR, `${name}.pid`)}`,
      `AuthorizedKeysFile ${join(DIR, "authorized_keys")}`,
      "StrictModes no",
      "UsePAM no",
      "PasswordAuthentication no",
      "KbdInteractiveAuthentication no",
      "PermitRootLogin prohibit-password",
      "LogLevel VERBOSE",
      "Subsystem sftp internal-sftp",
      ...extra,
    ].join("\n") + "\n",
  );
  const log = join(DIR, `${name}.log`);
  servers.push(spawn(SSHD, ["-D", "-e", "-f", conf, "-E", log], { stdio: "inherit" }));
  const [type, blob] = readFileSync(`${key}.pub`, "utf8").trim().split(/\s+/);
  return { log, type, blob };
}
const jumpKey = sshd("jump", JUMP.port, [
  "AllowTcpForwarding yes",
  `PermitOpen ${TARGET.host}:${TARGET.port}`,
]);
const targetKey = sshd("target", TARGET.port, ["AllowTcpForwarding no"]);
await new Promise((r) => setTimeout(r, 700));

const pin = (where, k) => ({
  hostname: where.port === 22 ? where.host : `[${where.host}]:${where.port}`,
  keyType: k.type,
  publicKey: k.blob,
  fingerprint: "",
});
const auth = [{ type: "publicKey", privateKey: readFileSync(join(DIR, "client"), "utf8") }];
const hop = (pins) => ({ ...JUMP, username: USER, knownHosts: pins, auth });
const target = (where, pins, hops) => ({
  url: "ws://relay.invalid/v1/connect?ticket=test",
  host: where.host,
  port: where.port,
  username: USER,
  knownHosts: pins,
  auth,
  hops,
});

// The page: the wasm module from PKG, nothing else.
const http = createServer((req, res) => {
  const path = new URL(req.url, "http://x").pathname;
  if (path === "/") {
    res.writeHead(200, { "content-type": "text/html" });
    return res.end("<!doctype html><title>jump hosts</title>");
  }
  try {
    const body = readFileSync(join(PKG, path.replace(/^\//, "").replace(/\.\./g, "")));
    const type = path.endsWith(".wasm") ? "application/wasm" : "text/javascript";
    res.writeHead(200, { "content-type": type });
    res.end(body);
  } catch {
    res.writeHead(404);
    res.end();
  }
});
await new Promise((r) => http.listen(0, "127.0.0.1", r));
const base = `http://127.0.0.1:${http.address().port}/`;

const browser = await chromium.launch();
const page = await browser.newPage();
page.on("pageerror", (e) => console.log("pageerror:", e.message));
let relayDials = 0;
// The relay: whatever the ticket, it dials the jump host only.
await page.routeWebSocket(/\/v1\/connect/, (ws) => {
  relayDials++;
  const tcp = net.connect(JUMP);
  ws.onMessage((m) => tcp.write(typeof m === "string" ? Buffer.from(m) : m));
  tcp.on("data", (d) => ws.send(d));
  tcp.on("close", () => ws.close());
  tcp.on("error", () => ws.close());
  ws.onClose(() => tcp.destroy());
});
await page.goto(base);
await page.evaluate(async () => {
  const m = await import("/hatch_wasm.js");
  await m.default({ module_or_path: "/hatch_wasm_bg.wasm" });
  window.w = m;
});

/** Runs `command` through the options; resolves to {out, code, events} or {error}. */
const run = (options, command) =>
  page.evaluate(
    ({ options, command }) =>
      new Promise((done) => {
        let out = "";
        let code = null;
        const events = [];
        const dec = new TextDecoder();
        window.w
          .connect(
            { ...options, command },
            (e) => {
              if (e.type === "data") out += dec.decode(e.data);
              else events.push({ type: e.type, phase: e.phase, hop: e.hop });
              if (e.type === "exit") code = e.code;
              if (e.type === "closed") done({ out, code, events });
            },
            null,
          )
          .catch((error) => done({ error }));
      }),
    { options, command },
  );

let failed = 0;
const check = (ok, what, detail) => {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
  if (!ok) {
    failed++;
    if (detail !== undefined) console.log("     ", JSON.stringify(detail));
  }
};
const logOf = (f) => readFileSync(f, "utf8");

const good = target(TARGET, [pin(TARGET, targetKey)], [hop([pin(JUMP, jumpKey)])]);

// 1. A command on the target, through the jump host.
const r1 = await run(good, 'echo "via=$SSH_CONNECTION"');
check(
  r1.code === 0 && /via=127\.0\.0\.1 \d+ 127\.0\.0\.1 2202/.test(r1.out),
  "command runs on the target through the jump host",
  r1,
);
check(
  (r1.events ?? []).some((e) => e.phase === "host_key" && e.hop === `${USER}@127.0.0.1:2201`) &&
    (r1.events ?? []).some((e) => e.phase === "host_key" && !e.hop),
  "progress names the jump host leg and the target leg",
  r1.events,
);
check(/Accepted publickey/.test(logOf(jumpKey.log)), "jump host saw a key sign-in");

// 2. SFTP through the chain.
const sftp = await page.evaluate(async (o) => {
  try {
    const s = await window.w.connectSftp(o, () => undefined, null);
    const home = await s.home();
    await s.close();
    return { home };
  } catch (error) {
    return { error };
  }
}, good);
check(
  typeof sftp.home === "string" && sftp.home.startsWith("/"),
  "SFTP opens through the jump host",
  sftp,
);

// 3. The target's key does not match its pin: refused before any sign-in on the target.
const targetSignIns = () => (logOf(targetKey.log).match(/Accepted|Failed|Postponed/g) ?? []).length;
const before = targetSignIns();
const r3 = await run(target(TARGET, [pin(TARGET, jumpKey)], [hop([pin(JUMP, jumpKey)])]), "true");
check(
  r3.error?.kind === "host_key" &&
    r3.error.verdict?.status === "changed" &&
    r3.error.verdict.new?.host === "[127.0.0.1]:2202",
  "a changed target key is refused",
  r3,
);
await new Promise((r) => setTimeout(r, 300));
check(targetSignIns() === before, "nothing was offered to the target with the wrong key");

// 4. The jump host is not pinned: refused, and its pin is not taken from the target's list.
const jumpSignIns = () => (logOf(jumpKey.log).match(/Accepted|Failed|Postponed/g) ?? []).length;
const beforeJump = jumpSignIns();
const r4 = await run(
  target(TARGET, [pin(TARGET, targetKey), pin(JUMP, jumpKey)], [hop([])]),
  "true",
);
check(
  r4.error?.kind === "host_key" &&
    r4.error.verdict?.status === "unknown" &&
    r4.error.verdict.key?.host === "[127.0.0.1]:2201",
  "an unpinned jump host is refused",
  r4,
);
await new Promise((r) => setTimeout(r, 300));
check(jumpSignIns() === beforeJump, "nothing was offered to the unpinned jump host");

// 5. The jump host refuses to forward to this address.
const r5 = await run(target(NOT_FORWARDED, [], [hop([pin(JUMP, jumpKey)])]), "true");
check(
  r5.error?.kind === "transport" && /could not open 127\.0\.0\.1:2203/.test(r5.error.message ?? ""),
  "a refused forward stops the connection",
  r5,
);

// 6. Without hops it is still a direct connection: the relay's peer must be the target itself.
const r6 = await run(target(JUMP, [pin(JUMP, jumpKey)], []), 'echo "direct=$SSH_CONNECTION"');
check(
  r6.code === 0 && /direct=127\.0\.0\.1 \d+ 127\.0\.0\.1 2201/.test(r6.out),
  "a host without hops still connects directly",
  r6,
);
check(relayDials >= 6, "every connection went through the relay route", relayDials);

await browser.close();
http.close();
for (const s of servers) s.kill();
console.log(failed ? `${failed} check(s) failed` : "all checks passed");
process.exit(failed ? 1 : 0);
