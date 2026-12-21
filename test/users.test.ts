// Users, roles, password and OAuth sign-in, device ownership and the audit log, against a fake OpenID Connect provider.
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { createSign, generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";

const ROOT = new URL("..", import.meta.url).pathname;
const tmp = mkdtempSync(join(tmpdir(), "fleet-users-"));
const CLIENT = "fleet-client-id";
const ADMIN = "boss@example.com";
const DEV = "dev@example.com";
const OTHER = "other-dev@example.com";
const PW = "correct horse battery";

const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: "jwk" }), kid: "k1", use: "sig" };
let issuer = "";
/** What the fake provider puts in the next ID token. */
let next: { email: string; aud?: string; iss?: string; email_verified?: boolean } = { email: ADMIN };
const codes = new Map<string, string>();

function idToken(claims: Record<string, unknown>) {
  const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const head = enc({ alg: "RS256", kid: "k1", typ: "JWT" });
  const body = enc(claims);
  return `${head}.${body}.${createSign("RSA-SHA256").update(`${head}.${body}`).sign(privateKey).toString("base64url")}`;
}

let idp: Server;
let hub: ChildProcess;
let hubUrl = "";

before(async () => {
  idp = createServer(async (req, res) => {
    const url = new URL(req.url!, "http://x");
    const json = (o: unknown, status = 200) => { res.writeHead(status, { "Content-Type": "application/json" }); res.end(JSON.stringify(o)); };
    if (url.pathname === "/.well-known/openid-configuration") {
      return json({ issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token`, jwks_uri: `${issuer}/keys` });
    }
    if (url.pathname === "/keys") return json({ keys: [jwk] });
    if (url.pathname === "/token") {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const form = new URLSearchParams(Buffer.concat(chunks).toString());
      const nonce = codes.get(form.get("code") ?? "");
      if (nonce === undefined || form.get("client_secret") !== "s3cret") return json({ error: "invalid_grant" }, 400);
      const now = Math.floor(Date.now() / 1000);
      return json({
        id_token: idToken({
          iss: next.iss ?? issuer, aud: next.aud ?? CLIENT, sub: `sub-${next.email}`, exp: now + 3600, nonce,
          email: next.email, name: next.email.split("@")[0], ...(next.email_verified === undefined ? {} : { email_verified: next.email_verified }),
        }),
      });
    }
    res.writeHead(404).end();
  });
  await new Promise<void>((r) => idp.listen(0, "127.0.0.1", r));
  issuer = `http://127.0.0.1:${(idp.address() as AddressInfo).port}`;
  const probe = createServer();
  await new Promise<void>((r) => probe.listen(0, "127.0.0.1", r));
  const port = (probe.address() as AddressInfo).port;
  await new Promise((r) => probe.close(r));
  hubUrl = `http://127.0.0.1:${port}`;
  hub = spawn(process.execPath, [join(ROOT, "src/hub/main.ts")], {
    env: { ...process.env, PORT: String(port), HOST: "127.0.0.1", FLEET_DATA_DIR: join(tmp, "hub"), FLEET_PUBLIC_URL: hubUrl, FLEET_API_BASE: issuer },
    stdio: ["ignore", "pipe", "inherit"],
  });
  await new Promise<void>((resolve) => hub.stdout!.on("data", (d: Buffer) => /listening on/.test(d.toString()) && resolve()));
});

after(async () => {
  const exited = new Promise((r) => hub?.once("exit", r));
  hub?.kill();
  await exited;
  idp?.close();
  rmSync(tmp, { recursive: true, force: true });
});

const sessionFrom = (res: Response) => (res.headers.getSetCookie?.() ?? []).find((c) => c.startsWith("fleet_session="))?.split(";")[0];

async function login(email: string, password = PW): Promise<string | undefined> {
  const res = await fetch(`${hubUrl}/api/auth/login`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, password }) });
  return res.ok ? sessionFrom(res) : undefined;
}

/** Runs the browser side of OAuth sign-in; returns where the hub sent us and the session cookie, if any. */
async function oauthSignIn(claims: typeof next, opts: { sameBrowser?: boolean } = {}) {
  next = claims;
  const start = await fetch(`${hubUrl}/auth/oauth/start`, { redirect: "manual" });
  assert.equal(start.status, 302);
  const authorize = new URL(start.headers.get("location")!);
  assert.equal(authorize.origin + authorize.pathname, `${issuer}/authorize`);
  assert.equal(authorize.searchParams.get("redirect_uri"), `${hubUrl}/auth/oauth/callback`);
  assert.equal(authorize.searchParams.get("code_challenge_method"), "S256");
  const code = `code-${Math.random()}`;
  codes.set(code, authorize.searchParams.get("nonce")!);
  const cb = await fetch(`${hubUrl}/auth/oauth/callback?code=${code}&state=${authorize.searchParams.get("state")}`, {
    redirect: "manual",
    headers: opts.sameBrowser === false ? {} : { cookie: start.headers.get("set-cookie")!.split(";")[0]! },
  });
  return { location: cb.headers.get("location")!, session: sessionFrom(cb) };
}

async function call(session: string | undefined, path: string, body?: unknown, method?: string) {
  const res = await fetch(`${hubUrl}${path}`, {
    method: method ?? (body ? "POST" : "GET"),
    headers: { "Content-Type": "application/json", ...(session ? { cookie: session } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, json: (await res.json()) as any };
}

async function enroll(session: string, hostname: string, extra: Record<string, unknown> = {}) {
  const { json } = await call(session, "/api/enrollments", extra);
  const r = await call(undefined, "/api/agent/enroll", { code: json.code, hostname, machineKey: `mk-${hostname}`, platform: "darwin" });
  assert.equal(r.status, 200, JSON.stringify(r.json));
  return r.json as { deviceId: string; deviceToken: string };
}

let admin: string;
let dev: string;
let devDevice: { deviceId: string; deviceToken: string };
let adminDevice: { deviceId: string; deviceToken: string };

test("first run: setup creates the superadmin, once, with email and password", async () => {
  const status = await call(undefined, "/api/auth/status");
  assert.equal(status.json.setupRequired, true);
  assert.equal(status.json.oauth, null);
  assert.equal((await call(undefined, "/api/auth/setup", { email: ADMIN, password: "short" })).status, 400);
  assert.equal((await call(undefined, "/api/auth/setup", { password: PW })).status, 400);
  const res = await fetch(`${hubUrl}/api/auth/setup`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "Boss@Example.com", name: "Boss", password: PW }) });
  assert.equal(res.status, 200);
  admin = sessionFrom(res)!;
  assert.equal((await call(admin, "/api/auth/status")).json.role, "superadmin");
  assert.equal((await call(undefined, "/api/auth/setup", { email: "late@example.com", password: PW })).status, 409);
  assert.equal((await call(undefined, "/api/auth/status")).json.setupRequired, false);
});

test("someone not added as a user can't sign in", async () => {
  assert.equal(await login(DEV), undefined);
  assert.equal(await login(ADMIN, "wrong password!"), undefined);
});

test("a superadmin adds a user with a password, who can then sign in as a user", async () => {
  assert.equal((await call(admin, "/api/users", { email: DEV, role: "user" })).status, 400, "password is required");
  const added = await call(admin, "/api/users", { email: "Dev@example.com", role: "user", password: PW });
  assert.equal(added.status, 200);
  assert.equal(added.json.user.email, DEV);
  assert.equal(added.json.user.passwordHash, undefined, "never send the hash");
  assert.equal(added.json.user.hasPassword, true);
  assert.equal((await call(admin, "/api/users", { email: DEV, password: PW })).status, 409);
  await call(admin, "/api/users", { email: OTHER, role: "user", password: PW });
  dev = (await login(DEV))!;
  assert.ok(dev);
  assert.equal((await call(dev, "/api/auth/status")).json.role, "user");
  const listed = (await call(admin, "/api/users")).json.users as any[];
  assert.ok(listed.every((u) => u.passwordHash === undefined));
});

test("users change their own password with the current one", async () => {
  assert.equal((await call(dev, "/api/auth/password", { currentPassword: "nope nope nope", newPassword: "another long one" })).status, 401);
  assert.equal((await call(dev, "/api/auth/password", { currentPassword: PW, newPassword: "short" })).status, 400);
  assert.equal((await call(dev, "/api/auth/password", { currentPassword: PW, newPassword: "another long one" })).status, 200);
  assert.equal(await login(DEV), undefined);
  assert.ok(await login(DEV, "another long one"));
  // A superadmin resets it.
  assert.equal((await call(admin, `/api/users/${encodeURIComponent(DEV)}`, { password: PW }, "PATCH")).status, 200);
  dev = (await login(DEV))!;
  assert.ok(dev);
});

test("users can't manage users, accounts, rules or sign-in settings", async () => {
  assert.equal((await call(dev, "/api/users")).status, 403);
  assert.equal((await call(dev, "/api/users", { email: "x@example.com" })).status, 403);
  assert.equal((await call(dev, "/api/settings", { switchThreshold: 50 }, "PATCH")).status, 403);
  assert.equal((await call(dev, "/api/accounts/login/start", {})).status, 403);
  assert.equal((await call(dev, "/api/auth/config")).status, 403);
  assert.equal((await call(dev, "/api/auth/config", { oauth: null }, "PUT")).status, 403);
});

test("a dev's device belongs to them and is the only one they see", async () => {
  devDevice = await enroll(dev, "dev-mac");
  adminDevice = await enroll(admin, "admin-mac");
  const devState = await call(dev, "/api/state");
  assert.deepEqual(devState.json.devices.map((d: any) => d.id), [devDevice.deviceId]);
  assert.equal(devState.json.devices[0].ownerEmail, DEV);
  assert.equal(devState.json.users, undefined);
  const adminState = await call(admin, "/api/state");
  assert.equal(adminState.json.devices.length, 2);
  assert.equal(adminState.json.devices.find((d: any) => d.id === adminDevice.deviceId).ownerEmail, ADMIN);
});

test("a dev can rename and pause their own device but not pin it or touch others", async () => {
  assert.equal((await call(dev, `/api/devices/${devDevice.deviceId}`, { name: "My Mac" }, "PATCH")).status, 200);
  assert.equal((await call(dev, `/api/devices/${devDevice.deviceId}`, { enabled: false }, "PATCH")).status, 200);
  assert.equal((await call(dev, `/api/devices/${devDevice.deviceId}`, { pinnedAccountId: null }, "PATCH")).status, 403);
  assert.equal((await call(dev, `/api/devices/${devDevice.deviceId}`, { ownerEmail: OTHER }, "PATCH")).status, 403);
  assert.equal((await call(dev, `/api/devices/${adminDevice.deviceId}`, { name: "mine now" }, "PATCH")).status, 404);
  assert.equal((await call(dev, `/api/devices/${adminDevice.deviceId}`, undefined, "DELETE")).status, 404);
  assert.equal((await call(dev, `/api/devices/${devDevice.deviceId}/reassign`, {})).status, 403);
});

test("the audit log records who did what, and devs only see their own devices' history", async () => {
  await call(undefined, "/api/agent/sync", undefined);
  await fetch(`${hubUrl}/api/agent/sync`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${devDevice.deviceToken}` },
    body: JSON.stringify({ agentVersion: "0.2.0", lastError: "keychain locked" }),
  });
  const devLog = (await call(dev, "/api/audit")).json.events as any[];
  const actions = devLog.map((e) => e.action);
  for (const a of ["device.enrolled", "device.renamed", "device.paused", "device.first_sync", "device.error"]) {
    assert.ok(actions.includes(a), `dev log missing ${a}: ${actions.join(",")}`);
  }
  assert.ok(devLog.every((e) => e.deviceId !== adminDevice.deviceId), "dev sees another device's events");
  assert.ok(!actions.includes("user.added"), "dev sees admin user management");
  const renamed = devLog.find((e) => e.action === "device.renamed");
  assert.equal(renamed.actor, DEV);
  assert.equal(renamed.deviceName, "My Mac");

  const adminLog = (await call(admin, "/api/audit")).json.events as any[];
  assert.ok(adminLog.some((e) => e.action === "user.added" && e.detail.includes(DEV)));
  assert.ok(adminLog.some((e) => e.deviceId === adminDevice.deviceId));
  const byDevice = (await call(admin, `/api/audit?deviceId=${adminDevice.deviceId}`)).json.events as any[];
  assert.ok(byDevice.length > 0 && byDevice.every((e) => e.deviceId === adminDevice.deviceId));
});

test("usage: devs see only their own devices; admins see everyone", async () => {
  const hour = Math.floor((Date.now() - 2 * 3_600_000) / 3_600_000) * 3_600_000;
  async function sendUsage(device: { deviceToken: string }, seq: number, model: string, input: number) {
    const response = await fetch(`${hubUrl}/api/agent/sync`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${device.deviceToken}` },
      body: JSON.stringify({ usage: { seq, buckets: [{ hour, model, turns: 2, input, output: 5, cacheWrite: 3, cacheRead: 11, sessions: ["session"] }] } }),
    });
    assert.equal(response.status, 200);
  }
  await sendUsage(devDevice, 1, "model-a", 10);
  await sendUsage(devDevice, 2, "model-b", 20);
  await sendUsage(adminDevice, 1, "model-a", 99);
  const devUsage = (await call(dev, "/api/usage?days=7")).json;
  assert.deepEqual(devUsage.devices.map((d: any) => d.id), [devDevice.deviceId]);
  assert.deepEqual(devUsage.people.map((p: any) => p.email), [DEV]);
  assert.deepEqual(devUsage.models.map((r: any) => [r.model, r.tokens, r.input, r.output, r.cacheWrite, r.cacheRead, r.turns]).sort(), [
    ["model-a", 18, 10, 5, 3, 11, 2], ["model-b", 28, 20, 5, 3, 11, 2],
  ]);
  assert.equal(devUsage.hours.reduce((sum: number, r: number[]) => sum + r[3]! + r[4]! + r[6]!, 0), 46);
  const adminUsage = (await call(admin, "/api/usage?days=7")).json;
  assert.ok(adminUsage.devices.length >= 2);
  assert.ok(adminUsage.people.some((p: any) => p.email === ADMIN && p.role === "superadmin"));
  assert.equal(adminUsage.models.find((r: any) => r.deviceId === adminDevice.deviceId).tokens, 107);
  assert.equal((await call(undefined, "/api/usage")).status, 401);
});

test("an admin can reassign a device's owner", async () => {
  assert.equal((await call(admin, `/api/devices/${devDevice.deviceId}`, { ownerEmail: OTHER }, "PATCH")).status, 200);
  assert.equal((await call(dev, "/api/state")).json.devices.length, 0);
  assert.equal((await call(admin, `/api/devices/${devDevice.deviceId}`, { ownerEmail: DEV }, "PATCH")).status, 200);
});

test("superadmins can own devices", async () => {
  // The dashboard's "Device belongs to" picker defaults to the signed-in admin.
  const code = await call(admin, "/api/enrollments", { ownerEmail: ADMIN });
  assert.equal(code.status, 200, JSON.stringify(code.json));
  const set = await call(admin, `/api/devices/${devDevice.deviceId}`, { ownerEmail: ADMIN }, "PATCH");
  assert.equal(set.status, 200, JSON.stringify(set.json));
  assert.equal((await call(admin, "/api/state")).json.devices.find((d: any) => d.id === devDevice.deviceId).ownerEmail, ADMIN);
  assert.equal((await call(admin, "/api/enrollments", { ownerEmail: "nobody@example.com" })).status, 404);
  assert.equal((await call(admin, `/api/devices/${devDevice.deviceId}`, { ownerEmail: DEV }, "PATCH")).status, 200);
});

test("disabling a user signs them out at once; removing them orphans their devices", async () => {
  assert.equal((await call(admin, `/api/users/${encodeURIComponent(DEV)}`, { enabled: false }, "PATCH")).status, 200);
  assert.equal((await call(dev, "/api/state")).status, 401);
  assert.equal(await login(DEV), undefined);
  assert.equal((await call(admin, `/api/users/${encodeURIComponent(DEV)}`, undefined, "DELETE")).status, 200);
  const device = (await call(admin, "/api/state")).json.devices.find((d: any) => d.id === devDevice.deviceId);
  assert.equal(device.ownerEmail, null);
});

test("an admin sees everyone's usage, devices and activity but can't change the fleet", async () => {
  const VIEWER = "lead@example.com";
  assert.equal((await call(admin, "/api/users", { email: VIEWER, role: "admin", password: PW })).status, 200);
  const lead = (await login(VIEWER))!;
  assert.equal((await call(lead, "/api/auth/status")).json.role, "admin");
  const st = (await call(lead, "/api/state")).json;
  assert.ok(st.devices.length >= 2, "sees every device");
  assert.ok(Array.isArray(st.users) && st.accounts !== undefined && st.settings.rebalanceMargin !== undefined);
  assert.equal((await call(lead, "/api/users")).status, 200);
  const usage = (await call(lead, "/api/usage?days=7")).json;
  assert.ok(usage.devices.length >= 2 && usage.people.length >= 3, "sees everyone's usage");
  assert.ok((await call(lead, "/api/audit")).json.events.some((e: any) => e.deviceId === adminDevice.deviceId), "sees all activity");
  // Read-only for the fleet:
  assert.equal((await call(lead, "/api/users", { email: "x@example.com", password: PW })).status, 403);
  assert.equal((await call(lead, "/api/auth/config", { oauth: null }, "PUT")).status, 403);
  assert.equal((await call(lead, `/api/users/${encodeURIComponent(DEV)}`, { role: "admin" }, "PATCH")).status, 403);
  assert.equal((await call(lead, "/api/settings", { switchThreshold: 50 }, "PATCH")).status, 403);
  assert.equal((await call(lead, "/api/accounts/login/start", {})).status, 403);
  assert.equal((await call(lead, `/api/devices/${adminDevice.deviceId}`, { name: "nope" }, "PATCH")).status, 403);
  assert.equal((await call(lead, `/api/devices/${adminDevice.deviceId}`, undefined, "DELETE")).status, 403);
  // But they manage their own devices.
  const own = await enroll(lead, "lead-mac");
  assert.equal((await call(lead, `/api/devices/${own.deviceId}`, { name: "lead-mac-2" }, "PATCH")).status, 200);
  assert.equal((await call(lead, `/api/devices/${own.deviceId}`, { pinnedAccountId: null }, "PATCH")).status, 403);
});

test("a superadmin can grant the superadmin role", async () => {
  assert.equal((await call(admin, "/api/users", { email: "co@example.com", role: "superadmin", password: PW })).status, 200);
  const co = (await login("co@example.com"))!;
  assert.equal((await call(co, "/api/auth/status")).json.role, "superadmin");
  assert.equal((await call(co, "/api/settings", { switchThreshold: 90 }, "PATCH")).status, 200);
  assert.equal((await call(admin, "/api/users", { email: "bad@example.com", role: "owner", password: PW })).status, 400);
});

test("superadmins can't lock themselves out", async () => {
  await call(admin, "/api/users", { email: "second@example.com", role: "superadmin", password: PW });
  const second = (await login("second@example.com"))!;
  assert.equal((await call(second, "/api/users/second%40example.com", { role: "user" }, "PATCH")).status, 400);
  assert.equal((await call(second, "/api/users/second%40example.com", undefined, "DELETE")).status, 400);
});

test("OAuth is off until a superadmin configures it", async () => {
  assert.equal((await fetch(`${hubUrl}/auth/oauth/start`, { redirect: "manual" })).status, 404);
  const bad = await call(admin, "/api/auth/config", { oauth: { enabled: true, issuer, clientId: CLIENT } }, "PUT");
  assert.equal(bad.status, 400, "secret required");
  const wrong = await call(admin, "/api/auth/config", { oauth: { enabled: true, issuer: `${issuer}/nope`, clientId: CLIENT, clientSecret: "s3cret" } }, "PUT");
  assert.equal(wrong.status, 400, "issuer must serve discovery");
  const ok = await call(admin, "/api/auth/config", { oauth: { enabled: true, label: "Sign in with Acme", issuer, clientId: CLIENT, clientSecret: "s3cret" } }, "PUT");
  assert.equal(ok.status, 200, JSON.stringify(ok.json));
  assert.equal(ok.json.oauth.hasSecret, true);
  assert.equal(ok.json.oauth.clientSecret, undefined, "never send the secret back");
  assert.equal(ok.json.redirectUri, `${hubUrl}/auth/oauth/callback`);
  assert.deepEqual((await call(undefined, "/api/auth/status")).json.oauth, { label: "Sign in with Acme" });
  // Saving again with a blank secret keeps the stored one.
  assert.equal((await call(admin, "/api/auth/config", { oauth: { enabled: true, label: "Sign in with Acme", issuer, clientId: CLIENT, clientSecret: "" } }, "PUT")).status, 200);
});

test("OAuth signs in existing users only; email and password still work", async () => {
  const { location, session } = await oauthSignIn({ email: "co@example.com" });
  assert.equal(location, "/");
  assert.equal((await call(session, "/api/auth/status")).json.user, "co@example.com");
  const stranger = await oauthSignIn({ email: "intruder@example.com" });
  assert.equal(stranger.session, undefined);
  assert.match(decodeURIComponent(stranger.location), /not allowed/);
  assert.ok(await login("co@example.com"), "password sign-in stays on alongside OAuth");
});

test("OAuth refuses tokens for another app, from another issuer, unverified emails, or another browser", async () => {
  assert.equal((await oauthSignIn({ email: ADMIN, aud: "someone-else" })).session, undefined);
  assert.equal((await oauthSignIn({ email: ADMIN, iss: "https://evil.example" })).session, undefined);
  assert.equal((await oauthSignIn({ email: ADMIN, email_verified: false })).session, undefined);
  const other = await oauthSignIn({ email: ADMIN }, { sameBrowser: false });
  assert.equal(other.session, undefined);
  assert.match(decodeURIComponent(other.location), /same browser/);
});

test("turning OAuth off stops it at once", async () => {
  assert.equal((await call(admin, "/api/auth/config", { oauth: { enabled: false, issuer, clientId: CLIENT } }, "PUT")).status, 200);
  assert.equal((await call(undefined, "/api/auth/status")).json.oauth, null);
  assert.equal((await fetch(`${hubUrl}/auth/oauth/start`, { redirect: "manual" })).status, 404);
});

test("there is always one superadmin left", async () => {
  for (const e of ["co@example.com", "second@example.com"]) {
    assert.equal((await call(admin, `/api/users/${encodeURIComponent(e)}`, undefined, "DELETE")).status, 200);
  }
  const only = await call(admin, "/api/users", { email: "solo@example.com", role: "user", password: PW });
  assert.equal(only.status, 200);
  const solo = (await login("solo@example.com"))!;
  assert.equal((await call(solo, `/api/users/${encodeURIComponent(ADMIN)}`, { role: "user" }, "PATCH")).status, 403);
});
