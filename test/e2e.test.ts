// Runs the real hub and agent against a fake Anthropic API. Never touches the real keychain.
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";

const ROOT = new URL("..", import.meta.url).pathname;
const tmp = mkdtempSync(join(tmpdir(), "fleet-e2e-"));

// Each fake account: tokens map to an account; usage is controllable.
const accounts: Record<string, { uuid: string; email: string; five: number }> = {
  alice: { uuid: "uuid-alice", email: "alice@example.com", five: 10 },
  bob: { uuid: "uuid-bob", email: "bob@example.com", five: 20 },
};
const tokenOwner = new Map<string, string>(); // access or refresh token -> account key
const messageTokens: string[] = [];
let counter = 0;
const issue = (who: string) => {
  counter += 1;
  const access = `at-${who}-${counter}`;
  const refresh = `rt-${who}-${counter}`;
  tokenOwner.set(access, who);
  tokenOwner.set(refresh, who);
  return { access_token: access, refresh_token: refresh, expires_in: 8 * 3600, scope: "user:profile user:inference user:sessions:claude_code" };
};

let mock: Server;
let hub: ChildProcess;
let hubUrl = "";
let cookie = "";

async function api(path: string, body?: unknown, method?: string) {
  const res = await fetch(`${hubUrl}${path}`, {
    method: method ?? (body ? "POST" : "GET"),
    headers: { "Content-Type": "application/json", cookie },
    body: body ? JSON.stringify(body) : undefined,
  });
  const setCookie = res.headers.get("set-cookie");
  if (setCookie) cookie = setCookie.split(";")[0]!;
  const json = await res.json();
  if (!res.ok) throw new Error(`${path}: ${json.error}`);
  return json;
}

// Async on purpose: the fake API lives in this process, so a blocking spawn would deadlock it.
function agent(home: string, ...args: string[]): Promise<string> {
  const child = spawn(process.execPath, [join(ROOT, "src/agent/agent.mjs"), ...args], {
    env: { ...process.env, HOME: home, FLEET_CREDENTIAL_STORE: "file", CLAUDE_CONFIG_DIR: "" },
  });
  let out = "";
  child.stdout.on("data", (d: Buffer) => (out += d));
  child.stderr.on("data", (d: Buffer) => (out += d));
  return new Promise((resolve, reject) =>
    child.on("close", (code) => (code === 0 ? resolve(out) : reject(new Error(`agent ${args[0]} failed: ${out}`)))),
  );
}
const localCreds = (home: string) => JSON.parse(readFileSync(join(home, ".claude", ".credentials.json"), "utf8"));
const localEmail = (home: string) => JSON.parse(readFileSync(join(home, ".claude.json"), "utf8")).oauthAccount.emailAddress;

before(async () => {
  mock = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {};
    const send = (status: number, data: unknown) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(data));
    };
    const bearer = (req.headers.authorization ?? "").replace("Bearer ", "");
    if (req.url?.startsWith("/v1/messages")) {
      messageTokens.push(bearer);
      return send(400, { type: "error", error: { type: "invalid_request_error", message: "Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits." } });
    }
    if (req.url === "/v1/oauth/token") {
      if (body.grant_type === "authorization_code" && body.expires_in) {
        // A device login, like `claude setup-token`: inference-only, no refresh token. "<who>-short" gets 8h.
        const [who, short] = String(body.code).split("-");
        counter += 1;
        return send(200, {
          access_token: `dt-${who}-${counter}`,
          expires_in: short ? 8 * 3600 : body.expires_in,
          scope: "user:inference",
          account: { uuid: accounts[who!]!.uuid, email_address: accounts[who!]!.email },
        });
      }
      if (body.grant_type === "authorization_code") return send(200, issue(body.code)); // code = account key
      const who = tokenOwner.get(body.refresh_token);
      if (!who) return send(400, { error: "invalid_grant" });
      tokenOwner.delete(body.refresh_token);
      return send(200, issue(who));
    }
    const who = tokenOwner.get(bearer);
    if (!who) return send(401, { error: "unauthorized" });
    const a = accounts[who]!;
    if (req.url === "/api/oauth/profile") {
      return send(200, {
        account: { uuid: a.uuid, email_address: a.email, display_name: who },
        organization: { uuid: `org-${who}`, name: `${who}'s org`, organization_type: "claude_max", rate_limit_tier: "default_claude_max_20x" },
      });
    }
    if (req.url === "/api/oauth/usage") {
      return send(200, { five_hour: { utilization: a.five, resets_at: new Date(Date.now() + 3600_000).toISOString() }, seven_day: { utilization: 5, resets_at: null }, limits: [{ kind: "weekly_scoped", percent: 8, resets_at: null, scope: { model: { id: null, display_name: "Fable" } } }] });
    }
    send(404, {});
  });
  await new Promise<void>((r) => mock.listen(0, "127.0.0.1", r));
  const mockUrl = `http://127.0.0.1:${(mock.address() as AddressInfo).port}`;

  hub = spawn(process.execPath, [join(ROOT, "src/hub/main.ts")], {
    env: {
      ...process.env,
      PORT: "0",
      HOST: "127.0.0.1",
      FLEET_DATA_DIR: join(tmp, "hub"),
      FLEET_OAUTH_TOKEN_URL: `${mockUrl}/v1/oauth/token`,
      FLEET_API_BASE: mockUrl,
    },
    stdio: ["ignore", "pipe", "inherit"],
  });
  hubUrl = await new Promise<string>((resolve) => {
    hub.stdout!.on("data", (d: Buffer) => {
      const m = /listening on (http:\/\/\S+)/.exec(d.toString());
      if (m) resolve(m[1]!);
    });
  });
});

after(() => {
  hub?.kill();
  mock?.close();
  rmSync(tmp, { recursive: true, force: true });
});

test("full flow: accounts, devices, distribution, failover, import", async (t) => {
  await api("/api/auth/setup", { email: "root@example.com", name: "Root", password: "correct horse battery" });

  await t.test("add two accounts via the login flow", async () => {
    for (const who of ["alice", "bob"]) {
      const { flowId, url } = await api("/api/accounts/login/start", {});
      const state = new URL(url).searchParams.get("state");
      await api("/api/accounts/login/finish", { flowId, code: `${who}#${state}` });
    }
    const s = await api("/api/state");
    assert.deepEqual(s.accounts.map((a: { email: string }) => a.email).sort(), ["alice@example.com", "bob@example.com"]);
  });

  const homes = ["mac1", "mac2"].map((n) => {
    const h = join(tmp, n);
    mkdirSync(h, { recursive: true });
    return h;
  });

  await t.test("enrolled devices get different accounts", async () => {
    for (const home of homes) {
      const { code } = await api("/api/enrollments", {});
      await agent(home, "enroll", "--hub", hubUrl, code, "--name", home.split("/").pop()!);
    }
    const emails = homes.map(localEmail).sort();
    assert.deepEqual(emails, ["alice@example.com", "bob@example.com"]);
    for (const home of homes) {
      assert.match(localCreds(home).claudeAiOauth.accessToken, /^at-/);
      // Only the hub renews logins; a refresh token on a device could lock the hub out.
      assert.equal(localCreds(home).claudeAiOauth.refreshToken, undefined);
    }
  });

  await t.test("device on an exhausted account fails over", async () => {
    const aliceHome = homes.find((h) => localEmail(h) === "alice@example.com")!;
    accounts.alice!.five = 95;
    const s = await api("/api/state");
    const alice = s.accounts.find((a: { email: string }) => a.email === "alice@example.com");
    await api(`/api/accounts/${alice.id}/refresh`, {}); // also re-polls usage
    await agent(aliceHome, "once");
    assert.equal(localEmail(aliceHome), "bob@example.com");
  });

  await t.test("model-scoped weekly limits are reported", async () => {
    const s = await api("/api/state");
    const bob = s.accounts.find((a: { email: string }) => a.email === "bob@example.com");
    assert.deepEqual(bob.usage.scoped, [{ name: "Fable", utilization: 8, resetsAt: null }]);
  });

  await t.test("hub refresh propagates new tokens to devices", async () => {
    const s = await api("/api/state");
    const bob = s.accounts.find((a: { email: string }) => a.email === "bob@example.com");
    const before = localCreds(homes[0]!).claudeAiOauth.accessToken;
    await api(`/api/accounts/${bob.id}/refresh`, {});
    for (const home of homes) await agent(home, "once");
    const after = localCreds(homes[0]!).claudeAiOauth.accessToken;
    assert.notEqual(after, before);
    assert.equal(localCreds(homes[1]!).claudeAiOauth.accessToken, after);
  });

  const deviceLogin = async (accountId: string, code: string) => {
    const { flowId, url } = await api("/api/accounts/login/start", { deviceLoginFor: accountId });
    assert.equal(new URL(url).searchParams.get("scope"), "user:inference");
    return api("/api/accounts/login/finish", { flowId, code: `${code}#${new URL(url).searchParams.get("state")}` });
  };
  const bobId = async () => (await api("/api/state")).accounts.find((a: { email: string }) => a.email === "bob@example.com").id;

  await t.test("a device login is handed to devices and survives hub renewals", async () => {
    const id = await bobId();
    const { account } = await deviceLogin(id, "bob");
    assert.ok(account.deviceLogin.expiresAt > Date.now() + 300 * 24 * 3600_000);
    for (const home of homes) await agent(home, "once");
    const creds = localCreds(homes[0]!).claudeAiOauth;
    assert.match(creds.accessToken, /^dt-bob-/);
    assert.equal(creds.refreshToken, undefined);
    assert.deepEqual(creds.scopes, ["user:inference"]);
    // Renewing the hub's own login must not touch what devices hold.
    await api(`/api/accounts/${id}/refresh`, {});
    for (const home of homes) await agent(home, "once");
    assert.equal(localCreds(homes[0]!).claudeAiOauth.accessToken, creds.accessToken);
    assert.equal(localCreds(homes[1]!).claudeAiOauth.accessToken, creds.accessToken);
  });

  await t.test("a device login for a different account is refused", async () => {
    const alice = (await api("/api/state")).accounts.find((a: { email: string }) => a.email === "alice@example.com");
    await assert.rejects(deviceLogin(alice.id, "bob"), /signed in as bob@example\.com/);
    assert.equal((await api("/api/state")).accounts.find((a: { id: string }) => a.id === alice.id).deviceLogin, null);
  });

  await t.test("a short-lived device login is refused", async () => {
    const before = (await api("/api/state")).accounts.find((a: { email: string }) => a.email === "bob@example.com").deviceLogin;
    await assert.rejects(deviceLogin(await bobId(), "bob-short"), /short-lived/);
    assert.deepEqual((await api("/api/state")).accounts.find((a: { email: string }) => a.email === "bob@example.com").deviceLogin, before);
  });

  await t.test("removing the device login puts devices back on the hub's login", async () => {
    await api(`/api/accounts/${await bobId()}/device-login`, undefined, "DELETE");
    await agent(homes[0]!, "once");
    assert.match(localCreds(homes[0]!).claudeAiOauth.accessToken, /^at-bob-/);
  });

  await t.test("a device's existing login is imported as a new account", async () => {
    accounts.carol = { uuid: "uuid-carol", email: "carol@example.com", five: 0 };
    const t3 = issue("carol");
    const home = join(tmp, "mac3");
    mkdirSync(join(home, ".claude"), { recursive: true });
    writeFileSync(
      join(home, ".claude", ".credentials.json"),
      JSON.stringify({
        claudeAiOauth: { accessToken: t3.access_token, refreshToken: t3.refresh_token, expiresAt: Date.now() + 3600_000, scopes: t3.scope.split(" "), subscriptionType: "pro" },
        mcpOAuth: { keep: "me" },
      }),
    );
    writeFileSync(join(home, ".claude.json"), JSON.stringify({ oauthAccount: { accountUuid: "uuid-carol", emailAddress: "carol@example.com" }, numStartups: 7 }));
    const { code } = await api("/api/enrollments", {});
    await agent(home, "enroll", "--hub", hubUrl, code);
    const s = await api("/api/state");
    assert.ok(s.accounts.some((a: { email: string }) => a.email === "carol@example.com"));
    assert.equal(localEmail(home), "carol@example.com");
    // Unrelated data Claude Code keeps beside the login must survive.
    assert.deepEqual(localCreds(home).mcpOAuth, { keep: "me" });
    assert.equal(JSON.parse(readFileSync(join(home, ".claude.json"), "utf8")).numStartups, 7);
  });

  await t.test("an adopted device login is renewed so the device's refresh token is retired", async () => {
    const home = join(tmp, "mac3");
    assert.equal(localCreds(home).claudeAiOauth.refreshToken, undefined);
    const s = await api("/api/state");
    const carol = s.accounts.find((a: { email: string }) => a.email === "carol@example.com");
    assert.equal(carol.status, "ok");
    assert.ok(carol.lastRefreshAt, "hub renewed the adopted login");
  });

  await t.test("a stray login for an account the hub already manages doesn't replace the hub's", async () => {
    const s0 = await api("/api/state");
    const bob0 = s0.accounts.find((a: { email: string }) => a.email === "bob@example.com");
    const stray = issue("bob");
    const home = join(tmp, "mac4");
    mkdirSync(join(home, ".claude"), { recursive: true });
    writeFileSync(
      join(home, ".claude", ".credentials.json"),
      JSON.stringify({ claudeAiOauth: { accessToken: stray.access_token, refreshToken: stray.refresh_token, expiresAt: Date.now() + 3600_000, scopes: stray.scope.split(" ") } }),
    );
    const { code } = await api("/api/enrollments", {});
    await agent(home, "enroll", "--hub", hubUrl, code);
    const s1 = await api("/api/state");
    const bob1 = s1.accounts.find((a: { email: string }) => a.email === "bob@example.com");
    assert.equal(bob1.tokenExpiresAt, bob0.tokenExpiresAt, "hub kept its own bob login");
    assert.notEqual(localCreds(home).claudeAiOauth.accessToken, stray.access_token, "device now runs on a hub login");
  });

  await t.test("Windows install command and PowerShell installer", async () => {
    const r = await api("/api/enrollments", {});
    assert.equal(r.windowsCommand, `powershell -NoProfile -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; & ([scriptblock]::Create((irm '${hubUrl}/install.ps1'))) '${r.code}'"`);
    assert.match(r.command, /install\.sh \| sh -s -- /);
    const res = await fetch(`${hubUrl}/install.ps1`);
    assert.equal(res.status, 200);
    const ps1 = await res.text();
    assert.ok(ps1.includes(`$Hub = '${hubUrl}'`), "hub URL substituted");
    assert.ok(!ps1.includes("__HUB_URL__"));
    assert.ok(!/[^\r]\n/.test(ps1), "CRLF line endings for Windows PowerShell");
  });

  await t.test("cross-origin dashboard writes are refused", async () => {
    const res = await fetch(`${hubUrl}/api/enrollments`, {
      method: "POST",
      headers: { "Content-Type": "application/json", cookie, Origin: "https://evil.example" },
      body: "{}",
    });
    assert.equal(res.status, 403);
  });

  await t.test("repeated wrong passwords are locked out", async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) {
      const res = await fetch(`${hubUrl}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "root@example.com", password: "wrong guess" }),
      });
      statuses.push(res.status);
    }
    assert.deepEqual(statuses, [401, 401, 401, 401, 401, 429]);
  });

  await t.test("security headers are set", async () => {
    const res = await fetch(`${hubUrl}/`);
    assert.equal(res.headers.get("x-frame-options"), "DENY");
    assert.match(res.headers.get("content-security-policy") ?? "", /frame-ancestors 'none'/);
  });

  await t.test("agents are told which agent version to run", async () => {
    const cfg = JSON.parse(readFileSync(join(homes[0]!, ".claude-fleet", "agent.json"), "utf8"));
    const res = await fetch(`${hubUrl}/api/agent/sync`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${cfg.deviceToken}` },
      body: "{}",
    });
    const body = await res.json();
    const { createHash } = await import("node:crypto");
    const sha = createHash("sha256").update(readFileSync(join(ROOT, "src/agent/agent.mjs"), "utf8")).digest("hex");
    assert.equal(body.agent.sha, sha);
  });

  await t.test("Claude Code usage is counted once per reply and shown on the dashboard", async () => {
    const home = homes[0]!;
    const dir = join(home, ".claude", "projects", "-work-app");
    mkdirSync(dir, { recursive: true });
    const now = Date.now();
    const line = (id: string, model: string, at: number, out: number) =>
      JSON.stringify({ type: "assistant", timestamp: new Date(at).toISOString(), sessionId: "s1", message: { id, model, usage: { input_tokens: 10, output_tokens: out, cache_read_input_tokens: 1000, cache_creation_input_tokens: 5 } } });
    writeFileSync(join(dir, "s1.jsonl"), [
      JSON.stringify({ type: "user", timestamp: new Date(now).toISOString(), message: { content: "secret prompt" } }),
      line("m1", "claude-opus-5-5", now - 60_000, 100),
      line("m1", "claude-opus-5-5", now - 60_000, 100), // the same reply, split across lines
      line("m2", "claude-sonnet-5-5", now - 30_000, 50),
      line("old", "claude-opus-5-5", now - 30 * 86_400_000, 999), // outside the window
    ].join("\n") + "\n");
    const stateFile = join(home, ".claude-fleet", "usage-state.json");
    rmSync(stateFile, { force: true });
    const totals = async () => {
      const u = await api("/api/usage?days=7");
      const rows = u.hours as number[][];
      return { turns: rows.reduce((s, r) => s + (r[2] as number), 0), output: rows.reduce((s, r) => s + (r[4] as number), 0), u };
    };
    await agent(home, "once");
    let t1 = await totals();
    assert.equal(t1.turns, 2);
    assert.equal(t1.output, 150);
    assert.deepEqual(t1.u.models.map((m: any) => m.model).sort(), ["claude-opus-5-5", "claude-sonnet-5-5"]);
    assert.equal(t1.u.sessions.reduce((s: number, r: any) => s + r.sessions, 0), 1);
    assert.ok(!JSON.stringify(t1.u).includes("secret"), "message content never leaves the Mac");

    await agent(home, "once"); // nothing new
    assert.equal((await totals()).turns, 2);

    writeFileSync(join(dir, "s1.jsonl"), line("m3", "claude-opus-5-5", now, 7) + "\n", { flag: "a" });
    const st = JSON.parse(readFileSync(stateFile, "utf8"));
    writeFileSync(stateFile, JSON.stringify({ ...st, lastScanAt: 0 }));
    await agent(home, "once");
    t1 = await totals();
    assert.equal(t1.turns, 3);
    assert.equal(t1.output, 157);

    // A batch the hub already applied (e.g. its reply was lost) is not counted again.
    const cfg = JSON.parse(readFileSync(join(home, ".claude-fleet", "agent.json"), "utf8"));
    const resend = await fetch(`${hubUrl}/api/agent/sync`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${cfg.deviceToken}` },
      body: JSON.stringify({ usage: { seq: 1, buckets: [{ hour: now, model: "x", turns: 50, input: 0, output: 0, cacheRead: 0, cacheWrite: 0, sessions: [] }] } }),
    });
    assert.equal((await resend.json()).usageAck, 2);
    assert.equal((await totals()).turns, 3);
  });

  await t.test("billing failure switches the affected device without sending transcript text", async () => {
    const home = homes[0]!;
    await agent(home, "once");
    let cfg = JSON.parse(readFileSync(join(home, ".claude-fleet", "agent.json"), "utf8"));
    const before = (await api("/api/state")).devices.find((d: { id: string }) => d.id === cfg.deviceId);
    assert.ok(before.assignedAccountId);
    delete cfg.applied.since; // An agent upgrading from 0.4.0 has no assignment timestamp yet.
    delete cfg.applied.assignmentAt;
    writeFileSync(join(home, ".claude-fleet", "agent.json"), JSON.stringify(cfg));
    await agent(home, "once");
    cfg = JSON.parse(readFileSync(join(home, ".claude-fleet", "agent.json"), "utf8"));
    assert.equal(cfg.applied.since, before.assignedAt);
    assert.equal(cfg.applied.assignmentAt, before.assignedAt);
    const fake = await fetch(`${hubUrl}/api/agent/sync`, {
      method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${cfg.deviceToken}` },
      body: JSON.stringify({ applied: { accountId: cfg.applied.accountId, version: cfg.applied.version }, localMatchesApplied: false,
        billingFailure: { id: "a".repeat(32), accountId: cfg.applied.accountId, version: cfg.applied.version, assignmentAt: cfg.applied.assignmentAt, detectedAt: Date.now() } }),
    });
    assert.equal((await fake.json()).billingAck, "a".repeat(32));
    assert.deepEqual((await api("/api/state")).devices.find((d: { id: string }) => d.id === cfg.deviceId).billingHolds, []);
    const stale = await fetch(`${hubUrl}/api/agent/sync`, {
      method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${cfg.deviceToken}` },
      body: JSON.stringify({ applied: { accountId: cfg.applied.accountId, version: cfg.applied.version }, localMatchesApplied: true,
        billingFailure: { id: "b".repeat(32), accountId: cfg.applied.accountId, version: cfg.applied.version, assignmentAt: cfg.applied.assignmentAt, detectedAt: Date.now() - 10 * 60_000 } }),
    });
    assert.equal((await stale.json()).billingAck, "b".repeat(32));
    assert.deepEqual((await api("/api/state")).devices.find((d: { id: string }) => d.id === cfg.deviceId).billingHolds, []);
    const oldAssignment = await fetch(`${hubUrl}/api/agent/sync`, {
      method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${cfg.deviceToken}` },
      body: JSON.stringify({ applied: { accountId: cfg.applied.accountId, version: cfg.applied.version }, localMatchesApplied: true,
        billingFailure: { id: "c".repeat(32), accountId: cfg.applied.accountId, version: cfg.applied.version, assignmentAt: cfg.applied.assignmentAt - 1, detectedAt: Date.now() } }),
    });
    assert.equal((await oldAssignment.json()).billingAck, "c".repeat(32));
    assert.deepEqual((await api("/api/state")).devices.find((d: { id: string }) => d.id === cfg.deviceId).billingHolds, []);
    const dir = join(home, ".claude", "projects", "-billing-test");
    mkdirSync(dir, { recursive: true });
    const file = join(dir, "session.jsonl");
    writeFileSync(file, JSON.stringify({ type: "assistant", isApiErrorMessage: true, error: "invalid_request", timestamp: new Date().toISOString(), uuid: "not-billing" }) + "\n");
    await agent(home, "once");
    assert.equal((await api("/api/state")).devices.find((d: { id: string }) => d.id === cfg.deviceId).assignedAccountId, before.assignedAccountId);
    writeFileSync(file, JSON.stringify({ type: "assistant", isApiErrorMessage: true, error: "billing_error", timestamp: new Date().toISOString(), uuid: "billing", message: { content: [{ type: "text", text: "sensitive-error-detail" }], usage: { input_tokens: 0, output_tokens: 0 } } }) + "\n", { flag: "a" });
    await agent(home, "once");
    let device = (await api("/api/state")).devices.find((d: { id: string }) => d.id === cfg.deviceId);
    assert.notEqual(device.assignedAccountId, before.assignedAccountId);
    assert.ok(device.billingHolds.some((h: { accountId: string }) => h.accountId === before.assignedAccountId));
    let next = device.assignedAccountId;
    await agent(home, "once");
    device = (await api("/api/state")).devices.find((d: { id: string }) => d.id === cfg.deviceId);
    assert.equal(device.assignedAccountId, next, "the old failure must not be attributed to the new account");
    writeFileSync(file, JSON.stringify({ type: "assistant", isApiErrorMessage: true, error: "billing_error", timestamp: new Date().toISOString(), uuid: "same-session-retry" }) + "\n", { flag: "a" });
    await agent(home, "once");
    device = (await api("/api/state")).devices.find((d: { id: string }) => d.id === cfg.deviceId);
    assert.equal(device.assignedAccountId, next, "a stale session must not mark the new account as failed");
    writeFileSync(file, [
      JSON.stringify({ type: "assistant", timestamp: new Date().toISOString(), uuid: "success", message: { id: "success", model: "claude-sonnet", usage: { input_tokens: 1, output_tokens: 1 } } }),
      JSON.stringify({ type: "assistant", isApiErrorMessage: true, error: "billing_error", timestamp: new Date().toISOString(), uuid: "new-failure" }),
    ].join("\n") + "\n", { flag: "a" });
    await agent(home, "once");
    device = (await api("/api/state")).devices.find((d: { id: string }) => d.id === cfg.deviceId);
    assert.notEqual(device.assignedAccountId, next, "a billing error after a successful reply should switch again");
    await api(`/api/devices/${cfg.deviceId}/reassign`, {});
    device = (await api("/api/state")).devices.find((d: { id: string }) => d.id === cfg.deviceId);
    assert.deepEqual(device.billingHolds, [], "manual rebalance clears the billing hold after a recharge");
    await agent(home, "once");
    next = (await api("/api/state")).devices.find((d: { id: string }) => d.id === cfg.deviceId).assignedAccountId;
    assert.ok(!JSON.stringify(await api("/api/audit")).includes("sensitive-error-detail"));

    // Transient errors (network, overload, safeguards) must never move a device.
    const errRow = (uuid: string, extra: Record<string, unknown>, text: string) => JSON.stringify({ type: "assistant", isApiErrorMessage: true, timestamp: new Date().toISOString(), uuid, message: { content: [{ type: "text", text }] }, ...extra }) + "\n";
    const freshSession = (name: string) => join(dir, `${name}.jsonl`);
    const cur = () => api("/api/state").then((st) => st.devices.find((d: { id: string }) => d.id === cfg.deviceId));
    writeFileSync(freshSession("transient"),
      errRow("t1", { error: "server_error" }, "API Error: Can't reach the API server — check your internet or DNS (ENOTFOUND)") +
      errRow("t2", { error: "server_error", apiErrorStatus: 500 }, 'API Error: 500 {"type":"overloaded_error","message":"Overloaded"}') +
      errRow("t3", { error: "invalid_request" }, "API Error: Opus 5.5's safeguards flagged this message") +
      errRow("t4", { error: "rate_limit", apiErrorStatus: 429 }, "API Error: 429 Rate limited. Please try again later."));
    await agent(home, "once");
    assert.equal((await cur()).assignedAccountId, next, "transient errors must not switch accounts");

    // A revoked login on this device moves it at once.
    writeFileSync(freshSession("revoked"), errRow("r1", { error: "authentication_failed", apiErrorStatus: 401 }, 'API Error: 401 {"type":"error","error":{"type":"authentication_error","message":"OAuth access token has been revoked."}}'));
    await agent(home, "once");
    let moved = await cur();
    assert.notEqual(moved.assignedAccountId, next, "a revoked login must switch the device");
    assert.ok(moved.billingHolds.some((h: { accountId: string }) => h.accountId === next));
    await agent(home, "once");
    next = (await cur()).assignedAccountId;

    // Hitting the account's usage limit moves it at once too.
    writeFileSync(freshSession("limit"), errRow("l1", { error: "rate_limit", apiErrorStatus: 429 }, "You've hit your weekly limit · resets 8:30pm (Asia/Calcutta)"));
    await agent(home, "once");
    moved = await cur();
    assert.notEqual(moved.assignedAccountId, next, "a usage-limit error must switch the device");
    assert.ok((await api("/api/audit")).events.some((e: { detail: string }) => /usage limit hit/.test(e.detail)));
    await api(`/api/devices/${cfg.deviceId}/reassign`, {});
    await agent(home, "once");
    next = (await cur()).assignedAccountId;
    rmSync(dir, { recursive: true, force: true });
    if (process.env.FLEET_CLI_BILLING_E2E === "1") {
      const expectedToken = localCreds(home).claudeAiOauth.accessToken;
      const beforeCalls = messageTokens.length;
      const cliEnv = { ...process.env };
      for (const k of Object.keys(cliEnv)) if (k.startsWith("ANTHROPIC_") || k.startsWith("CLAUDE_CODE_OAUTH")) delete cliEnv[k];
      const cli = spawn("claude", ["-p", "--tools", "", "--model", "claude-haiku-4-5", "Reply OK"], {
        cwd: home,
        env: { ...cliEnv, HOME: home, CLAUDE_CONFIG_DIR: join(home, ".claude"), CLAUDE_CODE_OAUTH_TOKEN: expectedToken,
          ANTHROPIC_BASE_URL: `http://127.0.0.1:${(mock.address() as AddressInfo).port}`,
          DISABLE_TELEMETRY: "1", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1" },
        stdio: ["ignore", "ignore", "ignore"],
      });
      const timeout = setTimeout(() => cli.kill("SIGKILL"), 30_000);
      const code = await new Promise<number | null>((resolve) => cli.on("close", resolve));
      clearTimeout(timeout);
      assert.notEqual(code, 0);
      assert.ok(messageTokens.slice(beforeCalls).includes(expectedToken), "Claude Code must use the assigned test login");
      await agent(home, "once");
      const afterCli = (await api("/api/state")).devices.find((d: { id: string }) => d.id === cfg.deviceId);
      assert.notEqual(afterCli.assignedAccountId, next, "a real Claude Code billing error should trigger failover");
    }
  });

  await t.test("governance: allowed models, allowed accounts and a token cap reach the device", async () => {
    const home = homes[0]!;
    const alice = (await api("/api/state")).accounts.find((a: { email: string }) => a.email === "alice@example.com");
    const settingsFile = join(home, ".claude", "settings.json");
    // The person's own settings, including their own model list, must survive the policy coming and going.
    writeFileSync(settingsFile, JSON.stringify({ theme: "dark", availableModels: ["opus"] }));
    const { policy } = await api("/api/policies", { name: "Locked", allowedModels: ["sonnet"], accountIds: [alice.id] });
    await api("/api/users/root@example.com", { policyId: policy.id }, "PATCH");
    await agent(home, "once");
    const readSettings = () => JSON.parse(readFileSync(settingsFile, "utf8"));
    assert.deepEqual(readSettings(), { theme: "dark", availableModels: ["sonnet"], enforceAvailableModels: true });
    assert.equal(localEmail(home), "alice@example.com", "only the allowed account is used");

    // A model outside the list shows up in the activity log.
    const dir = join(home, ".claude", "projects", "-work-app");
    appendFileSync(join(dir, "s1.jsonl"), JSON.stringify({ type: "assistant", timestamp: new Date().toISOString(), sessionId: "s1",
      message: { id: "gov-1", model: "claude-opus-5-5", usage: { input_tokens: 10, output_tokens: 500, cache_read_input_tokens: 0, cache_creation_input_tokens: 0 } } }) + "\n");
    const usageState = join(home, ".claude-fleet", "usage-state.json");
    writeFileSync(usageState, JSON.stringify({ ...JSON.parse(readFileSync(usageState, "utf8")), lastScanAt: 0 })); // scan now
    await agent(home, "once");
    const events = (await api("/api/audit?limit=300")).events as { action: string; detail: string }[];
    assert.ok(events.some((e) => e.action === "policy.model_violation" && e.detail.includes("claude-opus-5-5")));

    // Over a blocking daily cap, the device is signed out; lifting the cap signs it back in.
    await api(`/api/policies/${policy.id}`, { dailyTokenLimit: 100, onLimit: "block" }, "PATCH");
    await agent(home, "once");
    assert.equal(localCreds(home).claudeAiOauth, undefined);
    assert.equal(JSON.parse(readFileSync(join(home, ".claude.json"), "utf8")).oauthAccount, undefined);
    const dev = (await api("/api/state")).devices.find((d: { name: string }) => d.name === "mac1");
    assert.match(dev.assignReason, /blocked by policy: daily token limit/);
    const people = (await api("/api/policies")).people as { email: string; dayTokens: number; blocked: string | null }[];
    assert.ok(people.find((p) => p.email === "root@example.com")!.dayTokens >= 510);
    await api(`/api/policies/${policy.id}`, { dailyTokenLimit: null }, "PATCH");
    await agent(home, "once");
    assert.equal(localEmail(home), "alice@example.com");

    // Removing the policy puts the person back on the default policy and restores their own model list.
    await api(`/api/policies/${policy.id}`, undefined, "DELETE");
    await agent(home, "once");
    assert.deepEqual(readSettings(), { theme: "dark", availableModels: ["opus"] });
  });

  await t.test("device and dashboard auth are enforced", async () => {
    const res = await fetch(`${hubUrl}/api/agent/sync`, { method: "POST", headers: { Authorization: "Bearer nope" }, body: "{}" });
    assert.equal(res.status, 401);
    const anon = await fetch(`${hubUrl}/api/state`);
    assert.equal(anon.status, 401);
    const state = await api("/api/state");
    assert.ok(!JSON.stringify(state).includes("rt-"), "refresh tokens must never reach the dashboard");
  });

  await t.test("tokens are encrypted at rest", async () => {
    await new Promise((r) => setTimeout(r, 400)); // let the debounced write land
    const db = join(tmp, "hub", "fleet.db");
    const raw = [db, `${db}-wal`].filter((f) => existsSync(f)).map((f) => readFileSync(f, "latin1")).join("");
    assert.ok(raw.length > 0);
    assert.ok(!/at-|rt-/.test(raw));
  });
});
