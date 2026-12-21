// Governance policies: model matching, the scheduler's policy rules, and who may see and change policies.
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { dayStart, modelAllowed, weekStart } from "../src/hub/policy.ts";
import { computeAssignments, type SchedAccount, type SchedDevice } from "../src/hub/scheduler.ts";
import type { Usage } from "../src/hub/types.ts";

const NOW = 1_800_000_000_000;
const rules = { switchThreshold: 90, minDwellMinutes: 20, rebalanceMargin: 25 };
const usage = (week: number, extra = false): Usage => ({
  sevenDay: { utilization: week, resetsAt: NOW + 86_400_000 },
  ...(extra ? { extra: { enabled: true, usedMinor: 0, limitMinor: 10_000, currency: "USD", disabledReason: null, spendLimitReached: false } } : {}),
});
const acct = (id: string, week: number, extra = false): SchedAccount => ({ id, usable: true, usage: usage(week, extra) });
const dev = (id: string, extra: Partial<SchedDevice> = {}): SchedDevice => ({
  id, enabled: true, online: true, activeSessions: 1, pinnedAccountId: null, assignedAccountId: null, assignedAt: null, ...extra,
});

test("model lists match the way Claude Code reads availableModels", () => {
  assert.ok(modelAllowed("claude-sonnet-5-5", ["sonnet"]));
  assert.ok(modelAllowed("claude-3-5-sonnet-20241022", ["sonnet"]), "older IDs put the family last");
  assert.ok(modelAllowed("claude-opus-5-5", ["opus-5"]), "a version prefix allows later IDs that extend it");
  assert.ok(modelAllowed("claude-opus-5-5", ["claude-opus-5-5"]));
  assert.ok(!modelAllowed("claude-opus-5-5", ["sonnet", "haiku"]));
  assert.ok(!modelAllowed("claude-opus-4-5", ["opus-5"]));
  assert.ok(modelAllowed("anything", []), "an empty list allows every model");
  assert.ok(modelAllowed("other", ["sonnet"]), "turns with no model recorded are never flagged");
});

test("caps reset at UTC midnight and on Monday 00:00 UTC", () => {
  const wed = Date.UTC(2026, 11, 23, 15, 30); // a Wednesday
  assert.equal(dayStart(wed), Date.UTC(2026, 11, 23));
  assert.equal(weekStart(wed), Date.UTC(2026, 11, 21));
  assert.equal(weekStart(Date.UTC(2026, 11, 21, 0, 0)), Date.UTC(2026, 11, 21), "Monday starts its own week");
  assert.equal(weekStart(Date.UTC(2026, 11, 27, 23, 59)), Date.UTC(2026, 11, 21), "Sunday belongs to the week before");
});

test("devices only use the accounts their policy allows", () => {
  const plan = computeAssignments([acct("a", 0), acct("b", 50)], [dev("1", { allowedAccountIds: ["b"] }), dev("2")], rules, NOW);
  assert.equal(plan.get("1")!.accountId, "b");
  assert.equal(plan.get("2")!.accountId, "a");
});

test("a device pinned or kept on an account its policy forbids is moved", () => {
  const pinned = computeAssignments([acct("a", 0), acct("b", 0)], [dev("1", { pinnedAccountId: "a", allowedAccountIds: ["b"] })], rules, NOW);
  assert.equal(pinned.get("1")!.accountId, "b");
  const kept = computeAssignments([acct("a", 0), acct("b", 0)], [dev("1", { assignedAccountId: "a", assignedAt: NOW - 1, allowedAccountIds: ["b"] })], rules, NOW);
  assert.equal(kept.get("1")!.accountId, "b");
});

test("with no allowed account available, the device gets none rather than a forbidden one", () => {
  const plan = computeAssignments([acct("a", 0)], [dev("1", { assignedAccountId: "a", assignedAt: NOW - 1, allowedAccountIds: ["gone"] })], rules, NOW);
  assert.deepEqual(plan.get("1"), { accountId: null, reason: "no account allowed by policy is available", changed: true });
});

test("devices barred from extra usage never sit on an account billing extra", () => {
  const accounts = [acct("paid", 100, true), acct("full", 100)];
  const plan = computeAssignments(accounts, [dev("1", { assignedAccountId: "paid", assignedAt: NOW - 1, allowExtra: false }), dev("2", { assignedAccountId: "paid", assignedAt: NOW - 1 })], rules, NOW);
  assert.equal(plan.get("1")!.accountId, "full", "falls back to an account at its limit, which costs nothing extra");
  assert.equal(plan.get("2")!.accountId, "paid", "people allowed extra usage keep using it");
});

test("a device blocked by policy gets no account", () => {
  const plan = computeAssignments([acct("a", 0)], [dev("1", { assignedAccountId: "a", assignedAt: NOW - 1, blocked: "blocked by policy: daily token limit reached" })], rules, NOW);
  assert.deepEqual(plan.get("1"), { accountId: null, reason: "blocked by policy: daily token limit reached", changed: true });
});

// ---- API ----

const tmp = mkdtempSync(join(tmpdir(), "fleet-policy-"));
const PW = "correct horse battery";
let hub: ChildProcess;
let hubUrl = "";

before(async () => {
  const probe = createServer();
  await new Promise<void>((r) => probe.listen(0, "127.0.0.1", r));
  const port = (probe.address() as AddressInfo).port;
  await new Promise((r) => probe.close(r));
  hubUrl = `http://127.0.0.1:${port}`;
  hub = spawn(process.execPath, [join(new URL("..", import.meta.url).pathname, "src/hub/main.ts")], {
    env: { ...process.env, PORT: String(port), HOST: "127.0.0.1", FLEET_DATA_DIR: join(tmp, "hub"), FLEET_PUBLIC_URL: hubUrl },
    stdio: ["ignore", "pipe", "inherit"],
  });
  await new Promise<void>((resolve) => hub.stdout!.on("data", (d: Buffer) => /listening on/.test(d.toString()) && resolve()));
});

after(async () => {
  const exited = new Promise((r) => hub?.once("exit", r));
  hub?.kill();
  await exited;
  rmSync(tmp, { recursive: true, force: true });
});

async function call(session: string | undefined, path: string, body?: unknown, method?: string) {
  const res = await fetch(`${hubUrl}${path}`, {
    method: method ?? (body ? "POST" : "GET"),
    headers: { "Content-Type": "application/json", ...(session ? { cookie: session } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const cookie = (res.headers.getSetCookie?.() ?? []).find((c) => c.startsWith("fleet_session="))?.split(";")[0];
  return { status: res.status, json: (await res.json()) as any, cookie };
}

test("superadmins manage policies; others see only their own rules", async () => {
  const root = (await call(undefined, "/api/auth/setup", { email: "root@example.com", name: "Root", password: PW })).cookie!;
  const { json: { policy } } = await call(root, "/api/policies", { name: "Interns", allowedModels: ["sonnet", "haiku"], dailyTokenLimit: 1000, onLimit: "block", maxDevices: 1 });
  assert.deepEqual(policy.allowedModels, ["sonnet", "haiku"]);
  assert.equal((await call(root, "/api/policies", { name: "interns" })).status, 409, "names are unique");
  assert.equal((await call(root, "/api/policies", { name: "Bad", allowedModels: ["sonnet; rm -rf"] })).status, 400);
  assert.equal((await call(root, "/api/policies", { name: "Bad", onLimit: "explode" })).status, 400);
  assert.equal((await call(root, "/api/policies", { name: "Bad", accountIds: ["nope"] })).status, 404);
  assert.equal((await call(root, "/api/policies/default", undefined, "DELETE")).status, 400, "the default policy stays");

  await call(root, "/api/users", { email: "intern@example.com", password: PW, policyId: policy.id });
  await call(root, "/api/users", { email: "admin@example.com", password: PW, role: "admin" });
  const intern = (await call(undefined, "/api/auth/login", { email: "intern@example.com", password: PW })).cookie!;
  const admin = (await call(undefined, "/api/auth/login", { email: "admin@example.com", password: PW })).cookie!;

  const mine = (await call(intern, "/api/policies")).json;
  assert.equal(mine.policies.length, 1);
  assert.equal(mine.policies[0].name, "Interns");
  assert.equal(mine.policies[0].accountIds, undefined, "users don't see which accounts exist");
  assert.deepEqual(mine.people.map((p: any) => p.email), ["intern@example.com"]);
  assert.equal((await call(admin, "/api/policies")).json.policies.length, 2, "admins see every policy");
  for (const who of [intern, admin]) {
    assert.equal((await call(who, "/api/policies", { name: "Mine" })).status, 403);
    assert.equal((await call(who, `/api/policies/${policy.id}`, { dailyTokenLimit: null }, "PATCH")).status, 403);
    assert.equal((await call(who, "/api/users/intern@example.com", { policyId: null }, "PATCH")).status, 403);
  }

  // The device cap: one device, then no more codes or enrollments.
  const { json: first } = await call(intern, "/api/enrollments", {});
  assert.equal((await call(undefined, "/api/agent/enroll", { code: first.code, hostname: "laptop", machineKey: "mk-1", platform: "darwin" })).status, 200);
  const more = await call(intern, "/api/enrollments", {});
  assert.equal(more.status, 403);
  assert.match(more.json.error, /allows 1/);
  // A code made before the cap was reached is refused at enrollment too.
  await call(root, `/api/policies/${policy.id}`, { maxDevices: 2 }, "PATCH");
  const { json: second } = await call(intern, "/api/enrollments", {});
  await call(root, `/api/policies/${policy.id}`, { maxDevices: 1 }, "PATCH");
  assert.equal((await call(undefined, "/api/agent/enroll", { code: second.code, hostname: "desktop", machineKey: "mk-2", platform: "linux" })).status, 403);
  // Re-enrolling the same machine is not a new device.
  await call(root, `/api/policies/${policy.id}`, { maxDevices: 2 }, "PATCH");
  const { json: third } = await call(intern, "/api/enrollments", {});
  await call(root, `/api/policies/${policy.id}`, { maxDevices: 1 }, "PATCH");
  assert.equal((await call(undefined, "/api/agent/enroll", { code: third.code, hostname: "laptop", machineKey: "mk-1", platform: "darwin" })).status, 200);

  // Removing a policy moves its people to the default policy.
  assert.equal((await call(root, `/api/policies/${policy.id}`, undefined, "DELETE")).status, 200);
  assert.equal((await call(intern, "/api/policies")).json.policies[0].id, "default");
  const log = (await call(root, "/api/audit?limit=100")).json.events.map((e: any) => e.action);
  for (const action of ["policy.created", "policy.updated", "policy.removed"]) assert.ok(log.includes(action), action);
});

test("a device signed out by a token cap doesn't raise the fleet-wide no-account alert", async () => {
  const { Store } = await import("../src/hub/store.ts");
  const { Engine } = await import("../src/hub/engine.ts");
  const dir = mkdtempSync(join(tmpdir(), "fleet-policy-engine-"));
  try {
    const store = new Store(dir);
    const events: string[] = [];
    store.onAudit = (e) => events.push(e.action);
    store.state.devices.push({
      id: "d1", name: "laptop", hostname: "laptop", platform: "darwin", ownerEmail: null, tokenHash: "h", enabled: true, pinnedAccountId: null,
      assignedAccountId: null, assignedAt: null, assignReason: "", appliedAccountId: null, appliedVersion: null, lastSeenAt: Date.now(),
      activeSessions: 1, agentVersion: "0.8.0", lastError: "", createdAt: Date.now(),
    });
    const engine = new Engine(store);
    engine.governance.forDevice = () => ({ allowedAccountIds: null, allowExtra: true, blocked: "blocked by policy: daily token limit reached" });
    engine.rebalance();
    assert.equal(store.state.devices[0]!.assignReason, "blocked by policy: daily token limit reached");
    assert.ok(!events.includes("fleet.no_capacity"));
    store.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("usage exports as CSV per person and model, with the same visibility as the dashboard", async () => {
  const root = (await call(undefined, "/api/auth/login", { email: "root@example.com", password: PW })).cookie!;
  await call(root, "/api/users", { email: "csv@example.com", name: "=HYPERLINK(\"x\")", password: PW });
  const csvUser = (await call(undefined, "/api/auth/login", { email: "csv@example.com", password: PW })).cookie!;
  const { json: code } = await call(csvUser, "/api/enrollments", {});
  const { json: dev } = await call(undefined, "/api/agent/enroll", { code: code.code, hostname: "csv-box", machineKey: "mk-csv", platform: "linux" });
  const hour = Math.floor(Date.now() / 3_600_000) * 3_600_000;
  await fetch(`${hubUrl}/api/agent/sync`, {
    method: "POST", headers: { Authorization: `Bearer ${dev.deviceToken}`, "Content-Type": "application/json" },
    body: JSON.stringify({ agentVersion: "0.8.0", activeSessions: 0, applied: null, usage: { seq: 1, buckets: [
      { hour, model: "claude-sonnet-5-5", turns: 3, input: 100, output: 200, cacheRead: 5000, cacheWrite: 50, sessions: ["a"] },
    ] } }),
  });
  const get = async (cookie: string) => {
    const res = await fetch(`${hubUrl}/api/usage.csv?days=7`, { headers: { cookie } });
    return { type: res.headers.get("content-type"), disposition: res.headers.get("content-disposition"), text: await res.text() };
  };
  const all = await get(root);
  assert.match(all.type!, /^text\/csv/);
  assert.match(all.disposition!, /attachment; filename="fleet-usage-.*-7d\.csv"/);
  const lines = all.text.trim().split("\r\n");
  assert.equal(lines[0], '"email","name","policy","model","tokens_counted","input","output","cache_write","cache_read","replies","from_utc","to_utc"');
  const row = lines.find((l) => l.startsWith('"csv@example.com"'))!;
  assert.ok(row.startsWith('"csv@example.com","\'=HYPERLINK(""x"")","Default","claude-sonnet-5-5","350","100","200","50","5000","3"'), row);
  // Users get only their own rows.
  const own = await get(csvUser);
  assert.deepEqual(own.text.trim().split("\r\n").slice(1).map((l) => l.split(",")[0]), ['"csv@example.com"']);
});
