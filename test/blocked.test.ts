// An account Claude refuses (subscription not renewed / payment due) must lose its devices, and get them back once it works.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";

const blocked = new Set<string>();
const mock = createServer((req, res) => {
  const who = (req.headers.authorization ?? "").replace("Bearer at-", "");
  res.writeHead(blocked.has(who) ? 403 : 200, { "Content-Type": "application/json" });
  res.end(JSON.stringify(blocked.has(who)
    ? { type: "error", error: { type: "permission_error", message: "OAuth authentication is currently not allowed for this organization.", details: { error_code: "oauth_not_allowed_for_organization" } } }
    : { five_hour: null, seven_day: { utilization: who === "a" ? 10 : 30, resets_at: null } }));
});
await new Promise<void>((r) => mock.listen(0, "127.0.0.1", r));
process.env.FLEET_API_BASE = `http://127.0.0.1:${(mock.address() as AddressInfo).port}`;
const { Store } = await import("../src/hub/store.ts");
const { Engine } = await import("../src/hub/engine.ts");

const dir = mkdtempSync(join(tmpdir(), "fleet-blocked-"));
after(() => { mock.close(); rmSync(dir, { recursive: true, force: true }); });

const account = (id: string) => ({
  id, label: "", email: `${id}@example.com`, displayName: id, accountUuid: `u-${id}`, organizationUuid: `o-${id}`, organizationName: id,
  subscriptionType: "max", rateLimitTier: "", oauthAccount: {},
  tokens: { accessToken: `at-${id}`, refreshToken: `rt-${id}`, expiresAt: Date.now() + 8 * 3600_000, scopes: ["user:inference"] },
  tokenVersion: 1, enabled: true, status: "ok" as const, statusMessage: "", failingSince: null,
  usage: null, usageFetchedAt: null, usageError: "", lastRefreshAt: null, createdAt: Date.now(),
});
const device = (id: string, accountId: string, pinned = false) => ({
  id, name: id, hostname: id, platform: "darwin", tokenHash: id, enabled: true, pinnedAccountId: pinned ? accountId : null,
  assignedAccountId: accountId, assignedAt: Date.now() - 3600_000, assignReason: "kept", appliedAccountId: accountId, appliedVersion: 1,
  lastSeenAt: Date.now(), activeSessions: 1, agentVersion: "test", lastError: "", createdAt: Date.now(),
});

test("devices leave an account Claude refuses and return when it recovers", async () => {
  const store = new Store(dir);
  const engine = new Engine(store);
  store.state.accounts.push(account("a"), account("b"));
  store.state.devices.push(device("free", "a"), device("pinned", "a", true));
  const a = store.state.accounts[0]!;

  blocked.add("a");
  await engine.pollUsage(a);
  engine.rebalance();
  assert.equal(a.status, "blocked");
  assert.match(a.statusMessage, /not renewed/);
  const byId = (id: string) => store.state.devices.find((d) => d.id === id)!;
  assert.equal(byId("free").assignedAccountId, "b");
  assert.equal(byId("pinned").assignedAccountId, "b", "a pinned device must not stay on a refused account");
  assert.match(byId("pinned").assignReason, /pinned account unavailable/);

  // A token renewal alone must not mark it healthy again.
  (engine as unknown as { setTokens(a: unknown, t: unknown): void }).setTokens(a, { ...a.tokens, accessToken: "at-a" });
  assert.equal(a.status, "blocked");

  blocked.delete("a");
  await engine.pollUsage(a);
  engine.rebalance();
  assert.equal(a.status, "ok");
  assert.equal(byId("pinned").assignedAccountId, "a", "pinned device goes back once its account works");
});

test("a device login rejected on two devices is retired so devices get the hub's login", () => {
  const store = new Store(mkdtempSync(join(dir, "dt-")));
  const engine = new Engine(store);
  const a = { ...account("c"), deviceToken: { accessToken: "dt-c", expiresAt: Date.now() + 365 * 86400_000, scopes: ["user:inference"], createdAt: Date.now() } };
  store.state.accounts.push(a);
  engine.accountFailedOnDevice(a, "d1", "auth");
  assert.ok(a.deviceToken, "one device alone is not enough to retire the device login");
  engine.accountFailedOnDevice(a, "d1", "auth");
  assert.ok(a.deviceToken, "the same device twice still counts once");
  const before = a.tokenVersion;
  engine.accountFailedOnDevice(a, "d2", "auth");
  assert.equal(a.deviceToken, null);
  assert.ok(a.tokenVersion > before, "devices must be told to rewrite their login");
  engine.stop();
});
