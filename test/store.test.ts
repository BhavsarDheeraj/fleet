// SQLite store: persistence, row-level saves, legacy import, audit queries and retention.
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { encrypt, loadOrCreateMasterKey } from "../src/hub/crypto.ts";
import { Store, backupDatabase } from "../src/hub/store.ts";
import type { Account, Device } from "../src/hub/types.ts";

const tmp = () => mkdtempSync(join(tmpdir(), "fleet-store-"));

const account = (id: string, email: string): Account => ({
  id, label: email, email, displayName: email, accountUuid: id, organizationUuid: "o", organizationName: "O",
  subscriptionType: "max", rateLimitTier: "t", oauthAccount: {},
  tokens: { accessToken: `at-${id}`, refreshToken: `rt-${id}`, expiresAt: 1, scopes: ["x"] } as Account["tokens"],
  deviceToken: { accessToken: `sk-dev-${id}`, expiresAt: 2, scopes: ["user:inference"], createdAt: 1 },
  tokenVersion: 1, enabled: true, status: "ok", statusMessage: "", failingSince: null, usage: null,
  usageFetchedAt: null, usageError: "", lastRefreshAt: null, createdAt: 1,
});

const device = (id: string, ownerEmail: string | null): Device => ({
  id, name: id, hostname: id, platform: "darwin", ownerEmail, tokenHash: "h", enabled: true, pinnedAccountId: null,
  assignedAccountId: null, assignedAt: null, assignReason: "", appliedAccountId: null, appliedVersion: null,
  lastSeenAt: null, activeSessions: 0, agentVersion: "", lastError: "", createdAt: 1,
});

const rawDb = (dir: string) =>
  ["fleet.db", "fleet.db-wal"].map((f) => join(dir, f)).filter(existsSync).map((f) => readFileSync(f, "latin1")).join("");

test("state survives a restart, with both Claude logins encrypted on disk", () => {
  const dir = tmp();
  const s1 = new Store(dir);
  s1.state.accounts.push(account("a1", "one@x.com"));
  s1.state.devices.push(device("d1", "dev@x.com"));
  s1.state.users.push({ email: "dev@x.com", name: "Dev", role: "user", passwordHash: "scrypt:salt:hash", enabled: true, addedBy: "a", createdAt: 1, lastLoginAt: null });
  s1.state.settings.switchThreshold = 77;
  s1.state.auth.oauth = { enabled: true, label: "Sign in with Google", issuer: "https://accounts.example.com", clientId: "cid", clientSecret: "oauth-client-secret-1" };
  s1.close();

  const raw = rawDb(dir);
  assert.ok(raw.includes("one@x.com"));
  assert.ok(!/at-a1|rt-a1|sk-dev-a1/.test(raw), "tokens must be encrypted at rest");
  assert.ok(!raw.includes("oauth-client-secret-1"), "the OAuth client secret must be encrypted at rest");

  const s2 = new Store(dir);
  assert.equal(s2.state.accounts[0]!.tokens.refreshToken, "rt-a1");
  assert.equal(s2.state.accounts[0]!.deviceToken!.accessToken, "sk-dev-a1");
  assert.equal(s2.state.devices[0]!.ownerEmail, "dev@x.com");
  assert.equal(s2.state.users[0]!.role, "user");
  assert.equal(s2.state.users[0]!.passwordHash, "scrypt:salt:hash");
  assert.equal(s2.state.settings.switchThreshold, 77);
  assert.equal(s2.state.auth.oauth!.clientSecret, "oauth-client-secret-1");
  s2.close();
  rmSync(dir, { recursive: true });
});

test("saves write only changed rows and remove deleted ones", () => {
  const dir = tmp();
  const s = new Store(dir);
  s.state.devices.push(device("d1", null), device("d2", null));
  s.flush();
  const db = new DatabaseSync(join(dir, "fleet.db"));
  s.state.devices[0]!.name = "renamed";
  s.state.devices.splice(1, 1);
  s.flush();
  const rows = db.prepare("SELECT id, data FROM devices").all() as { id: string; data: string }[];
  assert.deepEqual(rows.map((r) => r.id), ["d1"]);
  assert.equal(JSON.parse(rows[0]!.data).name, "renamed");
  db.close();
  s.close();
  rmSync(dir, { recursive: true });
});

test("imports a pre-SQLite state.json once, including plain-text device logins and the audit log", () => {
  const dir = tmp();
  const key = loadOrCreateMasterKey(join(dir, "master.key"));
  const a = account("a1", "one@x.com");
  writeFileSync(join(dir, "state.json"), JSON.stringify({
    accounts: [{ ...a, tokens: encrypt(key, JSON.stringify(a.tokens)) }], // deviceToken in plain text, as before
    devices: [device("d1", "dev@x.com")],
    settings: { switchThreshold: 88 },
    enrollments: [], sessions: [], adminPasswordHash: null, users: [{ email: "old@x.com", name: "Old", role: "dev", enabled: true, addedBy: "a", createdAt: 1, lastLoginAt: null }],
    audit: [{ id: "e1", at: Date.now() - 1000, actor: "system", action: "device.enrolled", detail: "enrolled", deviceId: "d1" }],
  }));

  const s = new Store(dir);
  assert.equal(s.state.accounts[0]!.tokens.accessToken, "at-a1");
  assert.equal(s.state.accounts[0]!.deviceToken!.accessToken, "sk-dev-a1");
  assert.equal(s.state.settings.switchThreshold, 88);
  assert.equal(s.state.users[0]!.role, "user", "the old dev role becomes user");
  assert.equal(s.state.users[0]!.passwordHash, null);
  assert.equal(s.queryAudit({ limit: 10 })[0]!.id, "e1");
  s.state.settings.switchThreshold = 50;
  s.close();
  assert.ok(!/sk-dev-a1/.test(rawDb(dir)), "device login is encrypted after import");

  // state.json is left alone, and not imported again over newer data.
  assert.ok(existsSync(join(dir, "state.json")));
  const s2 = new Store(dir);
  assert.equal(s2.state.settings.switchThreshold, 50);
  assert.equal(s2.queryAudit({ limit: 10 }).length, 1);
  s2.close();
  rmSync(dir, { recursive: true });
});

test("audit queries page newest-first and devs see only their own history", () => {
  const dir = tmp();
  const s = new Store(dir);
  s.state.devices.push(device("mine", "dev@x.com"), device("theirs", "other@x.com"));
  s.audit({ actor: "system", action: "a", detail: "on my device", deviceId: "mine" });
  s.audit({ actor: "system", action: "b", detail: "on their device", deviceId: "theirs" });
  s.audit({ actor: "dev@x.com", action: "c", detail: "I did something" });
  s.audit({ actor: "admin@x.com", action: "d", detail: "admin thing" });

  assert.equal(s.queryAudit({ limit: 10 }).length, 4);
  assert.deepEqual(s.queryAudit({ limit: 10 }).map((e) => e.action), ["d", "c", "b", "a"]);
  const devView = s.queryAudit({ limit: 10, viewer: { email: "dev@x.com", deviceIds: ["mine"] } });
  assert.deepEqual(devView.map((e) => e.action).sort(), ["a", "c"]);
  assert.deepEqual(s.queryAudit({ limit: 10, deviceId: "theirs" }).map((e) => e.action), ["b"]);
  assert.equal(s.queryAudit({ limit: 2 }).length, 2);
  assert.equal(s.queryAudit({ limit: 10, before: 0 }).length, 0);
  s.close();
  rmSync(dir, { recursive: true });
});

test("old audit events are dropped after the retention period, and backups are consistent copies", () => {
  const dir = tmp();
  let s = new Store(dir, { auditRetentionDays: 30 });
  s.audit({ actor: "system", action: "new", detail: "recent" });
  s.flush();
  const db = new DatabaseSync(join(dir, "fleet.db"));
  db.prepare("INSERT INTO audit (id, at, actor, action, data) VALUES ('old', ?, 'system', 'old', '{}')").run(Date.now() - 40 * 86_400_000);
  db.close();
  s.close();
  s = new Store(dir, { auditRetentionDays: 30 });
  assert.deepEqual(s.queryAudit({ limit: 10 }).map((e) => e.action), ["new"]);

  const dest = join(dir, "backup.db");
  backupDatabase(s.file, dest);
  const copy = new DatabaseSync(dest, { readOnly: true });
  assert.equal((copy.prepare("SELECT count(*) AS n FROM audit").get() as { n: number }).n, 1);
  copy.close();
  s.close();
  rmSync(dir, { recursive: true });
});
