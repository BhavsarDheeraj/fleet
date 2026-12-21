// Account problems reach the Teams channel once per cooldown, and "fixed" messages follow.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";

const posts: Array<{ title: string; label: string; detail: string }> = [];
let usagePct = 50;
let extra: Record<string, unknown> | null = null;
let offer: Record<string, unknown> = {};
const teams = createServer((req, res) => {
  let raw = "";
  req.on("data", (c) => (raw += c));
  req.on("end", () => {
    const body = JSON.parse(raw).attachments[0].content.body;
    posts.push({ label: body[0].text, title: body[1].text, detail: body[2].text });
    res.writeHead(202).end();
  });
});
const claude = createServer((_req, res) => {
  res.writeHead(200, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ five_hour: null, seven_day: { utilization: usagePct, resets_at: new Date(Date.now() + 86400_000).toISOString() }, extra_usage: extra, tangelo: null, promo_credits: null, ...offer }));
});
await Promise.all([teams, claude].map((s) => new Promise<void>((r) => s.listen(0, "127.0.0.1", r))));
process.env.FLEET_API_BASE = `http://127.0.0.1:${(claude.address() as AddressInfo).port}`;
const { Store } = await import("../src/hub/store.ts");
const { Engine } = await import("../src/hub/engine.ts");
const { TeamsAlerts } = await import("../src/hub/alerts.ts");

const dir = mkdtempSync(join(tmpdir(), "fleet-alerts-"));
after(() => { teams.close(); claude.close(); rmSync(dir, { recursive: true, force: true }); });
const settle = async (n: number) => { for (let i = 0; i < 100 && posts.length < n; i++) await new Promise((r) => setTimeout(r, 20)); };

test("usage limit, blocked account and stranded devices post to Teams, deduplicated", async () => {
  const store = new Store(dir);
  const engine = new Engine(store);
  const alerts = new TeamsAlerts(`http://127.0.0.1:${(teams.address() as AddressInfo).port}/hook`, "https://fleet.example");
  store.onAudit = (e) => alerts.handle(e);
  const a = {
    id: "a", label: "", email: "a@example.com", displayName: "a", accountUuid: "u", organizationUuid: "o", organizationName: "a",
    subscriptionType: "max", rateLimitTier: "", oauthAccount: {},
    tokens: { accessToken: "at-a", refreshToken: "rt-a", expiresAt: Date.now() + 8 * 3600_000, scopes: ["user:inference"] },
    tokenVersion: 1, enabled: true, status: "ok" as const, statusMessage: "", failingSince: null,
    usage: null, usageFetchedAt: null, usageError: "", lastRefreshAt: null, createdAt: Date.now(),
  };
  store.state.accounts.push(a);
  store.state.devices.push({ id: "d", name: "Rahul's Mac", hostname: "d", platform: "darwin", tokenHash: "d", enabled: true, pinnedAccountId: null,
    assignedAccountId: "a", assignedAt: Date.now() - 3600_000, assignReason: "kept", appliedAccountId: "a", appliedVersion: 1,
    lastSeenAt: Date.now(), activeSessions: 1, agentVersion: "t", lastError: "", createdAt: Date.now() });

  await engine.pollUsage(a); // 50%: nothing to say
  usagePct = 93; await engine.pollUsage(a);
  await settle(1);
  assert.match(posts.at(-1)!.title, /almost used up: a@example.com/);

  usagePct = 100; await engine.pollUsage(a); engine.rebalance();
  await settle(3);
  assert.ok(posts.some((p) => /usage limit used up: a@example.com/.test(p.title) && p.label === "Action needed"));
  assert.ok(posts.some((p) => /no working Claude account/.test(p.title) && /Rahul's Mac/.test(p.detail)));

  const count = posts.length;
  engine.rebalance();
  store.audit({ actor: "system", action: "account.blocked", accountEmail: "a@example.com", detail: "x" });
  store.audit({ actor: "system", action: "account.blocked", accountEmail: "a@example.com", detail: "x again" });
  store.audit({ actor: "system", action: "device.assigned", accountEmail: "a@example.com", detail: "not an alert" });
  await settle(count + 1);
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(posts.length, count + 1, "repeat alerts inside the cooldown and non-alert events are not posted");

  usagePct = 20; await engine.pollUsage(a); engine.rebalance();
  await settle(count + 3);
  assert.ok(posts.some((p) => /Claude reset the limit/.test(p.title) && p.label === "Resolved"));
  assert.ok(posts.some((p) => /All devices have a working Claude account again/.test(p.title)));
  engine.stop();
});

test("alerts are off without a webhook and the test alert reports it", async () => {
  const off = new TeamsAlerts(undefined, undefined);
  assert.equal(off.enabled, false);
  off.handle({ id: "1", at: Date.now(), actor: "system", action: "account.blocked", detail: "x" });
  await assert.rejects(off.sendTest("me@example.com"), /not set up/);
});

test("extra usage: devices stay on it, and starting, running out and returning are posted", async () => {
  posts.length = 0;
  const store = new Store(mkdtempSync(join(dir, "x-")));
  const engine = new Engine(store);
  const alerts = new TeamsAlerts(`http://127.0.0.1:${(teams.address() as AddressInfo).port}/hook`, undefined);
  store.onAudit = (e) => alerts.handle(e);
  const a = {
    id: "x", label: "", email: "x@example.com", displayName: "x", accountUuid: "u", organizationUuid: "o", organizationName: "x",
    subscriptionType: "max", rateLimitTier: "", oauthAccount: {},
    tokens: { accessToken: "at-x", refreshToken: "rt-x", expiresAt: Date.now() + 8 * 3600_000, scopes: ["user:inference"] },
    tokenVersion: 1, enabled: true, status: "ok" as const, statusMessage: "", failingSince: null,
    usage: null, usageFetchedAt: null, usageError: "", lastRefreshAt: null, createdAt: Date.now(),
  };
  store.state.accounts.push(a);
  store.state.devices.push({ id: "d", name: "Mac", hostname: "d", platform: "darwin", tokenHash: "d", enabled: true, pinnedAccountId: null,
    assignedAccountId: "x", assignedAt: Date.now() - 3600_000, assignReason: "kept", appliedAccountId: "x", appliedVersion: 1,
    lastSeenAt: Date.now(), activeSessions: 1, agentVersion: "t", lastError: "", createdAt: Date.now() });
  extra = { is_enabled: true, monthly_limit: 200000, used_credits: 834, currency: "USD", disabled_reason: null, spend_limit_reached: false };
  usagePct = 95; await engine.pollUsage(a);
  usagePct = 100; await engine.pollUsage(a); engine.rebalance();
  await settle(1);
  assert.ok(posts.some((p) => /now on extra usage: x@example.com/.test(p.title) && /\$1,991.66 of \$2,000.00 left/.test(p.detail)));
  assert.ok(!posts.some((p) => /no working Claude account/.test(p.title)), "a device on extra usage is not stranded");
  assert.equal(store.state.devices[0]!.assignedAccountId, "x");

  extra = { ...extra, is_enabled: false, disabled_reason: "out_of_credits" };
  await engine.pollUsage(a); engine.rebalance();
  await settle(posts.length + 2);
  assert.ok(posts.some((p) => /Extra usage used up: x@example.com/.test(p.title) && /ran out of credits/.test(p.detail)));
  assert.ok(posts.some((p) => /no working Claude account/.test(p.title)));
  extra = null;
  engine.stop();
});

test("a new field in Claude's usage response (an offer) is posted once", async () => {
  posts.length = 0;
  const { fetchUsage } = await import("../src/hub/anthropic.ts");
  const store = new Store(mkdtempSync(join(dir, "o-")));
  const engine = new Engine(store);
  const alerts = new TeamsAlerts(`http://127.0.0.1:${(teams.address() as AddressInfo).port}/hook`, undefined);
  store.onAudit = (e) => alerts.handle(e);
  const a = {
    id: "o", label: "", email: "o@example.com", displayName: "o", accountUuid: "u", organizationUuid: "o", organizationName: "o",
    subscriptionType: "max", rateLimitTier: "", oauthAccount: {},
    tokens: { accessToken: "at-o", refreshToken: "rt-o", expiresAt: Date.now() + 8 * 3600_000, scopes: ["user:inference"] },
    tokenVersion: 1, enabled: true, status: "ok" as const, statusMessage: "", failingSince: null,
    usage: null, usageFetchedAt: null, usageError: "", lastRefreshAt: null, createdAt: Date.now(),
  };
  store.state.accounts.push(a);
  usagePct = 40;
  await engine.pollUsage(a);
  extra = null;
  offer = { amber_cistern_offer: { kind: "limit_reset", expires_at: "2026-12-12T00:00:00Z" } };
  await engine.pollUsage(a);
  await engine.pollUsage(a);
  await settle(1);
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(posts.filter((p) => /offer or new feature on o@example.com/.test(p.title)).length, 1);
  assert.match(posts[0]!.detail, /amber_cistern_offer/);
  assert.equal((await fetchUsage("at-o")).offers?.amber_cistern_offer?.includes("limit_reset"), true);
  offer = {};
  engine.stop();
});

test("Slack gets the same alerts as Block Kit; both channels are fanned out to and the time zone is configurable", async () => {
  const slackPosts: any[] = [];
  const slack = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => { slackPosts.push(JSON.parse(raw)); res.writeHead(200).end("ok"); });
  });
  await new Promise<void>((r) => slack.listen(0, "127.0.0.1", r));
  try {
    const { Alerts, SlackAlerts } = await import("../src/hub/alerts.ts");
    const both = new Alerts([
      new TeamsAlerts(`http://127.0.0.1:${(teams.address() as AddressInfo).port}/hook`, undefined, "Asia/Tokyo"),
      new SlackAlerts(`http://127.0.0.1:${(slack.address() as AddressInfo).port}/hook`, "https://fleet.example", "Asia/Tokyo"),
    ]);
    assert.deepEqual(both.channels, ["Teams", "Slack"]);
    const before = posts.length;
    both.handle({ id: "x", at: Date.UTC(2026, 0, 5, 3, 0), actor: "system", action: "policy.limit_reached", ownerEmail: "sam@example.com", detail: "sam@example.com used 2.1M of 2M daily tokens <script>" });
    for (let i = 0; i < 100 && (slackPosts.length < 1 || posts.length <= before); i++) await new Promise((r) => setTimeout(r, 20));
    assert.equal(posts.length, before + 1, "Teams got it");
    const msg = slackPosts[0];
    assert.equal(msg.text, "Action needed: Token cap reached: sam@example.com");
    assert.match(msg.blocks[0].text.text, /\*Token cap reached: sam@example\.com\*/);
    assert.match(msg.blocks[0].text.text, /&lt;script&gt;/, "Slack markup is escaped");
    assert.equal(msg.blocks[0].accessory.url, "https://fleet.example");
    assert.match(msg.blocks[1].elements[0].text, /12:00 PM GMT\+9/, "times use FLEET_TIMEZONE");
    await both.sendTest("root@example.com");
    assert.equal(slackPosts.length, 2);
    await assert.rejects(new Alerts([new SlackAlerts(undefined, undefined)]).sendTest("x"), /No alert channel/);
  } finally {
    slack.close();
  }
});
