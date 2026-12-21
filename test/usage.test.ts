import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { OAUTH, fetchUsage } from "../src/hub/anthropic.ts";
import { computeAssignments, limitReached, utilization } from "../src/hub/scheduler.ts";

// The shape /api/oauth/usage returned for real accounts on 2026-11-02: no 5-hour window, weekly in both places.
const NOV_2026 = {
  five_hour: null,
  seven_day: { utilization: 88, resets_at: "2026-11-04T00:00:00.322149+00:00" },
  seven_day_opus: null,
  limits: [
    { kind: "weekly_all", group: "weekly", percent: 88, severity: "warning", resets_at: "2026-11-04T00:00:00.322149+00:00", scope: null, is_active: true },
    { kind: "weekly_scoped", group: "weekly", percent: 9, severity: "normal", resets_at: "2026-11-03T23:59:59.691164+00:00", scope: { model: { id: null, display_name: "Fable" }, surface: null }, is_active: false },
  ],
};

async function withUsage(body: unknown, fn: () => Promise<void>) {
  const server = createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(body));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const saved = OAUTH.apiBase;
  (OAUTH as { apiBase: string }).apiBase = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  try {
    await fn();
  } finally {
    (OAUTH as { apiBase: string }).apiBase = saved;
    server.close();
  }
}

test("usage without a 5-hour window is weekly-driven", async () => {
  await withUsage(NOV_2026, async () => {
    const u = await fetchUsage("t");
    assert.equal(u.fiveHour, undefined);
    assert.equal(u.sevenDay?.utilization, 88);
    assert.equal(u.sevenDay?.resetsAt, Date.parse("2026-11-04T00:00:00.322149+00:00"));
    assert.deepEqual(u.scoped?.map((w) => [w.name, w.utilization]), [["Fable", 9]]);
    assert.equal(utilization(u), 88);
    assert.equal(limitReached(u), false);
  });
});

test("weekly falls back to the limits list when seven_day is missing", async () => {
  await withUsage({ ...NOV_2026, seven_day: null, limits: [{ ...NOV_2026.limits[0], percent: 100 }] }, async () => {
    const u = await fetchUsage("t");
    assert.equal(u.sevenDay?.utilization, 100);
    assert.equal(limitReached(u), true);
  });
});

test("weekly-only accounts are distributed by weekly headroom", () => {
  const now = Date.now();
  const wk = (p: number) => ({ sevenDay: { utilization: p, resetsAt: now + 86400_000 } });
  const accounts = [
    { id: "full", usable: true, usage: wk(100) },
    { id: "busy", usable: true, usage: wk(88) },
    { id: "free", usable: true, usage: wk(16) },
  ];
  const devices = [{ id: "d1", enabled: true, online: true, activeSessions: 1, assignedAccountId: null, pinnedAccountId: null, assignedAt: null }];
  const a = computeAssignments(accounts, devices as never, { switchThreshold: 90, minDwellMinutes: 20, rebalanceMargin: 25 }, now);
  assert.equal(a.get("d1")?.accountId, "free");
});

test("a model-scoped limit such as Fable counts toward the binding limit", () => {
  const now = Date.now();
  const usage = (weekly: number, fable: number) => ({
    sevenDay: { utilization: weekly, resetsAt: now + 86400_000 },
    scoped: [{ name: "Fable", utilization: fable, resetsAt: now + 2 * 86400_000 }],
  });
  assert.equal(utilization(usage(20, 60)), 60);
  assert.equal(limitReached(usage(20, 100)), true);
  const accounts = [
    { id: "fable-full", usable: true, usage: usage(10, 100) },
    { id: "fable-busy", usable: true, usage: usage(10, 80) },
    { id: "ok", usable: true, usage: usage(40, 30) },
  ];
  const devices = [{ id: "d1", enabled: true, online: true, activeSessions: 1, assignedAccountId: null, pinnedAccountId: null, assignedAt: null }];
  const a = computeAssignments(accounts, devices as never, { switchThreshold: 90, minDwellMinutes: 20, rebalanceMargin: 25 }, now);
  assert.equal(a.get("d1")?.accountId, "ok");
});
