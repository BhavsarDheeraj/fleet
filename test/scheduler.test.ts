import assert from "node:assert/strict";
import { test } from "node:test";
import { computeAssignments, type SchedAccount, type SchedDevice } from "../src/hub/scheduler.ts";
import type { Usage } from "../src/hub/types.ts";

const policy = { switchThreshold: 90, minDwellMinutes: 20, rebalanceMargin: 25 };
const NOW = 1_800_000_000_000;

const usage = (five: number, week = 0): Usage => ({
  fiveHour: { utilization: five, resetsAt: NOW + 3600_000 },
  sevenDay: { utilization: week, resetsAt: NOW + 86400_000 },
});
const acct = (id: string, five: number, week = 0, usable = true): SchedAccount => ({ id, usable, usage: usage(five, week) });
const dev = (id: string, extra: Partial<SchedDevice> = {}): SchedDevice => ({
  id,
  enabled: true,
  online: true,
  activeSessions: 1,
  pinnedAccountId: null,
  assignedAccountId: null,
  assignedAt: null,
  ...extra,
});

test("new devices spread across accounts by headroom", () => {
  const plan = computeAssignments([acct("a", 10), acct("b", 10), acct("c", 10)], [dev("1"), dev("2"), dev("3")], policy, NOW);
  const used = new Set([...plan.values()].map((p) => p.accountId));
  assert.equal(used.size, 3);
});

test("more devices go to the account with more headroom", () => {
  // 100 vs 50 headroom across 4 devices → 3 and 1.
  const plan = computeAssignments([acct("a", 0), acct("b", 50)], [dev("1"), dev("2"), dev("3"), dev("4")], policy, NOW);
  const onA = [...plan.values()].filter((p) => p.accountId === "a").length;
  assert.equal(onA, 3);
});

test("weekly usage counts as the binding limit", () => {
  const plan = computeAssignments([acct("a", 5, 95), acct("b", 40, 40)], [dev("1")], policy, NOW);
  assert.equal(plan.get("1")!.accountId, "b");
});

test("device leaves an account that crossed the threshold", () => {
  const plan = computeAssignments(
    [acct("a", 92), acct("b", 30)],
    [dev("1", { assignedAccountId: "a", assignedAt: NOW - 60_000 })],
    policy,
    NOW,
  );
  assert.equal(plan.get("1")!.accountId, "b");
  assert.equal(plan.get("1")!.changed, true);
});

test("device stays put below threshold during dwell time", () => {
  const plan = computeAssignments(
    [acct("a", 80), acct("b", 0)],
    [dev("1", { assignedAccountId: "a", assignedAt: NOW - 60_000 })],
    policy,
    NOW,
  );
  assert.equal(plan.get("1")!.accountId, "a");
  assert.equal(plan.get("1")!.changed, false);
});

test("after dwell, a lopsided device is rebalanced, one per pass", () => {
  const old = NOW - 3600_000;
  const plan = computeAssignments(
    [acct("a", 60), acct("b", 0)],
    [dev("1", { assignedAccountId: "a", assignedAt: old }), dev("2", { assignedAccountId: "a", assignedAt: old })],
    policy,
    NOW,
  );
  const moved = [...plan.values()].filter((p) => p.changed);
  assert.equal(moved.length, 1);
  assert.equal(moved[0]!.accountId, "b");
});

test("small differences don't cause rebalancing", () => {
  const old = NOW - 3600_000;
  const plan = computeAssignments(
    [acct("a", 30), acct("b", 20)],
    [dev("1", { assignedAccountId: "a", assignedAt: old }), dev("2", { assignedAccountId: "b", assignedAt: old })],
    policy,
    NOW,
  );
  assert.ok([...plan.values()].every((p) => !p.changed));
});

test("pinned devices stay pinned", () => {
  const plan = computeAssignments([acct("a", 99), acct("b", 0)], [dev("1", { pinnedAccountId: "a", assignedAccountId: "a" })], policy, NOW);
  assert.equal(plan.get("1")!.accountId, "a");
});

test("billing failure switches only the reporting device and bypasses dwell", () => {
  const devices = [
    dev("one", { assignedAccountId: "a", assignedAt: NOW - 1000, billingHolds: { a: NOW + 30_000 } }),
    dev("two", { assignedAccountId: "a", assignedAt: NOW - 1000 }),
  ];
  const plan = computeAssignments([acct("a", 10), acct("b", 20)], devices, policy, NOW);
  assert.equal(plan.get("one")!.accountId, "b");
  assert.equal(plan.get("one")!.reason, "billing error on previous account");
  assert.equal(plan.get("two")!.accountId, "a");
});

test("billing holds expire; pinned devices move temporarily; no-alternative devices keep their assignment", () => {
  const accounts = [acct("a", 10), acct("b", 20)];
  const expired = computeAssignments(accounts, [dev("x", { assignedAccountId: "a", billingHolds: { a: NOW - 1 } })], policy, NOW);
  assert.equal(expired.get("x")!.accountId, "a");
  const pinned = computeAssignments(accounts, [dev("x", { assignedAccountId: "a", pinnedAccountId: "a", billingHolds: { a: NOW + 1 } })], policy, NOW);
  assert.equal(pinned.get("x")!.accountId, "b");
  assert.match(pinned.get("x")!.reason, /billing error.*pinned account unavailable/);
  const unavailable = computeAssignments([acct("a", 10)], [dev("x", { assignedAccountId: "a", billingHolds: { a: NOW + 1 } })], policy, NOW);
  assert.equal(unavailable.get("x")!.accountId, "a");
  assert.match(unavailable.get("x")!.reason, /no alternative/);
});

test("unusable accounts are skipped", () => {
  const plan = computeAssignments([acct("a", 0, 0, false), acct("b", 50)], [dev("1", { assignedAccountId: "a" })], policy, NOW);
  assert.equal(plan.get("1")!.accountId, "b");
});

test("when every account is exhausted, pick the one with most headroom", () => {
  const plan = computeAssignments(
    [acct("a", 99), acct("b", 93)],
    [dev("1", { assignedAccountId: "a", assignedAt: NOW - 3600_000 })],
    policy,
    NOW,
  );
  assert.equal(plan.get("1")!.accountId, "b");
});

test("disabled devices are left untouched", () => {
  const plan = computeAssignments([acct("a", 99), acct("b", 0)], [dev("1", { enabled: false, assignedAccountId: "a" })], policy, NOW);
  assert.equal(plan.get("1")!.changed, false);
});

test("no accounts means no assignment and no crash", () => {
  const plan = computeAssignments([], [dev("1")], policy, NOW);
  assert.equal(plan.get("1")!.accountId, null);
});

test("an account at its weekly limit is never picked while another account works", () => {
  // b is at 95% (above threshold) but still usable; a is at 100% weekly and blocked.
  const plan = computeAssignments([acct("a", 0, 100), acct("b", 95)], [dev("1"), dev("2")], policy, NOW);
  for (const p of plan.values()) assert.equal(p.accountId, "b");
});

test("a device on an account that hit its weekly limit moves off it", () => {
  const plan = computeAssignments(
    [acct("a", 0, 100), acct("b", 40)],
    [dev("1", { assignedAccountId: "a", assignedAt: NOW - 60_000 })],
    policy,
    NOW,
  );
  assert.equal(plan.get("1")!.accountId, "b");
  assert.equal(plan.get("1")!.reason, "previous account hit its limit");
});

test("when every account is at its limit, pick the one that resets soonest", () => {
  const soon: SchedAccount = { id: "soon", usable: true, usage: { fiveHour: { utilization: 0, resetsAt: null }, sevenDay: { utilization: 100, resetsAt: NOW + 3600_000 } } };
  const late: SchedAccount = { id: "late", usable: true, usage: { fiveHour: { utilization: 0, resetsAt: null }, sevenDay: { utilization: 100, resetsAt: NOW + 86400_000 } } };
  const plan = computeAssignments([late, soon], [dev("1")], policy, NOW);
  assert.equal(plan.get("1")!.accountId, "soon");
});

test("pinned devices move off an unusable account and return when it is usable", () => {
  const away = computeAssignments([acct("a", 0, 0, false), acct("b", 50)], [dev("1", { pinnedAccountId: "a", assignedAccountId: "a" })], policy, NOW);
  assert.equal(away.get("1")!.accountId, "b");
  const back = computeAssignments([acct("a", 0), acct("b", 50)], [dev("1", { pinnedAccountId: "a", assignedAccountId: "b" })], policy, NOW);
  assert.equal(back.get("1")!.accountId, "a");
  assert.equal(back.get("1")!.reason, "pinned");
});

test("an account at its plan limit with extra usage is used before fully used accounts, and devices don't hop", () => {
  const now = Date.now();
  const extra = (usedMinor: number, limitMinor: number | null, disabledReason: string | null = null) =>
    ({ enabled: disabledReason === null, usedMinor, limitMinor, currency: "USD", disabledReason, spendLimitReached: false });
  const full = (e?: ReturnType<typeof extra>) => ({ sevenDay: { utilization: 100, resetsAt: now + 3600_000 }, ...(e ? { extra: e } : {}) });
  const accounts = [
    { id: "a", usable: true, usage: full() },
    { id: "b", usable: true, usage: full(extra(834, 200000)) },
    { id: "c", usable: true, usage: full(extra(0, 4000, "out_of_credits")) },
  ];
  const dev = (id: string, assigned: string | null) => ({ id, enabled: true, online: true, activeSessions: 1, pinnedAccountId: null, assignedAccountId: assigned, assignedAt: now - 3600_000 });
  const policy = { switchThreshold: 90, minDwellMinutes: 20, rebalanceMargin: 25 };
  let plan = computeAssignments(accounts, [dev("x", "a"), dev("y", "c"), dev("z", null)], policy, now);
  for (const id of ["x", "y", "z"]) assert.equal(plan.get(id)!.accountId, "b", `${id} goes to the account with extra usage`);
  assert.match(plan.get("x")!.reason, /extra usage/);

  const two = [...accounts, { id: "d", usable: true, usage: full(extra(0, 500000)) }];
  plan = computeAssignments(two, [dev("x", "b")], policy, now);
  assert.equal(plan.get("x")!.accountId, "b", "stays on its extra-usage account instead of hopping");
  assert.equal(plan.get("x")!.changed, false);

  plan = computeAssignments([...two, { id: "e", usable: true, usage: { sevenDay: { utilization: 20, resetsAt: null } } }], [dev("x", "b")], policy, now);
  assert.equal(plan.get("x")!.accountId, "b", "a lone device on extra usage stays; a fresh account doesn't pull it");
  assert.equal(plan.get("x")!.reason, "kept (on extra usage)");
});

test("adding a fresh account splits devices with an extra-usage account instead of moving them all", () => {
  const now = Date.now();
  const accounts = [
    { id: "paid", usable: true, usage: { sevenDay: { utilization: 100, resetsAt: now + 5 * 86400_000 },
      extra: { enabled: true, usedMinor: 11499, limitMinor: 200000, currency: "USD", disabledReason: null, spendLimitReached: false } } },
    { id: "fresh", usable: true, usage: { sevenDay: { utilization: 5, resetsAt: now + 7 * 86400_000 } } },
  ];
  const policy = { switchThreshold: 97, minDwellMinutes: 20, rebalanceMargin: 25 };
  let devices = Array.from({ length: 12 }, (_, i) => ({ id: `d${i}`, enabled: true, online: true, activeSessions: i % 3 === 0 ? 1 : 0,
    pinnedAccountId: null as string | null, assignedAccountId: "paid" as string | null, assignedAt: now - 3600_000 as number | null }));
  let moves = 0;
  for (let pass = 0; pass < 50; pass++) {
    const plan = computeAssignments(accounts, devices, policy, now);
    const changed = [...plan.values()].filter((p) => p.changed).length;
    assert.ok(changed <= 1, "at most one device moves per pass");
    if (changed === 0) break;
    moves += changed;
    devices = devices.map((d) => { const p = plan.get(d.id)!; return p.changed ? { ...d, assignedAccountId: p.accountId, assignedAt: now } : d; });
  }
  const onFresh = devices.filter((d) => d.assignedAccountId === "fresh").length;
  assert.ok(onFresh >= 4 && onFresh <= 8, `devices split across both accounts (fresh has ${onFresh} of 12)`);
  assert.equal(moves, onFresh);

  // A new device joins whichever account has more capacity per device; it doesn't pile onto one.
  const plan = computeAssignments(accounts, [...devices, { id: "new", enabled: true, online: true, activeSessions: 1, pinnedAccountId: null, assignedAccountId: null, assignedAt: null }], policy, now);
  assert.ok(plan.get("new")!.accountId === "paid" || plan.get("new")!.accountId === "fresh");
});

test("a pinned device waiting for its account stays on the account it moved to", () => {
  const now = Date.now();
  const accounts = [
    { id: "pin", usable: false, usage: null },
    { id: "a", usable: true, usage: { sevenDay: { utilization: 50, resetsAt: null } } },
    { id: "b", usable: true, usage: { sevenDay: { utilization: 0, resetsAt: null } } },
  ];
  const d = { id: "p", enabled: true, online: true, activeSessions: 1, pinnedAccountId: "pin", assignedAccountId: "a", assignedAt: now - 60_000 };
  const plan = computeAssignments(accounts, [d], { switchThreshold: 90, minDwellMinutes: 20, rebalanceMargin: 25 }, now);
  assert.equal(plan.get("p")!.accountId, "a");
  assert.equal(plan.get("p")!.changed, false);
  assert.match(plan.get("p")!.reason, /pinned account unavailable/);
});
