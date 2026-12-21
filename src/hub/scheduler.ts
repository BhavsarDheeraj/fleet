// Pure assignment logic: which device should be on which account.
import type { Settings, Usage, UsageWindow } from "./types.ts";

export interface SchedAccount {
  id: string;
  /** Enabled, tokens valid, and recently able to refresh. */
  usable: boolean;
  usage: Usage | null;
}

export interface SchedDevice {
  id: string;
  enabled: boolean;
  online: boolean;
  activeSessions: number;
  pinnedAccountId: string | null;
  assignedAccountId: string | null;
  assignedAt: number | null;
  billingHolds?: Record<string, number>;
  /** Accounts the owner's policy allows; null or absent means all. */
  allowedAccountIds?: string[] | null;
  /** False when the owner's policy forbids paid extra usage. */
  allowExtra?: boolean;
  /** Set when policy has signed this device out (e.g. a token cap); it gets no account. */
  blocked?: string | null;
}

export interface Assignment {
  accountId: string | null;
  reason: string;
  changed: boolean;
}

type Policy = Pick<Settings, "switchThreshold" | "minDwellMinutes" | "rebalanceMargin">;

/** Every window that can stop an account: 5-hour (if Claude reports it), weekly, and model-scoped weekly limits such as Fable. */
function windows(usage: Usage | null): UsageWindow[] {
  if (!usage) return [];
  return [usage.fiveHour, usage.sevenDay, ...(usage.scoped ?? [])].filter((w): w is UsageWindow => !!w);
}

/** The binding constraint: whichever counted window is most used. */
export function utilization(usage: Usage | null): number {
  return Math.max(0, ...windows(usage).map((w) => w.utilization));
}

export function headroom(usage: Usage | null): number {
  return Math.min(100, Math.max(0, 100 - utilization(usage)));
}

/** A window at 100% blocks the account entirely until it resets. */
export function limitReached(usage: Usage | null): boolean {
  return utilization(usage) >= 100;
}

/** Every known reset time of the account's windows (epoch ms). */
export function resetTimes(usage: Usage | null): number[] {
  return windows(usage).flatMap((w) => (w.resetsAt ? [w.resetsAt] : []));
}

/** Extra usage can still pay for requests: switched on, not turned off by Claude, and under its monthly cap. */
export function extraAvailable(usage: Usage | null): boolean {
  const e = usage?.extra;
  return !!e && e.enabled && !e.disabledReason && !e.spendLimitReached && (e.limitMinor === null || e.usedMinor < e.limitMinor);
}

/** Share of the extra-usage cap still left, 0-100 (100 when there is no cap). */
export function extraHeadroom(usage: Usage | null): number {
  const e = usage?.extra;
  if (!extraAvailable(usage) || !e) return 0;
  return e.limitMinor ? Math.max(0, 100 - (e.usedMinor / e.limitMinor) * 100) : 100;
}

/** When a limit-reached account can be used again: the latest reset among its full windows. */
export function limitResetsAt(usage: Usage | null): number | null {
  const full = windows(usage).filter((w) => w.utilization >= 100);
  if (full.length === 0) return null;
  return full.some((w) => w.resetsAt === null) ? null : Math.max(...full.map((w) => w.resetsAt!));
}

/** When the binding window frees up again; used to pick the least-bad account when all are exhausted. */
export function nextReset(usage: Usage | null): number {
  if (!usage) return 0;
  if (limitReached(usage)) return limitResetsAt(usage) ?? Number.MAX_SAFE_INTEGER;
  const binding = windows(usage).reduce<UsageWindow | null>((b, w) => (!b || w.utilization > b.utilization ? w : b), null);
  return binding?.resetsAt ?? Number.MAX_SAFE_INTEGER;
}

/** How much a device contributes to an account's load. Busy devices count fully, idle ones a little, offline ones not at all. */
export function weight(d: SchedDevice): number {
  if (!d.online) return 0;
  return d.activeSessions > 0 ? 1 : 0.3;
}

export function computeAssignments(
  accounts: SchedAccount[],
  devices: SchedDevice[],
  policy: Policy,
  now: number,
): Map<string, Assignment> {
  const result = new Map<string, Assignment>();
  const usable = new Map(accounts.filter((a) => a.usable).map((a) => [a.id, a]));
  const load = new Map<string, number>([...usable.keys()].map((id) => [id, 0]));
  const assign = (d: SchedDevice, accountId: string | null, reason: string) => {
    result.set(d.id, { accountId, reason, changed: accountId !== d.assignedAccountId });
    if (accountId && load.has(accountId)) load.set(accountId, load.get(accountId)! + weight(d));
  };
  const exhausted = (id: string) => utilization(usable.get(id)!.usage) >= policy.switchThreshold;
  // Can take devices: plan headroom left below the threshold, or extra usage (paid credits) to fall back on.
  // Accounts on extra usage are shared out like any other working account, so a fresh account doesn't pull every device.
  const working = (id: string) => !exhausted(id) || extraAvailable(usable.get(id)!.usage);
  // A device whose policy forbids extra usage never sits on an account that is past its plan limit and billing extra.
  const workingFor = (d: SchedDevice, id: string) => !exhausted(id) || (d.allowExtra !== false && extraAvailable(usable.get(id)!.usage));
  const onExtra = (id: string) => limitReached(usable.get(id)!.usage) && extraAvailable(usable.get(id)!.usage);
  const policyAllows = (d: SchedDevice, id: string) =>
    (d.allowedAccountIds == null || d.allowedAccountIds.includes(id)) && !(d.allowExtra === false && onExtra(id));
  // Accounts this device can't use right now: a recent billing failure here, or its owner's policy.
  const billingBlocked = (d: SchedDevice, id: string) => (d.billingHolds?.[id] ?? 0) > now || !policyAllows(d, id);

  const pending: SchedDevice[] = [];
  for (const d of devices) {
    if (!d.enabled) {
      result.set(d.id, { accountId: d.assignedAccountId, reason: "device disabled", changed: false });
    } else if (d.blocked) {
      result.set(d.id, { accountId: null, reason: d.blocked, changed: d.assignedAccountId !== null });
    } else if (d.pinnedAccountId && usable.has(d.pinnedAccountId) && !billingBlocked(d, d.pinnedAccountId)) {
      const pu = usable.get(d.pinnedAccountId)!.usage;
      assign(d, d.pinnedAccountId, !limitReached(pu) ? "pinned" : extraAvailable(pu) ? "pinned (on extra usage)" : "pinned (account at its limit)");
    } else if (d.pinnedAccountId) {
      // The pinned account can't serve requests (paused, not renewed, signed out, or billing errors here):
      // use another account until it recovers, then the branch above moves the device back.
      pending.push(d);
    } else if (d.assignedAccountId && usable.has(d.assignedAccountId) && !billingBlocked(d, d.assignedAccountId) && workingFor(d, d.assignedAccountId)) {
      assign(d, d.assignedAccountId, exhausted(d.assignedAccountId) ? "kept (on extra usage)" : "kept");
    } else {
      pending.push(d);
    }
  }

  if (usable.size === 0) {
    for (const d of pending) {
      result.set(d.id, { accountId: d.assignedAccountId, reason: "no usable accounts", changed: false });
    }
    return result;
  }

  // What an account can still give, 0-100: plan headroom, or the share of its extra-usage cap left when that is larger
  // (an account at or near its plan limit with extra usage keeps working on paid credits).
  const capacity = (id: string) => {
    const u = usable.get(id)!.usage;
    return extraAvailable(u) ? Math.max(limitReached(u) ? 0 : headroom(u), extraHeadroom(u)) : headroom(u);
  };
  const share = (id: string, extra: number) => capacity(id) / (1 + load.get(id)! + extra);
  // Prefer working accounts (plan headroom or extra usage), divided by capacity per device; then ones not at their
  // limit; only fall back to fully used accounts when nothing else exists, and then to the one that resets soonest.
  const tiers = [
    [...usable.keys()].filter(working),
    [...usable.keys()].filter((id) => !limitReached(usable.get(id)!.usage)),
    [...usable.keys()],
  ];
  const best = (d: SchedDevice, exclude?: string): string | null => {
    const pool = tiers.map((t) => t.filter((id) => id !== exclude && !billingBlocked(d, id))).find((t) => t.length > 0) ?? [];
    let bestId: string | null = null;
    let bestScore = -1;
    for (const id of pool) {
      const score = share(id, weight(d));
      const better =
        score > bestScore ||
        (score === bestScore && bestId !== null && nextReset(usable.get(id)!.usage) < nextReset(usable.get(bestId)!.usage));
      if (better) {
        bestId = id;
        bestScore = score;
      }
    }
    return bestId;
  };

  // Place devices that have no account or whose account ran out; busiest first so they get the most headroom.
  pending.sort((a, b) => weight(b) - weight(a));
  for (const d of pending) {
    let id = best(d);
    if (!id) {
      // Policy is a hard rule: leave the device without an account rather than on one it may not use.
      const cur = d.assignedAccountId;
      const restricted = d.allowedAccountIds != null || d.allowExtra === false;
      if (!restricted || (cur && usable.has(cur) && policyAllows(d, cur))) assign(d, cur, "billing error; no alternative account available");
      else result.set(d.id, { accountId: null, reason: "no account allowed by policy is available", changed: cur !== null });
      continue;
    }
    // A pinned device waiting for its account stays on the working account it already moved to, instead of hopping.
    const cur = d.assignedAccountId;
    if (d.pinnedAccountId && cur && cur !== d.pinnedAccountId && usable.has(cur) && !billingBlocked(d, cur) && workingFor(d, cur)) {
      assign(d, cur, "pinned account unavailable, back when it recovers");
      continue;
    }
    if (id === cur && extraAvailable(usable.get(id)!.usage) && limitReached(usable.get(id)!.usage)) {
      assign(d, id, "on extra usage (plan limit used up)");
      continue;
    }
    const allExhausted = [...usable.keys()].every(exhausted);
    const allLimited = [...usable.keys()].every((a) => limitReached(usable.get(a)!.usage));
    const pinNote = d.pinnedAccountId ? "; pinned account unavailable, back when it recovers" : "";
    const reason = (!d.assignedAccountId
      ? "new device"
      : billingBlocked(d, d.assignedAccountId)
        ? "billing error on previous account"
      : !usable.has(d.assignedAccountId)
        ? "previous account unavailable"
        : allLimited
          ? (extraAvailable(usable.get(id)!.usage) ? "every account at its plan limit; using extra usage" : "every account at its limit; picked the one that resets soonest")
          : allExhausted
            ? "all accounts near limit; picked the one with most headroom"
            : limitReached(usable.get(d.assignedAccountId)!.usage)
              ? "previous account hit its limit"
              : "previous account near limit") + pinNote;
    assign(d, id, reason);
  }

  // Rebalance at most one long-settled device per pass, so the fleet converges without thrashing.
  const dwellMs = policy.minDwellMinutes * 60_000;
  const candidates = devices
    .filter((d) => {
      const a = result.get(d.id)!;
      return (
        d.enabled &&
        !d.pinnedAccountId &&
        weight(d) > 0 &&
        a.reason.startsWith("kept") &&
        d.assignedAt !== null &&
        now - d.assignedAt >= dwellMs
      );
    })
    .map((d) => {
      const current = result.get(d.id)!.accountId!;
      return { d, current, currentShare: share(current, 0) };
    })
    .sort((a, b) => a.currentShare - b.currentShare);

  for (const { d, current, currentShare } of candidates) {
    const alt = best(d, current);
    if (!alt) continue;
    const altShare = share(alt, weight(d));
    // Relative gain, so the fleet still evens out when many devices make every share small. Moving never makes the
    // destination worse than the source was, so devices can't ping-pong.
    if (altShare > 0 && (currentShare <= 0 || ((altShare - currentShare) / currentShare) * 100 >= policy.rebalanceMargin)) {
      load.set(current, load.get(current)! - weight(d));
      assign(d, alt, `rebalanced (${Math.round(currentShare)} → ${Math.round(altShare)} capacity per device)`);
      break;
    }
  }

  return result;
}
