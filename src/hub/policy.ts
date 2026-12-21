// Governance: which models and Claude accounts each person may use, how many tokens they may spend per day and
// week, whether they may run on paid extra usage, and how many devices they may enroll. Every user follows one
// policy; people without one (and devices without an owner) follow the default policy.
import type { Store } from "./store.ts";
import { DEFAULT_POLICY, type Device, type Policy } from "./types.ts";

export const DAY_MS = 86_400_000;
/** Share of a token cap at which the hub warns before the cap is reached. */
export const WARN_AT = 0.8;

/** Start of the UTC day holding `now`. */
export const dayStart = (now: number) => Math.floor(now / DAY_MS) * DAY_MS;
/** Start of the week (Monday 00:00 UTC) holding `now`. */
export const weekStart = (now: number) => {
  const d = dayStart(now);
  return d - ((new Date(d).getUTCDay() + 6) % 7) * DAY_MS;
};

const norm = (s: string) => s.trim().toLowerCase().replace(/^claude-/, "");

/**
 * Whether a model ID is allowed by a policy's model list, matching the way Claude Code reads `availableModels`:
 * a family alias ("opus") allows the whole family, and a prefix ("opus-4-5", "claude-opus-4-5") allows every ID
 * that extends it. An empty list allows everything. "other" (a turn with no model recorded) is never flagged.
 */
export function modelAllowed(model: string, allowed: string[]): boolean {
  if (allowed.length === 0 || model === "other") return true;
  const m = norm(model);
  return allowed.some((entry) => {
    const e = norm(entry);
    if (!e) return false;
    // Older IDs put the family last ("claude-3-5-sonnet-20241022").
    return m.startsWith(e) || (/^[a-z]+$/.test(e) && m.includes(`-${e}`));
  });
}

export interface PersonStatus {
  email: string;
  policyId: string;
  dayTokens: number;
  weekTokens: number;
  dayResetsAt: number;
  weekResetsAt: number;
  /** Why this person's devices are signed out, or null. */
  blocked: string | null;
  devices: number;
}

const fmt = (n: number) => (n >= 1e9 ? `${+(n / 1e9).toFixed(1)}B` : n >= 1e6 ? `${+(n / 1e6).toFixed(1)}M` : n >= 1e3 ? `${Math.round(n / 1e3)}k` : String(n));

export class Governance {
  private cache: { at: number; statuses: Map<string, PersonStatus> } | null = null;
  /** Alerts already raised, keyed by person, cap and threshold, holding the period they were raised for. */
  private readonly raised = new Map<string, number>();
  private readonly flaggedModels = new Map<string, number>();
  private readonly store: Store;

  constructor(store: Store) {
    this.store = store;
  }

  private get state() {
    return this.store.state;
  }

  policy(id: string | null | undefined): Policy {
    const list = this.state.policies;
    return list.find((p) => p.id === id) ?? list.find((p) => p.id === DEFAULT_POLICY.id) ?? DEFAULT_POLICY;
  }

  /** The policy a person follows. */
  policyFor(email: string | null | undefined): Policy {
    const user = email ? this.state.users.find((u) => u.email === email) : undefined;
    return this.policy(user?.policyId);
  }

  /** Forget cached token totals, e.g. after new usage arrives or a policy changes. */
  invalidate(): void {
    this.cache = null;
  }

  /** Token totals and block state for every person, cached for a few seconds. */
  statuses(now = Date.now()): Map<string, PersonStatus> {
    if (this.cache && now - this.cache.at < 10_000) return this.cache.statuses;
    const day = dayStart(now);
    const week = weekStart(now);
    const byDay = this.store.tokensSince(day);
    const byWeek = this.store.tokensSince(week);
    const out = new Map<string, PersonStatus>();
    for (const u of this.state.users) {
      const devices = this.state.devices.filter((d) => d.ownerEmail === u.email);
      const sum = (m: Map<string, number>) => devices.reduce((n, d) => n + (m.get(d.id) ?? 0), 0);
      const p = this.policy(u.policyId);
      const s: PersonStatus = {
        email: u.email,
        policyId: p.id,
        dayTokens: sum(byDay),
        weekTokens: sum(byWeek),
        dayResetsAt: day + DAY_MS,
        weekResetsAt: week + 7 * DAY_MS,
        blocked: null,
        devices: devices.length,
      };
      if (p.onLimit === "block") {
        if (p.weeklyTokenLimit !== null && s.weekTokens >= p.weeklyTokenLimit) s.blocked = "weekly token limit reached";
        else if (p.dailyTokenLimit !== null && s.dayTokens >= p.dailyTokenLimit) s.blocked = "daily token limit reached";
      }
      out.set(u.email, s);
    }
    this.cache = { at: now, statuses: out };
    return out;
  }

  /** What the scheduler needs to know about one device. */
  forDevice(d: Device, now = Date.now()): { allowedAccountIds: string[] | null; allowExtra: boolean; blocked: string | null } {
    const p = this.policyFor(d.ownerEmail);
    const s = d.ownerEmail ? this.statuses(now).get(d.ownerEmail) : undefined;
    return {
      allowedAccountIds: p.accountIds.length ? p.accountIds : null,
      allowExtra: p.allowExtraUsage,
      blocked: s?.blocked ? `blocked by policy: ${s.blocked}` : null,
    };
  }

  /** Whether a person may enroll one more device. */
  canEnroll(email: string | null | undefined, replacingDeviceId?: string): string | null {
    if (!email) return null;
    const p = this.policyFor(email);
    if (p.maxDevices === null) return null;
    const count = this.state.devices.filter((d) => d.ownerEmail === email && d.id !== replacingDeviceId).length;
    return count >= p.maxDevices ? `${email} already has ${count} device(s); their policy (${p.name}) allows ${p.maxDevices}` : null;
  }

  /** Raises "near" and "reached" events once per person, cap and period. Call after usage arrives. */
  checkLimits(now = Date.now()): void {
    this.invalidate();
    for (const s of this.statuses(now).values()) {
      const p = this.policy(s.policyId);
      const caps: Array<[string, number | null, number, number]> = [
        ["daily", p.dailyTokenLimit, s.dayTokens, dayStart(now)],
        ["weekly", p.weeklyTokenLimit, s.weekTokens, weekStart(now)],
      ];
      for (const [period, cap, used, start] of caps) {
        if (cap === null || cap <= 0) continue;
        const level = used >= cap ? "reached" : used >= cap * WARN_AT ? "near" : null;
        if (!level) continue;
        const key = `${s.email}|${period}|${level}`;
        if (this.raised.get(key) === start) continue;
        // "near" is moot once "reached" fired for the same period.
        if (level === "near" && this.raised.get(`${s.email}|${period}|reached`) === start) continue;
        this.raised.set(key, start);
        const blocking = level === "reached" && p.onLimit === "block";
        this.store.audit({
          actor: "system",
          action: level === "reached" ? "policy.limit_reached" : "policy.limit_near",
          ownerEmail: s.email,
          detail:
            `${s.email} used ${fmt(used)} of ${fmt(cap)} ${period} tokens (${p.name} policy)` +
            (blocking ? "; their devices are signed out until it resets" : level === "reached" ? "; alert only, still working" : ""),
        });
      }
    }
  }

  /** Logs models a device used that its owner's policy doesn't allow (at most once per device, model and day). */
  checkModels(d: Device, models: string[], now = Date.now()): void {
    const p = this.policyFor(d.ownerEmail);
    for (const model of new Set(models)) {
      if (modelAllowed(model, p.allowedModels)) continue;
      const key = `${d.id}|${model}`;
      if (this.flaggedModels.get(key) === dayStart(now)) continue;
      this.flaggedModels.set(key, dayStart(now));
      this.store.audit({
        actor: "agent",
        action: "policy.model_violation",
        deviceId: d.id,
        ownerEmail: d.ownerEmail ?? undefined,
        detail: `${d.name} used ${model}, which the ${p.name} policy doesn't allow (allowed: ${p.allowedModels.join(", ")})`,
      });
    }
  }
}
