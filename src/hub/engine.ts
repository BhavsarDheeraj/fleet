// Background work: keep every account's tokens fresh, poll usage, and recompute device assignments.
import {
  OAuthError,
  fetchProfile,
  fetchUsage,
  isAccountBlocked,
  oauthAccountFromProfile,
  refreshTokens,
  type Profile,
} from "./anthropic.ts";
import { randomId } from "./crypto.ts";
import { Governance } from "./policy.ts";
import { computeAssignments, extraAvailable, limitReached, nextReset, resetTimes, utilization } from "./scheduler.ts";
import type { Store } from "./store.ts";
import type { Account, Device, DeviceToken, OAuthTokens, Usage } from "./types.ts";

const money = (minor: number, currency: string) =>
  new Intl.NumberFormat("en-US", { style: "currency", currency: currency || "USD" }).format(Math.max(0, minor) / 100);

/** Give up on a failing refresh token after this long and ask for a fresh login. */
const NEEDS_LOGIN_AFTER_MS = 30 * 60_000;
/** Stop handing out a device login this close to its expiry and fall back to the hub's own token. */
const DEVICE_TOKEN_RETIRE_MS = 24 * 3600_000;

/** The login devices on this account should hold: its device login when it has a live one, else the hub's. */
export function deviceCredential(a: Account, now = Date.now()): { accessToken: string; expiresAt: number; scopes: string[] } {
  const d = a.deviceToken;
  if (d && d.expiresAt - now > DEVICE_TOKEN_RETIRE_MS) return { accessToken: d.accessToken, expiresAt: d.expiresAt, scopes: d.scopes };
  return { accessToken: a.tokens.accessToken, expiresAt: a.tokens.expiresAt, scopes: a.tokens.scopes };
}

function hasLiveDeviceToken(a: Account, now = Date.now()): boolean {
  return !!a.deviceToken && a.deviceToken.expiresAt - now > DEVICE_TOKEN_RETIRE_MS;
}

export function log(...args: unknown[]): void {
  console.log(new Date().toISOString(), ...args);
}

/** A time for people to read in logs and alerts, in FLEET_TIMEZONE (UTC by default). */
export function formatTime(t: number, timeZone = process.env.FLEET_TIMEZONE?.trim() || "UTC"): string {
  try {
    return new Date(t).toLocaleString("en-US", { timeZone, year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZoneName: "short" });
  } catch {
    return new Date(t).toISOString().replace("T", " ").slice(0, 16) + " UTC";
  }
}

export class Engine {
  private readonly store: Store;
  private readonly refreshing = new Map<string, Promise<void>>();
  private timer: NodeJS.Timeout | null = null;
  /** Per-person rules (models, accounts, token caps, devices) the scheduler applies. */
  readonly governance: Governance;

  constructor(store: Store) {
    this.store = store;
    this.governance = new Governance(store);
  }

  get state() {
    return this.store.state;
  }

  start(): void {
    const tick = () => {
      this.tick().catch((err) => log("tick failed:", err));
    };
    tick();
    this.timer = setInterval(tick, 15_000);
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
  }

  isOnline(d: Device, now = Date.now()): boolean {
    return d.lastSeenAt !== null && now - d.lastSeenAt < Math.max(3 * this.state.settings.agentPollSeconds * 1000, 90_000);
  }

  isUsable(a: Account, now = Date.now()): boolean {
    return a.enabled && a.status !== "needs_login" && a.status !== "blocked" && a.tokens.expiresAt > now;
  }

  /** Claude refused the account itself (not renewed / payment due): stop handing it out until it answers again. */
  private markBlocked(a: Account, message: string): void {
    a.statusMessage = `Claude isn't accepting this account (subscription not renewed or payment due). ${message}`.slice(0, 500);
    if (a.status === "blocked") return;
    a.status = "blocked";
    a.failingSince ??= Date.now();
    log(`account ${a.email} blocked by Claude: ${message}`);
    this.store.audit({ actor: "system", action: "account.blocked", accountEmail: a.email,
      detail: `${a.email} isn't accepted by Claude (not renewed or payment due); moving its devices to other accounts` });
  }

  private markRecovered(a: Account): void {
    if (a.status !== "blocked") return;
    a.status = "ok";
    a.statusMessage = "";
    a.failingSince = null;
    log(`account ${a.email} accepted by Claude again`);
    this.store.audit({ actor: "system", action: "account.recovered", accountEmail: a.email,
      detail: `${a.email} works again; it can take devices again` });
  }

  private async tick(): Promise<void> {
    const now = Date.now();
    const { settings, accounts } = this.state;
    this.state.enrollments = this.state.enrollments.filter((e) => e.expiresAt > now);
    this.state.sessions = this.state.sessions.filter((s) => s.expiresAt > now);

    for (const a of accounts) {
      if (a.deviceToken && !hasLiveDeviceToken(a, now)) {
        log(`device login for ${a.email} is about to expire; devices fall back to the hub's token`);
        this.setDeviceToken(a, null);
      }
    }

    await Promise.all(
      accounts.map(async (a) => {
        if (a.status !== "needs_login" && a.tokens.expiresAt - now < settings.refreshLeadMinutes * 60_000) {
          await this.refresh(a);
        }
        // Poll on schedule (paused accounts slower, so their card stays current), and right after a limit resets
        // so devices go back to it at once.
        const every = (a.enabled ? settings.usagePollMinutes : 30) * 60_000;
        const resetPassed = a.usageFetchedAt !== null && resetTimes(a.usage).some((t) => t <= now && a.usageFetchedAt! < t + 30_000);
        if (a.status !== "needs_login" && (a.usageFetchedAt === null || now - a.usageFetchedAt >= every || resetPassed)) {
          await this.pollUsage(a);
        }
      }),
    );
    this.rebalance();
  }

  /** Single-flight per account: two concurrent refreshes would burn the rotated refresh token. */
  refresh(a: Account): Promise<void> {
    const inflight = this.refreshing.get(a.id);
    if (inflight) return inflight;
    const run = (async () => {
      const used = a.tokens.refreshToken;
      try {
        const next = await refreshTokens(a.tokens);
        // A fresh login may have replaced the tokens while we were waiting.
        if (a.tokens.refreshToken !== used) return;
        this.setTokens(a, next);
        a.lastRefreshAt = Date.now();
        log(`refreshed tokens for ${a.email}`);
      } catch (err) {
        if (a.tokens.refreshToken !== used) return;
        const message = err instanceof Error ? err.message : String(err);
        a.failingSince ??= Date.now();
        const invalid = err instanceof OAuthError && err.invalidGrant;
        // Devices never get the refresh token, so a rejected one means the login was revoked or used elsewhere
        // (e.g. the same tokens on a Mac from before it was enrolled). Only a new sign-in fixes that.
        const prevStatus = a.status;
        if (isAccountBlocked(err)) {
          this.markBlocked(a, message);
          return;
        }
        a.status = invalid && Date.now() - a.failingSince > NEEDS_LOGIN_AFTER_MS ? "needs_login" : "refresh_failed";
        if (a.status === "needs_login" && prevStatus !== "needs_login") {
          this.store.audit({ actor: "system", action: "account.needs_login", accountEmail: a.email, detail: `${a.email} needs to be signed in again` });
        }
        a.statusMessage = invalid ? "Claude rejected the saved login; sign in again" : message;
        log(`refresh failed for ${a.email}: ${message}`);
      } finally {
        this.refreshing.delete(a.id);
        this.store.save();
      }
    })();
    this.refreshing.set(a.id, run);
    return run;
  }

  async pollUsage(a: Account): Promise<void> {
    try {
      const prev = a.usage;
      a.usage = await fetchUsage(a.tokens.accessToken);
      a.usageError = "";
      this.markRecovered(a);
      this.noteUsageChange(a, prev, a.usage);
    } catch (err) {
      a.usageError = err instanceof Error ? err.message : String(err);
      if (isAccountBlocked(err)) this.markBlocked(a, a.usageError);
      if (err instanceof OAuthError && err.status === 401) await this.refresh(a);
    } finally {
      a.usageFetchedAt = Date.now();
      this.store.save();
    }
  }

  private setTokens(a: Account, tokens: OAuthTokens): void {
    a.tokens = tokens;
    // Devices with a device login never see the hub's token, so a renewal has nothing to push to them.
    if (!hasLiveDeviceToken(a)) a.tokenVersion += 1;
    // A renewed token says nothing about whether Claude accepts the account; the usage poll clears "blocked".
    if (a.status === "blocked") return;
    a.status = "ok";
    a.statusMessage = "";
    a.failingSince = null;
  }

  private readonly authFailures = new Map<string, Map<string, number>>();
  private noCapacity = false;

  /** Audit (and so alert) when an account runs out of usage, nears the switch threshold, or gets usage back. */
  private noteUsageChange(a: Account, prev: Usage | null, next: Usage): void {
    // The first poll after a restart has nothing to compare with; don't report the current state as news.
    if (!prev) return;
    const before = utilization(prev);
    const after = utilization(next);
    const threshold = this.state.settings.switchThreshold;
    const fmt = (t: number) => formatTime(t);
    const resets = nextReset(next);
    const when = resets && resets < Number.MAX_SAFE_INTEGER ? ` Resets ${fmt(resets)}.` : "";
    const ev = (action: string, detail: string) => this.store.audit({ actor: "system", action, accountEmail: a.email, detail });
    const extraNow = extraAvailable(next);
    const extraLeft = () => {
      const e = next.extra!;
      return e.limitMinor === null ? "no cap" : `${money(e.limitMinor - e.usedMinor, e.currency)} of ${money(e.limitMinor, e.currency)} left`;
    };

    if (after >= 100 && before < 100) {
      if (extraNow) ev("account.extra_usage_started", `${a.email} used 100% of its plan limit and is now running on extra usage (${extraLeft()}).${when}`);
      else ev("account.limit_reached", `${a.email} has used 100% of its Claude limit and has no extra usage; its devices are moving to other accounts.${when}`);
    } else if (after >= threshold && after < 100 && before < threshold) {
      ev("account.limit_near", `${a.email} is at ${Math.round(after)}% of its Claude limit; it gets no new devices above ${threshold}%.${when}`);
    } else if (before >= 100 && after < 100) {
      ev("account.limit_reset", `${a.email} limit was reset by Claude: now ${Math.round(after)}% used, so it can take devices again.${when}`);
    } else if (after < before - 20 && after < threshold) {
      ev("account.limit_reset", `${a.email} limit was reset by Claude: ${Math.round(before)}% to ${Math.round(after)}% used.${when}`);
    }

    // Claude switched on something new for this account (an offer such as a free limit reset, promo credits, ...).
    for (const [k, v] of Object.entries(next.offers ?? {})) {
      if (prev.offers?.[k] === v) continue;
      log(`account ${a.email}: new usage field ${k}=${v}`);
      ev("account.offer", `Claude shows something new on ${a.email}: "${k}" = ${v.slice(0, 200)}. It may be a free limit reset or promo credits; check claude.ai/settings/usage for that account.`);
    }

    // Extra usage running out while the plan limit is used up.
    if (after >= 100 && extraAvailable(prev) && !extraNow) {
      const why = next.extra?.disabledReason === "out_of_credits" ? "ran out of credits" : next.extra?.spendLimitReached ? "hit its monthly cap" : "was turned off";
      ev("account.extra_usage_exhausted", `${a.email} extra usage ${why}; its devices are moving to other accounts.${when}`);
    } else if (!extraAvailable(prev) && extraNow && before >= 100) {
      ev("account.extra_usage_restored", `${a.email} has extra usage again (${extraLeft()}); it can take devices.`);
    } else if (extraNow && next.extra!.limitMinor && prev.extra?.limitMinor) {
      const pct = (e: NonNullable<Usage["extra"]>) => (e.usedMinor / e.limitMinor!) * 100;
      if (pct(next.extra!) >= 80 && pct(prev.extra!) < 80) ev("account.extra_usage_low", `${a.email} has used ${Math.round(pct(next.extra!))}% of its extra usage (${extraLeft()}).`);
    }
  }

  /** Audit (and so alert) when enabled online devices are left without any working account, and when that ends. */
  private noteCapacity(now: number): void {
    // Stranded: online and enabled, but no account, or only an account that is down or out of usage.
    const stranded = this.state.devices.filter((d) => {
      if (!d.enabled || !this.isOnline(d, now)) return false;
      // Signed out on purpose (a token cap): not a shortage. A policy whose allowed accounts are all down still is.
      if (d.assignReason.startsWith("blocked by policy")) return false;
      const a = this.state.accounts.find((x) => x.id === d.assignedAccountId);
      return !a || !this.isUsable(a, now) || (limitReached(a.usage) && !extraAvailable(a.usage));
    });
    if (stranded.length && !this.noCapacity) {
      this.noCapacity = true;
      const working = this.state.accounts.filter((a) => this.isUsable(a, now)).length;
      this.store.audit({ actor: "system", action: "fleet.no_capacity",
        detail: `${stranded.length} online device${stranded.length === 1 ? "" : "s"} (${stranded.slice(0, 5).map((d) => d.name).join(", ")}${stranded.length > 5 ? ", …" : ""}) have no Claude account to use. Working accounts: ${working}. Add or recharge an account.` });
    } else if (!stranded.length && this.noCapacity) {
      this.noCapacity = false;
      this.store.audit({ actor: "system", action: "fleet.capacity_restored", detail: "Every online device has a working Claude account again." });
    }
  }

  /**
   * A device reported that Claude rejected this account. Re-check it right away (blocked accounts move all
   * devices). When two or more devices report a rejected login within 15 minutes and the account hands out a
   * device login, that login is likely revoked: retire it so devices get the hub's freshly renewed login.
   */
  accountFailedOnDevice(a: Account, deviceId: string, kind: "refused" | "auth" | "limit"): void {
    const now = Date.now();
    if (kind === "auth" && hasLiveDeviceToken(a, now)) {
      const seen = this.authFailures.get(a.id) ?? new Map<string, number>();
      for (const [id, at] of seen) if (at < now - 15 * 60_000) seen.delete(id);
      seen.set(deviceId, now);
      this.authFailures.set(a.id, seen);
      if (seen.size >= 2) {
        this.authFailures.delete(a.id);
        log(`device login for ${a.email} rejected on ${seen.size} devices; retiring it`);
        this.store.audit({ actor: "system", action: "account.device_login_retired", accountEmail: a.email, detail: `Claude rejected the device login on ${seen.size} devices; devices now get the hub's login` });
        this.setDeviceToken(a, null);
      }
    }
    if (kind !== "limit") a.usageFetchedAt = null;
    void (async () => {
      if (kind === "auth") await this.refresh(a).catch(() => undefined);
      if (kind !== "limit") await this.pollUsage(a);
      this.rebalance();
    })();
  }

  setDeviceToken(a: Account, token: DeviceToken | null): void {
    a.deviceToken = token;
    a.tokenVersion += 1;
    this.store.save();
  }

  rebalance(): void {
    const now = Date.now();
    const { accounts, devices, settings } = this.state;
    const plan = computeAssignments(
      accounts.map((a) => ({ id: a.id, usable: this.isUsable(a, now), usage: a.usage })),
      devices.map((d) => ({
        id: d.id,
        enabled: d.enabled,
        online: this.isOnline(d, now),
        activeSessions: d.activeSessions,
        pinnedAccountId: d.pinnedAccountId,
        billingHolds: d.billingHolds,
        assignedAccountId: d.assignedAccountId,
        assignedAt: d.assignedAt,
        ...(this.governance?.forDevice(d, now) ?? {}),
      })),
      settings,
      now,
    );
    let dirty = false;
    for (const d of devices) {
      const next = plan.get(d.id);
      if (!next) continue;
      if (next.changed) {
        const from = accounts.find((a) => a.id === d.assignedAccountId)?.email ?? "none";
        const to = accounts.find((a) => a.id === next.accountId)?.email ?? "none";
        log(`device ${d.name}: ${from} → ${to} (${next.reason})`);
        this.store.audit({
          actor: "system",
          action: "device.assigned",
          deviceId: d.id,
          accountEmail: to,
          detail: d.assignedAccountId ? `Moved from ${from} to ${to}: ${next.reason}` : `Assigned to ${to}: ${next.reason}`,
        });
        d.assignedAccountId = next.accountId;
        d.assignedAt = now;
        dirty = true;
      }
      if (d.assignReason !== next.reason) {
        d.assignReason = next.reason;
        dirty = true;
      }
    }
    if (dirty) this.store.save();
    this.noteCapacity(now);
  }

  /**
   * Adds an account from fresh tokens, or updates the existing one with the same Anthropic account.
   * `oauthAccount` is the block a device already had in ~/.claude.json, which we prefer over our reconstruction.
   */
  upsertAccount(tokens: OAuthTokens, profile: Profile, oauthAccount?: Record<string, unknown>, replace = false): Account {
    const existing = this.state.accounts.find((a) => a.accountUuid === profile.accountUuid);
    const derived = oauthAccountFromProfile(profile);
    const block = oauthAccount && oauthAccount.accountUuid === profile.accountUuid ? oauthAccount : derived;
    if (existing) {
      if (replace || tokens.expiresAt > existing.tokens.expiresAt || existing.status !== "ok") this.setTokens(existing, tokens);
      existing.email = profile.email || existing.email;
      existing.oauthAccount = block;
      this.store.save();
      return existing;
    }
    const account: Account = {
      id: randomId(),
      label: "",
      email: profile.email,
      displayName: profile.displayName || profile.fullName,
      accountUuid: profile.accountUuid,
      organizationUuid: profile.organizationUuid,
      organizationName: profile.organizationName,
      subscriptionType: profile.subscriptionType,
      rateLimitTier: profile.rateLimitTier,
      oauthAccount: block,
      tokens,
      tokenVersion: 1,
      enabled: true,
      status: "ok",
      statusMessage: "",
      failingSince: null,
      usage: null,
      usageFetchedAt: null,
      usageError: "",
      lastRefreshAt: null,
      createdAt: Date.now(),
    };
    this.state.accounts.push(account);
    this.store.save();
    log(`added account ${account.email}`);
    this.store.audit({ actor: "system", action: "account.added", accountEmail: account.email, detail: `Claude account ${account.email} added` });
    void this.pollUsage(account).then(() => this.rebalance());
    return account;
  }

  /**
   * A login found on a device that the hub didn't put there: one from before enrollment, or a manual /login.
   * New accounts are adopted. For accounts the hub already manages, the device's tokens are only used to
   * recover one the hub has lost; otherwise they're ignored and overwritten with the hub's.
   * Adopted tokens are renewed right away so the hub's refresh token is one no device has seen.
   */
  async ingestObserved(tokens: OAuthTokens, oauthAccount?: Record<string, unknown>): Promise<Account | null> {
    const byToken = this.state.accounts.find(
      (a) =>
        a.tokens.accessToken === tokens.accessToken ||
        a.tokens.refreshToken === tokens.refreshToken ||
        a.deviceToken?.accessToken === tokens.accessToken,
    );
    if (byToken) return byToken;
    if (!tokens.refreshToken || tokens.expiresAt <= Date.now()) return null;
    let profile: Profile;
    try {
      profile = await fetchProfile(tokens.accessToken);
    } catch (err) {
      log("could not identify tokens reported by a device:", err instanceof Error ? err.message : err);
      return null;
    }
    const existing = this.state.accounts.find((a) => a.accountUuid === profile.accountUuid);
    if (existing && existing.status !== "needs_login" && existing.status !== "refresh_failed") return existing;
    const account = this.upsertAccount(tokens, profile, oauthAccount, true);
    log(`adopted a device's login for ${account.email}`);
    await this.refresh(account);
    return account;
  }
}
