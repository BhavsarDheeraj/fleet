export interface OAuthTokens {
  accessToken: string;
  refreshToken: string;
  /** Epoch ms. */
  expiresAt: number;
  refreshTokenExpiresAt?: number;
  scopes: string[];
}

export interface DeviceToken {
  accessToken: string;
  /** Epoch ms. */
  expiresAt: number;
  scopes: string[];
  createdAt: number;
}

export interface UsageWindow {
  /** Percent of the window's limit already used, 0-100. */
  utilization: number;
  /** Epoch ms, when the window resets. */
  resetsAt: number | null;
}

export interface Usage {
  /** Claude stopped reporting this in Nov 2026; kept in case it returns. */
  fiveHour?: UsageWindow;
  sevenDay?: UsageWindow;
  sevenDayOpus?: UsageWindow;
  sevenDaySonnet?: UsageWindow;
  /** Weekly limits scoped to one model (e.g. Fable), from the `limits` list. */
  scoped?: ScopedUsageWindow[];
  /** Extra usage (paid credits that keep Claude working after the plan limit), if Claude reports it. */
  extra?: ExtraUsage;
  /**
   * Fields of Claude's usage response the hub doesn't model that are set (not null/false/empty), keyed by field
   * name, value shortened. Claude ships offers and promotions (e.g. free limit resets, promo credits) this way.
   */
  offers?: Record<string, string>;
}

export interface ExtraUsage {
  /** Extra usage is switched on for the account. */
  enabled: boolean;
  /** Spent this month, in minor units (cents). */
  usedMinor: number;
  /** Monthly cap in minor units; null when there is no cap. */
  limitMinor: number | null;
  currency: string;
  /** Why Claude turned it off, e.g. "out_of_credits"; null when it is on. */
  disabledReason: string | null;
  spendLimitReached: boolean;
}

export interface ScopedUsageWindow extends UsageWindow {
  /** Model display name, e.g. "Fable". */
  name: string;
}

/** "blocked": Claude refuses this account (subscription not renewed / payment due); devices move off it until it recovers. */
export type AccountStatus = "ok" | "refresh_failed" | "needs_login" | "blocked";

export interface Account {
  id: string;
  label: string;
  email: string;
  displayName: string;
  accountUuid: string;
  organizationUuid: string;
  organizationName: string;
  subscriptionType: string;
  rateLimitTier: string;
  /** Object written to `oauthAccount` in ~/.claude.json on devices using this account. */
  oauthAccount: Record<string, unknown>;
  tokens: OAuthTokens;
  /**
   * Long-lived, inference-only login handed to devices (what `claude setup-token` creates). It has no refresh
   * token, so the hub's renewals never revoke it. Without one, devices get the hub's short-lived token instead.
   */
  deviceToken?: DeviceToken | null;
  /** Bumped whenever the credential devices should hold changes, so agents know to rewrite it. */
  tokenVersion: number;
  enabled: boolean;
  status: AccountStatus;
  statusMessage: string;
  /** When refreshing started failing; used to escalate to needs_login. */
  failingSince: number | null;
  usage: Usage | null;
  usageFetchedAt: number | null;
  usageError: string;
  lastRefreshAt: number | null;
  createdAt: number;
}

export interface Device {
  id: string;
  name: string;
  hostname: string;
  /** Hash of hostname + home dir, sent by the agent; used to recognise re-enrolment of the same machine. */
  machineKey?: string;
  platform: string;
  /** Email of the user the device belongs to; null for devices enrolled before users existed. */
  ownerEmail?: string | null;
  tokenHash: string;
  /** Disabled devices are left alone: the agent never touches their login. */
  enabled: boolean;
  pinnedAccountId: string | null;
  /** Accounts this device recently reported a billing failure against; epoch ms until retry. */
  billingHolds?: Record<string, number>;
  assignedAccountId: string | null;
  assignedAt: number | null;
  assignReason: string;
  /** What the agent last reported as written to the device. */
  appliedAccountId: string | null;
  appliedVersion: number | null;
  lastSeenAt: number | null;
  activeSessions: number;
  agentVersion: string;
  lastError: string;
  createdAt: number;
}

export interface Settings {
  /** An account whose weekly (or 5-hour, if reported) usage reaches this percent stops receiving devices. */
  switchThreshold: number;
  /** A device stays on an account at least this long before being rebalanced (unless the account is exhausted). */
  minDwellMinutes: number;
  /** Move a device only when the other account offers this many more headroom points per device. */
  rebalanceMargin: number;
  /** Refresh access tokens this long before they expire, well ahead of Claude Code's own refresh. */
  refreshLeadMinutes: number;
  usagePollMinutes: number;
  /** Agents sync this often. */
  agentPollSeconds: number;
}

export const DEFAULT_SETTINGS: Settings = {
  switchThreshold: 90,
  minDwellMinutes: 20,
  rebalanceMargin: 25,
  refreshLeadMinutes: 90,
  usagePollMinutes: 5,
  agentPollSeconds: 30,
};

export interface EnrollmentCode {
  codeHash: string;
  expiresAt: number;
  /** Who generated the code; the device it enrolls belongs to them. */
  createdBy?: string;
}

/** superadmin: runs the fleet. admin: sees everyone, changes only their own devices. user: sees only their own. */
export type Role = "superadmin" | "admin" | "user";

export interface User {
  /** Lower-case sign-in email; the key. */
  email: string;
  name: string;
  role: Role;
  /** scrypt hash. Every user signs in with email and password; OAuth sign-in is optional on top. */
  passwordHash: string | null;
  enabled: boolean;
  /** Policy this person follows; null or unknown means the default policy. */
  policyId?: string | null;
  addedBy: string;
  createdAt: number;
  lastLoginAt: number | null;
}

/** What the hub does when someone reaches a token cap. */
export type LimitAction = "alert" | "block";

/**
 * Governance rules for a group of people. Every user follows exactly one policy; the "default" policy always exists.
 * Token caps count input + output + cache-write tokens (cache reads are excluded), summed over the person's devices,
 * per UTC day and per week starting Monday 00:00 UTC.
 */
export interface Policy {
  id: string;
  name: string;
  /**
   * Models people may pick in Claude Code, written to each device's `availableModels` setting. Entries are family
   * aliases ("sonnet"), version prefixes ("opus-4-5") or model IDs. Empty means every model.
   */
  allowedModels: string[];
  dailyTokenLimit: number | null;
  weeklyTokenLimit: number | null;
  /** "alert": log and alert only. "block": also sign the person's devices out until the period resets. */
  onLimit: LimitAction;
  /** Claude accounts these people's devices may use. Empty means every account. */
  accountIds: string[];
  /** May devices keep working on paid extra usage once an account's plan limit is used up. */
  allowExtraUsage: boolean;
  /** Most devices one person may enroll; null means no limit. */
  maxDevices: number | null;
}

export const DEFAULT_POLICY: Policy = {
  id: "default",
  name: "Default",
  allowedModels: [],
  dailyTokenLimit: null,
  weeklyTokenLimit: null,
  onLimit: "alert",
  accountIds: [],
  allowExtraUsage: true,
  maxDevices: null,
};

export interface AuditEvent {
  id: string;
  at: number;
  /** Email of whoever did it, "system" for the scheduler, or "agent" for something a device reported. */
  actor: string;
  action: string;
  /** Human-readable summary. */
  detail: string;
  deviceId?: string;
  deviceName?: string;
  accountEmail?: string;
  /** Owner of the device at the time, so devs can see their own history. */
  ownerEmail?: string;
  ip?: string;
}

export interface AdminSession {
  tokenHash: string;
  expiresAt: number;
  /** Email of the user who signed in. */
  email: string;
}

export interface State {
  accounts: Account[];
  devices: Device[];
  settings: Settings;
  enrollments: EnrollmentCode[];
  sessions: AdminSession[];
  auth: AuthConfig;
  users: User[];
  /** Always holds the "default" policy first. */
  policies: Policy[];
}

/** Generic OpenID Connect provider (Microsoft Entra ID, Google, Okta, Keycloak, ...). */
export interface OAuthConfig {
  enabled: boolean;
  /** Button text, e.g. "Sign in with Microsoft". */
  label: string;
  /** Issuer URL; `<issuer>/.well-known/openid-configuration` must exist. */
  issuer: string;
  clientId: string;
  /** Plain text in memory, AES-256-GCM encrypted on disk. */
  clientSecret: string;
}

/** Dashboard sign-in, set by a superadmin. Email + password is always on; OAuth is optional. */
export interface AuthConfig {
  oauth: OAuthConfig | null;
}
