// Talks to the same OAuth and usage endpoints Claude Code itself uses.
// Values mirror Claude Code 2.1.x; override with env vars if Anthropic changes them.
import type { ExtraUsage, OAuthTokens, ScopedUsageWindow, Usage, UsageWindow } from "./types.ts";

export const OAUTH = {
  clientId: process.env.FLEET_OAUTH_CLIENT_ID ?? "9d1c250a-e61b-44d9-88ed-5944d1962f5e",
  authorizeUrl: process.env.FLEET_OAUTH_AUTHORIZE_URL ?? "https://claude.com/cai/oauth/authorize",
  tokenUrl: process.env.FLEET_OAUTH_TOKEN_URL ?? "https://platform.claude.com/v1/oauth/token",
  redirectUri: process.env.FLEET_OAUTH_REDIRECT_URI ?? "https://platform.claude.com/oauth/code/callback",
  apiBase: process.env.FLEET_API_BASE ?? "https://api.anthropic.com",
  scopes: [
    "user:profile",
    "user:inference",
    "user:sessions:claude_code",
    "user:mcp_servers",
    "user:file_upload",
    "user:plugins",
  ],
};

const BETA_HEADER = { "anthropic-beta": "oauth-2025-04-20" };

export class OAuthError extends Error {
  readonly status: number;
  /** True when the refresh token itself was rejected (rotated away or revoked). */
  readonly invalidGrant: boolean;
  constructor(message: string, status: number, invalidGrant: boolean) {
    super(message);
    this.status = status;
    this.invalidGrant = invalidGrant;
  }
}

/**
 * Claude refuses the whole account, typically because the subscription wasn't renewed or payment failed:
 * `403 permission_error oauth_not_allowed_for_organization`, or an explicit billing/subscription error.
 */
export function isAccountBlocked(err: unknown): boolean {
  if (!(err instanceof OAuthError) || (err.status !== 403 && err.status !== 402)) return false;
  return /oauth_not_allowed_for_organization|not allowed for this organization|billing_error|subscription|payment|credit balance/i.test(err.message);
}

/** Scope and lifetime of a device login, matching `claude setup-token`. */
export const DEVICE_LOGIN = { scopes: ["user:inference"], expiresInSeconds: 365 * 24 * 3600 };

export function buildAuthorizeUrl(challenge: string, state: string, scopes: string[] = OAUTH.scopes): string {
  const url = new URL(OAUTH.authorizeUrl);
  url.searchParams.set("code", "true");
  url.searchParams.set("client_id", OAUTH.clientId);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("redirect_uri", OAUTH.redirectUri);
  url.searchParams.set("scope", scopes.join(" "));
  url.searchParams.set("code_challenge", challenge);
  url.searchParams.set("code_challenge_method", "S256");
  url.searchParams.set("state", state);
  return url.toString();
}

interface TokenResponse {
  access_token: string;
  refresh_token?: string;
  expires_in: number;
  scope?: string;
  account?: { uuid?: string; email_address?: string };
  organization?: { uuid?: string; name?: string };
}

async function postToken(body: Record<string, string | number>): Promise<TokenResponse> {
  const res = await fetch(OAUTH.tokenUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(30_000),
  });
  const text = await res.text();
  if (!res.ok) {
    throw new OAuthError(
      `Token endpoint returned ${res.status}: ${text.slice(0, 300)}`,
      res.status,
      res.status === 400 && /invalid_grant/.test(text),
    );
  }
  return JSON.parse(text) as TokenResponse;
}

function toTokens(res: TokenResponse, previousRefreshToken?: string): OAuthTokens {
  return {
    accessToken: res.access_token,
    // The server may omit refresh_token when it doesn't rotate it.
    refreshToken: res.refresh_token ?? previousRefreshToken ?? "",
    expiresAt: Date.now() + res.expires_in * 1000,
    scopes: res.scope ? res.scope.split(" ").filter(Boolean) : OAUTH.scopes,
  };
}

/** `pasted` is what the callback page shows, formatted "code#state". */
export async function exchangeCode(pasted: string, verifier: string, expectedState: string): Promise<OAuthTokens> {
  return toTokens(await exchange(pasted, verifier, expectedState));
}

export interface DeviceLogin {
  accessToken: string;
  expiresAt: number;
  scopes: string[];
  /** Who signed in, when Claude says so. An inference-only token can't call the profile endpoint to find out. */
  accountUuid: string;
  email: string;
}

/** Exchange for a long-lived, inference-only token, the way `claude setup-token` does. */
export async function exchangeDeviceCode(pasted: string, verifier: string, expectedState: string): Promise<DeviceLogin> {
  const res = await exchange(pasted, verifier, expectedState, DEVICE_LOGIN.expiresInSeconds);
  return {
    accessToken: res.access_token,
    expiresAt: Date.now() + res.expires_in * 1000,
    scopes: res.scope ? res.scope.split(" ").filter(Boolean) : DEVICE_LOGIN.scopes,
    accountUuid: res.account?.uuid ?? "",
    email: res.account?.email_address ?? "",
  };
}

async function exchange(pasted: string, verifier: string, expectedState: string, expiresIn?: number): Promise<TokenResponse> {
  const [code, state] = pasted.trim().split("#");
  if (!code) throw new Error("Empty authorization code");
  if (state && state !== expectedState) throw new Error("This code belongs to a different login attempt");
  return postToken({
    grant_type: "authorization_code",
    code,
    redirect_uri: OAUTH.redirectUri,
    client_id: OAUTH.clientId,
    code_verifier: verifier,
    state: expectedState,
    ...(expiresIn ? { expires_in: expiresIn } : {}),
  });
}

export async function refreshTokens(tokens: OAuthTokens): Promise<OAuthTokens> {
  const res = await postToken({
    grant_type: "refresh_token",
    refresh_token: tokens.refreshToken,
    client_id: OAUTH.clientId,
    scope: (tokens.scopes.length ? tokens.scopes : OAUTH.scopes).join(" "),
  });
  return { ...toTokens(res, tokens.refreshToken), refreshTokenExpiresAt: tokens.refreshTokenExpiresAt };
}

async function getJson(path: string, accessToken: string): Promise<unknown> {
  const res = await fetch(`${OAUTH.apiBase}${path}`, {
    headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json", ...BETA_HEADER },
    signal: AbortSignal.timeout(15_000),
  });
  const text = await res.text();
  if (!res.ok) throw new OAuthError(`${path} returned ${res.status}: ${text.slice(0, 300)}`, res.status, false);
  return JSON.parse(text);
}

export interface Profile {
  accountUuid: string;
  email: string;
  displayName: string;
  fullName: string;
  organizationUuid: string;
  organizationName: string;
  organizationType: string;
  billingType: string;
  rateLimitTier: string;
  subscriptionType: string;
}

export async function fetchProfile(accessToken: string): Promise<Profile> {
  const raw = (await getJson("/api/oauth/profile", accessToken)) as {
    account?: Record<string, unknown>;
    organization?: Record<string, unknown>;
  };
  const acc = raw.account ?? {};
  const org = raw.organization ?? {};
  const str = (v: unknown) => (typeof v === "string" ? v : "");
  const orgType = str(org.organization_type);
  const subscriptionType =
    orgType.replace(/^claude_/, "") ||
    (acc.has_claude_max ? "max" : acc.has_claude_pro ? "pro" : "");
  const accountUuid = str(acc.uuid);
  if (!accountUuid) throw new Error("Profile response had no account uuid");
  return {
    accountUuid,
    email: str(acc.email_address) || str(acc.email),
    displayName: str(acc.display_name),
    fullName: str(acc.full_name),
    organizationUuid: str(org.uuid),
    organizationName: str(org.name),
    organizationType: orgType,
    billingType: str(org.billing_type),
    rateLimitTier: str(org.rate_limit_tier),
    subscriptionType,
  };
}

/** The `oauthAccount` block Claude Code keeps in ~/.claude.json, rebuilt from a profile. */
export function oauthAccountFromProfile(p: Profile): Record<string, unknown> {
  return {
    accountUuid: p.accountUuid,
    emailAddress: p.email,
    organizationUuid: p.organizationUuid,
    displayName: p.displayName || p.fullName,
    fullName: p.fullName,
    organizationName: p.organizationName,
    organizationType: p.organizationType,
    billingType: p.billingType,
    organizationRateLimitTier: p.rateLimitTier,
  };
}

function parseWindow(raw: unknown): UsageWindow | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const w = raw as { utilization?: unknown; resets_at?: unknown };
  if (typeof w.utilization !== "number") return undefined;
  let resetsAt: number | null = null;
  if (typeof w.resets_at === "string") resetsAt = Date.parse(w.resets_at) || null;
  else if (typeof w.resets_at === "number") resetsAt = w.resets_at < 1e12 ? w.resets_at * 1000 : w.resets_at;
  return { utilization: w.utilization, resetsAt };
}

export async function fetchUsage(accessToken: string): Promise<Usage> {
  const raw = (await getJson("/api/oauth/usage", accessToken)) as Record<string, unknown>;
  // Claude dropped the 5-hour window (five_hour is null since Nov 2026); `limits` is the newer source for the
  // weekly one, so it fills in if the legacy field goes away too.
  const limits = Array.isArray(raw.limits) ? raw.limits : [];
  const fromLimits = (kind: string) => {
    const l = limits.find((x) => x && typeof x === "object" && x.kind === kind);
    return l ? parseWindow({ utilization: l.percent, resets_at: l.resets_at }) : undefined;
  };
  return {
    fiveHour: parseWindow(raw.five_hour),
    sevenDay: parseWindow(raw.seven_day) ?? fromLimits("weekly_all"),
    sevenDayOpus: parseWindow(raw.seven_day_opus),
    sevenDaySonnet: parseWindow(raw.seven_day_sonnet),
    scoped: parseScopedLimits(raw.limits),
    extra: parseExtraUsage(raw.extra_usage),
    offers: parseOffers(raw),
  };
}

/** Fields the hub reads or that are always present; anything else that turns up set is a new offer or feature. */
const KNOWN_USAGE_FIELDS = new Set([
  "five_hour", "seven_day", "seven_day_opus", "seven_day_sonnet", "seven_day_oauth_apps", "seven_day_cowork",
  "extra_usage", "limits", "spend", "seven_day_breakdown", "weekly_scoped_shares", "member_dashboard_available",
  "usage_credits_settings_path", "pace", "indicator", "message_limit", "usage_scopes",
]);

function parseOffers(raw: Record<string, unknown>): Record<string, string> | undefined {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (KNOWN_USAGE_FIELDS.has(k) || v === null || v === false || v === 0 || v === "") continue;
    if (typeof v === "object" && Object.keys(v).length === 0) continue;
    out[k.slice(0, 60)] = JSON.stringify(v).slice(0, 400);
  }
  return Object.keys(out).length ? out : undefined;
}

/** `extra_usage`: `{is_enabled, monthly_limit, used_credits, currency, disabled_reason, spend_limit_reached}`, amounts in cents. */
function parseExtraUsage(raw: unknown): ExtraUsage | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const e = raw as Record<string, unknown>;
  if (typeof e.is_enabled !== "boolean") return undefined;
  if (!e.is_enabled && !e.credits_ever_enabled && e.monthly_limit == null) return undefined;
  const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : null);
  return {
    enabled: e.is_enabled,
    usedMinor: num(e.used_credits) ?? 0,
    limitMinor: num(e.monthly_limit),
    currency: typeof e.currency === "string" && e.currency ? e.currency : "USD",
    disabledReason: typeof e.disabled_reason === "string" && e.disabled_reason ? e.disabled_reason : null,
    spendLimitReached: e.spend_limit_reached === true,
  };
}

/** Model-scoped weekly limits, e.g. `{kind:"weekly_scoped", percent, scope:{model:{display_name:"Fable"}}}`. */
function parseScopedLimits(raw: unknown): ScopedUsageWindow[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const out: ScopedUsageWindow[] = [];
  for (const l of raw) {
    if (!l || typeof l !== "object" || l.kind !== "weekly_scoped" || typeof l.percent !== "number") continue;
    const name = l.scope?.model?.display_name ?? l.scope?.model?.id ?? l.scope?.surface;
    if (typeof name !== "string") continue;
    const w = parseWindow({ utilization: l.percent, resets_at: l.resets_at });
    if (w) out.push({ name, ...w });
  }
  return out.length ? out : undefined;
}
