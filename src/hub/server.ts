import { readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { DEVICE_LOGIN, buildAuthorizeUrl, exchangeCode, exchangeDeviceCode, fetchProfile } from "./anthropic.ts";
import { enrollmentCode, hashPassword, pkcePair, randomId, randomToken, sha256, verifyPassword } from "./crypto.ts";
import { OidcProvider } from "./oidc.ts";
import { deviceCredential, log, type Engine } from "./engine.ts";
import { extraAvailable, headroom, limitReached, limitResetsAt, utilization } from "./scheduler.ts";
import type { Store } from "./store.ts";
import { DEFAULT_POLICY, type Account, type AuditEvent, type Device, type OAuthConfig, type OAuthTokens, type Policy, type Role, type Settings, type User } from "./types.ts";
import type { AlertSender } from "./alerts.ts";

const SESSION_COOKIE = "fleet_session";
const SSO_COOKIE = "fleet_oauth";
const SESSION_TTL_MS = 7 * 24 * 3600_000;
const SSO_FLOW_TTL_MS = 10 * 60_000;
const MIN_PASSWORD = 10;
/** Failed sign-ins allowed per email per window before that email is locked out. */
const LOGIN_FAILURES_MAX = 5;
/** Higher per address: a whole team may sit behind one office IP. */
const LOGIN_FAILURES_MAX_PER_IP = 30;
const LOGIN_FAILURE_WINDOW_MS = 15 * 60_000;
const ENROLL_TTL_MS = 30 * 60_000;
/** Compared against when an email has no password, so unknown emails take as long as wrong passwords. */
const DUMMY_HASH = hashPassword(randomToken());
const LOGIN_FLOW_TTL_MS = 15 * 60_000;

class HttpError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

interface LoginFlow {
  /** Set for a device login: the account it belongs to. */
  deviceLoginFor?: string;
  verifier: string;
  state: string;
  expiresAt: number;
}

interface SsoFlow {
  verifier: string;
  nonce: string;
  browserKey: string;
  expiresAt: number;
}

export interface ServerOptions {
  port: number;
  host: string;
  /** Public base URL, e.g. https://fleet.example.com. Needed for OAuth sign-in and install commands behind a proxy. */
  publicUrl?: string;
  /** Trust X-Forwarded-For / X-Forwarded-Proto from a reverse proxy or tunnel in front of the hub. */
  trustProxy?: boolean;
  /** Posts problems to the connected alert channels (Teams, Slack); the test button uses it. */
  alerts?: AlertSender;
}

interface Ctx {
  req: IncomingMessage;
  res: ServerResponse;
  url: URL;
  body: Record<string, unknown>;
}

const assetUrl = (name: string) => new URL(`../../${name}`, import.meta.url);

function publicAccount(a: Account, devices: Device[]) {
  return {
    id: a.id,
    label: a.label,
    email: a.email,
    displayName: a.displayName,
    organizationName: a.organizationName,
    subscriptionType: a.subscriptionType,
    rateLimitTier: a.rateLimitTier,
    enabled: a.enabled,
    status: a.status,
    statusMessage: a.statusMessage,
    usage: a.usage,
    usageFetchedAt: a.usageFetchedAt,
    usageError: a.usageError,
    utilization: utilization(a.usage),
    headroom: headroom(a.usage),
    limitReached: limitReached(a.usage),
    limitResetsAt: limitResetsAt(a.usage),
    extraAvailable: extraAvailable(a.usage),
    tokenExpiresAt: a.tokens.expiresAt,
    deviceLogin: a.deviceToken ? { expiresAt: a.deviceToken.expiresAt, createdAt: a.deviceToken.createdAt } : null,
    lastRefreshAt: a.lastRefreshAt,
    deviceIds: devices.filter((d) => d.assignedAccountId === a.id).map((d) => d.id),
    createdAt: a.createdAt,
  };
}

export function startServer(store: Store, engine: Engine, opts: ServerOptions) {
  const { port, host, trustProxy = false } = opts;
  const publicUrl = opts.publicUrl?.replace(/\/$/, "");
  const loginFlows = new Map<string, LoginFlow>();
  const ssoFlows = new Map<string, SsoFlow>();
  const loginFailures = new Map<string, number[]>();
  const agentScript = () => readFileSync(assetUrl("src/agent/agent.mjs"), "utf8");
  const agentSha = () => sha256(agentScript());
  const state = () => store.state;
  const alerts = opts.alerts;
  const gov = engine.governance;

  const str = (v: unknown, field: string, max = 200): string => {
    if (typeof v !== "string" || !v.trim()) throw new HttpError(400, `${field} is required`);
    return v.trim().slice(0, max);
  };

  const findAccount = (id: string) => {
    const a = state().accounts.find((x) => x.id === id);
    if (!a) throw new HttpError(404, "Account not found");
    return a;
  };
  const findDevice = (id: string) => {
    const d = state().devices.find((x) => x.id === id);
    if (!d) throw new HttpError(404, "Device not found");
    return d;
  };

  const cookie = (req: IncomingMessage, name: string) =>
    req.headers.cookie
      ?.split(";")
      .map((c) => c.trim().split("="))
      .find(([k]) => k === name)?.[1];

  const currentSession = (req: IncomingMessage) => {
    const token = cookie(req, SESSION_COOKIE);
    if (!token) return undefined;
    const hash = sha256(token);
    return state().sessions.find((s) => s.tokenHash === hash && s.expiresAt > Date.now());
  };
  /** The role an email signs in with, or null if it isn't allowed in. Looked up live, so changes apply at once. */
  const roleFor = (email: string): Role | null => {
    const user = state().users.find((u) => u.email === email.toLowerCase());
    return user?.enabled ? user.role : null;
  };
  const superadmins = () => state().users.filter((u) => u.role === "superadmin" && u.enabled);
  /** Users as the dashboard sees them: never the password hash. */
  const publicUser = ({ passwordHash, ...u }: User) => ({ ...u, hasPassword: passwordHash !== null });

  /** The OAuth provider as configured on the dashboard; rebuilt when a superadmin changes it. */
  let provider: { key: string; p: OidcProvider } | null = null;
  const oauth = (): OidcProvider | null => {
    const c = state().auth.oauth;
    if (!c?.enabled || !c.issuer || !c.clientId || !c.clientSecret) return null;
    const key = JSON.stringify([c.issuer, c.clientId, c.clientSecret]);
    if (provider?.key !== key) provider = { key, p: new OidcProvider(c) };
    return provider.p;
  };

  interface Viewer {
    email: string;
    role: Role;
  }
  const viewer = (req: IncomingMessage): Viewer | undefined => {
    const s = currentSession(req);
    if (!s) return undefined;
    const role = roleFor(s.email);
    return role ? { email: s.email, role } : undefined;
  };
  /** Admins and superadmins see every person's devices, usage and activity. */
  const seesAll = (v: Viewer) => v.role === "superadmin" || v.role === "admin";

  const isHttps = (req: IncomingMessage) =>
    publicUrl?.startsWith("https://") === true || (trustProxy && req.headers["x-forwarded-proto"] === "https");

  const clientIp = (req: IncomingMessage) => {
    const fwd = trustProxy ? String(req.headers["x-forwarded-for"] ?? "").split(",")[0]?.trim() : "";
    return fwd || req.socket.remoteAddress || "unknown";
  };

  const recentFailures = (key: string) => (loginFailures.get(key) ?? []).filter((t) => Date.now() - t < LOGIN_FAILURE_WINDOW_MS);
  const checkLoginRate = (req: IncomingMessage, email = "") => {
    if (recentFailures(`ip:${clientIp(req)}`).length >= LOGIN_FAILURES_MAX_PER_IP || (email && recentFailures(`email:${email}`).length >= LOGIN_FAILURES_MAX)) {
      throw new HttpError(429, "Too many failed sign-ins; try again in 15 minutes");
    }
  };
  const recordLoginFailure = (req: IncomingMessage, email = "") => {
    for (const key of [`ip:${clientIp(req)}`, ...(email ? [`email:${email}`] : [])]) loginFailures.set(key, [...recentFailures(key), Date.now()]);
  };
  const newPassword = (v: unknown) => {
    if (typeof v !== "string" || v.length < MIN_PASSWORD) throw new HttpError(400, `Use a password of at least ${MIN_PASSWORD} characters`);
    if (v.length > 500) throw new HttpError(400, "That password is too long");
    return hashPassword(v);
  };

  const requireUser = ({ req }: Ctx): Viewer => {
    const v = viewer(req);
    if (!v) throw new HttpError(401, "Not signed in");
    return v;
  };
  /** Changes to the fleet itself (accounts, rules, users, others' devices) are for superadmins only. */
  const requireAdmin = (ctx: Ctx): Viewer => {
    const v = requireUser(ctx);
    if (v.role !== "superadmin") throw new HttpError(403, "Only a superadmin can do that");
    return v;
  };
  const requireSeesAll = (ctx: Ctx): Viewer => {
    const v = requireUser(ctx);
    if (!seesAll(v)) throw new HttpError(403, "Only admins can see that");
    return v;
  };
  /** Admins can manage any device; devs only their own. */
  const requireDeviceAccess = (ctx: Ctx, id: string): { v: Viewer; d: Device } => {
    const v = requireUser(ctx);
    const d = findDevice(id);
    if (v.role !== "superadmin" && d.ownerEmail !== v.email) {
      throw new HttpError(seesAll(v) ? 403 : 404, seesAll(v) ? "Only a superadmin can change someone else's device" : "Device not found");
    }
    return { v, d };
  };
  const audit = (ctx: Ctx | null, v: Viewer | string, event: Omit<AuditEvent, "id" | "at" | "actor">) =>
    store.audit({ actor: typeof v === "string" ? v : v.email, ip: ctx ? clientIp(ctx.req) : undefined, ...event });

  const startSession = (res: ServerResponse, req: IncomingMessage, email: string) => {
    const token = randomToken();
    state().sessions.push({ tokenHash: sha256(token), expiresAt: Date.now() + SESSION_TTL_MS, email });
    store.save();
    // Lax, not Strict: the OAuth callback is a redirect from the provider, and Strict would drop the cookie
    // on the page it lands on. Writes are still guarded by the Origin check below.
    const secure = isHttps(req) ? "; Secure" : "";
    res.setHeader(
      "Set-Cookie",
      `${SESSION_COOKIE}=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL_MS / 1000}${secure}`,
    );
  };

  const deviceFromBearer = (req: IncomingMessage): Device => {
    const auth = req.headers.authorization ?? "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
    const hash = sha256(token);
    const device = token ? state().devices.find((d) => d.tokenHash === hash) : undefined;
    if (!device) throw new HttpError(401, "Unknown device token; re-enroll this device");
    return device;
  };

  const hubUrl = (req: IncomingMessage) => {
    if (publicUrl) return publicUrl;
    const proto = trustProxy ? ((req.headers["x-forwarded-proto"] as string | undefined) ?? "http") : "http";
    return `${proto}://${req.headers.host}`;
  };

  const snapshot = () => {
    const now = Date.now();
    const { accounts, devices, settings } = state();
    return {
      now,
      settings,
      alerts: { channels: alerts?.channels ?? [] },
      accounts: accounts.map((a) => publicAccount(a, devices)),
      devices: devices.map((d) => ({
        id: d.id,
        name: d.name,
        hostname: d.hostname,
        platform: d.platform,
        ownerEmail: d.ownerEmail ?? null,
        enabled: d.enabled,
        online: engine.isOnline(d, now),
        pinnedAccountId: d.pinnedAccountId,
        assignedAccountId: d.assignedAccountId,
        assignedAt: d.assignedAt,
        assignReason: d.assignReason,
        billingHolds: Object.entries(d.billingHolds ?? {}).filter(([, until]) => until > now).map(([accountId, until]) => ({ accountId, until })),
        appliedAccountId: d.appliedAccountId,
        inSync:
          d.assignedAccountId !== null &&
          d.appliedAccountId === d.assignedAccountId &&
          d.appliedVersion === accounts.find((a) => a.id === d.assignedAccountId)?.tokenVersion,
        lastSeenAt: d.lastSeenAt,
        activeSessions: d.activeSessions,
        agentVersion: d.agentVersion,
        lastError: d.lastError,
        createdAt: d.createdAt,
      })),
    };
  };

  type Handler = (ctx: Ctx, params: string[]) => Promise<unknown> | unknown;
  const routes: Array<[string, RegExp, Handler]> = [];
  const route = (method: string, pattern: string, handler: Handler) =>
    routes.push([method, new RegExp(`^${pattern.replace(/:\w+/g, "([^/]+)")}$`), handler]);

  // ---- dashboard sign-in ----
  // Everyone has an email and password. OAuth (any OpenID Connect provider) is optional, switched on by a superadmin,
  // and only signs in people who are already on the Users page.
  route("GET", "/api/auth/status", ({ req }) => {
    const v = viewer(req);
    const c = state().auth.oauth;
    return {
      setupRequired: superadmins().length === 0,
      signedIn: v !== undefined,
      user: v?.email ?? null,
      name: v ? (state().users.find((u) => u.email === v.email)?.name ?? v.email) : null,
      role: v?.role ?? null,
      oauth: oauth() ? { label: c?.label || "Sign in with SSO" } : null,
    };
  });

  /** First run only: creates the first superadmin. */
  route("POST", "/api/auth/setup", ({ req, res, body }) => {
    if (superadmins().length > 0) throw new HttpError(409, "Already set up; sign in instead");
    const email = normEmail(body.email);
    const passwordHash = newPassword(body.password);
    const name = typeof body.name === "string" && body.name.trim() ? body.name.trim().slice(0, 80) : email;
    const existing = state().users.find((u) => u.email === email);
    if (existing) Object.assign(existing, { role: "superadmin", enabled: true, passwordHash, name });
    else state().users.push({ email, name, role: "superadmin", passwordHash, enabled: true, addedBy: "setup", createdAt: Date.now(), lastLoginAt: Date.now() });
    store.audit({ actor: email, action: "user.added", detail: `Set up the hub; ${email} is superadmin`, ip: clientIp(req) });
    startSession(res, req, email);
    return { ok: true };
  });

  route("POST", "/api/auth/login", async ({ req, res, body }) => {
    const email = String(body.email ?? "").trim().toLowerCase();
    checkLoginRate(req, email);
    const user = state().users.find((u) => u.email === email);
    // Always run one scrypt so a missing user takes as long as a wrong password.
    const ok = verifyPassword(String(body.password ?? ""), user?.passwordHash ?? DUMMY_HASH) && user?.passwordHash != null;
    if (!ok || !user?.enabled) {
      recordLoginFailure(req, email);
      log(`failed dashboard sign-in for ${email || "(no email)"} from ${clientIp(req)}`);
      await new Promise((r) => setTimeout(r, 700));
      throw new HttpError(401, "Wrong email or password");
    }
    user.lastLoginAt = Date.now();
    startSession(res, req, user.email);
    store.audit({ actor: user.email, action: "user.signed_in", detail: `Signed in with password (${user.role})`, ip: clientIp(req) });
    return { ok: true };
  });

  route("POST", "/api/auth/logout", ({ req, res }) => {
    const token = cookie(req, SESSION_COOKIE);
    if (token) {
      const hash = sha256(token);
      state().sessions = state().sessions.filter((s) => s.tokenHash !== hash);
      store.save();
    }
    res.setHeader("Set-Cookie", `${SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`);
    return { ok: true };
  });

  /** Anyone signed in changes their own password; the current one is required. Other sessions are signed out. */
  route("POST", "/api/auth/password", (ctx) => {
    const v = requireUser(ctx);
    const user = findUser(v.email);
    checkLoginRate(ctx.req, v.email);
    if (user.passwordHash && !verifyPassword(String(ctx.body.currentPassword ?? ""), user.passwordHash)) {
      recordLoginFailure(ctx.req, v.email);
      throw new HttpError(401, "Current password is wrong");
    }
    user.passwordHash = newPassword(ctx.body.newPassword);
    const keep = sha256(cookie(ctx.req, SESSION_COOKIE) ?? "");
    state().sessions = state().sessions.filter((s) => s.email !== user.email || s.tokenHash === keep);
    audit(ctx, v, { action: "user.updated", detail: `${user.email} changed their password` });
    return { ok: true };
  });

  // ---- sign-in settings (superadmin) ----
  const publicAuth = () => {
    const c = state().auth.oauth;
    return {
      oauth: c ? { enabled: c.enabled, label: c.label, issuer: c.issuer, clientId: c.clientId, hasSecret: c.clientSecret !== "" } : null,
      redirectUri: publicUrl ? `${publicUrl}/auth/oauth/callback` : null,
    };
  };
  route("GET", "/api/auth/config", (ctx) => {
    requireAdmin(ctx);
    return publicAuth();
  });
  route("PUT", "/api/auth/config", async (ctx) => {
    const v = requireAdmin(ctx);
    const b = (ctx.body.oauth ?? null) as Partial<OAuthConfig> | null;
    if (b === null) {
      state().auth.oauth = null;
      audit(ctx, v, { action: "settings.updated", detail: "Removed OAuth sign-in" });
      return publicAuth();
    }
    const prev = state().auth.oauth;
    const next: OAuthConfig = {
      enabled: b.enabled === true,
      label: typeof b.label === "string" && b.label.trim() ? b.label.trim().slice(0, 60) : "Sign in with SSO",
      issuer: typeof b.issuer === "string" ? b.issuer.trim().replace(/\/+$/, "") : "",
      clientId: typeof b.clientId === "string" ? b.clientId.trim() : "",
      // Left blank on the form = keep the stored secret.
      clientSecret: typeof b.clientSecret === "string" && b.clientSecret.trim() ? b.clientSecret.trim() : (prev?.clientSecret ?? ""),
    };
    if (next.enabled) {
      if (!/^https?:\/\//.test(next.issuer)) throw new HttpError(400, "Issuer must be a URL, e.g. https://accounts.google.com");
      if (!next.clientId || !next.clientSecret) throw new HttpError(400, "Client ID and client secret are required to turn OAuth on");
      if (!publicUrl) throw new HttpError(400, "Set FLEET_PUBLIC_URL on the hub first; the provider needs a fixed redirect URL");
      try {
        await new OidcProvider(next).discover();
      } catch (err) {
        throw new HttpError(400, err instanceof Error ? err.message : String(err));
      }
    }
    state().auth.oauth = next;
    audit(ctx, v, { action: "settings.updated", detail: `OAuth sign-in ${next.enabled ? `on (${next.issuer})` : "off"}` });
    return publicAuth();
  });

  // Browser redirects, not JSON: /auth/oauth/start → provider → /auth/oauth/callback → dashboard.
  const oauthRedirectUri = (req: IncomingMessage) => `${hubUrl(req)}/auth/oauth/callback`;

  const oauthStart = async (req: IncomingMessage, res: ServerResponse) => {
    const p = oauth();
    if (!p) throw new HttpError(404, "OAuth sign-in is not turned on");
    const now = Date.now();
    for (const [k, f] of ssoFlows) if (f.expiresAt < now) ssoFlows.delete(k);
    const { verifier, challenge } = pkcePair();
    const flowState = randomToken(24);
    const nonce = randomToken(24);
    // Ties the callback to the browser that started sign-in, so a stolen callback link is useless.
    const browserKey = randomToken(24);
    const location = await p.authorizeUrl(oauthRedirectUri(req), flowState, nonce, challenge);
    ssoFlows.set(flowState, { verifier, nonce, browserKey, expiresAt: now + SSO_FLOW_TTL_MS });
    const secure = isHttps(req) ? "; Secure" : "";
    res.writeHead(302, {
      Location: location,
      "Set-Cookie": `${SSO_COOKIE}=${browserKey}; HttpOnly; SameSite=Lax; Path=/auth/oauth; Max-Age=${SSO_FLOW_TTL_MS / 1000}${secure}`,
      "Cache-Control": "no-store",
    });
    res.end();
  };

  const oauthCallback = async (req: IncomingMessage, res: ServerResponse, url: URL) => {
    const fail = (message: string) => {
      log(`OAuth sign-in rejected from ${clientIp(req)}: ${message}`);
      res.writeHead(302, { Location: `/?error=${encodeURIComponent(message)}`, "Cache-Control": "no-store" });
      res.end();
    };
    const p = oauth();
    if (!p) return fail("OAuth sign-in is not turned on");
    const flowState = url.searchParams.get("state") ?? "";
    const flow = ssoFlows.get(flowState);
    ssoFlows.delete(flowState);
    if (url.searchParams.get("error")) {
      return fail(url.searchParams.get("error_description")?.split("\n")[0] ?? "Sign-in was cancelled");
    }
    if (!flow || flow.expiresAt < Date.now()) return fail("Sign-in attempt expired; try again");
    if (cookie(req, SSO_COOKIE) !== flow.browserKey) return fail("Finish sign-in in the same browser you started it in");
    try {
      const who = await p.exchange(url.searchParams.get("code") ?? "", oauthRedirectUri(req), flow.verifier, flow.nonce);
      const role = roleFor(who.email);
      if (!role) return fail(`${who.email} is not allowed to use this dashboard. Ask a superadmin to add you.`);
      const user = state().users.find((u) => u.email === who.email)!;
      user.lastLoginAt = Date.now();
      if (!user.name || user.name === user.email) user.name = who.name;
      startSession(res, req, who.email);
      store.audit({ actor: who.email, action: "user.signed_in", detail: `Signed in with OAuth (${role})`, ip: clientIp(req) });
      res.appendHeader("Set-Cookie", `${SSO_COOKIE}=; HttpOnly; SameSite=Lax; Path=/auth/oauth; Max-Age=0`);
      log(`dashboard sign-in: ${who.email}`);
      res.writeHead(302, { Location: "/", "Cache-Control": "no-store" });
      res.end();
    } catch (err) {
      fail(err instanceof Error ? err.message : String(err));
    }
  };

  // ---- dashboard ----
  route("GET", "/api/state", (ctx) => {
    const v = requireUser(ctx);
    const snap = snapshot();
    if (seesAll(v)) return { ...snap, me: v, users: state().users.map(publicUser) };
    // Devs see only their own devices, and only the name of the account each is on.
    const devices = snap.devices.filter((d) => d.ownerEmail === v.email);
    const ids = new Set(devices.flatMap((d) => [d.assignedAccountId, d.appliedAccountId, ...d.billingHolds.map((h) => h.accountId)]));
    return {
      now: snap.now,
      me: v,
      settings: { agentPollSeconds: snap.settings.agentPollSeconds, switchThreshold: snap.settings.switchThreshold },
      accounts: snap.accounts.filter((a) => ids.has(a.id)).map((a) => ({ id: a.id, label: a.label, email: a.email })),
      devices: devices.map(({ assignReason: _r, ...d }) => d),
    };
  });

  // ---- audit log ----
  // ---- usage ----
  // Counts only, per device and hour. The dashboard groups them by owner, in the viewer's time zone.
  route("GET", "/api/usage", (ctx) => {
    const v = requireUser(ctx);
    const days = Math.min(store.usageRetentionDays, Math.max(1, Number(ctx.url.searchParams.get("days")) || 7));
    const now = Date.now();
    // Twice the range (when retained) so the dashboard can compare with the previous period.
    const since = Math.floor((now - Math.min(2 * days, store.usageRetentionDays) * 86_400_000) / 3_600_000) * 3_600_000;
    const rangeStart = now - days * 86_400_000;
    // All reports use the same inclusive hourly bucket at the start of the selected period.
    const rangeHour = Math.floor(rangeStart / 3_600_000) * 3_600_000;
    const devices = state().devices.filter((d) => seesAll(v) || d.ownerEmail === v.email);
    const ids = new Set(devices.map((d) => d.id));
    const mine = <T extends { deviceId: string }>(rows: T[]) => rows.filter((r) => ids.has(r.deviceId));
    const people = seesAll(v)
      ? state().users.map((u) => ({ email: u.email, name: u.name, role: u.role, disabled: !u.enabled, lastLoginAt: u.lastLoginAt }))
      : [{ email: v.email, role: v.role, disabled: false }];
    return {
      now,
      days,
      since,
      rangeStart,
      retentionDays: store.usageRetentionDays,
      people,
      devices: devices.map((d) => ({
        id: d.id,
        name: d.name,
        ownerEmail: d.ownerEmail ?? null,
        lastSeenAt: d.lastSeenAt,
        online: engine.isOnline(d),
        agentVersion: d.agentVersion,
      })),
      hours: mine(store.usageByHour(since)).map((r) => [r.deviceId, r.hour, r.turns, r.input, r.output, r.cacheRead, r.cacheWrite, r.sessions]),
      models: mine(store.usageByModel(rangeHour)),
      // The previous period, per model, so the dashboard can show a trend for one model.
      prevModels: since < rangeHour ? mine(store.usageByModel(since, rangeHour)) : [],
      sessions: mine(store.usageSessions(rangeHour)),
      lastActive: mine(store.usageLastActive()),
    };
  });

  // Usage per person and model for a period, as CSV for spreadsheets and chargeback. Same visibility as /api/usage.
  route("GET", "/api/usage.csv", (ctx) => {
    const v = requireUser(ctx);
    const days = Math.min(store.usageRetentionDays, Math.max(1, Number(ctx.url.searchParams.get("days")) || 30));
    const now = Date.now();
    const since = Math.floor((now - days * 86_400_000) / 3_600_000) * 3_600_000;
    const owner = new Map(state().devices.filter((d) => seesAll(v) || d.ownerEmail === v.email).map((d) => [d.id, d.ownerEmail ?? ""]));
    const rows = new Map<string, { email: string; model: string; turns: number; input: number; output: number; cacheWrite: number; cacheRead: number }>();
    for (const r of store.usageByModel(since)) {
      if (!owner.has(r.deviceId)) continue;
      const email = owner.get(r.deviceId)!;
      const key = `${email}\n${r.model}`;
      const row = rows.get(key) ?? { email, model: r.model, turns: 0, input: 0, output: 0, cacheWrite: 0, cacheRead: 0 };
      row.turns += r.turns; row.input += r.input; row.output += r.output; row.cacheWrite += r.cacheWrite; row.cacheRead += r.cacheRead;
      rows.set(key, row);
    }
    // Quote every cell, and neutralise ones a spreadsheet would run as a formula.
    const cell = (x: unknown) => {
      const t = String(x ?? "");
      return `"${(/^[=+\-@\t\r]/.test(t) ? `'${t}` : t).replace(/"/g, '""')}"`;
    };
    const user = (email: string) => state().users.find((u) => u.email === email);
    const lines = [
      ["email", "name", "policy", "model", "tokens_counted", "input", "output", "cache_write", "cache_read", "replies", "from_utc", "to_utc"],
      ...[...rows.values()]
        .sort((a, b) => a.email.localeCompare(b.email) || (b.input + b.output + b.cacheWrite) - (a.input + a.output + a.cacheWrite))
        .map((r) => [r.email || "(no owner)", user(r.email)?.name ?? "", r.email ? gov.policyFor(r.email).name : "", r.model,
          r.input + r.output + r.cacheWrite, r.input, r.output, r.cacheWrite, r.cacheRead, r.turns,
          new Date(since).toISOString(), new Date(now).toISOString()]),
    ];
    audit(ctx, v, { action: "usage.exported", detail: `Exported ${days} day(s) of usage as CSV` });
    ctx.res.writeHead(200, {
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": `attachment; filename="fleet-usage-${new Date(now).toISOString().slice(0, 10)}-${days}d.csv"`,
      "Cache-Control": "no-store",
    });
    ctx.res.end(lines.map((l) => l.map(cell).join(",")).join("\r\n") + "\r\n");
  });

  route("GET", "/api/audit", (ctx) => {
    const v = requireUser(ctx);
    const q = ctx.url.searchParams;
    const limit = Math.min(500, Math.max(1, Number(q.get("limit")) || 100));
    const before = Number(q.get("before")) || Infinity;
    const deviceId = q.get("deviceId");
    const out = store.queryAudit({
      limit,
      before,
      deviceId,
      viewer: seesAll(v) ? undefined : {
        email: v.email,
        deviceIds: state().devices.filter((d) => d.ownerEmail === v.email).map((d) => d.id),
      },
    });
    return { events: out, more: out.length === limit };
  });

  // ---- users ----
  const normEmail = (v: unknown) => {
    const e = str(v, "email", 200).toLowerCase();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e)) throw new HttpError(400, "Enter a valid email");
    return e;
  };
  const parseRole = (v: unknown): Role => {
    if (v !== "superadmin" && v !== "admin" && v !== "user") throw new HttpError(400, "role must be superadmin, admin or user");
    return v;
  };
  const findUser = (email: string) => {
    const u = state().users.find((x) => x.email === email.toLowerCase());
    if (!u) throw new HttpError(404, "User not found");
    return u;
  };
  /** Anyone who can own a device: a user on the Users page. */
  const findOwner = (email: string) => findUser(email).email;
  /** Superadmins can't remove the last one of them. */
  const keepsASuperadmin = (u: User, change: Partial<User> | null) => {
    if (u.role !== "superadmin" || !u.enabled) return;
    const after = change === null ? null : { ...u, ...change };
    if (after && after.role === "superadmin" && after.enabled) return;
    if (superadmins().length <= 1) throw new HttpError(400, "There must always be at least one superadmin");
  };
  const endSessionsFor = (email: string) => {
    state().sessions = state().sessions.filter((s) => (s.email ?? "").toLowerCase() !== email);
  };

  route("GET", "/api/users", (ctx) => {
    requireSeesAll(ctx);
    return { users: state().users.map(publicUser) };
  });

  route("POST", "/api/users", (ctx) => {
    const v = requireAdmin(ctx);
    const email = normEmail(ctx.body.email);
    if (state().users.some((u) => u.email === email)) throw new HttpError(409, `${email} is already a user`);
    const user: User = {
      email,
      name: typeof ctx.body.name === "string" && ctx.body.name.trim() ? ctx.body.name.trim().slice(0, 80) : email,
      role: ctx.body.role === undefined ? "user" : parseRole(ctx.body.role),
      passwordHash: newPassword(ctx.body.password),
      enabled: true,
      policyId: ctx.body.policyId && ctx.body.policyId !== DEFAULT_POLICY.id ? findPolicy(String(ctx.body.policyId)).id : null,
      addedBy: v.email,
      createdAt: Date.now(),
      lastLoginAt: null,
    };
    state().users.push(user);
    audit(ctx, v, { action: "user.added", detail: `Added ${email} as ${user.role}` });
    return { user: publicUser(user) };
  });

  route("PATCH", "/api/users/:email", (ctx, [email]) => {
    const v = requireAdmin(ctx);
    const u = findUser(email!);
    const changes: string[] = [];
    if (ctx.body.role !== undefined) {
      const role = parseRole(ctx.body.role);
      if (role !== u.role) {
        if (u.email === v.email && role !== "superadmin") throw new HttpError(400, "You can't remove your own superadmin role");
        keepsASuperadmin(u, { role });
        changes.push(`role ${u.role} → ${role}`);
        u.role = role;
      }
    }
    if (typeof ctx.body.enabled === "boolean" && ctx.body.enabled !== u.enabled) {
      if (u.email === v.email && !ctx.body.enabled) throw new HttpError(400, "You can't disable yourself");
      keepsASuperadmin(u, { enabled: ctx.body.enabled });
      u.enabled = ctx.body.enabled;
      changes.push(u.enabled ? "enabled" : "disabled");
      if (!u.enabled) endSessionsFor(u.email);
    }
    if (ctx.body.password !== undefined) {
      // A superadmin sets someone's password (new user who forgot theirs); they're signed out everywhere.
      u.passwordHash = newPassword(ctx.body.password);
      if (u.email !== v.email) endSessionsFor(u.email);
      changes.push("password reset");
    }
    if (ctx.body.policyId !== undefined) {
      const next = ctx.body.policyId ? findPolicy(String(ctx.body.policyId)) : gov.policy(null);
      const prev = gov.policyFor(u.email);
      u.policyId = next.id === DEFAULT_POLICY.id ? null : next.id;
      if (prev.id !== next.id) changes.push(`policy ${prev.name} → ${next.name}`);
    }
    if (typeof ctx.body.name === "string" && ctx.body.name.trim()) u.name = ctx.body.name.trim().slice(0, 80);
    if (changes.length) audit(ctx, v, { action: "user.updated", detail: `${u.email}: ${changes.join(", ")}` });
    gov.invalidate();
    store.save();
    engine.rebalance();
    return { user: publicUser(u) };
  });

  route("DELETE", "/api/users/:email", (ctx, [email]) => {
    const v = requireAdmin(ctx);
    const u = findUser(email!);
    if (u.email === v.email) throw new HttpError(400, "You can't remove yourself");
    keepsASuperadmin(u, null);
    state().users = state().users.filter((x) => x !== u);
    endSessionsFor(u.email);
    // Their devices stay in the fleet but become unowned, so an admin decides what happens to them.
    const owned = state().devices.filter((d) => d.ownerEmail === u.email);
    for (const d of owned) d.ownerEmail = null;
    audit(ctx, v, {
      action: "user.removed",
      detail: `Removed ${u.email}` + (owned.length ? `; their ${owned.length} device(s) are now unowned` : ""),
    });
    return { ok: true };
  });

  // ---- governance policies ----
  const parseLimit = (v: unknown, field: string): number | null => {
    if (v === null || v === "" || v === 0) return null;
    if (typeof v !== "number" || !Number.isFinite(v) || v < 0 || v > 1e13) throw new HttpError(400, `${field} must be a positive number of tokens, or empty for no limit`);
    return Math.floor(v);
  };
  /** Applies the fields present in `b` to `p`, validating each; returns what changed, for the audit log. */
  const applyPolicy = (p: Policy, b: Record<string, unknown>): string[] => {
    const changed: string[] = [];
    const set = <K extends keyof Policy>(k: K, v: Policy[K], label = String(k)) => {
      if (JSON.stringify(p[k]) !== JSON.stringify(v)) changed.push(`${label} ${JSON.stringify(p[k])} → ${JSON.stringify(v)}`);
      p[k] = v;
    };
    if (b.name !== undefined) {
      const name = str(b.name, "name", 60);
      if (state().policies.some((x) => x !== p && x.name.toLowerCase() === name.toLowerCase())) throw new HttpError(409, `A policy named ${name} already exists`);
      set("name", name);
    }
    if (b.allowedModels !== undefined) {
      if (!Array.isArray(b.allowedModels) || b.allowedModels.some((m) => typeof m !== "string")) throw new HttpError(400, "allowedModels must be a list of model names");
      const models = [...new Set((b.allowedModels as string[]).map((m) => m.trim()).filter(Boolean))];
      if (models.length > 30 || models.some((m) => m.length > 80 || !/^[A-Za-z0-9._\-\[\]/]+$/.test(m))) throw new HttpError(400, "Model names may use letters, digits, . - _ / [ ] (at most 30)");
      set("allowedModels", models, "models");
    }
    if (b.dailyTokenLimit !== undefined) set("dailyTokenLimit", parseLimit(b.dailyTokenLimit, "dailyTokenLimit"), "daily cap");
    if (b.weeklyTokenLimit !== undefined) set("weeklyTokenLimit", parseLimit(b.weeklyTokenLimit, "weeklyTokenLimit"), "weekly cap");
    if (b.onLimit !== undefined) {
      if (b.onLimit !== "alert" && b.onLimit !== "block") throw new HttpError(400, "onLimit must be alert or block");
      set("onLimit", b.onLimit, "at cap");
    }
    if (b.accountIds !== undefined) {
      if (!Array.isArray(b.accountIds)) throw new HttpError(400, "accountIds must be a list");
      const ids = [...new Set(b.accountIds.map(String))];
      for (const id of ids) findAccount(id);
      set("accountIds", ids, "accounts");
    }
    if (b.allowExtraUsage !== undefined) {
      if (typeof b.allowExtraUsage !== "boolean") throw new HttpError(400, "allowExtraUsage must be true or false");
      set("allowExtraUsage", b.allowExtraUsage, "extra usage");
    }
    if (b.maxDevices !== undefined) {
      const v = b.maxDevices;
      if (v !== null && v !== "" && (typeof v !== "number" || !Number.isInteger(v) || v < 1 || v > 1000)) throw new HttpError(400, "maxDevices must be a whole number from 1, or empty for no limit");
      set("maxDevices", v === null || v === "" ? null : (v as number), "max devices");
    }
    return changed;
  };
  const findPolicy = (id: string) => {
    const p = state().policies.find((x) => x.id === id);
    if (!p) throw new HttpError(404, "Policy not found");
    return p;
  };
  const afterPolicyChange = () => {
    gov.invalidate();
    store.save();
    engine.rebalance();
  };

  route("GET", "/api/policies", (ctx) => {
    const v = requireUser(ctx);
    const statuses = [...gov.statuses().values()];
    if (seesAll(v)) return { policies: state().policies, people: statuses };
    // Everyone else sees only the rules they follow (not which accounts) and their own totals.
    const { accountIds: _a, ...mine } = gov.policyFor(v.email);
    return { policies: [mine], people: statuses.filter((x) => x.email === v.email) };
  });

  route("POST", "/api/policies", (ctx) => {
    const v = requireAdmin(ctx);
    if (state().policies.length >= 50) throw new HttpError(400, "That's a lot of policies; remove one first");
    if (ctx.body.name === undefined) throw new HttpError(400, "name is required");
    const p: Policy = { ...DEFAULT_POLICY, id: randomId(), name: "" };
    applyPolicy(p, ctx.body);
    state().policies.push(p);
    audit(ctx, v, { action: "policy.created", detail: `Created policy ${p.name}` });
    afterPolicyChange();
    return { policy: p };
  });

  route("PATCH", "/api/policies/:id", (ctx, [id]) => {
    const v = requireAdmin(ctx);
    const p = findPolicy(id!);
    const changed = applyPolicy(p, ctx.body);
    if (changed.length) audit(ctx, v, { action: "policy.updated", detail: `${p.name}: ${changed.join(", ")}` });
    afterPolicyChange();
    return { policy: p };
  });

  route("DELETE", "/api/policies/:id", (ctx, [id]) => {
    const v = requireAdmin(ctx);
    const p = findPolicy(id!);
    if (p.id === DEFAULT_POLICY.id) throw new HttpError(400, "The default policy can't be removed");
    state().policies = state().policies.filter((x) => x !== p);
    const moved = state().users.filter((u) => u.policyId === p.id);
    for (const u of moved) u.policyId = null;
    audit(ctx, v, { action: "policy.removed", detail: `Removed policy ${p.name}` + (moved.length ? `; ${moved.length} person(s) moved to the default policy` : "") });
    afterPolicyChange();
    return { ok: true };
  });

  route("POST", "/api/accounts/login/start", (ctx) => {
    requireAdmin(ctx);
    const now = Date.now();
    for (const [id, f] of loginFlows) if (f.expiresAt < now) loginFlows.delete(id);
    const deviceLoginFor = typeof ctx.body.deviceLoginFor === "string" ? findAccount(ctx.body.deviceLoginFor).id : undefined;
    const { verifier, challenge } = pkcePair();
    const flowId = randomId();
    const flowState = randomToken(24);
    loginFlows.set(flowId, { deviceLoginFor, verifier, state: flowState, expiresAt: now + LOGIN_FLOW_TTL_MS });
    const scopes = deviceLoginFor ? DEVICE_LOGIN.scopes : undefined;
    return { flowId, url: buildAuthorizeUrl(challenge, flowState, scopes) };
  });

  route("POST", "/api/accounts/login/finish", async (ctx) => {
    requireAdmin(ctx);
    const flowId = str(ctx.body.flowId, "flowId");
    const flow = loginFlows.get(flowId);
    if (!flow || flow.expiresAt < Date.now()) throw new HttpError(400, "Login attempt expired; start again");
    const code = str(ctx.body.code, "code", 2000);
    if (flow.deviceLoginFor) return finishDeviceLogin(ctx, flowId, flow, code);
    let tokens: OAuthTokens;
    try {
      tokens = await exchangeCode(code, flow.verifier, flow.state);
    } catch (err) {
      throw new HttpError(400, err instanceof Error ? err.message : String(err));
    }
    loginFlows.delete(flowId);
    const profile = await fetchProfile(tokens.accessToken);
    // A sign-in from the dashboard always wins: it is how a lost login is recovered.
    const account = engine.upsertAccount(tokens, profile, undefined, true);
    audit(ctx, requireAdmin(ctx), { action: "account.signed_in", accountEmail: account.email, detail: `Signed in Claude account ${account.email}` });
    engine.rebalance();
    return { account: publicAccount(account, state().devices) };
  });

  const finishDeviceLogin = async (ctx: Ctx, flowId: string, flow: LoginFlow, code: string) => {
    const a = findAccount(flow.deviceLoginFor!);
    let login;
    try {
      login = await exchangeDeviceCode(code, flow.verifier, flow.state);
    } catch (err) {
      throw new HttpError(400, err instanceof Error ? err.message : String(err));
    }
    loginFlows.delete(flowId);
    if (login.accountUuid && a.accountUuid && login.accountUuid !== a.accountUuid) {
      throw new HttpError(400, `You signed in as ${login.email || "a different account"}, not ${a.email}. Sign in to ${a.email} and try again.`);
    }
    // The point is a login that outlives many hub renewals; a short one would just be revoked like the hub's.
    if (login.expiresAt - Date.now() < 30 * 24 * 3600_000) {
      throw new HttpError(400, "Claude issued a short-lived login instead of a long-lived one, so it wasn't saved.");
    }
    engine.setDeviceToken(a, { accessToken: login.accessToken, expiresAt: login.expiresAt, scopes: login.scopes, createdAt: Date.now() });
    log(`device login set for ${a.email}, valid until ${new Date(login.expiresAt).toISOString()}`);
    audit(ctx, requireAdmin(ctx), { action: "account.device_login_set", accountEmail: a.email, detail: `Device login set for ${a.email}, valid until ${new Date(login.expiresAt).toISOString().slice(0, 10)}` });
    return { account: publicAccount(a, state().devices) };
  };

  route("DELETE", "/api/accounts/:id/device-login", (ctx, [id]) => {
    const v = requireAdmin(ctx);
    const a = findAccount(id!);
    if (a.deviceToken) {
      engine.setDeviceToken(a, null);
      log(`device login removed for ${a.email}`);
      audit(ctx, v, { action: "account.device_login_removed", accountEmail: a.email, detail: `Device login removed for ${a.email}` });
    }
    return { ok: true };
  });

  route("PATCH", "/api/accounts/:id", (ctx, [id]) => {
    const v = requireAdmin(ctx);
    const a = findAccount(id!);
    if (typeof ctx.body.label === "string") a.label = ctx.body.label.trim().slice(0, 60);
    if (typeof ctx.body.enabled === "boolean" && ctx.body.enabled !== a.enabled) {
      a.enabled = ctx.body.enabled;
      audit(ctx, v, { action: a.enabled ? "account.resumed" : "account.paused", accountEmail: a.email, detail: `${a.enabled ? "Resumed" : "Paused"} ${a.email}` });
    }
    store.save();
    engine.rebalance();
    return { ok: true };
  });

  route("POST", "/api/accounts/:id/refresh", async (ctx, [id]) => {
    requireAdmin(ctx);
    const a = findAccount(id!);
    if (a.status === "needs_login") a.status = "refresh_failed";
    await engine.refresh(a);
    await engine.pollUsage(a);
    engine.rebalance();
    return { account: publicAccount(a, state().devices) };
  });

  route("DELETE", "/api/accounts/:id", (ctx, [id]) => {
    const v = requireAdmin(ctx);
    const removed = findAccount(id!);
    state().accounts = state().accounts.filter((a) => a.id !== id);
    audit(ctx, v, { action: "account.removed", accountEmail: removed.email, detail: `Removed Claude account ${removed.email}` });
    for (const d of state().devices) {
      if (d.pinnedAccountId === id) d.pinnedAccountId = null;
    }
    for (const p of state().policies) {
      if (!p.accountIds.includes(id!)) continue;
      p.accountIds = p.accountIds.filter((x) => x !== id);
      // An empty list means "every account", so say so rather than widen access silently.
      if (!p.accountIds.length) audit(ctx, v, { action: "policy.updated", detail: `${p.name}: its only allowed account was removed; it now allows every account` });
    }
    gov.invalidate();
    store.save();
    engine.rebalance();
    return { ok: true };
  });

  route("POST", "/api/enrollments", (ctx) => {
    const v = requireUser(ctx);
    // Admins can make a code for someone else's device; everyone else's codes enroll devices they own.
    let owner = v.email;
    if (v.role === "superadmin" && typeof ctx.body.ownerEmail === "string") {
      owner = ctx.body.ownerEmail ? findOwner(ctx.body.ownerEmail) : "";
    }
    const full = gov.canEnroll(owner);
    if (full) throw new HttpError(403, full);
    const code = enrollmentCode();
    const now = Date.now();
    state().enrollments = state().enrollments.filter((e) => e.expiresAt > now);
    state().enrollments.push({ codeHash: sha256(code), expiresAt: now + ENROLL_TTL_MS, createdBy: owner || undefined });
    audit(ctx, v, { action: "enrollment.created", detail: `Created a device code${owner && owner !== v.email ? ` for ${owner}` : ""}`, ownerEmail: owner || undefined });
    store.save();
    const base = hubUrl(ctx.req);
    return {
      code,
      expiresAt: Date.now() + ENROLL_TTL_MS,
      command: `curl -fsSL ${base}/install.sh | sh -s -- ${code}`,
      windowsCommand: `powershell -NoProfile -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; & ([scriptblock]::Create((irm '${base}/install.ps1'))) '${code}'"`,
    };
  });

  route("PATCH", "/api/devices/:id", (ctx, [id]) => {
    const { v, d } = requireDeviceAccess(ctx, id!);
    const ev = (action: string, detail: string, accountEmail?: string) => audit(ctx, v, { action, detail, deviceId: d.id, accountEmail });
    if (typeof ctx.body.name === "string" && ctx.body.name.trim() && ctx.body.name.trim() !== d.name) {
      const old = d.name;
      d.name = ctx.body.name.trim().slice(0, 60);
      ev("device.renamed", `Renamed ${old} to ${d.name}`);
    }
    if (typeof ctx.body.enabled === "boolean" && ctx.body.enabled !== d.enabled) {
      d.enabled = ctx.body.enabled;
      ev(d.enabled ? "device.resumed" : "device.paused", d.enabled ? "Resumed" : "Paused: the hub stops managing its login");
    }
    if ("pinnedAccountId" in ctx.body) {
      if (v.role !== "superadmin") throw new HttpError(403, "Only a superadmin can pin a device to an account");
      const pin = ctx.body.pinnedAccountId;
      if (pin !== null && typeof pin !== "string") throw new HttpError(400, "pinnedAccountId must be a string or null");
      const acct = pin ? findAccount(pin) : null;
      if (pin !== d.pinnedAccountId) {
        d.pinnedAccountId = pin;
        ev(acct ? "device.pinned" : "device.unpinned", acct ? `Pinned to ${acct.email}` : "Set to automatic", acct?.email);
      }
    }
    if ("ownerEmail" in ctx.body) {
      if (v.role !== "superadmin") throw new HttpError(403, "Only a superadmin can change a device's owner");
      const owner = ctx.body.ownerEmail ? findOwner(String(ctx.body.ownerEmail)) : null;
      if (owner !== (d.ownerEmail ?? null)) {
        const prev = d.ownerEmail || "nobody";
        d.ownerEmail = owner;
        ev("device.owner_changed", `Owner changed from ${prev} to ${owner ?? "nobody"}`);
      }
    }
    store.save();
    engine.rebalance();
    return { ok: true };
  });

  route("POST", "/api/devices/:id/reassign", (ctx, [id]) => {
    const v = requireAdmin(ctx);
    const d = findDevice(id!);
    audit(ctx, v, { action: "device.rebalance_requested", deviceId: d.id, detail: "Asked the hub to pick the best account now" });
    // Forget the current pick so the scheduler places it afresh.
    d.assignedAccountId = null;
    d.assignedAt = null;
    d.billingHolds = {};
    engine.rebalance();
    return { ok: true };
  });

  route("DELETE", "/api/devices/:id", (ctx, [id]) => {
    const { v, d } = requireDeviceAccess(ctx, id!);
    audit(ctx, v, { action: "device.removed", deviceId: d.id, detail: `Removed ${d.name} from the fleet` });
    state().devices = state().devices.filter((d) => d.id !== id);
    store.save();
    return { ok: true };
  });

  route("POST", "/api/alerts/test", async (ctx) => {
    const v = requireAdmin(ctx);
    if (!alerts?.enabled) throw new HttpError(400, "No alert channel is set up on the server");
    try { await alerts.sendTest(v.email); } catch (err) { throw new HttpError(502, err instanceof Error ? err.message : String(err)); }
    audit(ctx, v, { action: "alerts.test", detail: `Sent a test alert to ${alerts.channels.join(" and ")}` });
    return { ok: true };
  });

  route("PATCH", "/api/settings", (ctx) => {
    const who = requireAdmin(ctx);
    const limits: Record<keyof Settings, [number, number]> = {
      switchThreshold: [10, 100],
      minDwellMinutes: [0, 1440],
      rebalanceMargin: [0, 100],
      refreshLeadMinutes: [10, 360],
      usagePollMinutes: [1, 60],
      agentPollSeconds: [10, 600],
    };
    const s = state().settings;
    const changed: string[] = [];
    for (const [key, [min, max]] of Object.entries(limits) as Array<[keyof Settings, [number, number]]>) {
      const v = ctx.body[key];
      if (v === undefined) continue;
      if (typeof v !== "number" || !Number.isFinite(v) || v < min || v > max) {
        throw new HttpError(400, `${key} must be between ${min} and ${max}`);
      }
      if (s[key] !== v) changed.push(`${key} ${s[key]} → ${v}`);
      s[key] = v;
    }
    if (changed.length) audit(ctx, who, { action: "settings.changed", detail: changed.join(", ") });
    store.save();
    engine.rebalance();
    return { settings: s };
  });

  // ---- device agents ----
  route("POST", "/api/agent/enroll", ({ req, body }) => {
    const code = str(body.code, "code", 20).toUpperCase();
    const hash = sha256(code);
    const idx = state().enrollments.findIndex((e) => e.codeHash === hash && e.expiresAt > Date.now());
    if (idx === -1) {
      store.audit({ actor: "agent", action: "device.enroll_failed", detail: "Enrollment with an invalid or expired code", ip: clientIp(req) });
      throw new HttpError(401, "Enrollment code is invalid or expired");
    }
    const [enrollment] = state().enrollments.splice(idx, 1);
    const token = randomToken();
    const hostname = typeof body.hostname === "string" ? body.hostname.slice(0, 100) : "";
    const device: Device = {
      id: randomId(),
      name: (typeof body.name === "string" && body.name.trim().slice(0, 60)) || hostname || "device",
      hostname,
      machineKey: typeof body.machineKey === "string" ? body.machineKey.slice(0, 64) : undefined,
      platform: typeof body.platform === "string" ? body.platform.slice(0, 40) : "",
      ownerEmail: enrollment?.createdBy ?? null,
      tokenHash: sha256(token),
      enabled: true,
      pinnedAccountId: null,
      assignedAccountId: null,
      assignedAt: null,
      assignReason: "",
      appliedAccountId: null,
      appliedVersion: null,
      lastSeenAt: null,
      activeSessions: 0,
      agentVersion: "",
      lastError: "",
      createdAt: Date.now(),
    };
    // Re-enrolling the same machine replaces its old entry (keeping pin/enabled) instead of duplicating it.
    // Old entries enrolled before machineKey existed match on hostname alone.
    const prevIdx = device.machineKey
      ? state().devices.findIndex((d) => d.machineKey === device.machineKey || (!d.machineKey && !!hostname && d.hostname === hostname && d.platform === device.platform))
      : -1;
    // The owner's policy may cap how many devices they have; re-enrolling the same machine doesn't count.
    const full = gov.canEnroll(device.ownerEmail, prevIdx !== -1 ? state().devices[prevIdx].id : undefined);
    if (full) {
      store.audit({ actor: "agent", action: "device.enroll_failed", detail: `Enrollment refused: ${full}`, ownerEmail: device.ownerEmail ?? undefined, ip: clientIp(req) });
      throw new HttpError(403, full);
    }
    if (prevIdx !== -1) {
      const prev = state().devices[prevIdx];
      device.id = prev.id;
      device.name = prev.name;
      device.enabled = prev.enabled;
      device.pinnedAccountId = prev.pinnedAccountId;
      device.createdAt = prev.createdAt;
      // A code from an admin without an owner keeps whoever owned the machine before.
      if (!device.ownerEmail) device.ownerEmail = prev.ownerEmail ?? null;
      state().devices[prevIdx] = device;
    } else {
      state().devices.push(device);
    }
    store.save();
    log(`${prevIdx !== -1 ? "re-enrolled" : "enrolled"} device ${device.name}`);
    store.audit({
      actor: enrollment?.createdBy || "agent",
      action: prevIdx !== -1 ? "device.re_enrolled" : "device.enrolled",
      deviceId: device.id,
      detail: `${prevIdx !== -1 ? "Re-enrolled" : "Enrolled"} ${device.hostname || device.name} (${device.platform})` + (device.ownerEmail ? ` for ${device.ownerEmail}` : ""),
      ip: clientIp(req),
    });
    return { deviceId: device.id, deviceToken: token, name: device.name };
  });

  // Lets an agent check its token works here before switching hubUrl. Read-only; no state changes.
  route("POST", "/api/agent/ping", ({ req }) => ({ deviceId: deviceFromBearer(req).id }));

  route("POST", "/api/agent/sync", async ({ req, body }) => {
    const device = deviceFromBearer(req);
    const firstContact = device.lastSeenAt === null;
    const wasOffline = !firstContact && !engine.isOnline(device);
    const prevSeen = device.lastSeenAt;
    const prevApplied = device.appliedAccountId;
    const prevError = device.lastError;
    device.lastSeenAt = Date.now();
    device.activeSessions = typeof body.activeSessions === "number" ? Math.max(0, Math.floor(body.activeSessions)) : 0;
    device.agentVersion = typeof body.agentVersion === "string" ? body.agentVersion.slice(0, 20) : "";
    device.lastError = typeof body.lastError === "string" ? body.lastError.slice(0, 500) : "";
    if (typeof body.hostname === "string") device.hostname = body.hostname.slice(0, 100);
    const applied = body.applied as { accountId?: unknown; version?: unknown } | null | undefined;
    device.appliedAccountId = typeof applied?.accountId === "string" ? applied.accountId : null;
    device.appliedVersion = typeof applied?.version === "number" ? applied.version : null;
    const ev = (action: string, detail: string, accountEmail?: string) =>
      store.audit({ actor: "agent", action, detail, deviceId: device.id, accountEmail, ip: clientIp(req) });
    if (firstContact) ev("device.first_sync", `First check-in (agent ${device.agentVersion || "?"})`);
    else if (wasOffline && prevSeen) ev("device.online", `Back online after ${Math.round((Date.now() - prevSeen) / 60_000)} min`);
    if (device.appliedAccountId && device.appliedAccountId !== prevApplied) {
      const email = state().accounts.find((a) => a.id === device.appliedAccountId)?.email ?? "unknown account";
      ev("device.switched", `Now signed in as ${email}`, email);
    }
    if (device.lastError && device.lastError !== prevError) ev("device.error", device.lastError);

    // A device can report a recent billing failure only for its currently applied Fleet login.
    // Keep the exclusion device-scoped: a Claude session can use its own overriding credentials.
    const failure = body.billingFailure as { id?: unknown; accountId?: unknown; version?: unknown; assignmentAt?: unknown; detectedAt?: unknown; kind?: unknown } | undefined;
    let billingAck: string | undefined;
    if (failure && typeof failure.id === "string" && /^[a-f0-9]{32}$/.test(failure.id)) {
      billingAck = failure.id;
      const account = state().accounts.find((a) => a.id === device.assignedAccountId);
      const now = Date.now();
      const at = failure.detectedAt;
      if (device.enabled && body.localMatchesApplied === true && account &&
          failure.accountId === account.id && applied?.accountId === account.id &&
          failure.version === account.tokenVersion && applied?.version === account.tokenVersion &&
          failure.assignmentAt === device.assignedAt &&
          typeof at === "number" && Number.isSafeInteger(at) && at >= now - 5 * 60_000 && at <= now + 30_000 &&
          device.assignedAt !== null && at >= device.assignedAt - 5_000) {
        device.billingHolds = Object.fromEntries(Object.entries(device.billingHolds ?? {}).filter(([, until]) => until > now));
        if (!(device.billingHolds[account.id] > now)) {
          const kind = failure.kind === "auth" || failure.kind === "limit" ? failure.kind : "refused";
          device.billingHolds[account.id] = now + 30 * 60_000;
          const why = kind === "auth" ? "login rejected" : kind === "limit" ? "usage limit hit" : "account refused (billing)";
          ev("device.billing_failure", `Claude failed on ${account.email} (${why}); moved this device to another account for 30 minutes`, account.email);
          // Re-check the account now, so every other device moves too if it is broken for everyone.
          engine.accountFailedOnDevice(account, device.id, kind);
        }
      }
    }

    // Tokens the device holds that the hub doesn't: a Claude Code refresh, a manual /login, or a pre-existing login.
    const observed = body.observed as { claudeAiOauth?: Record<string, unknown>; oauthAccount?: unknown } | undefined;
    const raw = observed?.claudeAiOauth;
    if (raw && typeof raw.accessToken === "string" && typeof raw.refreshToken === "string") {
      const tokens: OAuthTokens = {
        accessToken: raw.accessToken,
        refreshToken: raw.refreshToken,
        expiresAt: typeof raw.expiresAt === "number" ? raw.expiresAt : 0,
        refreshTokenExpiresAt: typeof raw.refreshTokenExpiresAt === "number" ? raw.refreshTokenExpiresAt : undefined,
        scopes: Array.isArray(raw.scopes) ? raw.scopes.filter((s): s is string => typeof s === "string") : [],
      };
      const oauthAccount =
        observed.oauthAccount && typeof observed.oauthAccount === "object"
          ? (observed.oauthAccount as Record<string, unknown>)
          : undefined;
      if (tokens.scopes.includes("user:profile")) {
        const account = await engine.ingestObserved(tokens, oauthAccount);
        if (account) {
          if (typeof raw.subscriptionType === "string" && raw.subscriptionType) account.subscriptionType = raw.subscriptionType;
          if (typeof raw.rateLimitTier === "string" && raw.rateLimitTier) account.rateLimitTier = raw.rateLimitTier;
          // A device's existing login is a good first placement; keep it unless the scheduler objects.
          if (firstContact && device.assignedAccountId === null) {
            device.assignedAccountId = account.id;
            device.assignedAt = Date.now();
          }
        }
      }
    }

    // Usage counts (numbered batches; a resent batch is ignored by the store).
    let usageAck: number | undefined;
    const usage = body.usage as { seq?: unknown; buckets?: unknown } | undefined;
    if (usage && Number.isSafeInteger(usage.seq) && Array.isArray(usage.buckets)) {
      const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? Math.floor(v) : 0);
      const buckets = (usage.buckets as Record<string, unknown>[]).slice(0, 5000).flatMap((b) =>
        b && Number.isSafeInteger(b.hour)
          ? [{
              hour: Math.floor((b.hour as number) / 3_600_000) * 3_600_000,
              model: typeof b.model === "string" && b.model ? b.model.slice(0, 60) : "other",
              turns: num(b.turns),
              input: num(b.input),
              output: num(b.output),
              cacheRead: num(b.cacheRead),
              cacheWrite: num(b.cacheWrite),
              sessions: Array.isArray(b.sessions) ? b.sessions.filter((x): x is string => typeof x === "string").slice(0, 200).map((x) => x.slice(0, 32)) : [],
            }]
          : [],
      );
      usageAck = store.addUsage(device.id, usage.seq as number, buckets);
      if (buckets.length) {
        gov.checkModels(device, buckets.map((b) => b.model));
        gov.checkLimits();
      }
    }

    engine.rebalance();
    store.save();

    const settings = state().settings;
    const policy = gov.policyFor(device.ownerEmail);
    // A login the policy says this device may not hold is removed from it, not just left in place.
    const signOut = device.enabled && device.assignedAccountId === null &&
      (device.assignReason.startsWith("blocked by policy") || device.assignReason === "no account allowed by policy is available")
      ? device.assignReason : undefined;
    // hubUrl: the hub's canonical address. Agents enrolled via an old URL (e.g. a tunnel) move to it.
    const base = {
      enabled: device.enabled,
      pollSeconds: settings.agentPollSeconds,
      deviceName: device.name,
      usageWindowDays: store.usageRetentionDays,
      // Written to Claude Code's availableModels setting on the device; null removes it.
      policy: { availableModels: policy.allowedModels.length ? policy.allowedModels : null },
      ...(signOut ? { signOut } : {}),
      ...(usageAck !== undefined ? { usageAck } : {}),
      ...(billingAck ? { billingAck } : {}),
      ...(publicUrl?.startsWith("https://") ? { hubUrl: publicUrl } : {}),
    };
    const account = state().accounts.find((a) => a.id === device.assignedAccountId);
    if (!device.enabled || !account || !engine.isUsable(account)) {
      return {
        ...base,
        assignment: null,
        agent: { sha: agentSha() },
        reason: device.enabled ? device.assignReason : "device disabled",
      };
    }
    const assignment = { accountId: account.id, email: account.email, version: account.tokenVersion, assignedAt: device.assignedAt };
    const agent = { sha: agentSha() };
    const upToDate = device.appliedAccountId === account.id && device.appliedVersion === account.tokenVersion;
    if (upToDate && body.localMatchesApplied === true) return { ...base, assignment, agent };
    return {
      ...base,
      assignment,
      agent,
      credentials: {
        // Never a refresh token: they rotate on every use, so whichever side renewed first would lock out the
        // other. Devices get the account's long-lived device login when it has one, which hub renewals don't
        // revoke; otherwise the hub's access token, which each renewal revokes and replaces.
        claudeAiOauth: {
          ...deviceCredential(account),
          subscriptionType: account.subscriptionType || null,
          rateLimitTier: account.rateLimitTier || null,
        },
        organizationUuid: account.organizationUuid,
        oauthAccount: account.oauthAccount,
      },
    };
  });

  // ---- static ----
  const sendFile = (res: ServerResponse, name: string, type: string, transform?: (s: string) => string) => {
    let text = readFileSync(assetUrl(name), "utf8");
    if (transform) text = transform(text);
    res.writeHead(200, { "Content-Type": type, "Cache-Control": "no-store" });
    res.end(text);
  };

  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    );
    if (isHttps(req)) res.setHeader("Strict-Transport-Security", "max-age=31536000");
    try {
      if (req.method === "GET" && url.pathname === "/healthz") {
        res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
        return res.end(JSON.stringify({ ok: true }));
      }
      if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) {
        return sendFile(res, "public/index.html", "text/html; charset=utf-8");
      }
      if (req.method === "GET" && url.pathname === "/agent.mjs") {
        return sendFile(res, "src/agent/agent.mjs", "text/javascript; charset=utf-8");
      }
      if (req.method === "GET" && url.pathname === "/auth/oauth/start") return await oauthStart(req, res);
      if (req.method === "GET" && url.pathname === "/auth/oauth/callback") return await oauthCallback(req, res, url);
      // Cookie-authenticated writes must come from the dashboard's own origin (CSRF guard).
      // Agents authenticate with a bearer token and send no Origin header.
      if (req.method !== "GET" && url.pathname.startsWith("/api/") && !url.pathname.startsWith("/api/agent/")) {
        const origin = req.headers.origin;
        if (origin && origin !== hubUrl(req) && origin !== `http://${req.headers.host}` && origin !== `https://${req.headers.host}`) {
          throw new HttpError(403, "Cross-origin request refused");
        }
      }
      if (req.method === "GET" && url.pathname === "/install.ps1") {
        // Windows: CRLF line endings, so PowerShell 5.1 and Notepad both read it cleanly.
        return sendFile(res, "src/agent/install.ps1", "text/plain; charset=utf-8", (s) =>
          s.replaceAll("__HUB_URL__", hubUrl(req)).replace(/\r?\n/g, "\r\n"),
        );
      }
      if (req.method === "GET" && url.pathname === "/install.sh") {
        return sendFile(res, "src/agent/install.sh", "text/x-shellscript; charset=utf-8", (s) =>
          s.replaceAll("__HUB_URL__", hubUrl(req)),
        );
      }
      const match = routes.find(([m, re]) => m === req.method && re.test(url.pathname));
      if (!match) throw new HttpError(404, "Not found");
      const params = match[1].exec(url.pathname)!.slice(1).map(decodeURIComponent);
      let body: Record<string, unknown> = {};
      if (req.method !== "GET") {
        const chunks: Buffer[] = [];
        let size = 0;
        for await (const chunk of req) {
          size += (chunk as Buffer).length;
          if (size > 256 * 1024) throw new HttpError(413, "Body too large");
          chunks.push(chunk as Buffer);
        }
        const text = Buffer.concat(chunks).toString("utf8");
        if (text) {
          try {
            body = JSON.parse(text);
          } catch {
            throw new HttpError(400, "Invalid JSON");
          }
        }
      }
      const result = await match[2]({ req, res, url, body }, params);
      if (res.writableEnded) return; // the handler sent its own response (e.g. a CSV download)
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify(result ?? {}));
    } catch (err) {
      const status = err instanceof HttpError ? err.status : 500;
      if (status === 500) log("request failed:", req.method, url.pathname, err);
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
    }
  });

  server.listen(port, host, () => {
    const addr = server.address();
    log(`Fleet hub listening on http://${host}:${typeof addr === "object" && addr ? addr.port : port}`);
  });
  return server;
}
