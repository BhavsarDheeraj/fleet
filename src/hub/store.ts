import { chmodSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { decrypt, encrypt, loadOrCreateMasterKey, randomId } from "./crypto.ts";
import {
  DEFAULT_POLICY,
  DEFAULT_SETTINGS,
  type Account,
  type Policy,
  type AuditEvent,
  type DeviceToken,
  type OAuthTokens,
  type AuthConfig,
  type State,
  type User,
} from "./types.ts";

/** Account as written to disk: both Claude logins are AES-256-GCM encrypted with the master key. */
type StoredAccount = Omit<Account, "tokens" | "deviceToken"> & { tokens: string; deviceToken: string | null };

/** The state that is kept as single values rather than rows. */
const META_KEYS = ["settings", "enrollments", "sessions", "auth", "policies"] as const;
type MetaKey = (typeof META_KEYS)[number];

/** Older hubs called the plain role "dev" and had no per-user passwords. */
/** Policies as stored, with any missing fields filled and the default policy first. */
export function withDefaultPolicy(list: Policy[]): Policy[] {
  const filled = list.map((p) => ({ ...DEFAULT_POLICY, ...p }));
  const def = filled.find((p) => p.id === DEFAULT_POLICY.id) ?? { ...DEFAULT_POLICY };
  return [def, ...filled.filter((p) => p !== def)];
}

function migrateUser(u: User): User {
  const role = (u.role as string) === "dev" ? "user" : u.role;
  return { ...u, role, passwordHash: u.passwordHash ?? null };
}

const SCHEMA_VERSION = 1;
const DAY_MS = 86_400_000;

export interface UsageBucket {
  hour: number;
  model: string;
  turns: number;
  input: number;
  output: number;
  cacheRead: number;
  cacheWrite: number;
  sessions: string[];
}

export interface UsageRow {
  deviceId: string;
  hour: number;
  turns: number;
  input: number;
  output: number;
  cacheRead: number;
  cacheWrite: number;
  sessions: number;
}

export interface AuditQuery {
  limit: number;
  /** Only events strictly older than this (epoch ms). */
  before?: number;
  deviceId?: string | null;
  /** Limit to what a dev may see: their devices' history and their own actions. Omit for admins. */
  viewer?: { email: string; deviceIds: string[] };
}

/**
 * State lives in memory (the whole fleet is small) and is persisted to SQLite (`fleet.db`).
 * Each save writes only the rows that changed, in one transaction. The audit log is its own
 * append-only table, queried on demand and kept for `auditRetentionDays`.
 * OAuth tokens are encrypted at rest with a master key kept beside it (or in FLEET_MASTER_KEY).
 * A `state.json` from older versions is imported on first start and left in place.
 */
export class Store {
  state: State;
  readonly file: string;
  private readonly db: DatabaseSync;
  private readonly key: Buffer;
  private readonly auditRetentionDays: number;
  readonly usageRetentionDays: number;
  private flushTimer: NodeJS.Timeout | null = null;
  private pendingAudit: AuditEvent[] = [];
  /** Last JSON written per table+id, so a save skips rows that did not change. */
  private written = new Map<string, Map<string, string>>();
  private lastPruneAt = 0;
  private closed = false;

  constructor(dataDir: string, opts: { auditRetentionDays?: number; usageRetentionDays?: number } = {}) {
    mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    this.key = loadOrCreateMasterKey(join(dataDir, "master.key"));
    this.auditRetentionDays = opts.auditRetentionDays ?? (Number(process.env.FLEET_AUDIT_RETENTION_DAYS) || 365);
    this.usageRetentionDays = opts.usageRetentionDays ?? (Number(process.env.FLEET_USAGE_RETENTION_DAYS) || 14);
    this.file = join(dataDir, "fleet.db");
    const fresh = !existsSync(this.file);
    this.db = new DatabaseSync(this.file);
    chmodSync(this.file, 0o600);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      PRAGMA busy_timeout = 5000;
      CREATE TABLE IF NOT EXISTS meta     (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS accounts (id TEXT PRIMARY KEY, data TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS devices  (id TEXT PRIMARY KEY, data TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS users    (email TEXT PRIMARY KEY, data TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS audit (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        id TEXT NOT NULL UNIQUE,
        at INTEGER NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        device_id TEXT,
        owner_email TEXT,
        data TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS audit_at     ON audit (at);
      CREATE INDEX IF NOT EXISTS audit_device ON audit (device_id, at);
      CREATE INDEX IF NOT EXISTS audit_owner  ON audit (owner_email, at);
      CREATE INDEX IF NOT EXISTS audit_actor  ON audit (actor, at);
      -- Claude Code usage reported by agents: hourly totals per device and model (counts only).
      CREATE TABLE IF NOT EXISTS usage_hourly (
        device_id   TEXT NOT NULL,
        hour        INTEGER NOT NULL,
        model       TEXT NOT NULL,
        turns       INTEGER NOT NULL,
        input       INTEGER NOT NULL,
        output      INTEGER NOT NULL,
        cache_read  INTEGER NOT NULL,
        cache_write INTEGER NOT NULL,
        PRIMARY KEY (device_id, hour, model)
      ) WITHOUT ROWID;
      CREATE INDEX IF NOT EXISTS usage_hour ON usage_hourly (hour);
      -- Hashed session ids per device and hour, to count distinct sessions.
      CREATE TABLE IF NOT EXISTS usage_sessions (
        device_id TEXT NOT NULL,
        hour      INTEGER NOT NULL,
        session   TEXT NOT NULL,
        PRIMARY KEY (device_id, hour, session)
      ) WITHOUT ROWID;
      -- Last usage batch number applied per device, so a resent batch is not counted twice.
      CREATE TABLE IF NOT EXISTS usage_seq (device_id TEXT PRIMARY KEY, seq INTEGER NOT NULL);
    `);
    this.db.prepare("INSERT OR IGNORE INTO meta (key, value) VALUES ('schemaVersion', ?)").run(String(SCHEMA_VERSION));

    const legacy = join(dataDir, "state.json");
    if (fresh && existsSync(legacy)) this.importLegacy(legacy);
    this.state = this.load();
    this.pruneAudit();
  }

  // ---- loading ----

  private load(): State {
    const meta = new Map(
      (this.db.prepare("SELECT key, value FROM meta").all() as { key: string; value: string }[]).map((r) => [r.key, r.value]),
    );
    const getMeta = <T>(k: MetaKey, fallback: T): T => {
      const v = meta.get(k);
      return v === undefined ? fallback : (JSON.parse(v) as T);
    };
    const rows = (table: string, key: string) =>
      (this.db.prepare(`SELECT ${key} AS k, data FROM ${table}`).all() as { k: string; data: string }[]).map((r) => {
        this.remember(table, r.k, r.data);
        return JSON.parse(r.data) as unknown;
      });
    for (const k of META_KEYS) if (meta.has(k)) this.remember("meta", k, meta.get(k)!);

    const accounts = (rows("accounts", "id") as StoredAccount[]).map((a) => this.decryptAccount(a));
    // Remember accounts by their plaintext form, which is what a save compares against.
    for (const a of accounts) this.remember("accounts", a.id, JSON.stringify(a));
    return {
      accounts,
      devices: rows("devices", "id") as State["devices"],
      users: (rows("users", "email") as State["users"]).map(migrateUser),
      settings: { ...DEFAULT_SETTINGS, ...getMeta("settings", {}) },
      enrollments: getMeta("enrollments", []),
      // Sessions without an email came from the old shared dashboard password; they no longer map to a person.
      sessions: getMeta<State["sessions"]>("sessions", []).filter((x) => typeof x.email === "string" && x.email !== "" && x.email !== "password"),
      auth: this.openAuth(getMeta<AuthConfig>("auth", { oauth: null })),
      policies: withDefaultPolicy(getMeta<Policy[]>("policies", [])),
    };
  }

  /** One-time move from the JSON file used before SQLite. */
  private importLegacy(path: string): void {
    const raw = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown> & {
      accounts?: (Omit<StoredAccount, "deviceToken"> & { deviceToken?: DeviceToken | string | null })[];
      audit?: AuditEvent[];
    };
    const accounts: Account[] = (raw.accounts ?? []).map((a) => ({
      ...a,
      tokens: JSON.parse(decrypt(this.key, a.tokens)) as OAuthTokens,
      // Older files kept the device login in plain text.
      deviceToken:
        typeof a.deviceToken === "string" ? (JSON.parse(decrypt(this.key, a.deviceToken)) as DeviceToken) : (a.deviceToken ?? null),
    }));
    this.state = {
      accounts,
      devices: (raw.devices as State["devices"]) ?? [],
      users: ((raw.users as State["users"]) ?? []).map(migrateUser),
      settings: { ...DEFAULT_SETTINGS, ...((raw.settings as object) ?? {}) },
      enrollments: (raw.enrollments as State["enrollments"]) ?? [],
      sessions: [],
      auth: { oauth: null },
      policies: withDefaultPolicy([]),
    };
    this.pendingAudit = raw.audit ?? [];
    this.flush();
    this.written.clear();
  }

  /** The OAuth client secret is encrypted on disk, like the Claude logins. Same plaintext → same stored text, so unchanged config isn't rewritten. */
  private sealedAuth: { plain: string; sealed: string } | null = null;
  private sealAuth(a: AuthConfig): string {
    const plain = JSON.stringify(a);
    if (this.sealedAuth?.plain === plain) return this.sealedAuth.sealed;
    const sealed = JSON.stringify(a.oauth ? { oauth: { ...a.oauth, clientSecret: a.oauth.clientSecret ? encrypt(this.key, a.oauth.clientSecret) : "" } } : a);
    this.sealedAuth = { plain, sealed };
    return sealed;
  }
  private openAuth(a: AuthConfig): AuthConfig {
    const open = a.oauth ? { oauth: { ...a.oauth, clientSecret: a.oauth.clientSecret ? decrypt(this.key, a.oauth.clientSecret) : "" } } : { oauth: null };
    this.sealedAuth = { plain: JSON.stringify(open), sealed: JSON.stringify(a) };
    return open;
  }

  private decryptAccount(a: StoredAccount): Account {
    return {
      ...a,
      tokens: JSON.parse(decrypt(this.key, a.tokens)) as OAuthTokens,
      deviceToken: a.deviceToken ? (JSON.parse(decrypt(this.key, a.deviceToken)) as DeviceToken) : null,
    };
  }

  private encryptAccount(a: Account): StoredAccount {
    return {
      ...a,
      tokens: encrypt(this.key, JSON.stringify(a.tokens)),
      deviceToken: a.deviceToken ? encrypt(this.key, JSON.stringify(a.deviceToken)) : null,
    };
  }

  private remember(table: string, id: string, json: string): void {
    let m = this.written.get(table);
    if (!m) this.written.set(table, (m = new Map()));
    m.set(id, json);
  }

  // ---- audit ----

  /** Records an event; it is written with the next save. */
  audit(event: Omit<AuditEvent, "id" | "at">): void {
    const device = event.deviceId ? this.state.devices.find((d) => d.id === event.deviceId) : undefined;
    const full: AuditEvent = {
      id: randomId(),
      at: Date.now(),
      ...(device ? { deviceName: device.name, ownerEmail: device.ownerEmail ?? undefined } : {}),
      ...event,
    };
    this.pendingAudit.push(full);
    this.save();
    try { this.onAudit?.(full); } catch { /* alerts must never break auditing */ }
  }

  /** Called for every audit event (used to post alerts). */
  onAudit?: (event: AuditEvent) => void;

  /** Newest first. */
  queryAudit(q: AuditQuery): AuditEvent[] {
    this.flush();
    const where: string[] = [];
    const args: (string | number)[] = [];
    if (q.before !== undefined && Number.isFinite(q.before)) {
      where.push("at < ?");
      args.push(q.before);
    }
    if (q.deviceId) {
      where.push("device_id = ?");
      args.push(q.deviceId);
    }
    if (q.viewer) {
      where.push("(owner_email = ? OR actor = ? OR device_id IN (SELECT value FROM json_each(?)))");
      args.push(q.viewer.email, q.viewer.email, JSON.stringify(q.viewer.deviceIds));
    }
    const sql = `SELECT data FROM audit ${where.length ? `WHERE ${where.join(" AND ")}` : ""} ORDER BY at DESC, seq DESC LIMIT ?`;
    args.push(q.limit);
    return (this.db.prepare(sql).all(...args) as { data: string }[]).map((r) => JSON.parse(r.data) as AuditEvent);
  }

  /** Drops audit events and usage older than their retention periods (checked at most hourly). */
  private pruneAudit(): void {
    this.lastPruneAt = Date.now();
    this.db.prepare("DELETE FROM audit WHERE at < ?").run(Date.now() - this.auditRetentionDays * DAY_MS);
    const usageCutoff = Date.now() - this.usageRetentionDays * DAY_MS;
    this.db.prepare("DELETE FROM usage_hourly WHERE hour < ?").run(usageCutoff);
    this.db.prepare("DELETE FROM usage_sessions WHERE hour < ?").run(usageCutoff);
  }

  // ---- usage ----

  /**
   * Adds a device's usage batch, once: a batch whose number was already applied is ignored.
   * Returns the highest batch number applied for the device (what the agent may forget).
   */
  addUsage(deviceId: string, seq: number, buckets: UsageBucket[]): number {
    const cur = (this.db.prepare("SELECT seq FROM usage_seq WHERE device_id = ?").get(deviceId) as { seq: number } | undefined)?.seq ?? 0;
    if (seq <= cur) return cur;
    const cutoff = Date.now() - this.usageRetentionDays * DAY_MS;
    const future = Date.now() + 2 * 3_600_000;
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const up = this.db.prepare(`
        INSERT INTO usage_hourly (device_id, hour, model, turns, input, output, cache_read, cache_write)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(device_id, hour, model) DO UPDATE SET
          turns = turns + excluded.turns, input = input + excluded.input, output = output + excluded.output,
          cache_read = cache_read + excluded.cache_read, cache_write = cache_write + excluded.cache_write`);
      const ses = this.db.prepare("INSERT OR IGNORE INTO usage_sessions (device_id, hour, session) VALUES (?, ?, ?)");
      for (const b of buckets) {
        if (b.hour < cutoff || b.hour > future) continue;
        up.run(deviceId, b.hour, b.model, b.turns, b.input, b.output, b.cacheRead, b.cacheWrite);
        for (const sid of b.sessions) ses.run(deviceId, b.hour, sid);
      }
      this.db.prepare("INSERT INTO usage_seq (device_id, seq) VALUES (?, ?) ON CONFLICT(device_id) DO UPDATE SET seq = excluded.seq").run(deviceId, seq);
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
    return seq;
  }

  /** Hourly totals per device since `since` (all models together), with distinct sessions. */
  usageByHour(since: number): UsageRow[] {
    return this.db
      .prepare(
        `SELECT h.device_id AS deviceId, h.hour, SUM(turns) AS turns, SUM(input) AS input, SUM(output) AS output,
                SUM(cache_read) AS cacheRead, SUM(cache_write) AS cacheWrite,
                (SELECT COUNT(*) FROM usage_sessions s WHERE s.device_id = h.device_id AND s.hour = h.hour) AS sessions
         FROM usage_hourly h WHERE h.hour >= ? GROUP BY h.device_id, h.hour ORDER BY h.hour`,
      )
      .all(since) as unknown as UsageRow[];
  }

  /** Totals per device and model for hours in [since, until). */
  usageByModel(since: number, until = Number.MAX_SAFE_INTEGER): { deviceId: string; model: string; turns: number; input: number; output: number; cacheRead: number; cacheWrite: number; tokens: number }[] {
    return this.db
      .prepare(
        `SELECT device_id AS deviceId, model, SUM(turns) AS turns, SUM(input) AS input, SUM(output) AS output,
                SUM(cache_read) AS cacheRead, SUM(cache_write) AS cacheWrite,
                SUM(input + output + cache_write) AS tokens
         FROM usage_hourly WHERE hour >= ? AND hour < ? GROUP BY device_id, model`,
      )
      .all(since, until) as never;
  }

  /** Distinct sessions per device since `since`. */
  usageSessions(since: number): { deviceId: string; sessions: number }[] {
    return this.db
      .prepare("SELECT device_id AS deviceId, COUNT(DISTINCT session) AS sessions FROM usage_sessions WHERE hour >= ? GROUP BY device_id")
      .all(since) as never;
  }

  /** Counted tokens (input + output + cache writes) per device for hours at or after `since`. */
  tokensSince(since: number): Map<string, number> {
    const rows = this.db
      .prepare("SELECT device_id AS deviceId, SUM(input + output + cache_write) AS tokens FROM usage_hourly WHERE hour >= ? GROUP BY device_id")
      .all(since) as { deviceId: string; tokens: number }[];
    return new Map(rows.map((r) => [r.deviceId, Number(r.tokens)]));
  }

  /** Most recent usage hour per device (any age still retained). */
  usageLastActive(): { deviceId: string; hour: number }[] {
    return this.db.prepare("SELECT device_id AS deviceId, MAX(hour) AS hour FROM usage_hourly GROUP BY device_id").all() as never;
  }

  // ---- saving ----

  /** Debounced write; call after any mutation. */
  save(): void {
    if (this.flushTimer) return;
    this.flushTimer = setTimeout(() => {
      this.flushTimer = null;
      this.flush();
    }, 200);
  }

  /** Writes every changed row (and pending audit events) in one transaction. */
  flush(): void {
    if (this.closed) return;
    if (this.flushTimer) {
      clearTimeout(this.flushTimer);
      this.flushTimer = null;
    }
    const s = this.state;
    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.syncTable(
        "accounts",
        "id",
        s.accounts.map((a) => [a.id, JSON.stringify(a)] as const),
        (id, json) => JSON.stringify(this.encryptAccount(JSON.parse(json) as Account)),
      );
      this.syncTable("devices", "id", s.devices.map((d) => [d.id, JSON.stringify(d)] as const));
      this.syncTable("users", "email", s.users.map((u) => [u.email, JSON.stringify(u)] as const));
      this.syncMeta(META_KEYS.map((k) => [k, k === "auth" ? this.sealAuth(s.auth) : JSON.stringify(s[k])] as const));
      if (this.pendingAudit.length) {
        const ins = this.db.prepare(
          "INSERT OR IGNORE INTO audit (id, at, actor, action, device_id, owner_email, data) VALUES (?, ?, ?, ?, ?, ?, ?)",
        );
        for (const e of this.pendingAudit) {
          ins.run(e.id, e.at, e.actor, e.action, e.deviceId ?? null, e.ownerEmail ?? null, JSON.stringify(e));
        }
      }
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      this.written.clear(); // unsure what landed; rewrite everything next time
      throw err;
    }
    this.pendingAudit = [];
    if (Date.now() - this.lastPruneAt > 3_600_000) this.pruneAudit();
  }

  private syncTable(
    table: string,
    key: string,
    rows: readonly (readonly [string, string])[],
    toStored: (id: string, json: string) => string = (_id, json) => json,
  ): void {
    const before = this.written.get(table) ?? new Map<string, string>();
    const after = new Map<string, string>();
    const upsert = this.db.prepare(`INSERT INTO ${table} (${key}, data) VALUES (?, ?) ON CONFLICT(${key}) DO UPDATE SET data = excluded.data`);
    for (const [id, json] of rows) {
      after.set(id, json);
      if (before.get(id) !== json) upsert.run(id, toStored(id, json));
    }
    const del = this.db.prepare(`DELETE FROM ${table} WHERE ${key} = ?`);
    for (const id of before.keys()) if (!after.has(id)) del.run(id);
    this.written.set(table, after);
  }

  private syncMeta(rows: readonly (readonly [string, string])[]): void {
    const before = this.written.get("meta") ?? new Map<string, string>();
    const upsert = this.db.prepare("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value");
    for (const [k, json] of rows) {
      if (before.get(k) !== json) upsert.run(k, json);
      this.remember("meta", k, json);
    }
  }

  /** Flushes and closes the database (on shutdown). */
  close(): void {
    this.flush();
    this.closed = true;
    this.db.close();
  }
}

/** Consistent online copy of the database to `dest` (used by the nightly backup). */
export function backupDatabase(dbFile: string, dest: string): void {
  const db = new DatabaseSync(dbFile);
  try {
    db.prepare("VACUUM INTO ?").run(dest);
  } finally {
    db.close();
  }
  chmodSync(dest, 0o600);
}
