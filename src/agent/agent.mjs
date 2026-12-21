#!/usr/bin/env node
// Fleet device agent. Plain JS so it runs on any Node 18+ without a build step.
//
//   node agent.mjs enroll --hub https://hub.example:8787 CODE [--name "Work MBP"]
//   node agent.mjs run              # sync forever (what the background service runs)
//   node agent.mjs once             # one sync, then exit
//   node agent.mjs status
//   node agent.mjs install-service  # launchd (macOS), systemd --user (Linux) or a logon Run entry (Windows)
//   node agent.mjs uninstall-service
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, chmodSync, closeSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir, hostname, platform, userInfo } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const AGENT_VERSION = "0.8.0";
// Bounds every `security`/`ps` call: a hung Keychain prompt must not freeze the sync loop.
const SPAWN_TIMEOUT_MS = 20_000;
const HOME = homedir();
const FLEET_DIR = process.env.FLEET_AGENT_DIR || join(HOME, ".claude-fleet");
const CONFIG_FILE = join(FLEET_DIR, "agent.json");
const CLAUDE_CONFIG_DIR = process.env.CLAUDE_CONFIG_DIR || join(HOME, ".claude");
const CLAUDE_JSON = process.env.CLAUDE_CONFIG_DIR ? join(CLAUDE_CONFIG_DIR, ".claude.json") : join(HOME, ".claude.json");
const USAGE_STATE_FILE = join(FLEET_DIR, "usage-state.json");
const BILLING_STATE_FILE = join(FLEET_DIR, "billing-state.json");
const LINUX_CREDENTIALS = join(CLAUDE_CONFIG_DIR, ".credentials.json");
const CLAUDE_SETTINGS = join(CLAUDE_CONFIG_DIR, "settings.json");
const KEYCHAIN_SERVICE = "Claude Code-credentials";
const KEYCHAIN_ACCOUNT = process.env.USER ?? userInfo().username;
const SERVICE_LABEL = "com.claude-fleet.agent";
// FLEET_CREDENTIAL_STORE=file forces the file store on macOS too (used by tests).
const IS_MAC = platform() === "darwin" && process.env.FLEET_CREDENTIAL_STORE !== "file";
// Windows: Claude Code keeps its login in %USERPROFILE%\.claude\.credentials.json, like Linux.
const IS_WIN = platform() === "win32";
const WIN_RUN_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const WIN_RUN_VALUE = "ClaudeFleetAgent";
const WIN_LAUNCHER = join(FLEET_DIR, "run-agent.vbs");
const WIN_LOOP_PID = join(FLEET_DIR, "agent-loop.pid");

// Windows launcher: no shell redirection there, so the agent appends its own output to the log.
if (process.env.FLEET_LOG_FILE) {
  const file = process.env.FLEET_LOG_FILE;
  const write = (...a) => { try { appendFileSync(file, a.map((x) => (typeof x === "string" ? x : x instanceof Error ? x.stack : JSON.stringify(x))).join(" ") + "\n"); } catch {} };
  console.log = write;
  console.error = write;
  process.on("uncaughtException", (e) => { write("uncaught:", e); process.exit(1); });
}

const log = (...args) => console.log(new Date().toISOString(), ...args);

// ---------- agent config ----------

function readConfig() {
  if (!existsSync(CONFIG_FILE)) return null;
  return JSON.parse(readFileSync(CONFIG_FILE, "utf8"));
}

function writeConfig(cfg) {
  mkdirSync(FLEET_DIR, { recursive: true, mode: 0o700 });
  writeAtomic(CONFIG_FILE, JSON.stringify(cfg, null, 2) + "\n", 0o600);
}

function writeAtomic(file, text, mode) {
  const tmp = `${file}.fleet-tmp`;
  writeFileSync(tmp, text, { mode });
  chmodSync(tmp, mode);
  if (!IS_WIN) return renameSync(tmp, file);
  // Windows refuses to replace a file another process (Claude Code, an editor, antivirus) has open.
  for (let i = 0; ; i++) {
    try {
      return renameSync(tmp, file);
    } catch (e) {
      if (!["EPERM", "EBUSY", "EACCES"].includes(e.code)) throw e;
      if (i >= 9) {
        writeFileSync(file, text);
        try { unlinkSync(tmp); } catch {}
        return;
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 200);
    }
  }
}

// ---------- Claude Code credential storage ----------

function readCredentialStore() {
  if (IS_MAC) {
    const r = spawnSync("security", ["find-generic-password", "-a", KEYCHAIN_ACCOUNT, "-s", KEYCHAIN_SERVICE, "-w"], {
      encoding: "utf8",
      timeout: SPAWN_TIMEOUT_MS,
    });
    if (r.error) throw new Error(`Keychain read failed: ${r.error.message}`);
    if (r.status !== 0 || !r.stdout.trim()) return null;
    return JSON.parse(r.stdout.trim());
  }
  if (!existsSync(LINUX_CREDENTIALS)) return null;
  return JSON.parse(readFileSync(LINUX_CREDENTIALS, "utf8"));
}

function writeCredentialStore(data) {
  const json = JSON.stringify(data);
  if (!IS_MAC) {
    mkdirSync(CLAUDE_CONFIG_DIR, { recursive: true });
    writeAtomic(LINUX_CREDENTIALS, json, 0o600);
    return;
  }
  // Feed the secret over stdin so it never shows up in `ps`. `security -i` caps lines near 4 KB,
  // so very large stores (lots of MCP tokens) fall back to argv, which is what Claude Code does too.
  const hex = Buffer.from(json, "utf8").toString("hex");
  const line = `add-generic-password -U -a "${KEYCHAIN_ACCOUNT}" -s "${KEYCHAIN_SERVICE}" -X ${hex}\n`;
  let r;
  if (line.length < 4000) {
    r = spawnSync("security", ["-i"], { input: line, encoding: "utf8", timeout: SPAWN_TIMEOUT_MS });
  } else {
    r = spawnSync("security", ["add-generic-password", "-U", "-a", KEYCHAIN_ACCOUNT, "-s", KEYCHAIN_SERVICE, "-w", json], {
      encoding: "utf8",
      timeout: SPAWN_TIMEOUT_MS,
    });
  }
  if (r.error) throw new Error(`Keychain write failed: ${r.error.message}`);
  if (r.status !== 0 || /returned \d|error/i.test(r.stderr ?? "")) {
    throw new Error(`Keychain write failed: ${(r.stderr || r.stdout || "").trim().slice(0, 200)}`);
  }
}

function readClaudeJson() {
  if (!existsSync(CLAUDE_JSON)) return null;
  try {
    return JSON.parse(readFileSync(CLAUDE_JSON, "utf8"));
  } catch {
    return null;
  }
}

function writeOauthAccount(oauthAccount) {
  const current = readClaudeJson() ?? {};
  const mode = existsSync(CLAUDE_JSON) ? statSync(CLAUDE_JSON).mode & 0o777 : 0o600;
  writeAtomic(CLAUDE_JSON, JSON.stringify({ ...current, oauthAccount }, null, 2), mode);
}

function fingerprint(oauth) {
  if (!oauth?.accessToken) return null;
  return createHash("sha256").update(`${oauth.accessToken}\n${oauth.refreshToken ?? ""}`).digest("hex").slice(0, 32);
}

function applyCredentials(credentials) {
  const store = readCredentialStore() ?? {};
  const claudeAiOauth = Object.fromEntries(Object.entries(credentials.claudeAiOauth).filter(([, v]) => v != null));
  // Keep everything else Claude Code stores here (MCP server tokens etc.).
  const next = { ...store, claudeAiOauth };
  if (credentials.organizationUuid) next.organizationUuid = credentials.organizationUuid;
  writeCredentialStore(next);
  if (credentials.oauthAccount) writeOauthAccount(credentials.oauthAccount);
  return fingerprint(claudeAiOauth);
}

/** Removes the hub's login from this machine (policy signed it out). Other stored tokens (MCP etc.) stay. */
function removeCredentials() {
  const store = readCredentialStore();
  if (store?.claudeAiOauth) {
    const { claudeAiOauth: _drop, ...rest } = store;
    writeCredentialStore(rest);
  }
  const cfg = readClaudeJson();
  if (cfg?.oauthAccount) {
    const { oauthAccount: _gone, ...rest } = cfg;
    const mode = statSync(CLAUDE_JSON).mode & 0o777;
    writeAtomic(CLAUDE_JSON, JSON.stringify(rest, null, 2), mode);
  }
}

// ---------- model policy ----------
// The hub's policy lists the models people may pick. Claude Code reads that list from `availableModels` in the
// user's settings.json (with enforceAvailableModels so the Default choice is limited too). The agent remembers what
// the setting held before, and puts it back when the policy stops limiting models.

const sameList = (a, b) => Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((x, i) => x === b[i]);

function applyModelPolicy(cfg, models) {
  let settings = {};
  if (existsSync(CLAUDE_SETTINGS)) {
    try {
      settings = JSON.parse(readFileSync(CLAUDE_SETTINGS, "utf8"));
    } catch {
      // Never overwrite a settings file we can't parse; the person may be mid-edit.
      return "Could not apply the model policy: ~/.claude/settings.json is not valid JSON";
    }
    if (!settings || typeof settings !== "object" || Array.isArray(settings)) return "Could not apply the model policy: settings.json is not an object";
  }
  const managed = cfg.modelPolicy ?? null;
  let next = null;
  if (models) {
    if (sameList(settings.availableModels, models) && settings.enforceAvailableModels === true && managed) return null;
    const prev = managed ? managed.prev : { availableModels: settings.availableModels, enforceAvailableModels: settings.enforceAvailableModels };
    next = { ...settings, availableModels: models, enforceAvailableModels: true };
    cfg.modelPolicy = { models, prev };
  } else {
    if (!managed) return null;
    next = { ...settings };
    // Only undo what we wrote; if the person changed it since, leave their value.
    if (sameList(settings.availableModels, managed.models)) {
      if (managed.prev?.availableModels === undefined) delete next.availableModels;
      else next.availableModels = managed.prev.availableModels;
      if (managed.prev?.enforceAvailableModels === undefined) delete next.enforceAvailableModels;
      else next.enforceAvailableModels = managed.prev.enforceAvailableModels;
    }
    cfg.modelPolicy = null;
  }
  mkdirSync(CLAUDE_CONFIG_DIR, { recursive: true });
  const mode = existsSync(CLAUDE_SETTINGS) ? statSync(CLAUDE_SETTINGS).mode & 0o777 : 0o644;
  writeAtomic(CLAUDE_SETTINGS, JSON.stringify(next, null, 2) + "\n", mode);
  log(models ? `model policy applied: ${models.join(", ")}` : "model policy removed");
  return null;
}

function countClaudeSessions() {
  if (IS_WIN) {
    // Native installs run as claude.exe. (npm installs run under node.exe and aren't counted.)
    const r = spawnSync("tasklist", ["/FI", "IMAGENAME eq claude.exe", "/FO", "CSV", "/NH"], { encoding: "utf8", timeout: SPAWN_TIMEOUT_MS, windowsHide: true });
    if (r.status !== 0) return 0;
    return r.stdout.split(/\r?\n/).filter((l) => /^"claude\.exe"/i.test(l)).length;
  }
  const r = spawnSync("ps", ["-axo", "comm="], { encoding: "utf8", timeout: SPAWN_TIMEOUT_MS });
  if (r.status !== 0) return 0;
  return r.stdout.split("\n").filter((c) => c.trim().split("/").pop() === "claude").length;
}

// ---------- hub protocol ----------

// ---------- self-update ----------

// ---------- usage (token counts only; never message content) ----------
//
// Claude Code writes one JSONL transcript per session under ~/.claude/projects. Assistant lines
// carry message.usage. We read only new bytes of each file, keep hourly totals per model, and send
// them to the hub in numbered batches so a retried batch is never counted twice.

const USAGE_SCAN_MS = 5 * 60_000;
const USAGE_MAX_READ_BYTES = 64 * 1024 * 1024; // per scan, so a big backlog can't stall the sync loop
const HOUR_MS = 3_600_000;

function readUsageState() {
  try {
    return JSON.parse(readFileSync(USAGE_STATE_FILE, "utf8"));
  } catch {
    return { files: {}, seq: 0, pending: null, recentIds: [], lastScanAt: 0 };
  }
}

function listTranscripts(dir, out = []) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    const p = join(dir, e.name);
    if (e.isDirectory()) listTranscripts(p, out);
    else if (e.isFile() && e.name.endsWith(".jsonl")) out.push(p);
  }
  return out;
}

/** Reads new transcript bytes into hourly buckets. Returns buckets keyed "hour|model". */
function scanUsage(st, windowDays) {
  const since = Date.now() - windowDays * 86_400_000;
  const buckets = new Map();
  const seen = new Set(st.recentIds);
  const fresh = [];
  let budget = USAGE_MAX_READ_BYTES;
  const files = {};
  for (const file of listTranscripts(join(CLAUDE_CONFIG_DIR, "projects"))) {
    let info;
    try {
      info = statSync(file);
    } catch {
      continue;
    }
    if (info.mtimeMs < since) continue; // nothing in the window; forget it
    const prev = st.files[file];
    let offset = prev && prev.size <= info.size && prev.ino === info.ino ? prev.offset : 0;
    files[file] = { offset, size: info.size, ino: info.ino };
    if (offset >= info.size || budget <= 0) continue;
    const len = Math.min(info.size - offset, budget);
    const buf = Buffer.alloc(len);
    const fd = openSync(file, "r");
    try {
      readSync(fd, buf, 0, len, offset);
    } finally {
      closeSync(fd);
    }
    const end = buf.lastIndexOf(10); // only whole lines; a half-written line waits for next scan
    if (end < 0) continue;
    budget -= end + 1;
    files[file].offset = offset + end + 1;
    for (const line of buf.toString("utf8", 0, end).split("\n")) {
      if (!line.includes('"usage"') || !line.includes('"assistant"')) continue;
      let d;
      try {
        d = JSON.parse(line);
      } catch {
        continue;
      }
      const m = d.message;
      const u = m?.usage;
      if (d.type !== "assistant" || d.isApiErrorMessage || !u) continue;
      const t = Date.parse(d.timestamp);
      if (!(t >= since)) continue;
      const id = m.id || d.uuid;
      if (id) {
        if (seen.has(id)) continue; // one response is split across several lines
        seen.add(id);
        fresh.push(id);
      }
      const model = typeof m.model === "string" && m.model !== "<synthetic>" ? m.model.slice(0, 60) : "other";
      const hour = Math.floor(t / HOUR_MS) * HOUR_MS;
      const key = `${hour}|${model}`;
      const b = buckets.get(key) ?? { hour, model, turns: 0, input: 0, output: 0, cacheRead: 0, cacheWrite: 0, sessions: [] };
      b.turns += 1;
      b.input += u.input_tokens || 0;
      b.output += u.output_tokens || 0;
      b.cacheRead += u.cache_read_input_tokens || 0;
      b.cacheWrite += u.cache_creation_input_tokens || 0;
      if (d.sessionId && !b.sessions.includes(d.sessionId)) b.sessions.push(d.sessionId);
      buckets.set(key, b);
    }
  }
  st.files = files;
  st.recentIds = [...st.recentIds, ...fresh].slice(-5000);
  return { buckets, more: budget <= 0 };
}

function mergeBuckets(pending, buckets) {
  const map = new Map((pending ?? []).map((b) => [`${b.hour}|${b.model}`, b]));
  for (const [key, b] of buckets) {
    const a = map.get(key);
    if (!a) map.set(key, b);
    else {
      for (const k of ["turns", "input", "output", "cacheRead", "cacheWrite"]) a[k] += b[k];
      for (const s of b.sessions) if (!a.sessions.includes(s)) a.sessions.push(s);
    }
  }
  return [...map.values()];
}

/**
 * The usage batch to send with this sync, if any. Scans at most every few minutes (sooner while
 * catching up on a backlog). A batch, once created, never changes until the hub acknowledges its
 * number; counts found meanwhile collect in `next`.
 */
function usageForSync(windowDays) {
  const st = readUsageState();
  if (Date.now() - (st.lastScanAt ?? 0) >= USAGE_SCAN_MS) {
    try {
      const { buckets, more } = scanUsage(st, windowDays);
      if (buckets.size) {
        if (st.pending) st.pending.next = mergeBuckets(st.pending.next, buckets);
        else st.pending = { seq: ++st.seq, buckets: mergeBuckets(null, buckets) };
      }
      st.lastScanAt = more ? 0 : Date.now();
      writeUsageState(st);
    } catch (err) {
      log("usage scan failed:", err.message);
    }
  }
  if (!st.pending) return null;
  // Session ids are hashed: the hub only needs to count distinct sessions.
  const buckets = st.pending.buckets.map((b) => ({ ...b, sessions: b.sessions.map((s) => sha256(s).slice(0, 16)) }));
  return { seq: st.pending.seq, buckets };
}

function usageAcked(seq) {
  const st = readUsageState();
  if (!st.pending || st.pending.seq > seq) return;
  st.pending = st.pending.next?.length ? { seq: ++st.seq, buckets: st.pending.next } : null;
  writeUsageState(st);
}

function writeUsageState(st) {
  mkdirSync(FLEET_DIR, { recursive: true, mode: 0o700 });
  writeAtomic(USAGE_STATE_FILE, JSON.stringify(st), 0o600);
}

// Read only structured billing error flags. Prompts and error text stay on the device.
// Keep a pending report until the hub acknowledges it, so a failed sync cannot lose it.
function billingFailureForSync(applied) {
  if (!applied?.accountId || typeof applied.version !== "number" || typeof applied.since !== "number" || typeof applied.assignmentAt !== "number") return null;
  let st;
  try { st = JSON.parse(readFileSync(BILLING_STATE_FILE, "utf8")); } catch { st = null; }
  if (!st || st.accountId !== applied.accountId || st.version !== applied.version || st.since !== applied.since || st.assignmentAt !== applied.assignmentAt) {
    const previous = st?.failedSessions && typeof st.failedSessions === "object" ? st.failedSessions : {};
    st = { accountId: applied.accountId, version: applied.version, since: applied.since, assignmentAt: applied.assignmentAt,
      files: {}, pending: null, failedSessions: Object.fromEntries(Object.entries(previous).filter(([, v]) => v?.until > Date.now())) };
  }
  st.failedSessions ??= {};
  if (st.pending) return st.pending;
  const since = Math.max(applied.since ?? 0, Date.now() - 5 * 60_000);
  const candidates = listTranscripts(join(CLAUDE_CONFIG_DIR, "projects")).flatMap((file) => {
    try { const info = statSync(file); return info.mtimeMs >= since ? [{ file, info }] : []; } catch { return []; }
  }).sort((a, b) => b.info.mtimeMs - a.info.mtimeMs);
  const files = {};
  let budget = 8 * 1024 * 1024;
  for (const { file, info } of candidates) {
    const prev = st.files?.[file];
    const continuing = prev && prev.ino === info.ino && prev.size <= info.size;
    const offset = continuing ? prev.offset : Math.max(0, info.size - 256 * 1024);
    files[file] = { offset, size: info.size, ino: info.ino };
    if (offset >= info.size || budget <= 0) continue;
    const buf = Buffer.alloc(Math.min(info.size - offset, budget));
    const fd = openSync(file, "r");
    try { readSync(fd, buf, 0, buf.length, offset); } finally { closeSync(fd); }
    const end = buf.lastIndexOf(10);
    if (end < 0) continue;
    const first = !continuing && offset > 0 ? buf.indexOf(10) + 1 : 0;
    const sessionKey = sha256(file).slice(0, 32);
    files[file].offset = offset + end + 1;
    budget -= end + 1;
    for (const line of buf.toString("utf8", first, end).split("\n")) {
      if (!line.includes('"isApiErrorMessage"') && !(st.failedSessions[sessionKey] && line.includes('"usage"'))) continue;
      let row; try { row = JSON.parse(line); } catch { continue; }
      const at = Date.parse(row.timestamp);
      if (row.type === "assistant" && row.isApiErrorMessage !== true && row.message?.usage &&
          row.message?.model && row.message.model !== "<synthetic>" && Number.isFinite(at) && at >= since &&
          st.failedSessions[sessionKey]?.accountId !== applied.accountId) {
        delete st.failedSessions[sessionKey];
      }
      const kind = row.type === "assistant" && row.isApiErrorMessage === true ? accountFailureKind(row) : null;
      if (!kind || !Number.isFinite(at) || at < since) continue;
      if (st.failedSessions[sessionKey] && st.failedSessions[sessionKey].accountId !== applied.accountId) continue;
      st.pending ??= { id: sha256(`${file}\n${row.uuid ?? ""}\n${at}`).slice(0, 32), accountId: applied.accountId,
        version: applied.version, assignmentAt: applied.assignmentAt, detectedAt: at, kind };
      st.failedSessions[sessionKey] = { accountId: applied.accountId, until: Date.now() + 24 * 60 * 60_000 };
    }
  }
  st.files = files;
  mkdirSync(FLEET_DIR, { recursive: true, mode: 0o700 });
  writeAtomic(BILLING_STATE_FILE, JSON.stringify(st), 0o600);
  return st.pending;
}

// Any error meaning this account can't serve this device right now: refused (not renewed, payment due),
// login revoked/invalid, or the account's own usage limit hit. Network, server, overload and per-request errors
// (safeguards, prompt too long, bad request) are not account failures and never trigger a switch.
const ACCOUNT_REFUSED = /oauth_not_allowed_for_organization|not allowed for this organization|credit balance is too low|subscription (has )?(ended|expired|is inactive|is not active)|organization (has been |is )?disabled|account (has been |is )?(disabled|suspended)|payment (is )?(required|failed|overdue|past due)/i;
const ACCOUNT_AUTH = /token (has been |was )?revoked|invalid (oauth |bearer |access )?token|oauth token has expired|authentication_error|invalid x-api-key|invalid api key|not logged in|please run \/login/i;
const ACCOUNT_LIMIT = /hit your [a-z ]*limit|usage limit (reached|exceeded)|reached your [a-z ]*limit|limit reached|out of (extra )?usage/i;
function accountFailureKind(row) {
  const content = row.message?.content;
  const text = Array.isArray(content) ? content.map((c) => (typeof c?.text === "string" ? c.text : "")).join(" ") : "";
  if (row.error === "billing_error" || ACCOUNT_REFUSED.test(text)) return "refused";
  if (row.error === "authentication_failed" || ACCOUNT_AUTH.test(text)) return "auth";
  if ((row.error === "rate_limit" || row.apiErrorStatus === 429) && ACCOUNT_LIMIT.test(text)) return "limit";
  return null;
}

function billingFailureAcked(id) {
  if (!id || !existsSync(BILLING_STATE_FILE)) return;
  const st = JSON.parse(readFileSync(BILLING_STATE_FILE, "utf8"));
  if (st.pending?.id === id) { st.pending = null; writeAtomic(BILLING_STATE_FILE, JSON.stringify(st), 0o600); }
}

const SELF = fileURLToPath(import.meta.url);
const sha256 = (text) => createHash("sha256").update(text).digest("hex");

/** Replaces this script with the hub's copy when they differ. Returns true when the agent should restart. */
async function selfUpdate(cfg, wantedSha) {
  if (!wantedSha || process.env.FLEET_NO_SELF_UPDATE === "1") return false;
  if (sha256(readFileSync(SELF, "utf8")) === wantedSha) return false;
  const res = await fetch(`${cfg.hubUrl}/agent.mjs`, { signal: AbortSignal.timeout(30_000) });
  if (!res.ok) throw new Error(`Agent update download failed (${res.status})`);
  const text = await res.text();
  if (sha256(text) !== wantedSha) throw new Error("Downloaded agent did not match the hub's checksum; not updating");
  writeAtomic(SELF, text, 0o700);
  log("agent updated from hub; restarting");
  return true;
}

async function hubRequest(cfg, path, body) {
  const res = await fetch(`${cfg.hubUrl}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...(cfg.deviceToken ? { Authorization: `Bearer ${cfg.deviceToken}` } : {}) },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(30_000),
  });
  const text = await res.text();
  let data = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    throw new Error(`Hub returned ${res.status}: ${text.slice(0, 200)}`);
  }
  if (!res.ok) throw new Error(data.error ?? `Hub returned ${res.status}`);
  return data;
}

/** The hub announced a new canonical URL: switch only after this device token works there. */
async function maybeMoveHub(cfg, hubUrl) {
  if (typeof hubUrl !== "string" || !/^https:\/\/[^/\s]+$/.test(hubUrl.replace(/\/$/, ""))) return;
  const next = hubUrl.replace(/\/$/, "");
  if (next === cfg.hubUrl) return;
  try {
    const res = await fetch(`${next}/api/agent/ping`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${cfg.deviceToken}` },
      body: "{}",
      signal: AbortSignal.timeout(15_000),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.deviceId !== cfg.deviceId) return;
  } catch {
    return; // not reachable yet (DNS, certificate); try again next sync
  }
  log(`hub moved: ${cfg.hubUrl} -> ${next}`);
  cfg.hubUrl = next;
}

async function syncOnce(cfg, lastError) {
  let local = null;
  try {
    local = readCredentialStore();
  } catch (err) {
    lastError = `Could not read local credentials: ${err.message}`;
  }
  const localOauth = local?.claudeAiOauth ?? null;
  const localFp = fingerprint(localOauth);
  const applied = cfg.applied ?? null;
  const localMatchesApplied = Boolean(applied && localFp && localFp === applied.fingerprint);

  const body = {
    agentVersion: AGENT_VERSION,
    hostname: hostname(),
    platform: platform(),
    activeSessions: countClaudeSessions(),
    applied: applied ? { accountId: applied.accountId, version: applied.version } : null,
    localMatchesApplied,
    lastError: lastError || cfg.policyError || "",
  };
  const usage = cfg.usageWindowDays === 0 ? null : usageForSync(cfg.usageWindowDays ?? 14);
  if (usage) body.usage = usage;
  let billingFailure = null;
  if (localMatchesApplied) {
    try { billingFailure = billingFailureForSync(applied); } catch (err) { log("billing scan failed:", err.message); }
  }
  if (billingFailure) body.billingFailure = billingFailure;
  // Report tokens the hub hasn't seen: Claude Code refreshed them, or someone ran /login here.
  if (localOauth && !localMatchesApplied && localFp !== cfg.lastReportedFingerprint) {
    body.observed = { claudeAiOauth: localOauth, oauthAccount: readClaudeJson()?.oauthAccount };
  }

  const res = await hubRequest(cfg, "/api/agent/sync", body);
  if (billingFailure && res.billingAck === billingFailure.id) {
    try { billingFailureAcked(res.billingAck); } catch (err) { log("billing acknowledgement failed:", err.message); }
  }
  if (body.observed) cfg.lastReportedFingerprint = localFp;
  cfg.pollSeconds = res.pollSeconds;
  if (typeof res.usageWindowDays === "number") cfg.usageWindowDays = res.usageWindowDays;
  if (usage && typeof res.usageAck === "number") usageAcked(res.usageAck);
  if (res.deviceName) cfg.name = res.deviceName;
  await maybeMoveHub(cfg, res.hubUrl);

  if (res.enabled && res.credentials && res.assignment) {
    const newFp = fingerprint(res.credentials.claudeAiOauth);
    if (newFp !== localFp || !localMatchesApplied) {
      applyCredentials(res.credentials);
      if (!applied || applied.accountId !== res.assignment.accountId) {
        log(`switched to ${res.assignment.email}`);
      }
    }
    cfg.applied = { accountId: res.assignment.accountId, version: res.assignment.version, fingerprint: newFp,
      assignmentAt: res.assignment.assignedAt,
      since: applied?.accountId === res.assignment.accountId
        ? Math.max(applied.since ?? 0, res.assignment.assignedAt ?? 0) || Date.now()
        : Date.now() };
    cfg.lastReportedFingerprint = newFp;
  }
  if (res.signOut && !res.assignment && cfg.applied && localMatchesApplied) {
    removeCredentials();
    log(`signed out by policy: ${res.signOut}`);
    cfg.applied = null;
    cfg.lastReportedFingerprint = null;
  }
  if (res.policy && typeof res.policy === "object") {
    const models = Array.isArray(res.policy.availableModels) ? res.policy.availableModels.filter((m) => typeof m === "string") : null;
    try {
      cfg.policyError = applyModelPolicy(cfg, models && models.length ? models : null);
    } catch (err) {
      cfg.policyError = `Could not apply the model policy: ${err.message}`;
    }
    if (cfg.policyError) log(cfg.policyError);
  }
  if (cfg.applied && res.assignment?.accountId === cfg.applied.accountId && typeof res.assignment.assignedAt === "number") {
    cfg.applied.since = Math.max(cfg.applied.since ?? 0, res.assignment.assignedAt);
    cfg.applied.assignmentAt = res.assignment.assignedAt;
  }
  writeConfig(cfg);
  return res;
}

// ---------- commands ----------

function argValue(args, flag) {
  const i = args.indexOf(flag);
  if (i === -1) return undefined;
  const v = args[i + 1];
  args.splice(i, 2);
  return v;
}

async function enroll(args) {
  const hub = argValue(args, "--hub");
  const name = argValue(args, "--name");
  const code = args[0];
  if (!hub || !code) throw new Error("Usage: agent.mjs enroll --hub <url> <CODE> [--name <name>]");
  const hubUrl = hub.replace(/\/$/, "");
  const res = await hubRequest({ hubUrl }, "/api/agent/enroll", {
    code,
    name: name ?? hostname().replace(/\.local$/, ""),
    hostname: hostname(),
    platform: platform(),
    machineKey: createHash("sha256").update(`${hostname()}|${HOME}`).digest("hex").slice(0, 32),
  });
  const cfg = { hubUrl, deviceId: res.deviceId, deviceToken: res.deviceToken, name: res.name, applied: null };
  writeConfig(cfg);
  log(`enrolled as "${res.name}"`);
  // A failed first sync must not abort the install: the service retries and reports the error to the hub.
  try {
    const first = await syncOnce(cfg, "");
    log(first.assignment ? `assigned to ${first.assignment.email}` : `no account assigned yet (${first.reason || "add an account in the dashboard"})`);
  } catch (err) {
    console.error(`First sync failed: ${err.message}\nThe background service will keep retrying; the error shows on the dashboard.`);
  }
}

async function run() {
  let lastError = "";
  for (;;) {
    const cfg = readConfig();
    if (!cfg) throw new Error("Not enrolled. Run: agent.mjs enroll --hub <url> <CODE>");
    try {
      const res = await syncOnce(cfg, lastError);
      lastError = "";
      // The service manager (launchd KeepAlive / systemd Restart / the Windows launcher loop) starts the new version.
      if (await selfUpdate(cfg, res.agent?.sha)) process.exit(0);
    } catch (err) {
      lastError = err.message;
      log("sync failed:", err.message);
    }
    await new Promise((r) => setTimeout(r, (cfg.pollSeconds ?? 30) * 1000));
  }
}

function status() {
  const cfg = readConfig();
  if (!cfg) return console.log("Not enrolled.");
  const local = readCredentialStore();
  console.log(
    JSON.stringify(
      {
        hub: cfg.hubUrl,
        device: cfg.name,
        applied: cfg.applied,
        localLogin: readClaudeJson()?.oauthAccount?.emailAddress ?? null,
        localMatchesApplied: Boolean(cfg.applied && fingerprint(local?.claudeAiOauth) === cfg.applied.fingerprint),
        claudeSessions: countClaudeSessions(),
      },
      null,
      2,
    ),
  );
}

function writeServiceFile(path, body) {
  try {
    writeFileSync(path, body);
  } catch (e) {
    if (e.code !== "EACCES" && e.code !== "EPERM") throw e;
    const dir = dirname(path);
    console.error(
      `\nCannot write ${path}: ${dir} (or the file) is owned by another user, usually root from an earlier sudo.\n` +
        `Fix it once, then re-run the install:\n\n` +
        `  sudo rm -f "${path}" && sudo chown "$(id -un)" "${dir}"\n` +
        `  node "${SELF}" install-service\n`,
    );
    process.exit(1);
  }
}

function installService() {
  const script = SELF;
  const logFile = join(FLEET_DIR, "agent.log");
  mkdirSync(FLEET_DIR, { recursive: true, mode: 0o700 });
  if (IS_WIN) return installWindowsService(script, logFile);
  if (IS_MAC) {
    const plist = join(HOME, "Library", "LaunchAgents", `${SERVICE_LABEL}.plist`);
    mkdirSync(dirname(plist), { recursive: true });
    // A plist left over from an earlier `sudo` run is root-owned; replace it if the folder allows.
    try { if (existsSync(plist)) unlinkSync(plist); } catch {}
    const esc = (s) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;");
    writeServiceFile(
      plist,
      `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>${SERVICE_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${esc(process.execPath)}</string>
    <string>${esc(script)}</string>
    <string>run</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>30</integer>
  <key>StandardOutPath</key><string>${esc(logFile)}</string>
  <key>StandardErrorPath</key><string>${esc(logFile)}</string>
</dict>
</plist>
`,
    );
    const uid = process.getuid();
    const target = `gui/${uid}/${SERVICE_LABEL}`;
    spawnSync("launchctl", ["bootout", target]);
    // bootout is asynchronous; bootstrapping before the old job is gone fails with "5: Input/output error".
    const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
    for (let i = 0; i < 20 && spawnSync("launchctl", ["print", target]).status === 0; i++) sleep(250);
    let r;
    for (let attempt = 0; attempt < 5; attempt++) {
      r = spawnSync("launchctl", ["bootstrap", `gui/${uid}`, plist], { encoding: "utf8" });
      if (r.status === 0) break;
      sleep(1000);
    }
    if (r.status !== 0) {
      // Last resort: if the job is loaded anyway (e.g. the old one never unloaded), restart it in place.
      const k = spawnSync("launchctl", ["kickstart", "-k", target], { encoding: "utf8" });
      if (k.status !== 0) throw new Error(`launchctl bootstrap failed: ${r.stderr.trim()}`);
    }
    log(`installed launchd agent ${plist}; logs at ${logFile}`);
    return;
  }
  const unit = join(HOME, ".config", "systemd", "user", "claude-fleet-agent.service");
  mkdirSync(dirname(unit), { recursive: true });
  writeServiceFile(
    unit,
    `[Unit]
Description=Fleet device agent

[Service]
ExecStart="${process.execPath}" "${script}" run
Restart=always
RestartSec=30

[Install]
WantedBy=default.target
`,
  );
  spawnSync("systemctl", ["--user", "daemon-reload"]);
  const r = spawnSync("systemctl", ["--user", "enable", "--now", "claude-fleet-agent.service"], { encoding: "utf8" });
  if (r.status !== 0) throw new Error(`systemctl failed: ${r.stderr.trim()}`);
  log(`installed systemd user service ${unit}; logs: journalctl --user -u claude-fleet-agent`);
}

// Windows: a per-user Run entry starts a hidden PowerShell loop at logon. It needs no admin
// rights (unlike an at-logon scheduled task) and restarts the agent whenever it exits,
// which is how self-updates take effect (like launchd KeepAlive).
// The loop runs as `powershell -EncodedCommand <base64>`: no .ps1 file, so execution policy
// (even when forced by Group Policy) and file encoding can't break it, and non-ASCII paths are
// safe. A .vbs shim started by wscript (a windowless program) launches it with show style 0,
// so no console window ever appears, not even a Windows Terminal tab on Windows 11.
const WIN_LOOP_MARK = "$ErrorActionPreference = 'Continue' # claude-fleet-agent-loop";
const psEncode = (text) => Buffer.from(text, "utf16le").toString("base64");
const winPowerShell = () => join(process.env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");

function runPowerShell(script) {
  return spawnSync(winPowerShell(), ["-NoProfile", "-NonInteractive", "-EncodedCommand", psEncode(script)], { encoding: "utf8", windowsHide: true, timeout: SPAWN_TIMEOUT_MS });
}

/** Ends every running agent loop (and the node.exe it started), found by its command line. */
function stopWindowsLoop() {
  // The loop's command line holds the base64 of its text, which always starts with WIN_LOOP_MARK.
  // 30 UTF-16 chars = 60 bytes, a multiple of 3, so this prefix encodes the same in every loop.
  const prefix = psEncode(WIN_LOOP_MARK.slice(0, 30));
  const r = runPowerShell(
    `Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*${prefix}*' } | ForEach-Object { $_.ProcessId }`,
  );
  for (const pid of (r.stdout || "").split(/\s+/).filter((x) => /^\d+$/.test(x))) {
    // /T also ends the node.exe the loop started.
    spawnSync("taskkill", ["/PID", pid, "/T", "/F"], { encoding: "utf8", windowsHide: true });
  }
  try { unlinkSync(WIN_LOOP_PID); } catch {}
}

function installWindowsService(script, logFile) {
  const q = (s) => `'${String(s).replaceAll("'", "''")}'`; // PowerShell single-quoted literal
  const loop = `${WIN_LOOP_MARK}
Set-Content -LiteralPath ${q(WIN_LOOP_PID)} -Value $PID -Encoding ascii
$env:FLEET_LOG_FILE = ${q(logFile)}
while ($true) {
  & ${q(process.execPath)} ${q(script)} run
  Start-Sleep -Seconds 30
}`;
  const cmd = `"${winPowerShell()}" -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand ${psEncode(loop)}`;
  // VBScript string literal: double the quotes. Everything in it is ASCII (base64 + system path).
  writeFileSync(WIN_LAUNCHER, `' Fleet agent launcher (written by agent.mjs install-service).\r\nCreateObject("WScript.Shell").Run "${cmd.replaceAll('"', '""')}", 0, False\r\n`);
  try { unlinkSync(join(FLEET_DIR, "run-agent.ps1")); } catch {} // from an earlier agent version
  const wscript = join(process.env.SystemRoot || "C:\\Windows", "System32", "wscript.exe");
  const runCmd = `"${wscript}" //B //Nologo "${WIN_LAUNCHER}"`;
  const r = spawnSync("reg", ["add", WIN_RUN_KEY, "/v", WIN_RUN_VALUE, "/t", "REG_SZ", "/d", runCmd, "/f"], { encoding: "utf8", windowsHide: true });
  if (r.status !== 0) throw new Error(`Could not add the logon entry: ${(r.stderr || r.stdout || "").trim()}`);
  // Replace a loop from an earlier install, then start one now without waiting for the next logon.
  stopWindowsLoop();
  const w = spawnSync(wscript, ["//B", "//Nologo", WIN_LAUNCHER], { encoding: "utf8", windowsHide: true, timeout: SPAWN_TIMEOUT_MS });
  if (w.status !== 0) throw new Error(`Could not start the agent: ${(w.stderr || w.stdout || `wscript exited ${w.status}`).trim()}`);
  const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
  for (let i = 0; i < 40 && !existsSync(WIN_LOOP_PID); i++) sleep(250);
  if (!existsSync(WIN_LOOP_PID)) {
    throw new Error("The background agent did not start within 10 seconds. Windows Script Host or PowerShell may be blocked on this PC (antivirus or company policy).");
  }
  log(`installed Windows logon agent (HKCU Run "${WIN_RUN_VALUE}"); logs at ${logFile}`);
}

function uninstallService() {
  if (IS_WIN) {
    spawnSync("reg", ["delete", WIN_RUN_KEY, "/v", WIN_RUN_VALUE, "/f"], { encoding: "utf8", windowsHide: true });
    stopWindowsLoop();
    try { unlinkSync(WIN_LAUNCHER); } catch {}
  } else if (IS_MAC) {
    const plist = join(HOME, "Library", "LaunchAgents", `${SERVICE_LABEL}.plist`);
    spawnSync("launchctl", ["bootout", `gui/${process.getuid()}/${SERVICE_LABEL}`]);
    if (existsSync(plist)) unlinkSync(plist);
  } else {
    spawnSync("systemctl", ["--user", "disable", "--now", "claude-fleet-agent.service"]);
    const unit = join(HOME, ".config", "systemd", "user", "claude-fleet-agent.service");
    if (existsSync(unit)) unlinkSync(unit);
  }
  log("service removed (credentials on this device were left as they are)");
}

const [command, ...args] = process.argv.slice(2);
const commands = {
  enroll: () => enroll(args),
  run,
  once: async () => {
    const cfg = readConfig();
    if (!cfg) throw new Error("Not enrolled.");
    const res = await syncOnce(cfg, "");
    log(res.assignment ? `assigned to ${res.assignment.email}` : `no assignment (${res.reason || "none"})`);
  },
  status,
  "install-service": installService,
  "uninstall-service": uninstallService,
};

if (!commands[command]) {
  console.error("Commands: enroll, run, once, status, install-service, uninstall-service");
  process.exit(1);
}
Promise.resolve(commands[command]()).catch((err) => {
  console.error(`error: ${err.message}`);
  process.exit(1);
});

