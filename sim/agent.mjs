#!/usr/bin/env node
// Fleet device agent. Plain JS so it runs on any Node 18+ without a build step.
//
//   node agent.mjs enroll --hub https://hub.example:8787 CODE [--name "Work MBP"]
//   node agent.mjs run              # sync forever (what the background service runs)
//   node agent.mjs once             # one sync, then exit
//   node agent.mjs status
//   node agent.mjs install-service  # launchd (macOS) or systemd --user (Linux)
//   node agent.mjs uninstall-service
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir, hostname, platform, userInfo } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const AGENT_VERSION = "0.2.0";
// Bounds every `security`/`ps` call: a hung Keychain prompt must not freeze the sync loop.
const SPAWN_TIMEOUT_MS = 20_000;
const HOME = homedir();
const FLEET_DIR = process.env.FLEET_AGENT_DIR || join(HOME, ".claude-fleet");
const CONFIG_FILE = join(FLEET_DIR, "agent.json");
const CLAUDE_CONFIG_DIR = process.env.CLAUDE_CONFIG_DIR || join(HOME, ".claude");
const CLAUDE_JSON = process.env.CLAUDE_CONFIG_DIR ? join(CLAUDE_CONFIG_DIR, ".claude.json") : join(HOME, ".claude.json");
const LINUX_CREDENTIALS = join(CLAUDE_CONFIG_DIR, ".credentials.json");
const KEYCHAIN_SERVICE = "Claude Code-credentials";
const KEYCHAIN_ACCOUNT = process.env.USER ?? userInfo().username;
const SERVICE_LABEL = "com.claude-fleet.agent";
// FLEET_CREDENTIAL_STORE=file forces the file store on macOS too (used by tests).
const IS_MAC = platform() === "darwin" && process.env.FLEET_CREDENTIAL_STORE !== "file";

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
  renameSync(tmp, file);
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

function countClaudeSessions() {
  const r = spawnSync("ps", ["-axo", "comm="], { encoding: "utf8", timeout: SPAWN_TIMEOUT_MS });
  if (r.status !== 0) return 0;
  return r.stdout.split("\n").filter((c) => c.trim().split("/").pop() === "claude").length;
}

// ---------- hub protocol ----------

// ---------- self-update ----------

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
    lastError,
  };
  // Report tokens the hub hasn't seen: Claude Code refreshed them, or someone ran /login here.
  if (localOauth && !localMatchesApplied && localFp !== cfg.lastReportedFingerprint) {
    body.observed = { claudeAiOauth: localOauth, oauthAccount: readClaudeJson()?.oauthAccount };
  }

  const res = await hubRequest(cfg, "/api/agent/sync", body);
  if (body.observed) cfg.lastReportedFingerprint = localFp;
  cfg.pollSeconds = res.pollSeconds;
  if (res.deviceName) cfg.name = res.deviceName;

  if (res.enabled && res.credentials && res.assignment) {
    const newFp = fingerprint(res.credentials.claudeAiOauth);
    if (newFp !== localFp || !localMatchesApplied) {
      applyCredentials(res.credentials);
      if (!applied || applied.accountId !== res.assignment.accountId) {
        log(`switched to ${res.assignment.email}`);
      }
    }
    cfg.applied = { accountId: res.assignment.accountId, version: res.assignment.version, fingerprint: newFp };
    cfg.lastReportedFingerprint = newFp;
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
  });
  const cfg = { hubUrl, deviceId: res.deviceId, deviceToken: res.deviceToken, name: res.name, applied: null };
  writeConfig(cfg);
  log(`enrolled as "${res.name}"`);
  const first = await syncOnce(cfg, "");
  log(first.assignment ? `assigned to ${first.assignment.email}` : `no account assigned yet (${first.reason || "add an account in the dashboard"})`);
}

async function run() {
  let lastError = "";
  for (;;) {
    const cfg = readConfig();
    if (!cfg) throw new Error("Not enrolled. Run: agent.mjs enroll --hub <url> <CODE>");
    try {
      const res = await syncOnce(cfg, lastError);
      lastError = "";
      // The service manager (launchd KeepAlive / systemd Restart) starts the new version.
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

function installService() {
  const script = SELF;
  const logFile = join(FLEET_DIR, "agent.log");
  mkdirSync(FLEET_DIR, { recursive: true, mode: 0o700 });
  if (IS_MAC) {
    const plist = join(HOME, "Library", "LaunchAgents", `${SERVICE_LABEL}.plist`);
    mkdirSync(dirname(plist), { recursive: true });
    const esc = (s) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;");
    writeFileSync(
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
    spawnSync("launchctl", ["bootout", `gui/${uid}/${SERVICE_LABEL}`]);
    const r = spawnSync("launchctl", ["bootstrap", `gui/${uid}`, plist], { encoding: "utf8" });
    if (r.status !== 0) throw new Error(`launchctl bootstrap failed: ${r.stderr.trim()}`);
    log(`installed launchd agent ${plist}; logs at ${logFile}`);
    return;
  }
  const unit = join(HOME, ".config", "systemd", "user", "claude-fleet-agent.service");
  mkdirSync(dirname(unit), { recursive: true });
  writeFileSync(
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

function uninstallService() {
  if (IS_MAC) {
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

