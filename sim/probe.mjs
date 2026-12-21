// Acts like the two ways people use Claude Code and logs whether each stays signed in:
//  - "session": one long-lived `claude` process in stream-json mode, the way the VS Code extension runs it.
//  - "cli": a fresh `claude -p` each round, like typing `claude` in a new terminal.
// Every line of ~/probe.log is JSON: { ts, kind, ok, ms, text, token } where token describes the
// credentials file (hash prefix, minutes to expiry, whether a refresh token is present).
import { spawn, execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

const INTERVAL_MS = Number(process.env.PROBE_INTERVAL_SEC || 600) * 1000;
const PROMPT = "Reply with exactly the word: ok";
const MODEL = process.env.PROBE_MODEL || "haiku";
const LOG = join(homedir(), "probe.log");

function token() {
  try {
    const o = JSON.parse(readFileSync(join(homedir(), ".claude", ".credentials.json"), "utf8")).claudeAiOauth;
    return {
      id: createHash("sha256").update(o.accessToken).digest("hex").slice(0, 8),
      expiresInMin: Math.round((o.expiresAt - Date.now()) / 60000),
      hasRefresh: Boolean(o.refreshToken),
    };
  } catch {
    return null;
  }
}
function account() {
  try {
    return JSON.parse(readFileSync(join(homedir(), ".claude.json"), "utf8")).oauthAccount?.emailAddress ?? null;
  } catch {
    return null;
  }
}
function record(entry) {
  const line = JSON.stringify({ ts: new Date().toISOString(), ...entry, account: account(), token: token() });
  appendFileSync(LOG, line + "\n");
  console.log(line);
}

// ---- long-lived session (VS Code style) ----
let session = null;
let pending = null;
function startSession() {
  const child = spawn("claude", ["-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose", "--model", MODEL], {
    stdio: ["pipe", "pipe", "pipe"],
  });
  createInterface({ input: child.stdout }).on("line", (line) => {
    let msg;
    try { msg = JSON.parse(line); } catch { return; }
    if (msg.type === "result" && pending) {
      const p = pending;
      pending = null;
      p({ ok: !msg.is_error, text: String(msg.result ?? msg.subtype ?? "").slice(0, 300) });
    }
  });
  let stderr = "";
  child.stderr.on("data", (d) => { stderr = (stderr + d).slice(-500); });
  child.on("exit", (code) => {
    record({ kind: "session-exit", ok: false, text: `exit ${code}: ${stderr.trim()}` });
    session = null;
    if (pending) { const p = pending; pending = null; p({ ok: false, text: `session died: ${stderr.trim()}` }); }
  });
  session = { child, pid: child.pid, startedAt: new Date().toISOString() };
  record({ kind: "session-start", ok: true, text: `pid ${child.pid}` });
}
function askSession() {
  if (!session) startSession();
  return new Promise((resolve) => {
    const timer = setTimeout(() => { if (pending) { pending = null; resolve({ ok: false, text: "timeout" }); } }, 120_000);
    pending = (r) => { clearTimeout(timer); resolve(r); };
    session.child.stdin.write(JSON.stringify({ type: "user", message: { role: "user", content: PROMPT } }) + "\n");
  });
}

// ---- fresh CLI (terminal style) ----
function askCli() {
  return new Promise((resolve) => {
    execFile("claude", ["-p", PROMPT, "--model", MODEL], { timeout: 120_000 }, (err, stdout, stderr) => {
      const text = (stdout || stderr || (err && err.message) || "").trim().slice(0, 300);
      resolve({ ok: !err && /ok/i.test(stdout), text });
    });
  });
}

async function round() {
  for (const [kind, fn] of [["session", askSession], ["cli", askCli]]) {
    const t = Date.now();
    const r = await fn();
    record({ kind, ok: r.ok, ms: Date.now() - t, text: r.text, sessionPid: kind === "session" ? session?.pid : undefined });
  }
}

// Wait for the agent to write a login before the first round.
while (!token()) await new Promise((r) => setTimeout(r, 2000));
await round();
setInterval(round, INTERVAL_MS);
// `docker kill -s USR1 <container>` runs a round right away.
process.on("SIGUSR1", () => { round(); });
