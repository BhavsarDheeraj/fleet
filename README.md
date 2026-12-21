# fleet

**A control plane for Claude Code logins.** Pool your Claude accounts once, enroll your machines, and let a small hub keep every machine signed in to whichever account has the most usage left, switching it automatically the moment an account runs out, gets rate-limited or stops working.

```
                 ┌──────────────────────── hub (one always-on box) ────────────────────────┐
                 │  dashboard · encrypted token vault · usage poller · token refresher      │
                 │  scheduler (capacity per device) · failover · policies · Slack/Teams     │
                 └───────────▲──────────────────────▲──────────────────────▲───────────────┘
                             │ sync every 30s       │                      │
                      agent on laptop 1      agent on laptop 2      agent on laptop N
                      writes the assigned account into Claude Code's own login store
```

![Fleet dashboard: Claude accounts with weekly, model and extra-usage meters and the machines on each](docs/dashboard.png)

No proxy sits in the request path. Claude Code on each machine talks to Anthropic directly; the hub only decides *which* login each machine holds. If the hub goes down, every machine keeps working on its current account.

---

## The problem

Heavy Claude Code users hit usage limits. A team that runs several accounts hits a coordination problem instead:

- **Someone is always blocked while another account sits idle.** One engineer burns through an account's weekly limit by Tuesday while another account is at 6%. Nobody knows which one has room.
- **Switching is manual and slow.** `/logout`, `/login`, find the right browser profile, paste a code. Multiply by every laptop, every time a limit hits.
- **Failures are silent.** An account whose payment failed, whose login was revoked, or whose extra-usage credits ran out just starts throwing errors. You learn about it from a frustrated message in chat.
- **Nobody can see usage.** Who's using what, on which model, how close each account is to its limit, and when it resets.
- **No guardrails.** Anyone can pick the most expensive model, burn a shared account in an afternoon, or add five machines.

## The approach

Treat Claude logins like a fleet of servers behind a scheduler:

1. **Centralise the credentials.** One hub holds each account's OAuth tokens, encrypted at rest, and is the *only* thing that ever refreshes them (refresh tokens rotate on use, so two refreshers would log each other out).
2. **Measure real headroom.** Poll each account's limits from the same endpoint Claude Code's `/usage` reads: the weekly window, model-scoped windows, and paid extra usage.
3. **Place machines by capacity, not round-robin.** Spread machines so the remaining capacity *per active machine* is as even as possible. A machine running Claude counts fully, an idle one a little, an offline one not at all.
4. **Fail over on evidence, not on schedule.** A tiny agent on each machine watches Claude Code's own logs for account-level errors and reports them on the next sync. The hub moves that machine immediately and re-checks the account for everyone else.
5. **Tell humans.** Every switch, limit, reset and failure lands in an activity log and, optionally, a Slack or Teams channel.

## How it works

| | |
|---|---|
| **Logins never expire** | Tokens are AES-256-GCM encrypted on disk and refreshed ~90 minutes before expiry. New tokens reach every machine on that account within one sync. Machines can also get a long-lived, inference-only device login so a hub refresh never logs them out. |
| **Distribution follows usage** | Every 5 minutes the hub reads each account's limits. Whichever window is most used counts. Accounts with plan headroom are used first, then accounts with paid extra usage, then fully used ones. |
| **Instant failover** | The agent classifies Claude Code errors: *refused / billing* (not renewed, payment due, credits out), *auth* (login revoked), *limit* (session or weekly limit hit). Any of those moves the machine to a working account on its next sync (~30s). Network, overload and server errors never trigger a switch, so there's no pointless back-and-forth. |
| **Blocked accounts** | When Claude refuses an account outright ("OAuth not allowed for this organization"), the hub marks it blocked and moves *every* machine off it, including pinned ones. It keeps checking and puts machines back the moment the account works again. |
| **Extra usage aware** | Paid extra usage counts as capacity. Machines don't hop between extra-usage accounts as balances shift, and move off one as soon as its credits run out. |
| **Resets are caught at once** | The hub re-polls an account the moment its reset time passes, and notices early resets too, so machines return immediately. |
| **No thrashing** | A machine stays put at least 20 minutes, a move must gain at least 25% capacity, one machine is rebalanced per pass, and a move never makes the destination worse than the source. All tunable in the dashboard. |
| **Manual overrides** | Pin a machine to an account, pause a machine, or pause an account. |
| **Usage analytics** | Per-person and per-model usage, leaderboards, trends, heatmaps and idle machines, built from token counts the agent reads locally. Transcript text never leaves the machine. Export any range as CSV (per person and model) for spreadsheets or chargeback. |
| **Governance** | Policies per group of people: which models they can pick (enforced through Claude Code's own `availableModels` setting), which Claude accounts and whether paid extra usage their machines may use, daily and weekly token caps that alert or sign machines out until the cap resets, and how many machines each person may enroll. Use of a model outside the policy is logged and alerted. |
| **Roles and sign-in** | Every person signs in with email and password; a superadmin can also turn on OAuth (Google, Microsoft Entra ID, Okta, Keycloak, any OpenID Connect provider). Superadmins manage everything; admins see everyone's usage read-only; users see their own machines. |
| **Alerts (Slack, Teams)** | Account at 100%, nearing the limit, not renewed, sign-in needed, extra usage low or used up, machines left without a working account, a person near or over their token cap, a model used outside policy, and a "resolved" message when each clears. Rate-limited per account. |

On macOS the agent writes the `Claude Code-credentials` keychain item and the `oauthAccount` block in `~/.claude.json`. On Linux it writes `~/.claude/.credentials.json`. On Windows it writes the credentials file and runs as a hidden logon task. Everything else in those files is preserved.

## Quick start

Requires Node.js 23.6+ on the hub (it runs the TypeScript source directly, no build step, zero runtime dependencies) and Node.js 18+ on each machine.

### 1. Run the hub

Run it on something that stays on: a Mac mini, a home server, a small VPS. Every machine must reach it; [Tailscale](https://tailscale.com) is the easy way to do that privately.

```sh
git clone https://github.com/BhavsarDheeraj/fleet && cd fleet
npm run hub            # listens on 0.0.0.0:8787, data in ~/.claude-fleet/hub
```

Open `http://<hub>:8787` and create the superadmin (name, email, password). Add everyone else on the **Users** page. For a public HTTPS deployment with Caddy and systemd on Ubuntu, see [`deploy/setup.sh`](deploy/setup.sh).

### 2. Add Claude accounts

Click **Add Claude account**, open the sign-in link in a browser signed in to that account (a private window for each extra account), approve, and paste the code back. Add as many as you have.

### 3. Enroll machines

Click **Add device** and run the command it shows:

```sh
# macOS / Linux
curl -fsSL http://<hub>:8787/install.sh | sh -s -- K7QX-M2PA
```

```powershell
# Windows (PowerShell)
& ([scriptblock]::Create((irm 'http://<hub>:8787/install.ps1'))) 'K7QX-M2PA'   # Add device shows the exact command
```

The agent lands in `~/.claude-fleet/`, enrolls with a one-time code, and installs a background service (launchd, systemd `--user`, or a Windows logon task). If the machine was already signed in to Claude Code, that account is imported automatically. Agents update themselves: when the hub serves a new `agent.mjs`, each agent downloads it, verifies its SHA-256 and restarts.

```sh
node ~/.claude-fleet/agent.mjs status | once | uninstall-service
```

## Configuration

| env | default | |
|---|---|---|
| `PORT` / `HOST` | `8787` / `0.0.0.0` | |
| `FLEET_DATA_DIR` | `~/.claude-fleet/hub` | `fleet.db` (SQLite) and `master.key` live here |
| `FLEET_MASTER_KEY` | generated file | base64 32-byte key, if you'd rather not keep it on disk |
| `FLEET_PUBLIC_URL` | from request | Public base URL, e.g. `https://fleet.example.com`. Required for OAuth sign-in |
| `FLEET_TRUST_PROXY` | off | `1` behind a reverse proxy or tunnel, so client IPs and https come from `X-Forwarded-*` |
| `FLEET_SLACK_WEBHOOK_URL` | off | A Slack [incoming webhook](https://api.slack.com/messaging/webhooks) for alerts. Keep it secret |
| `FLEET_TEAMS_WEBHOOK_URL` | off | Teams channel ⋯ → Workflows → "Send webhook alerts to a channel". Keep it secret |
| `FLEET_TIMEZONE` | `UTC` | IANA time zone for times in alerts, e.g. `America/New_York` |
| `FLEET_AUDIT_RETENTION_DAYS` / `FLEET_USAGE_RETENTION_DAYS` | `365` / `14` | |
| `FLEET_OAUTH_*`, `FLEET_API_BASE` | Claude Code's values | Override if Anthropic changes its endpoints; see `src/hub/anthropic.ts` |

### Users, roles and sign-in

| Role | Sees | Changes |
|---|---|---|
| **Superadmin** | Everything | Claude accounts, rules, policies, sign-in settings, alerts, users and roles, any machine |
| **Admin** | Everyone's machines, usage and activity | Only their own machines |
| **User** | Only their own machines and usage | Only their own machines |

- **Email and password is always on.** The first visit creates the superadmin. A superadmin adds each person with an email, a starting password (10+ characters) and a role, and can reset anyone's password. Everyone can change their own from the header. Five wrong passwords lock that email for 15 minutes.
- **OAuth is optional**, set by a superadmin under **Fleet → Sign-in**: issuer URL, client ID, client secret and the button label. It works with any OpenID Connect provider and only signs in people already on the Users page. The client secret is encrypted at rest. Register `<FLEET_PUBLIC_URL>/auth/oauth/callback` as the redirect URI.

| Provider | Issuer URL |
|---|---|
| Google | `https://accounts.google.com` |
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant-id>/v2.0` |
| Okta | `https://<your-org>.okta.com` |
| Keycloak | `https://<host>/realms/<realm>` |

- There is always at least one superadmin: the last one can't be demoted, disabled or removed.

### Policies (governance)

Every person follows one policy; anyone not given one follows **Default**. A superadmin creates policies on the **Policies** page and picks each person's policy there or on the Users page. Admins see every policy and everyone's totals; users see only the rules they work under and their own usage against them.

| Rule | What it does |
|---|---|
| **Allowed models** | Families (`sonnet`, `haiku`), versions (`opus-4-5`) or model IDs. The agent writes the list to Claude Code's `availableModels` (with `enforceAvailableModels`) in `~/.claude/settings.json`, so the `/model` picker and the default model only offer those. The person's own setting is restored when the policy stops limiting models. Replies on any other model are still flagged in Activity and alerted, in case someone edits the file. |
| **Daily / weekly token cap** | Per person, across all their machines: input + output + cache-write tokens (cache reads are excluded), per UTC day and per week from Monday 00:00 UTC. At 80% the hub warns. At 100% it either only alerts, or signs that person's machines out of Claude until the cap resets, then signs them back in automatically. |
| **Claude accounts** | Limit a group to some accounts (say, interns on one spare account). The scheduler never places their machines anywhere else; if every allowed account is down they get none rather than a forbidden one. |
| **Paid extra usage** | When off, the group's machines never sit on an account that is past its plan limit and spending extra-usage credits. |
| **Machines per person** | Enrollment codes and enrollments beyond the limit are refused. Re-enrolling the same machine doesn't count. |

Every policy change is in the activity log with who made it and what changed.

<p><img src="docs/policies.png" alt="Policies page: each person's policy and token use today and this week against their caps; one intern is signed out for reaching the daily cap"></p>
<p><img src="docs/my-limits.png" alt="A user's own view: their policy's allowed models, device limit and token caps with meters"></p>

> Enforcement happens on machines you enroll, through the agent and Claude Code's user settings. Someone with admin rights on their own machine can edit those files or sign in to Claude themselves; fleet then still sees and reports the usage, but for hard guarantees pair it with your MDM's managed settings.

## Screenshots

**Usage**: who uses Claude Code, which models, when, with trends and per-person drill-down.

![Usage page: tokens per day, model mix, top users and a working-hours heatmap](docs/usage.png)

**Activity**: every switch, failure, sign-in and policy change, filterable.

![Activity log with account switches, token-cap events and a model used outside policy](docs/activity.png)

## Layout

```
src/hub/      server.ts (HTTP + dashboard API) · engine.ts (polling, refresh, failover)
              scheduler.ts (pure placement function) · store.ts (SQLite, encryption)
              anthropic.ts (OAuth + usage API) · alerts.ts (Slack, Teams) · oidc.ts (OAuth sign-in)
              policy.ts (governance: model lists, token caps, device limits)
src/agent/    agent.mjs (single-file agent, no deps) · install.sh · install.ps1
public/       index.html (the whole dashboard, no framework)
test/         unit + end-to-end tests against a fake Anthropic API
deploy/       Ubuntu + Caddy + systemd setup, atomic release with rollback
```

## Things to know

- **Running sessions.** New `claude` sessions always use the machine's current account. A session that's already open keeps its credentials in memory and may need a restart after a switch.
- **The hub must stay up to renew logins.** Machines never receive refresh tokens. If the hub is down, machines keep working until their current access token expires (or for a year with device logins), but switching pauses.
- **Security.** The hub can act as every account in it; treat it like a password manager. Keep it private or behind HTTPS, back up `master.key` (without it `fleet.db` can't be decrypted), and back up the database while running with `node src/hub/backup.ts <data dir> <dest.db>`. Machines authenticate with per-device tokens; removing a machine revokes its token.
- **Unofficial, and check your terms.** Fleet uses the same OAuth client and endpoints as Claude Code itself; they aren't a public API contract and may change. Claude subscription plans have their own terms about who may use an account. Make sure the way you pool accounts is permitted by your plans before you rely on it.

## Development

```sh
npm test            # unit tests + end-to-end test with real hub and agents against a fake Anthropic API
npm run typecheck
```

The end-to-end test runs the hub and agents in temp directories with `FLEET_CREDENTIAL_STORE=file`, so it never touches your keychain.

## License

[MIT](LICENSE)
