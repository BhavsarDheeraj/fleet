// Posts account, fleet and policy problems to Microsoft Teams (a Workflows webhook: channel → ⋯ → Workflows →
// "Send webhook alerts to a channel") and/or Slack (an incoming webhook). Only audit events listed in RULES are sent;
// each kind of alert is sent at most once per cooldown so a flapping account can't flood the channel.
import type { AuditEvent } from "./types.ts";
import { formatTime, log } from "./engine.ts";

type Level = "critical" | "warning" | "good";

interface Rule {
  level: Level;
  title: (e: AuditEvent) => string;
  /** Alerts with the same key inside the cooldown are dropped. */
  cooldownMs: number;
  key?: (e: AuditEvent) => string;
}

const MIN = 60_000;
const RULES: Record<string, Rule> = {
  "account.blocked": { level: "critical", cooldownMs: 60 * MIN, title: (e) => `Claude account not renewed / payment due: ${e.accountEmail}` },
  "account.limit_reached": { level: "critical", cooldownMs: 60 * MIN, title: (e) => `Claude account usage limit used up: ${e.accountEmail}` },
  "account.needs_login": { level: "critical", cooldownMs: 6 * 60 * MIN, title: (e) => `Claude account needs to be signed in again: ${e.accountEmail}` },
  "fleet.no_capacity": { level: "critical", cooldownMs: 30 * MIN, title: () => "Devices have no working Claude account" },
  "account.extra_usage_exhausted": { level: "critical", cooldownMs: 60 * MIN, title: (e) => `Extra usage used up: ${e.accountEmail}` },
  "account.extra_usage_started": { level: "warning", cooldownMs: 6 * 60 * MIN, title: (e) => `Plan limit used up, now on extra usage: ${e.accountEmail}` },
  "account.extra_usage_low": { level: "warning", cooldownMs: 6 * 60 * MIN, title: (e) => `Extra usage running low: ${e.accountEmail}` },
  "account.offer": { level: "warning", cooldownMs: 6 * 60 * MIN, key: (e) => `account.offer:${e.accountEmail}:${e.detail.slice(0, 80)}`, title: (e) => `Claude has an offer or new feature on ${e.accountEmail}` },
  "account.extra_usage_restored": { level: "good", cooldownMs: 0, title: (e) => `Extra usage available again: ${e.accountEmail}` },
  "account.limit_near": { level: "warning", cooldownMs: 6 * 60 * MIN, title: (e) => `Claude account almost used up: ${e.accountEmail}` },
  "device.billing_failure": {
    level: "warning", cooldownMs: 30 * MIN, key: (e) => `device.billing_failure:${e.accountEmail}`,
    title: (e) => `Claude failed on ${e.accountEmail} for a device; it was moved`,
  },
  "account.device_login_retired": { level: "warning", cooldownMs: 60 * MIN, title: (e) => `Device login rejected for ${e.accountEmail}; switched to the hub's login` },
  "account.recovered": { level: "good", cooldownMs: 0, title: (e) => `Claude account working again: ${e.accountEmail}` },
  "account.limit_reset": { level: "good", cooldownMs: 0, title: (e) => `Claude reset the limit: ${e.accountEmail}` },
  "fleet.capacity_restored": { level: "good", cooldownMs: 0, title: () => "All devices have a working Claude account again" },
  "policy.limit_reached": {
    level: "critical", cooldownMs: 60 * MIN, key: (e) => `policy.limit_reached:${e.ownerEmail}:${e.detail.includes("weekly") ? "w" : "d"}`,
    title: (e) => `Token cap reached: ${e.ownerEmail}`,
  },
  "policy.limit_near": {
    level: "warning", cooldownMs: 6 * 60 * MIN, key: (e) => `policy.limit_near:${e.ownerEmail}:${e.detail.includes("weekly") ? "w" : "d"}`,
    title: (e) => `Token cap almost reached: ${e.ownerEmail}`,
  },
  "policy.model_violation": {
    level: "warning", cooldownMs: 6 * 60 * MIN, key: (e) => `policy.model_violation:${e.deviceId}:${e.detail.slice(0, 80)}`,
    title: (e) => `A model outside policy was used${e.ownerEmail ? ` by ${e.ownerEmail}` : ""}`,
  },
};

const STYLE: Record<Level, { color: string; label: string }> = {
  critical: { color: "Attention", label: "Action needed" },
  warning: { color: "Warning", label: "Heads up" },
  good: { color: "Good", label: "Resolved" },
};

export interface AlertSender {
  readonly enabled: boolean;
  /** Names of the connected channels, e.g. ["Teams", "Slack"]. */
  readonly channels: string[];
  handle(e: AuditEvent): void;
  sendTest(by: string): Promise<void>;
}

const when = (at: number, timeZone: string) => formatTime(at, timeZone);

/** Posts alert messages to one webhook, at most once per rule cooldown, retrying failed posts in order. */
abstract class WebhookAlerts implements AlertSender {
  abstract readonly name: string;
  private readonly lastSent = new Map<string, number>();
  private queue: Promise<void> = Promise.resolve();
  protected readonly webhookUrl: string | undefined;
  protected readonly dashboardUrl: string | undefined;
  protected readonly timeZone: string;

  constructor(webhookUrl: string | undefined, dashboardUrl: string | undefined, timeZone = "UTC") {
    this.webhookUrl = webhookUrl;
    this.dashboardUrl = dashboardUrl;
    this.timeZone = timeZone;
  }

  get enabled(): boolean {
    return Boolean(this.webhookUrl);
  }

  get channels(): string[] {
    return this.enabled ? [this.name] : [];
  }

  handle(e: AuditEvent): void {
    const rule = RULES[e.action];
    if (!rule || !this.webhookUrl) return;
    const key = rule.key?.(e) ?? `${e.action}:${e.accountEmail ?? ""}`;
    const now = Date.now();
    if (rule.cooldownMs > 0 && now - (this.lastSent.get(key) ?? 0) < rule.cooldownMs) return;
    this.lastSent.set(key, now);
    this.enqueue(this.format(rule.level, rule.title(e), e.detail, e.deviceName ? [["Device", e.deviceName]] : [], e.at));
  }

  async sendTest(by: string): Promise<void> {
    if (!this.webhookUrl) throw new Error(`${this.name} alerts are not set up`);
    await this.post(this.format("good", "Fleet alerts are connected", `Test alert sent by ${by}. Account problems will be posted in this channel.`, [], Date.now()));
  }

  protected abstract format(level: Level, title: string, detail: string, facts: Array<[string, string]>, at: number): unknown;

  /** Sends in order, retrying a failed post a few times; an alert is never allowed to break the hub. */
  private enqueue(payload: unknown): void {
    this.queue = this.queue.then(async () => {
      for (const delay of [0, 5_000, 30_000, 120_000]) {
        if (delay) await new Promise((r) => setTimeout(r, delay).unref?.());
        try { await this.post(payload); return; } catch (err) { log(`${this.name} alert failed: ${err instanceof Error ? err.message : err}`); }
      }
    });
  }

  private async post(payload: unknown): Promise<void> {
    const res = await fetch(this.webhookUrl!, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload), signal: AbortSignal.timeout(15_000),
    });
    if (!res.ok) throw new Error(`${this.name} webhook returned ${res.status}: ${(await res.text()).slice(0, 200)}`);
  }
}

/** Microsoft Teams through a Workflows webhook, as an Adaptive Card. */
export class TeamsAlerts extends WebhookAlerts {
  readonly name = "Teams";

  protected format(level: Level, title: string, detail: string, facts: Array<[string, string]>, at: number) {
    const style = STYLE[level];
    const body: unknown[] = [
      { type: "TextBlock", text: style.label, size: "Small", weight: "Bolder", color: style.color, spacing: "None" },
      { type: "TextBlock", text: title, size: "Medium", weight: "Bolder", wrap: true, spacing: "Small" },
      { type: "TextBlock", text: detail, wrap: true, spacing: "Small" },
      { type: "FactSet", spacing: "Small", facts: [...facts, ["Time", when(at, this.timeZone)]].map(([title, value]) => ({ title, value })) },
    ];
    return {
      type: "message",
      attachments: [{
        contentType: "application/vnd.microsoft.card.adaptive",
        content: {
          $schema: "http://adaptivecards.io/schemas/adaptive-card.json", type: "AdaptiveCard", version: "1.4",
          msteams: { width: "Full" }, body,
          ...(this.dashboardUrl ? { actions: [{ type: "Action.OpenUrl", title: "Open Fleet", url: this.dashboardUrl }] } : {}),
        },
      }],
    };
  }
}

const SLACK_ICON: Record<Level, string> = { critical: ":red_circle:", warning: ":large_yellow_circle:", good: ":large_green_circle:" };
/** Slack mrkdwn treats these three characters as markup. */
const slackEscape = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

/** Slack through an incoming webhook, as Block Kit. */
export class SlackAlerts extends WebhookAlerts {
  readonly name = "Slack";

  protected format(level: Level, title: string, detail: string, facts: Array<[string, string]>, at: number) {
    const context = [...facts, ["Time", when(at, this.timeZone)]].map(([k, v]) => `${k}: ${slackEscape(v!)}`).join("  ·  ");
    return {
      text: `${STYLE[level].label}: ${title}`,
      blocks: [
        { type: "section", text: { type: "mrkdwn", text: `${SLACK_ICON[level]} *${STYLE[level].label}*\n*${slackEscape(title)}*\n${slackEscape(detail)}` },
          ...(this.dashboardUrl ? { accessory: { type: "button", text: { type: "plain_text", text: "Open Fleet" }, url: this.dashboardUrl } } : {}) },
        { type: "context", elements: [{ type: "mrkdwn", text: context }] },
      ],
    };
  }
}

/** Sends every alert to each connected channel. */
export class Alerts implements AlertSender {
  private readonly senders: AlertSender[];

  constructor(senders: AlertSender[]) {
    this.senders = senders;
  }

  get enabled(): boolean {
    return this.senders.some((s) => s.enabled);
  }

  get channels(): string[] {
    return this.senders.flatMap((s) => s.channels);
  }

  handle(e: AuditEvent): void {
    for (const s of this.senders) s.handle(e);
  }

  async sendTest(by: string): Promise<void> {
    const on = this.senders.filter((s) => s.enabled);
    if (!on.length) throw new Error("No alert channel is set up (FLEET_TEAMS_WEBHOOK_URL or FLEET_SLACK_WEBHOOK_URL)");
    const failed = (await Promise.allSettled(on.map((s) => s.sendTest(by)))).flatMap((r) => (r.status === "rejected" ? [String(r.reason?.message ?? r.reason)] : []));
    if (failed.length) throw new Error(failed.join("; "));
  }
}
