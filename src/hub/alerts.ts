// Posts account and fleet problems to a Microsoft Teams channel through a Teams "Workflows" webhook
// (Teams channel → ⋯ → Workflows → "Send webhook alerts to a channel"). Only audit events listed in RULES
// are sent; each kind of alert is sent at most once per cooldown so a flapping account can't flood the channel.
import type { AuditEvent } from "./types.ts";
import { log } from "./engine.ts";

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
};

const STYLE: Record<Level, { color: string; label: string }> = {
  critical: { color: "Attention", label: "Action needed" },
  warning: { color: "Warning", label: "Heads up" },
  good: { color: "Good", label: "Resolved" },
};

export interface AlertSender {
  readonly enabled: boolean;
  handle(e: AuditEvent): void;
  sendTest(by: string): Promise<void>;
}

export class TeamsAlerts implements AlertSender {
  private readonly lastSent = new Map<string, number>();
  private queue: Promise<void> = Promise.resolve();

  private readonly webhookUrl: string | undefined;
  private readonly dashboardUrl: string | undefined;

  constructor(webhookUrl: string | undefined, dashboardUrl: string | undefined) {
    this.webhookUrl = webhookUrl;
    this.dashboardUrl = dashboardUrl;
  }

  get enabled(): boolean {
    return Boolean(this.webhookUrl);
  }

  handle(e: AuditEvent): void {
    const rule = RULES[e.action];
    if (!rule || !this.webhookUrl) return;
    const key = rule.key?.(e) ?? `${e.action}:${e.accountEmail ?? ""}`;
    const now = Date.now();
    if (rule.cooldownMs > 0 && now - (this.lastSent.get(key) ?? 0) < rule.cooldownMs) return;
    this.lastSent.set(key, now);
    this.enqueue(this.card(rule.level, rule.title(e), e.detail, e.deviceName ? [["Device", e.deviceName]] : [], e.at));
  }

  async sendTest(by: string): Promise<void> {
    if (!this.webhookUrl) throw new Error("Teams alerts are not set up (FLEET_TEAMS_WEBHOOK_URL is empty)");
    await this.post(this.card("good", "Fleet alerts are connected", `Test alert sent by ${by}. Account problems will be posted in this channel.`, [], Date.now()));
  }

  private card(level: Level, title: string, detail: string, facts: Array<[string, string]>, at: number) {
    const style = STYLE[level];
    const body: unknown[] = [
      { type: "TextBlock", text: style.label, size: "Small", weight: "Bolder", color: style.color, spacing: "None" },
      { type: "TextBlock", text: title, size: "Medium", weight: "Bolder", wrap: true, spacing: "Small" },
      { type: "TextBlock", text: detail, wrap: true, spacing: "Small" },
      {
        type: "FactSet", spacing: "Small",
        facts: [...facts, ["Time", new Date(at).toLocaleString("en-IN", { timeZone: "Asia/Kolkata", dateStyle: "medium", timeStyle: "short" }) + " IST"]]
          .map(([title, value]) => ({ title, value })),
      },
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

  /** Sends in order, retrying a failed post a few times; an alert is never allowed to break the hub. */
  private enqueue(payload: unknown): void {
    this.queue = this.queue.then(async () => {
      for (const delay of [0, 5_000, 30_000, 120_000]) {
        if (delay) await new Promise((r) => setTimeout(r, delay).unref?.());
        try { await this.post(payload); return; } catch (err) { log(`Teams alert failed: ${err instanceof Error ? err.message : err}`); }
      }
    });
  }

  private async post(payload: unknown): Promise<void> {
    const res = await fetch(this.webhookUrl!, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload), signal: AbortSignal.timeout(15_000),
    });
    if (!res.ok) throw new Error(`Teams webhook returned ${res.status}: ${(await res.text()).slice(0, 200)}`);
  }
}
