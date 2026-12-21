import { homedir } from "node:os";
import { join } from "node:path";
import { TeamsAlerts } from "./alerts.ts";
import { Engine, log } from "./engine.ts";
import { startServer } from "./server.ts";
import { Store } from "./store.ts";

const dataDir = process.env.FLEET_DATA_DIR ?? join(homedir(), ".claude-fleet", "hub");
const port = Number(process.env.PORT ?? 8787);
const host = process.env.HOST ?? "0.0.0.0";

const store = new Store(dataDir);
const alerts = new TeamsAlerts(process.env.FLEET_TEAMS_WEBHOOK_URL?.trim() || undefined, process.env.FLEET_PUBLIC_URL);
store.onAudit = (e) => alerts.handle(e);
const engine = new Engine(store);
engine.start();
const publicUrl = process.env.FLEET_PUBLIC_URL;
const server = startServer(store, engine, {
  port,
  host,
  publicUrl,
  trustProxy: process.env.FLEET_TRUST_PROXY === "1",
  alerts,
});
log(alerts.enabled ? "Teams alerts enabled" : "Teams alerts off (set FLEET_TEAMS_WEBHOOK_URL)");

const shutdown = () => {
  engine.stop();
  store.close();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 2000).unref();
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
