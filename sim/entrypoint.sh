#!/bin/sh
# Enroll once (code passed via ENROLL_CODE), then run the agent and the probe side by side.
set -e
if [ ! -f "$HOME/.claude-fleet/agent.json" ]; then
  node /opt/sim/agent.mjs enroll --hub "$HUB_URL" --name "$DEVICE_NAME" "$ENROLL_CODE"
fi
FLEET_NO_SELF_UPDATE=1 node /opt/sim/agent.mjs run >> "$HOME/agent.log" 2>&1 &
exec node /opt/sim/probe.mjs
