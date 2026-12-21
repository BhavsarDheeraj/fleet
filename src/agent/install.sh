#!/bin/sh
# Installs the Fleet agent on this device and enrolls it with the hub.
# Usage: curl -fsSL __HUB_URL__/install.sh | sh -s -- <ENROLL-CODE> [device name]
set -eu
HUB="__HUB_URL__"
CODE="${1:-}"
NAME="${2:-}"
DIR="${FLEET_AGENT_DIR:-$HOME/.claude-fleet}"

if [ -z "$CODE" ]; then
  echo "Usage: curl -fsSL $HUB/install.sh | sh -s -- <ENROLL-CODE> [device name]" >&2
  exit 1
fi
if ! command -v node >/dev/null 2>&1; then
  echo "Node.js 18+ is required (macOS: brew install node)." >&2
  exit 1
fi
if [ "$(node -p 'process.versions.node.split(".")[0]')" -lt 18 ]; then
  echo "Node.js 18+ is required; found $(node --version)." >&2
  exit 1
fi

mkdir -p "$DIR" && chmod 700 "$DIR"
curl -fsSL "$HUB/agent.mjs" -o "$DIR/agent.mjs"
if [ -n "$NAME" ]; then
  node "$DIR/agent.mjs" enroll --hub "$HUB" "$CODE" --name "$NAME"
else
  node "$DIR/agent.mjs" enroll --hub "$HUB" "$CODE"
fi
node "$DIR/agent.mjs" install-service
echo "Done. This device now gets its Claude account from $HUB"
