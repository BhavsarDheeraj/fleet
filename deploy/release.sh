#!/usr/bin/env bash
# Fleet — install a release from a tar.gz on stdin, restart, health-check, roll back on failure.
# Installed at /opt/claude-fleet/bin/release and run only via the CI deploy key's forced command:
#   tar czf - src public package.json | ssh deploy@vm   (the key can do nothing else)
set -euo pipefail
APP=/opt/claude-fleet/app
PREV=/opt/claude-fleet/app.prev
NEW=$(mktemp -d /opt/claude-fleet/app.new.XXXX)
trap 'rm -rf "$NEW"' EXIT

tar xzf - -C "$NEW" --no-same-owner
[ -f "$NEW/src/hub/main.ts" ] || { echo "release is missing src/hub/main.ts"; exit 1; }

healthy() {
  for _ in $(seq 1 20); do
    curl -fsS -m 3 http://127.0.0.1:8790/healthz >/dev/null 2>&1 && return 0
    sleep 1
  done
  return 1
}

rm -rf "$PREV"; cp -a "$APP" "$PREV"
rsync -a --delete "$NEW/" "$APP/"
chown -R root:root "$APP"; chmod -R a+rX "$APP"
systemctl restart claude-fleet
if healthy; then
  echo "deployed $(cat "$APP/RELEASE" 2>/dev/null || echo unknown) — hub healthy"
else
  echo "hub unhealthy after deploy; rolling back"
  journalctl -u claude-fleet -n 30 --no-pager || true
  rsync -a --delete "$PREV/" "$APP/"
  systemctl restart claude-fleet
  healthy && echo "rolled back; previous release healthy" || echo "rollback also unhealthy!"
  exit 1
fi
