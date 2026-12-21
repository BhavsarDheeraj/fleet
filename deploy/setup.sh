#!/usr/bin/env bash
# Fleet hub — server setup for Ubuntu 22.04/24.04 (Oracle Cloud or any VM).
#
# Safe on a shared VM:
#   - Node 24 is installed privately under /opt/claude-fleet/node (system node untouched)
#   - the hub runs as its own user `fleet`, bound to 127.0.0.1 only
#   - Caddy gets one site file in /etc/caddy/sites/; an existing Caddyfile is kept
#   - firewall: only 80/443 are added; nothing is removed
#
# Usage (as root, from the unpacked release directory):
#   sudo FLEET_DOMAIN=fleet.example.com ./deploy/setup.sh
# Re-running is safe: it updates the app and restarts the service.
set -euo pipefail

DOMAIN="${FLEET_DOMAIN:?set FLEET_DOMAIN, e.g. fleet.example.com}"
NODE_VERSION="${NODE_VERSION:-24.22.2}"
PORT="${FLEET_PORT:-8790}"
SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"

PREFIX=/opt/claude-fleet
APP=$PREFIX/app
NODE_DIR=$PREFIX/node
DATA=/var/lib/claude-fleet
ETC=/etc/claude-fleet

[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 1; }
say() { printf '\n==> %s\n' "$*"; }

say "packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl ca-certificates rsync debian-keyring debian-archive-keyring apt-transport-https gnupg iptables-persistent >/dev/null

mem_mb=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
if [ "$mem_mb" -lt 2048 ] && ! swapon --show | grep -q .; then
  say "swap (only ${mem_mb} MB RAM): 2G /swapfile"
  fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile
  grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

say "node $NODE_VERSION (private, $NODE_DIR)"
case "$(uname -m)" in
  aarch64|arm64) ARCH=arm64 ;;
  x86_64) ARCH=x64 ;;
  *) echo "unsupported arch $(uname -m)"; exit 1 ;;
esac
if [ "$("$NODE_DIR/bin/node" -v 2>/dev/null)" != "v$NODE_VERSION" ]; then
  tmp=$(mktemp -d)
  curl -fsSL "https://nodejs.org/dist/v$NODE_VERSION/node-v$NODE_VERSION-linux-$ARCH.tar.xz" -o "$tmp/node.tar.xz"
  rm -rf "$NODE_DIR" && mkdir -p "$NODE_DIR"
  tar -xJf "$tmp/node.tar.xz" -C "$NODE_DIR" --strip-components=1
  rm -rf "$tmp"
fi

say "user + directories"
id fleet >/dev/null 2>&1 || useradd --system --home-dir "$DATA" --shell /usr/sbin/nologin fleet
install -d -m 0755 "$PREFIX" "$APP"
install -d -m 0700 -o fleet -g fleet "$DATA"
install -d -m 0750 -o root -g fleet "$ETC"

# Moving an existing hub: FLEET_IMPORT_DIR holds its master.key plus fleet.db (or a pre-SQLite state.json).
# Imported only into an empty data dir, never over live data. Stop the old hub first.
if [ -n "${FLEET_IMPORT_DIR:-}" ] && [ ! -f "$DATA/state.json" ] && [ ! -f "$DATA/fleet.db" ]; then
  say "importing hub data from $FLEET_IMPORT_DIR"
  [ -f "$FLEET_IMPORT_DIR/master.key" ] || { echo "need master.key"; exit 1; }
  if [ -f "$FLEET_IMPORT_DIR/fleet.db" ]; then src="$FLEET_IMPORT_DIR/fleet.db"
  elif [ -f "$FLEET_IMPORT_DIR/state.json" ]; then src="$FLEET_IMPORT_DIR/state.json"
  else echo "need fleet.db or state.json"; exit 1; fi
  install -m 0600 -o fleet -g fleet "$src" "$FLEET_IMPORT_DIR/master.key" "$DATA/"
fi

say "app -> $APP"
rsync -a --delete --exclude node_modules --exclude .git --exclude .env --exclude data \
  "$SRC_DIR/package.json" "$SRC_DIR/src" "$SRC_DIR/public" "$APP/"
chown -R root:root "$APP"

if [ ! -f "$ETC/env" ]; then
  say "writing $ETC/env template; open https://$DOMAIN to create the superadmin"
  cat > "$ETC/env" <<EOF
HOST=127.0.0.1
PORT=$PORT
FLEET_DATA_DIR=$DATA
FLEET_PUBLIC_URL=https://$DOMAIN
FLEET_TRUST_PROXY=1
FLEET_SLACK_WEBHOOK_URL=
FLEET_TEAMS_WEBHOOK_URL=
FLEET_TIMEZONE=UTC
EOF
fi
chown root:fleet "$ETC/env"; chmod 0640 "$ETC/env"

say "systemd service"
cat > /etc/systemd/system/claude-fleet.service <<EOF
[Unit]
Description=Fleet hub
After=network-online.target
Wants=network-online.target

[Service]
User=fleet
Group=fleet
WorkingDirectory=$APP
EnvironmentFile=$ETC/env
ExecStart=$NODE_DIR/bin/node src/hub/main.ts
Restart=always
RestartSec=3
# hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
ReadWritePaths=$DATA
UMask=0077

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable claude-fleet >/dev/null 2>&1
systemctl restart claude-fleet

say "caddy (HTTPS, auto-renew)"
if ! command -v caddy >/dev/null; then
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
  apt-get update -qq && apt-get install -y -qq caddy >/dev/null
fi
install -d /etc/caddy/sites
grep -q '^import /etc/caddy/sites/\*' /etc/caddy/Caddyfile 2>/dev/null || {
  # keep whatever is there; replace only the stock placeholder site
  if grep -q 'Set this path to your site' /etc/caddy/Caddyfile 2>/dev/null; then : > /etc/caddy/Caddyfile; fi
  printf '\nimport /etc/caddy/sites/*.caddy\n' >> /etc/caddy/Caddyfile
}
cat > /etc/caddy/sites/claude-fleet.caddy <<EOF
$DOMAIN {
	encode zstd gzip
	header {
		Referrer-Policy strict-origin-when-cross-origin
		-Server
	}
	reverse_proxy 127.0.0.1:$PORT
}
EOF
caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
systemctl enable caddy >/dev/null 2>&1
systemctl reload caddy 2>/dev/null || systemctl restart caddy

say "host firewall: allow 80/443"
# Oracle images end INPUT with a REJECT, so insert near the top; images with an
# empty ACCEPT-policy chain (Azure, most clouds) need nothing — the cloud firewall applies.
nrules=$(iptables -S INPUT | grep -c '^-A' || true)
for p in 80 443; do
  [ "$nrules" -eq 0 ] && break
  iptables -C INPUT -p tcp --dport $p -m state --state NEW -j ACCEPT 2>/dev/null ||
    iptables -I INPUT $(( nrules < 5 ? 1 : 5 )) -p tcp --dport $p -m state --state NEW -j ACCEPT
done
netfilter-persistent save >/dev/null 2>&1 || true

say "nightly backup (encrypted database; master key NOT included)"
cat > /usr/local/sbin/claude-fleet-backup <<'EOF'
#!/usr/bin/env bash
# Takes a consistent online copy of fleet.db (SQLite VACUUM INTO; tokens inside stay AES-encrypted)
# into /var/backups/claude-fleet, keeps 14 days, and uploads to Object Storage if
# /etc/claude-fleet/backup-url is set (a write-only pre-authenticated request URL ending in /o/).
set -euo pipefail
data=/var/lib/claude-fleet
dst=/var/backups/claude-fleet
[ -f "$data/fleet.db" ] || exit 0
install -d -m 0700 -o fleet -g fleet "$dst"
f="$dst/fleet-$(date -u +%Y%m%dT%H%M%SZ).db"
runuser -u fleet -- /opt/claude-fleet/node/bin/node /opt/claude-fleet/app/src/hub/backup.ts "$data" "$f" >/dev/null
find "$dst" \( -name 'fleet-*.db' -o -name 'state-*.json' \) -mtime +14 -delete
if [ -s /etc/claude-fleet/backup-url ]; then
  curl -fsS -T "$f" "$(cat /etc/claude-fleet/backup-url)$(basename "$f")" >/dev/null
fi
EOF
chmod 0750 /usr/local/sbin/claude-fleet-backup
cat > /etc/cron.d/claude-fleet <<'EOF'
17 3 * * * root /usr/local/sbin/claude-fleet-backup
EOF

say "health"
for i in $(seq 1 20); do
  curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && { echo "hub: ok"; break; }
  sleep 1
  [ "$i" = 20 ] && { echo "hub not healthy:"; journalctl -u claude-fleet -n 30 --no-pager; exit 1; }
done
echo "done. https://$DOMAIN (certificate is issued once DNS points here)"
