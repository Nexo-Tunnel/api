#!/usr/bin/env bash
# Runs on the control server as root.
# Expects /tmp/nexo-api (optionally /tmp/web.tar.gz with the dashboard build).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

id nexo >/dev/null 2>&1 || useradd --system --home-dir /var/lib/nexo --no-create-home --shell /usr/sbin/nologin nexo
install -d -m 750 -o root -g nexo /etc/nexo
install -d -m 750 -o nexo -g nexo /var/lib/nexo
install -d -m 755 /opt/nexo/web
if [ -f /tmp/web.tar.gz ]; then
  tar -xzf /tmp/web.tar.gz -C /opt/nexo/web
fi
chown -R nexo:nexo /var/lib/nexo /opt/nexo

install -m 755 /tmp/nexo-api /usr/local/bin/nexo-api

umask 077
SECRET="$(cat /etc/nexo/control_secret)"
cat > /etc/nexo/nexo-api.env <<EOF2
NEXO_BIND=0.0.0.0:8080
NEXO_DATA_DIR=/var/lib/nexo
NEXO_WEB_DIR=/opt/nexo/web
NEXO_EDGE_CONTROL_URL=http://10.200.0.1:7444
NEXO_EDGE_CONTROL_SECRET=${SECRET}
NEXO_SESSION_TTL_DAYS=7
NEXO_COOKIE_SECURE=false
NEXO_AGENT_IMAGE=ghcr.io/nexo-tunnel/agent:latest
NEXO_RANDOM_PORT_RANGE=20000-20050
NEXO_ALLOWED_TCP_PORTS=1883,8883,2101,2222,25565,32400,20000-20050
NEXO_ALLOWED_UDP_PORTS=19132,20000-20050
EOF2
chown root:nexo /etc/nexo/nexo-api.env
chmod 640 /etc/nexo/nexo-api.env

install -m 644 "$SCRIPT_DIR/nexo-api.service" /etc/systemd/system/nexo-api.service
systemctl daemon-reload
systemctl enable nexo-api
systemctl restart nexo-api
echo "nexo-api: $(systemctl is-active nexo-api)"
