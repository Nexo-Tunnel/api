# nexo-api

Control plane API for [Nexo](../README.md): users and sessions, tunnel CRUD,
token rotation, edge synchronization and live status stream (SSE). Built with
Rust (`axum`, `sqlx` + SQLite, Argon2id).

The dashboard is a separate container (`ghcr.io/nexo-tunnel/dashboard`) running
a Next.js server that proxies `/api/*` to this API. The API can optionally
serve a static dashboard build from `NEXO_WEB_DIR` for non-container setups.

## Running

```bash
docker run -d --name nexo-api \
  -p 8080:8080 \
  -v nexo-data:/var/lib/nexo \
  -e NEXO_EDGE_CONTROL_URL=http://10.200.0.1:7444 \
  -e NEXO_EDGE_CONTROL_SECRET='<64-hex-secret>' \
  -e NEXO_RANDOM_PORT_RANGE=20000-20050 \
  -e NEXO_ALLOWED_TCP_PORTS='1883,8883,2101,2222,25565,32400,20000-20050' \
  -e NEXO_ALLOWED_UDP_PORTS='19132,20000-20050' \
  ghcr.io/nexo-tunnel/api:latest

docker exec -it nexo-api nexo-api create-admin admin
```

Environment variables:

| Variable | Default | Description |
|---|---|---|
| `NEXO_BIND` | `0.0.0.0:8080` | API/dashboard bind address |
| `NEXO_DATA_DIR` | `/var/lib/nexo` | SQLite data directory |
| `NEXO_WEB_DIR` | `/opt/nexo/web` | Optional static dashboard directory |
| `NEXO_EDGE_CONTROL_URL` | `http://10.200.0.1:7444` | Internal edge API |
| `NEXO_EDGE_CONTROL_SECRET` | required | Edge bearer secret |
| `NEXO_SESSION_TTL_DAYS` | `7` | Session lifetime |
| `NEXO_COOKIE_SECURE` | `false` | Set `true` behind HTTPS |
| `NEXO_AGENT_IMAGE` | `ghcr.io/nexo-tunnel/agent:latest` | Image shown in dashboard snippets |
| `NEXO_EDGE_SYNC_MS` | `2000` | Edge sync interval |
| `NEXO_RANDOM_PORT_RANGE` | `20000-20050` | Random public port range |
| `NEXO_ALLOWED_TCP_PORTS` | unset | Comma-separated ports/ranges |
| `NEXO_ALLOWED_UDP_PORTS` | unset | Comma-separated ports/ranges |

`deploy/` contains the systemd unit, environment template and install script
for non-container deployments.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
docker build -t nexo-api:latest .
```
