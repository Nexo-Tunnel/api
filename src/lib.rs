pub mod api;
pub mod auth;
pub mod config;
pub mod db;
pub mod edge_client;
pub mod error;

use std::sync::{Arc, Mutex};

use axum::Router;
use serde::Serialize;
use sqlx::SqlitePool;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tower_http::services::{ServeDir, ServeFile};

use crate::auth::LoginLimiter;
use crate::config::Config;
use crate::db::TunnelRow;
use crate::edge_client::{DesiredTunnel, EdgeClient, EdgeHealth, EdgeTunnelStatus};

#[derive(Debug, Clone, Serialize, Default)]
pub struct EdgeView {
    pub online: bool,
    pub version: Option<String>,
    pub uptime_s: Option<u64>,
    pub last_sync_at: Option<i64>,
    pub last_error: Option<String>,
    pub agent_addr: Option<String>,
    pub public_host: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct TunnelStatusView {
    pub online: bool,
    pub connected_since: Option<u64>,
    pub connections: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub bind_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TunnelView {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub hostname: Option<String>,
    pub public_port: Option<u16>,
    pub target_host: String,
    pub target_port: u16,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
    pub status: TunnelStatusView,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Totals {
    pub tunnels: u64,
    pub online: u64,
    pub connections: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Overview {
    pub edge: EdgeView,
    pub tunnels: Vec<TunnelView>,
    pub totals: Totals,
    pub agent_image: String,
}

pub struct AppState {
    pub config: Config,
    pub db: SqlitePool,
    pub edge: EdgeClient,
    pub overview_tx: watch::Sender<Overview>,
    pub login_limiter: LoginLimiter,
    pub last_health: Mutex<Option<EdgeHealth>>,
    pub sync_mutex: tokio::sync::Mutex<()>,
}

pub fn public_host_from_agent_addr(addr: &str) -> Option<String> {
    let addr = addr.trim();
    if let Some(rest) = addr.strip_prefix('[') {
        return rest.split(']').next().map(|s| s.to_string());
    }
    addr.rsplit_once(':').map(|(host, _)| host.to_string())
}

pub fn view_from_row(row: &TunnelRow, status: Option<&EdgeTunnelStatus>) -> TunnelView {
    let status = match status {
        Some(s) => TunnelStatusView {
            online: s.online,
            connected_since: s.connected_since,
            connections: s.connections,
            bytes_tx: s.bytes_tx,
            bytes_rx: s.bytes_rx,
            bind_error: s.bind_error.clone(),
        },
        None => TunnelStatusView::default(),
    };
    TunnelView {
        id: row.id.clone(),
        name: row.name.clone(),
        protocol: row.protocol.clone(),
        hostname: row.hostname.clone(),
        public_port: row
            .public_port
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p != 0),
        target_host: row.target_host.clone(),
        target_port: row.target_port.clamp(0, u16::MAX as i64) as u16,
        enabled: row.enabled != 0,
        created_at: row.created_at,
        updated_at: row.updated_at,
        status,
    }
}

pub fn build_overview(
    rows: &[TunnelRow],
    statuses: Option<&[EdgeTunnelStatus]>,
    edge: EdgeView,
    agent_image: &str,
) -> Overview {
    let tunnels: Vec<TunnelView> = rows
        .iter()
        .map(|row| {
            let status = statuses.and_then(|list| list.iter().find(|s| s.id == row.id));
            view_from_row(row, status)
        })
        .collect();
    let totals = Totals {
        tunnels: tunnels.len() as u64,
        online: tunnels.iter().filter(|t| t.status.online).count() as u64,
        connections: tunnels.iter().map(|t| t.status.connections).sum(),
        bytes_tx: tunnels.iter().map(|t| t.status.bytes_tx).sum(),
        bytes_rx: tunnels.iter().map(|t| t.status.bytes_rx).sum(),
    };
    Overview {
        edge,
        tunnels,
        totals,
        agent_image: agent_image.to_string(),
    }
}

pub async fn init_state(config: Config) -> anyhow::Result<Arc<AppState>> {
    std::fs::create_dir_all(&config.data_dir)?;
    let db = db::connect(&config.data_dir.join("nexo.db")).await?;
    let edge = EdgeClient::new(
        config.edge_control_url.clone(),
        config.edge_control_secret.clone(),
    );
    let rows = db::list_tunnels(&db).await?;
    let initial = build_overview(
        &rows,
        None,
        EdgeView {
            last_error: Some("esperando conexión con el edge".into()),
            ..Default::default()
        },
        &config.agent_image,
    );
    let (overview_tx, _rx) = watch::channel(initial);
    Ok(Arc::new(AppState {
        config,
        db,
        edge,
        overview_tx,
        login_limiter: LoginLimiter::new(),
        last_health: Mutex::new(None),
        sync_mutex: tokio::sync::Mutex::new(()),
    }))
}

pub fn row_to_desired(row: &TunnelRow) -> DesiredTunnel {
    DesiredTunnel {
        id: row.id.clone(),
        token_hash: row.secret_hash.clone(),
        protocol: row.protocol.clone(),
        hostname: row.hostname.clone(),
        public_port: row
            .public_port
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p != 0),
        target_host: row.target_host.clone(),
        target_port: row.target_port.clamp(0, u16::MAX as i64) as u16,
        enabled: row.enabled != 0,
    }
}

pub async fn sync_once(state: &Arc<AppState>) {
    // Serialize the whole read-sync-publish cycle so a periodic sync that read
    // older rows can never overwrite a newer mutation response at the edge.
    let _sync_guard = state.sync_mutex.lock().await;
    let rows = match db::list_tunnels(&state.db).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = %e, "failed to load tunnels for sync");
            return;
        }
    };
    let desired: Vec<DesiredTunnel> = rows.iter().map(row_to_desired).collect();
    let now = db::now_unix();
    let health = state.edge.health().await;
    let sync = state.edge.sync(&desired).await;

    let mut edge_view = EdgeView {
        last_sync_at: Some(now),
        ..Default::default()
    };
    match (health, sync) {
        (Ok(health), Ok(statuses)) => {
            *state.last_health.lock().unwrap() = Some(health.clone());
            edge_view.online = true;
            edge_view.version = Some(health.version);
            edge_view.uptime_s = Some(health.uptime_s);
            edge_view.public_host = public_host_from_agent_addr(&health.agent_addr);
            edge_view.agent_addr = Some(health.agent_addr);
            let overview =
                build_overview(&rows, Some(&statuses), edge_view, &state.config.agent_image);
            state.overview_tx.send_replace(overview);
        }
        (health_result, sync_result) => {
            let error = health_result
                .err()
                .or_else(|| sync_result.err())
                .unwrap_or_default();
            edge_view.online = false;
            edge_view.last_error = Some(error);
            if let Some(health) = state.last_health.lock().unwrap().clone() {
                edge_view.version = Some(health.version);
                edge_view.public_host = public_host_from_agent_addr(&health.agent_addr);
                edge_view.agent_addr = Some(health.agent_addr);
            }
            let overview = build_overview(&rows, None, edge_view, &state.config.agent_image);
            state.overview_tx.send_replace(overview);
        }
    }
}

pub fn spawn_sync_loop(
    state: Arc<AppState>,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let interval = std::time::Duration::from_millis(state.config.edge_sync_interval_ms);
        loop {
            sync_once(&state).await;
            if tokio::time::timeout(interval, cancel.cancelled())
                .await
                .is_ok()
            {
                break;
            }
        }
    })
}

pub async fn create_admin(
    state: &Arc<AppState>,
    username: &str,
    password: &str,
) -> anyhow::Result<()> {
    let username = username.trim();
    anyhow::ensure!(
        !username.is_empty()
            && username.len() <= 32
            && username
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')),
        "invalid username (use letters, digits, . _ - up to 32 chars)"
    );
    anyhow::ensure!(
        password.chars().count() >= auth::MIN_PASSWORD_LEN,
        "password must be at least {} characters",
        auth::MIN_PASSWORD_LEN
    );
    anyhow::ensure!(
        db::get_user_by_username(&state.db, username)
            .await?
            .is_none(),
        "user already exists"
    );
    let user = db::UserRow {
        id: uuid::Uuid::new_v4().to_string(),
        username: username.to_string(),
        password_hash: auth::hash_password(password)?,
        created_at: db::now_unix(),
    };
    db::create_user(&state.db, &user).await?;
    db::add_audit(&state.db, "admin.create", username).await?;
    Ok(())
}

pub fn router(state: Arc<AppState>) -> Router {
    let index = state.config.web_dir.join("index.html");
    let serve_dir = ServeDir::new(state.config.web_dir.clone())
        .append_index_html_on_directories(true)
        .not_found_service(ServeFile::new(index));
    Router::new()
        .nest("/api", api::api_router(state))
        .fallback_service(serve_dir)
        .layer(axum::middleware::from_fn(api::csrf_guard))
        .layer(axum::middleware::from_fn(api::security_headers))
}

pub async fn serve(config: Config, cancel: CancellationToken) -> anyhow::Result<()> {
    let state = init_state(config).await?;
    let listener = tokio::net::TcpListener::bind(state.config.bind).await?;
    tracing::info!(bind = %state.config.bind, edge = %state.config.edge_control_url, "nexo-api listening");
    let sync_handle = spawn_sync_loop(state.clone(), cancel.clone());
    let app = router(state);
    let shutdown_cancel = cancel.clone();
    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move { shutdown_cancel.cancelled().await });
    let result = tokio::select! {
        res = server => res,
        _ = async {
            cancel.cancelled().await;
            // Do not let long-lived SSE streams block service restarts forever.
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        } => Ok(()),
    };
    result?;
    sync_handle.abort();
    Ok(())
}
