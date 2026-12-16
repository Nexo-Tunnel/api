use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, FromRequestParts, Path, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures::StreamExt;
use nexo_proto::{TokenPayload, encode_token, generate_secret, hash_secret, validate_host};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::{
    SESSION_COOKIE, new_session_token, parse_cookie, session_cookie, sha256_hex, verify_password,
};
use crate::db::{self, TunnelRow};
use crate::edge_client::EdgeHealth;
use crate::error::ApiError;
use crate::{AppState, Overview, public_host_from_agent_addr, sync_once, view_from_row};

pub struct AuthUser {
    pub id: String,
    pub username: String,
}

impl FromRequestParts<Arc<AppState>> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let cookie_header = parts
            .headers
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let token = parse_cookie(cookie_header, SESSION_COOKIE).ok_or(ApiError::Unauthorized)?;
        let hash = sha256_hex(token.as_bytes());
        let now = db::now_unix();
        let session = db::get_session(&state.db, &hash)
            .await?
            .ok_or(ApiError::Unauthorized)?;
        if session.expires_at <= now {
            let _ = db::delete_session(&state.db, &hash).await;
            return Err(ApiError::Unauthorized);
        }
        let ttl = (state.config.session_ttl_days as i64) * 86_400;
        if session.expires_at - now < ttl / 2 {
            let _ = db::update_session_expiry(&state.db, &hash, now + ttl).await;
        }
        let user = db::get_user_by_id(&state.db, &session.user_id)
            .await?
            .ok_or(ApiError::Unauthorized)?;
        Ok(AuthUser {
            id: user.id,
            username: user.username,
        })
    }
}

pub fn api_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/auth/login", post(login))
        .route("/auth/logout", post(logout))
        .route("/auth/change-password", post(change_password))
        .route("/me", get(me))
        .route("/overview", get(overview))
        .route("/events", get(events))
        .route("/tunnels", get(list_tunnels).post(create_tunnel))
        .route("/tunnels/{id}", patch(update_tunnel).delete(delete_tunnel))
        .route("/tunnels/{id}/rotate-token", post(rotate_token))
        .route("/audit", get(audit))
        .fallback(api_not_found)
        .with_state(state)
}

async fn api_not_found() -> ApiError {
    ApiError::NotFound
}

pub async fn csrf_guard(req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let is_mutation = matches!(
        method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );
    if is_mutation && req.uri().path() != "/api/auth/login" {
        let headers = req.headers();
        // Behind the dashboard's Next.js proxy the upstream Host is the API
        // address, while X-Forwarded-Host keeps the browser-facing host.
        let host = headers
            .get("x-forwarded-host")
            .or_else(|| headers.get(header::HOST))
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let host = host.split(',').next().unwrap_or(host).trim();
        if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            let origin_host = origin
                .split_once("://")
                .map(|(_, rest)| rest.trim_end_matches('/'))
                .unwrap_or("");
            if host.is_empty() || origin_host != host {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": "invalid origin" })),
                )
                    .into_response();
            }
        }
        if let Some(site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
            && site != "same-origin"
            && site != "none"
        {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "cross-site request rejected" })),
            )
                .into_response();
        }
    }
    next.run(req).await
}

const CSP: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

pub async fn security_headers(req: Request, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/api");
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert("content-security-policy", HeaderValue::from_static(CSP));
    if is_api {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

#[derive(Serialize, Deserialize)]
struct MeResponse {
    id: String,
    username: String,
}

fn client_key(username: &str, addr: SocketAddr) -> String {
    format!("{}:{}", username.trim().to_ascii_lowercase(), addr.ip())
}

async fn login(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(req): Json<LoginReq>,
) -> Result<Response, ApiError> {
    let username = req.username.trim();
    if username.is_empty() || username.len() > 64 || req.password.len() > 512 {
        return Err(ApiError::BadRequest("credenciales inválidas".into()));
    }
    let key = client_key(username, addr);
    if state.login_limiter.is_limited(&key) {
        return Err(ApiError::TooManyRequests(
            "demasiados intentos, probá más tarde".into(),
        ));
    }

    let user = db::get_user_by_username(&state.db, username).await?;
    let password = req.password.clone();
    let hash_to_check = user.as_ref().map(|u| u.password_hash.clone());
    let valid = tokio::task::spawn_blocking(move || match hash_to_check {
        Some(hash) => verify_password(&password, &hash),
        None => {
            static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
            let dummy = DUMMY.get_or_init(|| {
                crate::auth::hash_password("nexo-dummy-password-value")
                    .unwrap_or_else(|_| "!".into())
            });
            let _ = verify_password(&password, dummy);
            false
        }
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?;
    let Some(user) = user.filter(|_| valid) else {
        state.login_limiter.record_failure(&key);
        let _ = db::add_audit(&state.db, "login.failed", username).await;
        return Err(ApiError::Unauthorized);
    };
    state.login_limiter.clear(&key);

    let session_token = new_session_token().map_err(ApiError::Internal)?;
    let now = db::now_unix();
    let ttl = (state.config.session_ttl_days as i64) * 86_400;
    db::create_session(
        &state.db,
        &sha256_hex(session_token.as_bytes()),
        &user.id,
        now,
        now + ttl,
    )
    .await?;
    db::purge_expired_sessions(&state.db, now).await.ok();
    db::add_audit(&state.db, "login", &user.username).await.ok();
    let cookie = session_cookie(&session_token, ttl, state.config.cookie_secure);
    let mut response = Json(MeResponse {
        id: user.id,
        username: user.username,
    })
    .into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|e| ApiError::Internal(e.into()))?,
    );
    Ok(response)
}

async fn logout(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    headers: axum::http::HeaderMap,
) -> Result<Response, ApiError> {
    let cookie_header = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if let Some(token) = parse_cookie(cookie_header, SESSION_COOKIE) {
        let hash = sha256_hex(token.as_bytes());
        db::delete_session(&state.db, &hash).await?;
    }
    let clear = session_cookie("", 0, state.config.cookie_secure);
    let mut response = Json(serde_json::json!({ "ok": true })).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&clear).map_err(|e| ApiError::Internal(e.into()))?,
    );
    Ok(response)
}

#[derive(Deserialize)]
struct ChangePasswordReq {
    current_password: String,
    new_password: String,
}

async fn change_password(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: axum::http::HeaderMap,
    Json(req): Json<ChangePasswordReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let new_len = req.new_password.chars().count();
    if new_len < crate::auth::MIN_PASSWORD_LEN {
        return Err(ApiError::BadRequest(format!(
            "La nueva contraseña debe tener al menos {} caracteres",
            crate::auth::MIN_PASSWORD_LEN
        )));
    }
    if req.new_password.len() > 512 || req.current_password.len() > 512 {
        return Err(ApiError::BadRequest("contraseña demasiado larga".into()));
    }
    let user_row = db::get_user_by_id(&state.db, &user.id)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let current = req.current_password.clone();
    let stored_hash = user_row.password_hash.clone();
    let valid = tokio::task::spawn_blocking(move || verify_password(&current, &stored_hash))
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    if !valid {
        return Err(ApiError::BadRequest(
            "La contraseña actual no es correcta".into(),
        ));
    }
    let new_password = req.new_password.clone();
    let new_hash = tokio::task::spawn_blocking(move || crate::auth::hash_password(&new_password))
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .map_err(ApiError::Internal)?;
    db::update_user_password(&state.db, &user.id, &new_hash).await?;

    let cookie_header = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if let Some(token) = parse_cookie(cookie_header, SESSION_COOKIE) {
        let keep_hash = sha256_hex(token.as_bytes());
        db::delete_user_sessions_except(&state.db, &user.id, &keep_hash).await?;
    }
    db::add_audit(&state.db, "password.change", &user.username)
        .await
        .ok();
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn me(_user: AuthUser) -> Json<MeResponse> {
    Json(MeResponse {
        id: _user.id,
        username: _user.username,
    })
}

async fn overview(State(state): State<Arc<AppState>>, _user: AuthUser) -> Json<Overview> {
    Json(state.overview_tx.borrow().clone())
}

async fn list_tunnels(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
) -> Json<Vec<crate::TunnelView>> {
    Json(state.overview_tx.borrow().tunnels.clone())
}

fn validate_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(|c| c.is_control()) {
        return Err(ApiError::BadRequest(
            "nombre inválido: usá entre 1 y 64 caracteres".into(),
        ));
    }
    Ok(name.to_string())
}

fn validate_target(host: &str, port: u16) -> Result<(String, u16), ApiError> {
    let host = host.trim().to_ascii_lowercase();
    validate_host(&host).map_err(|_| {
        ApiError::BadRequest("host destino inválido: sin esquema, ruta ni espacios".into())
    })?;
    if port == 0 {
        return Err(ApiError::BadRequest(
            "puerto destino inválido: debe ser 1-65535".into(),
        ));
    }
    Ok((host, port))
}

fn map_hostname_conflict(error: sqlx::Error) -> ApiError {
    let message = error.to_string();
    if message.contains("tunnels.hostname") {
        ApiError::BadRequest("Ya existe un túnel con ese hostname público".into())
    } else if message.contains("tunnels.protocol") || message.contains("tunnels.public_port") {
        ApiError::BadRequest("Ya existe un túnel con ese puerto público para ese protocolo".into())
    } else {
        ApiError::from(error)
    }
}

fn parse_protocol(value: Option<&str>) -> Result<String, ApiError> {
    match value.unwrap_or("http").trim().to_ascii_lowercase().as_str() {
        "http" => Ok("http".into()),
        "tcp" => Ok("tcp".into()),
        "udp" => Ok("udp".into()),
        _ => Err(ApiError::BadRequest(
            "protocolo inválido: usá http, tcp o udp".into(),
        )),
    }
}

fn validate_public_hostname(raw: &str) -> Result<String, ApiError> {
    let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 || !host.contains('.') {
        return Err(ApiError::BadRequest(
            "hostname público inválido: usá un dominio completo, por ejemplo app.midominio.com"
                .into(),
        ));
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Err(ApiError::BadRequest(
            "hostname público inválido: debe ser un nombre de dominio, no una IP".into(),
        ));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(ApiError::BadRequest(
                "hostname público inválido: revisá las etiquetas del dominio".into(),
            ));
        }
    }
    Ok(host)
}

fn ensure_port_allowed(state: &AppState, protocol: &str, port: u16) -> Result<(), ApiError> {
    let set = match protocol {
        "tcp" => state.config.allowed_tcp_ports.as_ref(),
        "udp" => state.config.allowed_udp_ports.as_ref(),
        _ => None,
    };
    if let Some(set) = set
        && !set.contains(port)
    {
        return Err(ApiError::BadRequest(format!(
            "El puerto {protocol} {port} no está permitido por el firewall de la VPS. Permitidos: {}. Dejalo vacío para uno aleatorio o elegí uno de la lista.",
            set.describe()
        )));
    }
    Ok(())
}

async fn ensure_port_free(
    state: &Arc<AppState>,
    protocol: &str,
    port: u16,
    exclude_id: Option<&str>,
) -> Result<(), ApiError> {
    if let Some(existing) =
        db::get_tunnel_by_protocol_port(&state.db, protocol, port as i64).await?
    {
        if exclude_id != Some(existing.id.as_str()) {
            return Err(ApiError::BadRequest(format!(
                "El puerto {protocol} {port} ya está asignado a otro túnel. Elegí otro."
            )));
        }
        return Ok(());
    }
    let available = state.edge.check_port(protocol, port).await.map_err(|e| {
        ApiError::ServiceUnavailable(format!("no se pudo verificar el puerto en el edge: {e}"))
    })?;
    if !available {
        return Err(ApiError::BadRequest(format!(
            "El puerto {protocol} {port} está ocupado en la VPS. Elegí otro."
        )));
    }
    Ok(())
}

async fn allocate_random_port(state: &Arc<AppState>, protocol: &str) -> Result<u16, ApiError> {
    let (min, max) = state.config.random_port_range;
    let span = u32::from(max - min) + 1;
    for _ in 0..40 {
        let bytes = crate::auth::generate_bytes::<2>()
            .map_err(|e| ApiError::Internal(anyhow::anyhow!("rng failed: {e}")))?;
        let port = min + (u32::from(u16::from_le_bytes(bytes)) % span) as u16;
        ensure_port_allowed(state, protocol, port)?;
        if db::get_tunnel_by_protocol_port(&state.db, protocol, port as i64)
            .await?
            .is_some()
        {
            continue;
        }
        match state.edge.check_port(protocol, port).await {
            Ok(true) => return Ok(port),
            Ok(false) => continue,
            Err(e) => {
                return Err(ApiError::ServiceUnavailable(format!(
                    "no se pudo consultar el edge para asignar un puerto: {e}"
                )));
            }
        }
    }
    Err(ApiError::ServiceUnavailable(
        "no se encontró un puerto libre; probá de nuevo o elegí uno manual".into(),
    ))
}

fn build_token(health: &EdgeHealth, id: &str, secret: &[u8; 32]) -> String {
    encode_token(&TokenPayload {
        v: 1,
        e: health.agent_addr.clone(),
        id: id.to_string(),
        s: URL_SAFE_NO_PAD.encode(secret),
        p: health.cert_pin.clone(),
    })
}

fn current_view(state: &AppState, id: &str, row: &TunnelRow) -> crate::TunnelView {
    state
        .overview_tx
        .borrow()
        .tunnels
        .iter()
        .find(|t| t.id == id)
        .cloned()
        .unwrap_or_else(|| view_from_row(row, None))
}

#[derive(Deserialize)]
struct CreateTunnelReq {
    name: String,
    protocol: Option<String>,
    hostname: Option<String>,
    public_port: Option<u16>,
    target_host: String,
    target_port: u16,
}

#[derive(Serialize)]
struct CreateTunnelResp {
    tunnel: crate::TunnelView,
    token: String,
    agent_image: String,
    public_host: String,
}

async fn create_tunnel(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Json(req): Json<CreateTunnelReq>,
) -> Result<Response, ApiError> {
    let name = validate_name(&req.name)?;
    let protocol = parse_protocol(req.protocol.as_deref())?;
    let (target_host, target_port) = validate_target(&req.target_host, req.target_port)?;

    let (hostname, public_port) = if protocol == "http" {
        if req.public_port.is_some() {
            return Err(ApiError::BadRequest(
                "un túnel HTTP/HTTPS no usa puerto público: usá hostname".into(),
            ));
        }
        let raw_hostname = req.hostname.unwrap_or_default();
        let hostname = validate_public_hostname(&raw_hostname)?;
        if db::get_tunnel_by_hostname(&state.db, &hostname)
            .await?
            .is_some()
        {
            return Err(ApiError::BadRequest(
                "Ya existe un túnel con ese hostname público".into(),
            ));
        }
        (Some(hostname), None)
    } else {
        if req
            .hostname
            .as_deref()
            .is_some_and(|h| !h.trim().is_empty())
        {
            return Err(ApiError::BadRequest(
                "un túnel TCP/UDP no usa hostname: usá puerto público".into(),
            ));
        }
        let port = match req.public_port {
            Some(0) => {
                return Err(ApiError::BadRequest(
                    "puerto público inválido: usá un número entre 1 y 65535".into(),
                ));
            }
            Some(port) => {
                ensure_port_allowed(&state, &protocol, port)?;
                ensure_port_free(&state, &protocol, port, None).await?;
                port
            }
            None => allocate_random_port(&state, &protocol).await?,
        };
        (None, Some(port as i64))
    };

    let health = state
        .edge
        .health()
        .await
        .map_err(|e| ApiError::ServiceUnavailable(format!("edge no disponible: {e}")))?;
    let id = Uuid::new_v4().to_string();
    let secret =
        generate_secret().map_err(|e| ApiError::Internal(anyhow::anyhow!("rng failed: {e}")))?;
    let now = db::now_unix();
    let row = TunnelRow {
        id: id.clone(),
        name,
        protocol,
        hostname,
        public_port,
        target_host,
        target_port: target_port as i64,
        secret_hash: hash_secret(&secret),
        enabled: 1,
        created_at: now,
        updated_at: now,
    };
    db::insert_tunnel(&state.db, &row)
        .await
        .map_err(map_hostname_conflict)?;
    db::add_audit(
        &state.db,
        "tunnel.create",
        &format!(
            "{} ({}) {} {} -> {}:{}",
            row.name,
            row.id,
            row.protocol,
            row.hostname
                .clone()
                .or_else(|| row.public_port.map(|p| p.to_string()))
                .unwrap_or_default(),
            row.target_host,
            row.target_port
        ),
    )
    .await
    .ok();
    sync_once(&state).await;
    let token = build_token(&health, &id, &secret);
    let tunnel = current_view(&state, &id, &row);
    let public_host = public_host_from_agent_addr(&health.agent_addr).unwrap_or_default();
    Ok((
        StatusCode::CREATED,
        Json(CreateTunnelResp {
            tunnel,
            token,
            agent_image: state.config.agent_image.clone(),
            public_host,
        }),
    )
        .into_response())
}

#[derive(Deserialize)]
struct UpdateTunnelReq {
    name: Option<String>,
    protocol: Option<String>,
    hostname: Option<String>,
    public_port: Option<u16>,
    target_host: Option<String>,
    target_port: Option<u16>,
    enabled: Option<bool>,
}

async fn update_tunnel(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(id): Path<String>,
    Json(req): Json<UpdateTunnelReq>,
) -> Result<Json<crate::TunnelView>, ApiError> {
    let mut row = db::get_tunnel(&state.db, &id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if let Some(name) = req.name {
        row.name = validate_name(&name)?;
    }
    if let Some(protocol) = req.protocol
        && parse_protocol(Some(&protocol))? != row.protocol
    {
        return Err(ApiError::BadRequest(
            "el protocolo de un túnel no se puede cambiar".into(),
        ));
    }
    if row.protocol == "http" {
        if req.public_port.is_some() {
            return Err(ApiError::BadRequest(
                "un túnel HTTP/HTTPS no usa puerto público".into(),
            ));
        }
        if let Some(raw_hostname) = req.hostname {
            let hostname = validate_public_hostname(&raw_hostname)?;
            if row.hostname.as_deref() != Some(hostname.as_str()) {
                let conflict = db::get_tunnel_by_hostname(&state.db, &hostname).await?;
                if conflict.as_ref().is_some_and(|other| other.id != row.id) {
                    return Err(ApiError::BadRequest(
                        "Ya existe un túnel con ese hostname público".into(),
                    ));
                }
                row.hostname = Some(hostname);
            }
        }
    } else {
        if req
            .hostname
            .as_deref()
            .is_some_and(|h| !h.trim().is_empty())
        {
            return Err(ApiError::BadRequest(
                "un túnel TCP/UDP no usa hostname".into(),
            ));
        }
        if let Some(port) = req.public_port {
            if port == 0 {
                return Err(ApiError::BadRequest(
                    "puerto público inválido: usá un número entre 1 y 65535".into(),
                ));
            }
            if row.public_port != Some(port as i64) {
                ensure_port_allowed(&state, &row.protocol, port)?;
                ensure_port_free(&state, &row.protocol, port, Some(&row.id)).await?;
                row.public_port = Some(port as i64);
            }
        }
    }
    let raw_host = req.target_host.unwrap_or_else(|| row.target_host.clone());
    let raw_port = req
        .target_port
        .unwrap_or(row.target_port.clamp(0, u16::MAX as i64) as u16);
    let (host, port) = validate_target(&raw_host, raw_port)?;
    row.target_host = host;
    row.target_port = port as i64;
    if let Some(enabled) = req.enabled {
        row.enabled = i64::from(enabled);
    }
    row.updated_at = db::now_unix();
    db::update_tunnel(&state.db, &row)
        .await
        .map_err(map_hostname_conflict)?;
    db::add_audit(
        &state.db,
        "tunnel.update",
        &format!("{} ({}) enabled={}", row.name, row.id, row.enabled != 0),
    )
    .await
    .ok();
    sync_once(&state).await;
    Ok(Json(current_view(&state, &id, &row)))
}

async fn delete_tunnel(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let row = db::get_tunnel(&state.db, &id)
        .await?
        .ok_or(ApiError::NotFound)?;
    db::delete_tunnel(&state.db, &id).await?;
    db::add_audit(
        &state.db,
        "tunnel.delete",
        &format!("{} ({})", row.name, row.id),
    )
    .await
    .ok();
    sync_once(&state).await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Serialize)]
struct RotateResp {
    token: String,
    agent_image: String,
}

async fn rotate_token(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(id): Path<String>,
) -> Result<Json<RotateResp>, ApiError> {
    let row = db::get_tunnel(&state.db, &id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let health = state
        .edge
        .health()
        .await
        .map_err(|e| ApiError::ServiceUnavailable(format!("edge no disponible: {e}")))?;
    let secret =
        generate_secret().map_err(|e| ApiError::Internal(anyhow::anyhow!("rng failed: {e}")))?;
    db::update_tunnel_secret(&state.db, &id, &hash_secret(&secret), db::now_unix()).await?;
    db::add_audit(
        &state.db,
        "tunnel.rotate_token",
        &format!("{} ({})", row.name, row.id),
    )
    .await
    .ok();
    sync_once(&state).await;
    Ok(Json(RotateResp {
        token: build_token(&health, &id, &secret),
        agent_image: state.config.agent_image.clone(),
    }))
}

async fn audit(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
) -> Result<Json<Vec<db::AuditRow>>, ApiError> {
    Ok(Json(db::list_audit(&state.db, 100).await?))
}

async fn events(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
) -> Sse<impl futures::Stream<Item = Result<Event, Infallible>>> {
    let current = state.overview_tx.borrow().clone();
    let first_data = serde_json::to_string(&current).unwrap_or_else(|_| "{}".into());
    let first =
        futures::stream::once(
            async move { Ok(Event::default().event("overview").data(first_data)) },
        );
    let rx = state.overview_tx.subscribe();
    let rest = futures::stream::unfold(rx, |mut rx| async move {
        rx.changed().await.ok()?;
        let overview = rx.borrow_and_update().clone();
        let data = serde_json::to_string(&overview).unwrap_or_default();
        Some((
            Ok::<_, Infallible>(Event::default().event("overview").data(data)),
            rx,
        ))
    });
    Sse::new(first.chain(rest)).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    )
}
