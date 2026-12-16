use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use nexo_api::config::{Config, PortSet};
use nexo_api::{AppState, create_admin, init_state, sync_once};
use serde_json::{Value, json};
use tower::ServiceExt;

struct FakeEdge {
    secret: String,
    fail: AtomicBool,
    delay_ms: AtomicU64,
    synced: std::sync::Mutex<Vec<Value>>,
}

async fn spawn_fake_edge() -> (String, Arc<FakeEdge>) {
    let fake = Arc::new(FakeEdge {
        secret: "edge-secret".into(),
        fail: AtomicBool::new(false),
        delay_ms: AtomicU64::new(0),
        synced: std::sync::Mutex::new(Vec::new()),
    });
    let app = Router::new()
        .route("/v1/health", get(fake_health))
        .route("/v1/check-port", post(fake_check_port))
        .route("/v1/sync", post(fake_sync))
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), fake)
}

fn check_auth(fake: &FakeEdge, headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == format!("Bearer {}", fake.secret))
}

async fn fake_health(
    State(fake): State<Arc<FakeEdge>>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if !check_auth(&fake, &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"unauthorized"})),
        );
    }
    if fake.fail.load(Ordering::Relaxed) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"down"})),
        );
    }
    (
        StatusCode::OK,
        Json(json!({
            "version": "0.1.0-test",
            "uptime_s": 42,
            "agent_addr": "203.0.113.5:7443",
            "cert_pin": "ab".repeat(32)
        })),
    )
}

async fn fake_check_port(
    State(fake): State<Arc<FakeEdge>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if !check_auth(&fake, &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"unauthorized"})),
        );
    }
    if fake.fail.load(Ordering::Relaxed) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"down"})),
        );
    }
    let port = body["port"].as_u64().unwrap_or(0);
    // Port 20001 simulates a port already occupied on the VPS.
    let available = port != 20001;
    (StatusCode::OK, Json(json!({ "available": available })))
}

async fn fake_sync(
    State(fake): State<Arc<FakeEdge>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if !check_auth(&fake, &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"unauthorized"})),
        );
    }
    if fake.fail.load(Ordering::Relaxed) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"down"})),
        );
    }
    let tunnels = body["tunnels"].as_array().cloned().unwrap_or_default();
    let delay = fake.delay_ms.swap(0, Ordering::Relaxed);
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    *fake.synced.lock().unwrap() = tunnels.clone();
    let statuses: Vec<Value> = tunnels
        .iter()
        .map(|t| {
            json!({
                "id": t["id"],
                "online": false,
                "connected_since": null,
                "connections": 0,
                "bytes_tx": 10,
                "bytes_rx": 20,
                "bind_error": null
            })
        })
        .collect();
    (StatusCode::OK, Json(json!({ "statuses": statuses })))
}

async fn setup() -> (Arc<AppState>, Router, Arc<FakeEdge>, tempfile::TempDir) {
    let (edge_url, fake) = spawn_fake_edge().await;
    let tmp = tempfile::tempdir().unwrap();
    let web = tmp.path().join("web");
    std::fs::create_dir_all(&web).unwrap();
    std::fs::write(web.join("index.html"), "<html>nexo-dashboard</html>").unwrap();
    std::fs::create_dir_all(web.join("login")).unwrap();
    std::fs::write(web.join("login/index.html"), "<html>nexo-login</html>").unwrap();
    let config = Config {
        bind: "127.0.0.1:0".parse().unwrap(),
        data_dir: tmp.path().join("data"),
        web_dir: web,
        edge_control_url: edge_url,
        edge_control_secret: "edge-secret".into(),
        session_ttl_days: 7,
        cookie_secure: false,
        agent_image: "nexo-agent:latest".into(),
        edge_sync_interval_ms: 600_000,
        random_port_range: (20000, 20050),
        allowed_tcp_ports: Some(PortSet::parse("1883,1884,20000-20050").unwrap()),
        allowed_udp_ports: Some(PortSet::parse("1883,1914,20000-20050").unwrap()),
    };
    let state = init_state(config).await.unwrap();
    create_admin(&state, "admin", "correct-horse-battery")
        .await
        .unwrap();
    let app = nexo_api::router(state.clone());
    (state, app, fake, tmp)
}

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("not json: {}", self.body))
    }
}

async fn call(
    app: &Router,
    ip: &str,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    origin: Option<&str>,
    body: Option<Value>,
) -> Resp {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "nexo.local");
    if let Some(cookie) = cookie {
        builder = builder.header("cookie", cookie);
    }
    if let Some(origin) = origin {
        builder = builder.header("origin", origin);
    }
    let body = match body {
        Some(value) => {
            builder = builder.header("content-type", "application/json");
            axum::body::Body::from(value.to_string())
        }
        None => axum::body::Body::empty(),
    };
    let mut req = builder.body(body).unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(ip.parse::<SocketAddr>().unwrap()));
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    Resp {
        status,
        headers,
        body: String::from_utf8_lossy(&bytes).to_string(),
    }
}

fn session_cookie_from(headers: &HeaderMap) -> String {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| {
            let first = v.split(';').next()?;
            first
                .strip_prefix("nexo_session=")
                .map(|_| first.to_string())
        })
        .expect("session cookie")
}

async fn login(app: &Router, ip: &str) -> String {
    let resp = call(
        app,
        ip,
        Method::POST,
        "/api/auth/login",
        None,
        None,
        Some(json!({"username": "admin", "password": "correct-horse-battery"})),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK, "login body: {}", resp.body);
    session_cookie_from(&resp.headers)
}

#[tokio::test]
async fn login_flow_limits_and_auth_required() {
    let (_state, app, _fake, _tmp) = setup().await;
    let resp = call(
        &app,
        "127.0.0.1:1",
        Method::POST,
        "/api/auth/login",
        None,
        None,
        Some(json!({"username": "admin", "password": "wrong-password-123"})),
    )
    .await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);

    let cookie = login(&app, "127.0.0.1:1").await;
    let me = call(
        &app,
        "127.0.0.1:1",
        Method::GET,
        "/api/me",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.json()["username"], "admin");
    let no_cookie = call(
        &app,
        "127.0.0.1:1",
        Method::GET,
        "/api/me",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(no_cookie.status, StatusCode::UNAUTHORIZED);
    assert_eq!(no_cookie.json()["error"], "unauthorized");

    for i in 0..5 {
        let resp = call(
            &app,
            "127.0.0.1:9",
            Method::POST,
            "/api/auth/login",
            None,
            None,
            Some(json!({"username": "admin", "password": format!("wrong-password-{i}")})),
        )
        .await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "attempt {i}");
    }
    let blocked = call(
        &app,
        "127.0.0.1:9",
        Method::POST,
        "/api/auth/login",
        None,
        None,
        Some(json!({"username": "admin", "password": "correct-horse-battery"})),
    )
    .await;
    assert_eq!(blocked.status, StatusCode::TOO_MANY_REQUESTS);

    let logout = call(
        &app,
        "127.0.0.1:1",
        Method::POST,
        "/api/auth/logout",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(logout.status, StatusCode::OK);
    let after = call(
        &app,
        "127.0.0.1:1",
        Method::GET,
        "/api/me",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(after.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn tunnel_lifecycle_tokens_csrf_and_edge_down() {
    let (state, app, fake, _tmp) = setup().await;
    let cookie = login(&app, "127.0.0.1:1").await;

    // CSRF: wrong origin rejected
    let csrf = call(
        &app,
        "127.0.0.1:1",
        Method::POST,
        "/api/tunnels",
        Some(&cookie),
        Some("http://evil.example"),
        Some(json!({"name": "web", "hostname": "web.example.com", "target_host": "app", "target_port": 8080})),
    )
    .await;
    assert_eq!(csrf.status, StatusCode::FORBIDDEN);

    // Invalid targets and hostnames rejected without creating anything
    for payload in [
        json!({"name": "bad", "hostname": "bad.example.com", "target_host": "http://app", "target_port": 80}),
        json!({"name": "bad", "hostname": "bad.example.com", "target_host": "app", "target_port": 0}),
        json!({"name": "", "hostname": "bad.example.com", "target_host": "app", "target_port": 80}),
        json!({"name": "bad", "hostname": "sin-punto", "target_host": "app", "target_port": 80}),
        json!({"name": "bad", "hostname": "203.0.113.7", "target_host": "app", "target_port": 80}),
        json!({"name": "bad", "hostname": "mal..example.com", "target_host": "app", "target_port": 80}),
    ] {
        let resp = call(
            &app,
            "127.0.0.1:1",
            Method::POST,
            "/api/tunnels",
            Some(&cookie),
            Some("http://nexo.local"),
            Some(payload),
        )
        .await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST);
    }
    let list = call(
        &app,
        "127.0.0.1:1",
        Method::GET,
        "/api/tunnels",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(list.json().as_array().unwrap().len(), 0);

    // Create tunnel
    let created = call(
        &app,
        "127.0.0.1:1",
        Method::POST,
        "/api/tunnels",
        Some(&cookie),
        Some("http://nexo.local"),
        Some(json!({"name": "web", "hostname": "Web.Example.com", "target_host": "App", "target_port": 8080})),
    )
    .await;
    assert_eq!(
        created.status,
        StatusCode::CREATED,
        "body: {}",
        created.body
    );
    let created = created.json();
    let tunnel = &created["tunnel"];
    let tunnel_id = tunnel["id"].as_str().unwrap().to_string();
    assert_eq!(tunnel["hostname"], "web.example.com");
    assert_eq!(tunnel["target_host"], "app");
    assert_eq!(tunnel["status"]["online"], false);
    assert_eq!(created["public_host"], "203.0.113.5");
    assert_eq!(created["agent_image"], "nexo-agent:latest");
    let token = created["token"].as_str().unwrap().to_string();
    assert!(token.starts_with("nx1_"));
    let decoded = nexo_proto::decode_token(&token).unwrap();
    assert_eq!(decoded.edge_addr, "203.0.113.5:7443");
    assert_eq!(hex::encode(decoded.cert_pin), "ab".repeat(32));

    // DB stores only the hash of the secret, never the token secret.
    let row = nexo_api::db::get_tunnel(&state.db, &tunnel_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.secret_hash, nexo_proto::hash_secret(&decoded.secret));
    assert_ne!(row.secret_hash, URL_SAFE_NO_PAD.encode(decoded.secret));
    assert_eq!(row.secret_hash.len(), 64);
    assert!(!created.to_string().contains(&row.secret_hash));
    assert_eq!(fake.synced.lock().unwrap().len(), 1);
    assert_eq!(
        fake.synced.lock().unwrap()[0]["hostname"],
        "web.example.com"
    );

    // Duplicate hostname is rejected
    let dup = call(
        &app,
        "127.0.0.1:1",
        Method::POST,
        "/api/tunnels",
        Some(&cookie),
        Some("http://nexo.local"),
        Some(json!({"name": "otro", "hostname": "web.example.com", "target_host": "app", "target_port": 80})),
    )
    .await;
    assert_eq!(dup.status, StatusCode::BAD_REQUEST);

    // Update + disable
    let patched = call(
        &app,
        "127.0.0.1:1",
        Method::PATCH,
        &format!("/api/tunnels/{tunnel_id}"),
        Some(&cookie),
        Some("http://nexo.local"),
        Some(json!({"hostname": "nuevo.example.com", "target_host": "10.0.0.5", "target_port": 9000, "enabled": false})),
    )
    .await;
    assert_eq!(patched.status, StatusCode::OK, "body: {}", patched.body);
    let patched = patched.json();
    assert_eq!(patched["hostname"], "nuevo.example.com");
    assert_eq!(patched["target_host"], "10.0.0.5");
    assert_eq!(patched["enabled"], false);
    assert_eq!(patched["status"]["online"], false);
    assert_eq!(fake.synced.lock().unwrap()[0]["enabled"], false);
    assert_eq!(
        fake.synced.lock().unwrap()[0]["hostname"],
        "nuevo.example.com"
    );

    // Rotate token
    let rotated = call(
        &app,
        "127.0.0.1:1",
        Method::POST,
        &format!("/api/tunnels/{tunnel_id}/rotate-token"),
        Some(&cookie),
        Some("http://nexo.local"),
        None,
    )
    .await;
    assert_eq!(rotated.status, StatusCode::OK, "body: {}", rotated.body);
    let new_token = rotated.json()["token"].as_str().unwrap().to_string();
    assert_ne!(new_token, token);
    let new_decoded = nexo_proto::decode_token(&new_token).unwrap();
    let row = nexo_api::db::get_tunnel(&state.db, &tunnel_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        row.secret_hash,
        nexo_proto::hash_secret(&new_decoded.secret)
    );
    assert_eq!(
        fake.synced.lock().unwrap()[0]["token_hash"],
        row.secret_hash
    );

    // Overview via API
    let overview = call(
        &app,
        "127.0.0.1:1",
        Method::GET,
        "/api/overview",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(overview.status, StatusCode::OK);
    let overview = overview.json();
    assert_eq!(overview["edge"]["online"], true);
    assert_eq!(overview["totals"]["tunnels"], 1);
    assert_eq!(overview["totals"]["online"], 0);

    // Delete
    let deleted = call(
        &app,
        "127.0.0.1:1",
        Method::DELETE,
        &format!("/api/tunnels/{tunnel_id}"),
        Some(&cookie),
        Some("http://nexo.local"),
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::OK);
    assert_eq!(fake.synced.lock().unwrap().len(), 0);

    // Edge down: create returns 503 and doesn't leave an orphan tunnel
    fake.fail.store(true, Ordering::Relaxed);
    let failed = call(
        &app,
        "127.0.0.1:1",
        Method::POST,
        "/api/tunnels",
        Some(&cookie),
        Some("http://nexo.local"),
        Some(json!({"name": "web2", "hostname": "web2.example.com", "target_host": "app", "target_port": 8080})),
    )
    .await;
    assert_eq!(failed.status, StatusCode::SERVICE_UNAVAILABLE);
    let list = call(
        &app,
        "127.0.0.1:1",
        Method::GET,
        "/api/tunnels",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(list.json().as_array().unwrap().len(), 0);
    sync_once(&state).await;
    let overview = call(
        &app,
        "127.0.0.1:1",
        Method::GET,
        "/api/overview",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(overview.json()["edge"]["online"], false);
    assert_eq!(overview.json()["edge"]["public_host"], "203.0.113.5");
}

#[tokio::test]
async fn change_password_validates_and_revokes_other_sessions() {
    let (_state, app, _fake, _tmp) = setup().await;
    let cookie1 = login(&app, "127.0.0.1:1").await;
    let cookie2 = login(&app, "127.0.0.1:2").await;

    let no_auth = call(
        &app,
        "127.0.0.1:1",
        Method::POST,
        "/api/auth/change-password",
        None,
        Some("http://nexo.local"),
        Some(json!({"current_password": "correct-horse-battery", "new_password": "new-correct-horse-battery"})),
    )
    .await;
    assert_eq!(no_auth.status, StatusCode::UNAUTHORIZED);

    let wrong = call(
        &app,
        "127.0.0.1:1",
        Method::POST,
        "/api/auth/change-password",
        Some(&cookie1),
        Some("http://nexo.local"),
        Some(json!({"current_password": "wrong-password-123", "new_password": "new-correct-horse-battery"})),
    )
    .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);

    let short = call(
        &app,
        "127.0.0.1:1",
        Method::POST,
        "/api/auth/change-password",
        Some(&cookie1),
        Some("http://nexo.local"),
        Some(json!({"current_password": "correct-horse-battery", "new_password": "short"})),
    )
    .await;
    assert_eq!(short.status, StatusCode::BAD_REQUEST);

    let changed = call(
        &app,
        "127.0.0.1:1",
        Method::POST,
        "/api/auth/change-password",
        Some(&cookie1),
        Some("http://nexo.local"),
        Some(json!({"current_password": "correct-horse-battery", "new_password": "new-correct-horse-battery"})),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK, "body: {}", changed.body);

    let me1 = call(
        &app,
        "127.0.0.1:1",
        Method::GET,
        "/api/me",
        Some(&cookie1),
        None,
        None,
    )
    .await;
    assert_eq!(me1.status, StatusCode::OK);
    let me2 = call(
        &app,
        "127.0.0.1:2",
        Method::GET,
        "/api/me",
        Some(&cookie2),
        None,
        None,
    )
    .await;
    assert_eq!(me2.status, StatusCode::UNAUTHORIZED);

    let old_login = call(
        &app,
        "127.0.0.1:3",
        Method::POST,
        "/api/auth/login",
        None,
        None,
        Some(json!({"username": "admin", "password": "correct-horse-battery"})),
    )
    .await;
    assert_eq!(old_login.status, StatusCode::UNAUTHORIZED);
    let new_login = call(
        &app,
        "127.0.0.1:4",
        Method::POST,
        "/api/auth/login",
        None,
        None,
        Some(json!({"username": "admin", "password": "new-correct-horse-battery"})),
    )
    .await;
    assert_eq!(new_login.status, StatusCode::OK);
}

#[tokio::test]
async fn forwarded_host_from_dashboard_proxy_passes_csrf() {
    let (_state, app, _fake, _tmp) = setup().await;
    let cookie = login(&app, "127.0.0.1:1").await;
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/auth/logout")
        .header("host", "api:8080")
        .header("origin", "http://dashboard.local:3000")
        .header("x-forwarded-host", "dashboard.local:3000")
        .header("cookie", &cookie)
        .body(axum::body::Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn raw_tcp_udp_tunnels_validation_sync_and_update() {
    let (_state, app, fake, _tmp) = setup().await;
    let cookie = login(&app, "127.0.0.1:1").await;

    // Raw tunnels reject hostname, invalid ports and unknown protocols.
    for payload in [
        json!({"name": "mqtt", "protocol": "tcp", "public_port": 0, "target_host": "mosquitto", "target_port": 1883}),
        json!({"name": "mqtt", "protocol": "tcp", "public_port": 1883, "hostname": "mqtt.example.com", "target_host": "mosquitto", "target_port": 1883}),
        json!({"name": "x", "protocol": "bogus", "public_port": 1883, "target_host": "app", "target_port": 80}),
        json!({"name": "x", "protocol": "http", "hostname": "x.example.com", "public_port": 1883, "target_host": "app", "target_port": 80}),
    ] {
        let resp = call(
            &app,
            "127.0.0.1:1",
            Method::POST,
            "/api/tunnels",
            Some(&cookie),
            Some("http://nexo.local"),
            Some(payload.clone()),
        )
        .await;
        assert_eq!(
            resp.status,
            StatusCode::BAD_REQUEST,
            "payload {payload} body {}",
            resp.body
        );
    }

    // Create TCP tunnel on a custom port.
    let created = call(
        &app,
        "127.0.0.1:1",
        Method::POST,
        "/api/tunnels",
        Some(&cookie),
        Some("http://nexo.local"),
        Some(json!({"name": "MQTT", "protocol": "tcp", "public_port": 1883, "target_host": "mosquitto", "target_port": 1883})),
    )
    .await;
    assert_eq!(
        created.status,
        StatusCode::CREATED,
        "body: {}",
        created.body
    );
    let created = created.json();
    let tunnel = &created["tunnel"];
    assert_eq!(tunnel["protocol"], "tcp");
    assert_eq!(tunnel["public_port"], 1883);
    assert!(tunnel["hostname"].is_null());
    assert!(created["token"].as_str().unwrap().starts_with("nx1_"));
    let tcp_id = tunnel["id"].as_str().unwrap().to_string();
    {
        let synced = fake.synced.lock().unwrap();
        let last = synced.last().unwrap();
        assert_eq!(last["protocol"], "tcp");
        assert_eq!(last["public_port"], 1883);
        assert!(last["hostname"].is_null());
    }

    // Duplicate TCP port rejected; same port is allowed for UDP (different protocol).
    let dup_tcp = call(
        &app,
        "127.0.0.1:1",
        Method::POST,
        "/api/tunnels",
        Some(&cookie),
        Some("http://nexo.local"),
        Some(json!({"name": "MQTT2", "protocol": "tcp", "public_port": 1883, "target_host": "mosquitto", "target_port": 1883})),
    )
    .await;
    assert_eq!(dup_tcp.status, StatusCode::BAD_REQUEST);
    let udp = call(
        &app,
        "127.0.0.1:1",
        Method::POST,
        "/api/tunnels",
        Some(&cookie),
        Some("http://nexo.local"),
        Some(json!({"name": "MQTT UDP", "protocol": "udp", "public_port": 1883, "target_host": "mosquitto", "target_port": 1883})),
    )
    .await;
    assert_eq!(udp.status, StatusCode::CREATED, "body: {}", udp.body);
    let udp_id = udp.json()["tunnel"]["id"].as_str().unwrap().to_string();

    // Update public port of the TCP tunnel.
    let patched = call(
        &app,
        "127.0.0.1:1",
        Method::PATCH,
        &format!("/api/tunnels/{tcp_id}"),
        Some(&cookie),
        Some("http://nexo.local"),
        Some(json!({"public_port": 1884})),
    )
    .await;
    assert_eq!(patched.status, StatusCode::OK, "body: {}", patched.body);
    assert_eq!(patched.json()["public_port"], 1884);
    {
        let synced = fake.synced.lock().unwrap();
        let synced_tcp = synced.iter().find(|t| t["id"] == tcp_id.as_str()).unwrap();
        assert_eq!(synced_tcp["public_port"], 1884);
    }

    // Protocol changes and hostname on raw tunnel are rejected.
    for payload in [
        json!({"protocol": "udp"}),
        json!({"hostname": "nope.example.com"}),
    ] {
        let resp = call(
            &app,
            "127.0.0.1:1",
            Method::PATCH,
            &format!("/api/tunnels/{tcp_id}"),
            Some(&cookie),
            Some("http://nexo.local"),
            Some(payload),
        )
        .await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST);
    }

    // Delete both.
    for id in [tcp_id, udp_id] {
        let resp = call(
            &app,
            "127.0.0.1:1",
            Method::DELETE,
            &format!("/api/tunnels/{id}"),
            Some(&cookie),
            Some("http://nexo.local"),
            None,
        )
        .await;
        assert_eq!(resp.status, StatusCode::OK);
    }
    assert!(fake.synced.lock().unwrap().is_empty());
}

#[tokio::test]
async fn random_port_allocation_and_manual_busy_port_rejected() {
    let (_state, app, fake, _tmp) = setup().await;
    let cookie = login(&app, "127.0.0.1:1").await;

    // Manual port occupied on the VPS is rejected before creating anything.
    let busy = call(
        &app,
        "127.0.0.1:1",
        Method::POST,
        "/api/tunnels",
        Some(&cookie),
        Some("http://nexo.local"),
        Some(json!({"name": "busy", "protocol": "tcp", "public_port": 20001, "target_host": "mosquitto", "target_port": 1883})),
    )
    .await;
    assert_eq!(busy.status, StatusCode::BAD_REQUEST);
    assert!(busy.body.contains("ocupado"), "body: {}", busy.body);

    // Manual port outside the OS firewall allowlist is rejected.
    let disallowed = call(
        &app,
        "127.0.0.1:1",
        Method::POST,
        "/api/tunnels",
        Some(&cookie),
        Some("http://nexo.local"),
        Some(json!({"name": "nope", "protocol": "tcp", "public_port": 9999, "target_host": "mosquitto", "target_port": 1883})),
    )
    .await;
    assert_eq!(disallowed.status, StatusCode::BAD_REQUEST);
    assert!(
        disallowed.body.contains("no está permitido"),
        "body: {}",
        disallowed.body
    );

    // Empty public_port picks a random free port in the configured range.
    let created = call(
        &app,
        "127.0.0.1:1",
        Method::POST,
        "/api/tunnels",
        Some(&cookie),
        Some("http://nexo.local"),
        Some(json!({"name": "random", "protocol": "tcp", "target_host": "mosquitto", "target_port": 1883})),
    )
    .await;
    assert_eq!(
        created.status,
        StatusCode::CREATED,
        "body: {}",
        created.body
    );
    let created = created.json();
    let port = created["tunnel"]["public_port"].as_u64().unwrap();
    assert!((20000..=20050).contains(&port), "port {port}");
    let id = created["tunnel"]["id"].as_str().unwrap().to_string();
    {
        let synced = fake.synced.lock().unwrap();
        let item = synced.iter().find(|t| t["id"] == id.as_str()).unwrap();
        assert_eq!(item["public_port"].as_u64().unwrap(), port);
    }

    // Updating to a port already assigned to another tunnel is rejected.
    let second = call(
        &app,
        "127.0.0.1:1",
        Method::POST,
        "/api/tunnels",
        Some(&cookie),
        Some("http://nexo.local"),
        Some(json!({"name": "second", "protocol": "tcp", "target_host": "mosquitto", "target_port": 1883})),
    )
    .await;
    assert_eq!(second.status, StatusCode::CREATED);
    let second_id = second.json()["tunnel"]["id"].as_str().unwrap().to_string();
    let conflict = call(
        &app,
        "127.0.0.1:1",
        Method::PATCH,
        &format!("/api/tunnels/{second_id}"),
        Some(&cookie),
        Some("http://nexo.local"),
        Some(json!({"public_port": port})),
    )
    .await;
    assert_eq!(conflict.status, StatusCode::BAD_REQUEST);
    assert!(
        conflict.body.contains("asignado"),
        "body: {}",
        conflict.body
    );

    for id in [id, second_id] {
        let resp = call(
            &app,
            "127.0.0.1:1",
            Method::DELETE,
            &format!("/api/tunnels/{id}"),
            Some(&cookie),
            Some("http://nexo.local"),
            None,
        )
        .await;
        assert_eq!(resp.status, StatusCode::OK);
    }
}

#[tokio::test]
async fn concurrent_sync_does_not_resurrect_deleted_tunnel() {
    let (state, app, fake, _tmp) = setup().await;
    let cookie = login(&app, "127.0.0.1:1").await;
    let created = call(
        &app,
        "127.0.0.1:1",
        Method::POST,
        "/api/tunnels",
        Some(&cookie),
        Some("http://nexo.local"),
        Some(json!({"name": "race", "hostname": "race.example.com", "target_host": "app", "target_port": 80})),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let id = created.json()["tunnel"]["id"].as_str().unwrap().to_string();

    fake.delay_ms.store(400, Ordering::Relaxed);
    let bg_state = state.clone();
    let bg_sync = tokio::spawn(async move { sync_once(&bg_state).await });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let deleted = call(
        &app,
        "127.0.0.1:1",
        Method::DELETE,
        &format!("/api/tunnels/{id}"),
        Some(&cookie),
        Some("http://nexo.local"),
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::OK);
    bg_sync.await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        fake.synced.lock().unwrap().is_empty(),
        "stale concurrent sync must not resurrect a deleted tunnel"
    );
}

#[tokio::test]
async fn static_files_security_headers_and_api_fallback() {
    let (_state, app, _fake, _tmp) = setup().await;
    let cookie = login(&app, "127.0.0.1:1").await;

    let root = call(&app, "127.0.0.1:1", Method::GET, "/", None, None, None).await;
    assert_eq!(root.status, StatusCode::OK);
    assert!(root.body.contains("nexo-dashboard"));
    assert!(root.headers.get("content-security-policy").is_some());
    assert_eq!(
        root.headers.get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(root.headers.get("x-frame-options").unwrap(), "DENY");

    let login_page = call(
        &app,
        "127.0.0.1:1",
        Method::GET,
        "/login/",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(login_page.status, StatusCode::OK);
    assert!(login_page.body.contains("nexo-login"));

    let missing_api = call(
        &app,
        "127.0.0.1:1",
        Method::GET,
        "/api/nope",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(missing_api.status, StatusCode::NOT_FOUND);
    assert_eq!(missing_api.json()["error"], "not found");
    assert!(!missing_api.body.contains("nexo-dashboard"));
    assert_eq!(
        missing_api.headers.get("cache-control").unwrap(),
        "no-store"
    );

    let missing_no_cookie = call(
        &app,
        "127.0.0.1:1",
        Method::GET,
        "/api/tunnels",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(missing_no_cookie.status, StatusCode::UNAUTHORIZED);
    assert_eq!(missing_no_cookie.json()["error"], "unauthorized");
}
