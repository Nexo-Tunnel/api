use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

const TUNNELS_TABLE_SQL: &str = "CREATE TABLE IF NOT EXISTS tunnels (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'http' CHECK (protocol IN ('http', 'tcp', 'udp')),
    hostname TEXT UNIQUE,
    public_port INTEGER,
    target_host TEXT NOT NULL,
    target_port INTEGER NOT NULL,
    secret_hash TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (protocol, public_port)
)";

const TUNNELS_TABLE_RECREATE_SQL: &str = "CREATE TABLE tunnels (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'http' CHECK (protocol IN ('http', 'tcp', 'udp')),
    hostname TEXT UNIQUE,
    public_port INTEGER,
    target_host TEXT NOT NULL,
    target_port INTEGER NOT NULL,
    secret_hash TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (protocol, public_port)
)";

pub async fn connect(path: &Path) -> anyhow::Result<SqlitePool> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(options)
        .await?;
    migrate(&pool).await?;
    Ok(pool)
}

async fn migrate(pool: &SqlitePool) -> anyhow::Result<()> {
    let statements = [
        "CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS sessions (
            id_hash TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL
        )",
        TUNNELS_TABLE_SQL,
        "CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            at INTEGER NOT NULL,
            action TEXT NOT NULL,
            detail TEXT NOT NULL
        )",
    ];
    for statement in statements {
        sqlx::query(statement).execute(pool).await?;
    }

    // Older deployments had tunnels without protocol/public_port. Rebuild the
    // table in place, treating existing rows as HTTP/SNI tunnels.
    let columns = sqlx::query("PRAGMA table_info(tunnels)")
        .fetch_all(pool)
        .await?;
    let has_protocol = columns
        .iter()
        .any(|row| row.get::<String, _>("name") == "protocol");
    if !has_protocol {
        let mut tx = pool.begin().await?;
        sqlx::query("ALTER TABLE tunnels RENAME TO tunnels_legacy")
            .execute(&mut *tx)
            .await?;
        sqlx::query(TUNNELS_TABLE_RECREATE_SQL)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO tunnels (id, name, protocol, hostname, public_port, target_host, target_port, secret_hash, enabled, created_at, updated_at)
             SELECT id, name, 'http', hostname, NULL, target_host, target_port, secret_hash, enabled, created_at, updated_at FROM tunnels_legacy",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query("DROP TABLE tunnels_legacy")
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    Ok(())
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UserRow {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    pub created_at: i64,
}

pub async fn count_users(pool: &SqlitePool) -> sqlx::Result<i64> {
    let row = sqlx::query("SELECT COUNT(*) AS n FROM users")
        .fetch_one(pool)
        .await?;
    Ok(row.get::<i64, _>("n"))
}

pub async fn create_user(pool: &SqlitePool, user: &UserRow) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)")
        .bind(&user.id)
        .bind(&user.username)
        .bind(&user.password_hash)
        .bind(user.created_at)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn get_user_by_username(
    pool: &SqlitePool,
    username: &str,
) -> sqlx::Result<Option<UserRow>> {
    sqlx::query_as::<_, UserRow>(
        "SELECT id, username, password_hash, created_at FROM users WHERE username = ?",
    )
    .bind(username)
    .fetch_optional(pool)
    .await
}

pub async fn get_user_by_id(pool: &SqlitePool, id: &str) -> sqlx::Result<Option<UserRow>> {
    sqlx::query_as::<_, UserRow>(
        "SELECT id, username, password_hash, created_at FROM users WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
}

pub async fn create_session(
    pool: &SqlitePool,
    id_hash: &str,
    user_id: &str,
    created_at: i64,
    expires_at: i64,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO sessions (id_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
    )
    .bind(id_hash)
    .bind(user_id)
    .bind(created_at)
    .bind(expires_at)
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SessionRow {
    pub id_hash: String,
    pub user_id: String,
    pub created_at: i64,
    pub expires_at: i64,
}

pub async fn get_session(pool: &SqlitePool, id_hash: &str) -> sqlx::Result<Option<SessionRow>> {
    sqlx::query_as::<_, SessionRow>(
        "SELECT id_hash, user_id, created_at, expires_at FROM sessions WHERE id_hash = ?",
    )
    .bind(id_hash)
    .fetch_optional(pool)
    .await
}

pub async fn update_session_expiry(
    pool: &SqlitePool,
    id_hash: &str,
    expires_at: i64,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE sessions SET expires_at = ? WHERE id_hash = ?")
        .bind(expires_at)
        .bind(id_hash)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn update_user_password(
    pool: &SqlitePool,
    user_id: &str,
    password_hash: &str,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE users SET password_hash = ? WHERE id = ?")
        .bind(password_hash)
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn delete_user_sessions_except(
    pool: &SqlitePool,
    user_id: &str,
    keep_id_hash: &str,
) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM sessions WHERE user_id = ? AND id_hash != ?")
        .bind(user_id)
        .bind(keep_id_hash)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn delete_session(pool: &SqlitePool, id_hash: &str) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM sessions WHERE id_hash = ?")
        .bind(id_hash)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn purge_expired_sessions(pool: &SqlitePool, now: i64) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM sessions WHERE expires_at <= ?")
        .bind(now)
        .execute(pool)
        .await?;
    Ok(())
}

#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct TunnelRow {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub hostname: Option<String>,
    pub public_port: Option<i64>,
    pub target_host: String,
    pub target_port: i64,
    pub secret_hash: String,
    pub enabled: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

pub async fn list_tunnels(pool: &SqlitePool) -> sqlx::Result<Vec<TunnelRow>> {
    sqlx::query_as::<_, TunnelRow>(
        "SELECT id, name, protocol, hostname, public_port, target_host, target_port, secret_hash, enabled, created_at, updated_at FROM tunnels ORDER BY created_at ASC",
    )
    .fetch_all(pool)
    .await
}

pub async fn get_tunnel(pool: &SqlitePool, id: &str) -> sqlx::Result<Option<TunnelRow>> {
    sqlx::query_as::<_, TunnelRow>(
        "SELECT id, name, protocol, hostname, public_port, target_host, target_port, secret_hash, enabled, created_at, updated_at FROM tunnels WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
}

pub async fn get_tunnel_by_hostname(
    pool: &SqlitePool,
    hostname: &str,
) -> sqlx::Result<Option<TunnelRow>> {
    sqlx::query_as::<_, TunnelRow>(
        "SELECT id, name, protocol, hostname, public_port, target_host, target_port, secret_hash, enabled, created_at, updated_at FROM tunnels WHERE hostname = ?",
    )
    .bind(hostname)
    .fetch_optional(pool)
    .await
}

pub async fn get_tunnel_by_protocol_port(
    pool: &SqlitePool,
    protocol: &str,
    port: i64,
) -> sqlx::Result<Option<TunnelRow>> {
    sqlx::query_as::<_, TunnelRow>(
        "SELECT id, name, protocol, hostname, public_port, target_host, target_port, secret_hash, enabled, created_at, updated_at FROM tunnels WHERE protocol = ? AND public_port = ?",
    )
    .bind(protocol)
    .bind(port)
    .fetch_optional(pool)
    .await
}

pub async fn insert_tunnel(pool: &SqlitePool, tunnel: &TunnelRow) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO tunnels (id, name, protocol, hostname, public_port, target_host, target_port, secret_hash, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&tunnel.id)
    .bind(&tunnel.name)
    .bind(&tunnel.protocol)
    .bind(&tunnel.hostname)
    .bind(tunnel.public_port)
    .bind(&tunnel.target_host)
    .bind(tunnel.target_port)
    .bind(&tunnel.secret_hash)
    .bind(tunnel.enabled)
    .bind(tunnel.created_at)
    .bind(tunnel.updated_at)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn update_tunnel(pool: &SqlitePool, tunnel: &TunnelRow) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE tunnels SET name = ?, hostname = ?, public_port = ?, target_host = ?, target_port = ?, enabled = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&tunnel.name)
    .bind(&tunnel.hostname)
    .bind(tunnel.public_port)
    .bind(&tunnel.target_host)
    .bind(tunnel.target_port)
    .bind(tunnel.enabled)
    .bind(tunnel.updated_at)
    .bind(&tunnel.id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn update_tunnel_secret(
    pool: &SqlitePool,
    id: &str,
    secret_hash: &str,
    updated_at: i64,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE tunnels SET secret_hash = ?, updated_at = ? WHERE id = ?")
        .bind(secret_hash)
        .bind(updated_at)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn delete_tunnel(pool: &SqlitePool, id: &str) -> sqlx::Result<bool> {
    let result = sqlx::query("DELETE FROM tunnels WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(result.rows_affected() > 0)
}

pub async fn add_audit(pool: &SqlitePool, action: &str, detail: &str) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO audit_log (at, action, detail) VALUES (?, ?, ?)")
        .bind(now_unix())
        .bind(action)
        .bind(detail)
        .execute(pool)
        .await?;
    Ok(())
}

#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct AuditRow {
    pub id: i64,
    pub at: i64,
    pub action: String,
    pub detail: String,
}

pub async fn list_audit(pool: &SqlitePool, limit: i64) -> sqlx::Result<Vec<AuditRow>> {
    sqlx::query_as::<_, AuditRow>(
        "SELECT id, at, action, detail FROM audit_log ORDER BY id DESC LIMIT ?",
    )
    .bind(limit)
    .fetch_all(pool)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn migrates_legacy_tunnels_table_to_http_protocol() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.db");
        {
            let options = SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true);
            let pool = SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(options)
                .await
                .unwrap();
            sqlx::query(
                "CREATE TABLE tunnels (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    target_host TEXT NOT NULL,
                    target_port INTEGER NOT NULL,
                    hostname TEXT NOT NULL UNIQUE,
                    secret_hash TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                )",
            )
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO tunnels (id, name, target_host, target_port, hostname, secret_hash, enabled, created_at, updated_at) VALUES ('id1', 'old', 'app', 80, 'app.example.com', 'hash', 1, 1, 1)",
            )
            .execute(&pool)
            .await
            .unwrap();
            pool.close().await;
        }
        let pool = connect(&path).await.unwrap();
        let rows = list_tunnels(&pool).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].protocol, "http");
        assert_eq!(rows[0].hostname.as_deref(), Some("app.example.com"));
        assert_eq!(rows[0].public_port, None);
    }
}
