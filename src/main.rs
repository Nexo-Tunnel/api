use std::io::Write;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use nexo_api::auth::{MIN_PASSWORD_LEN, hash_password};
use nexo_api::config::Config;
use nexo_api::db::{self, UserRow};
use nexo_api::serve;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "nexo-api", version)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    Serve,
    CreateAdmin { username: String },
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    match cli.command.unwrap_or(Command::Serve) {
        Command::Serve => {
            let config = match Config::from_env() {
                Ok(config) => config,
                Err(e) => fail(&format!("invalid configuration: {e}")),
            };
            let cancel = CancellationToken::new();
            let signal_cancel = cancel.clone();
            tokio::spawn(async move {
                wait_for_shutdown().await;
                signal_cancel.cancel();
            });
            if let Err(e) = serve(config, cancel).await {
                fail(&format!("server error: {e}"));
            }
        }
        Command::CreateAdmin { username } => {
            if let Err(e) = create_admin_cli(&username).await {
                fail(&format!("{e}"));
            }
        }
    }
}

async fn create_admin_cli(username: &str) -> anyhow::Result<()> {
    let data_dir: PathBuf = std::env::var("NEXO_DATA_DIR")
        .unwrap_or_else(|_| "/var/lib/nexo".into())
        .into();
    std::fs::create_dir_all(&data_dir)?;
    let db = db::connect(&data_dir.join("nexo.db")).await?;
    let username = username.trim();
    anyhow::ensure!(
        !username.is_empty()
            && username.len() <= 32
            && username
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')),
        "invalid username (letters, digits, . _ - up to 32 chars)"
    );
    anyhow::ensure!(
        db::get_user_by_username(&db, username).await?.is_none(),
        "user already exists"
    );
    let password = match std::env::var("NEXO_ADMIN_PASSWORD") {
        Ok(value) if !value.is_empty() => value,
        _ => {
            let first = rpassword::prompt_password("Password: ")?;
            let second = rpassword::prompt_password("Repeat password: ")?;
            anyhow::ensure!(first == second, "passwords do not match");
            first
        }
    };
    anyhow::ensure!(
        password.chars().count() >= MIN_PASSWORD_LEN,
        "password must be at least {MIN_PASSWORD_LEN} characters"
    );
    let now = db::now_unix();
    let user = UserRow {
        id: uuid::Uuid::new_v4().to_string(),
        username: username.to_string(),
        password_hash: hash_password(&password)?,
        created_at: now,
    };
    db::create_user(&db, &user).await?;
    db::add_audit(&db, "admin.create", username).await?;
    println!("admin '{username}' created");
    Ok(())
}

fn fail(message: &str) -> ! {
    let _ = writeln!(std::io::stderr(), "error: {message}");
    std::process::exit(1);
}

async fn wait_for_shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
