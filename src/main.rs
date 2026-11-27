//! CachePass backend entry point.
//!
//! ```text
//! cachepass-backend [serve]     run the API server (default)
//! cachepass-backend migrate     apply database migrations and exit
//! cachepass-backend openapi     print the OpenAPI document to stdout
//! cachepass-backend healthcheck exit 0 if /health/ready answers 200 (for container health checks)
//! ```

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::ExitCode;
use std::time::Duration;

use cachepass_backend::application::{AppState, maintenance};
use cachepass_backend::config::Config;
use cachepass_backend::infrastructure::db;
use cachepass_backend::routes::openapi;
use tracing_subscriber::EnvFilter;

fn init_tracing(json: bool) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,sqlx=warn,tower_http=info,lettre=warn"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter).with_target(false);
    if json {
        builder.json().flatten_event(true).init();
    } else {
        builder.init();
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "failed to listen for ctrl-c");
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(err) => tracing::error!(error = %err, "failed to listen for SIGTERM"),
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { () = ctrl_c => {}, () = terminate => {} }
    tracing::info!("shutdown signal received");
}

async fn serve() -> Result<(), String> {
    let config = Config::from_env().map_err(|e| e.to_string())?;
    init_tracing(config.log_json);
    tracing::info!(config = ?config, "starting CachePass backend");
    let pool = db::connect(&config.database_url, config.database_max_connections)
        .await
        .map_err(|e| format!("database connection failed: {e}"))?;
    if config.run_migrations {
        db::migrate(&pool)
            .await
            .map_err(|e| format!("migrations failed: {e}"))?;
        tracing::info!("database migrations applied");
    }
    let bind = config.bind_addr;
    let state = AppState::new(config, pool).map_err(|e| e.to_string())?;
    maintenance::spawn(state.clone());
    let app = cachepass_backend::build_app(state);
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| format!("bind {bind}: {e}"))?;
    tracing::info!(%bind, "listening");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| e.to_string())
}

async fn migrate() -> Result<(), String> {
    let url = std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL is required".to_owned())?;
    let pool = db::connect(&url, 1)
        .await
        .map_err(|e| format!("database connection failed: {e}"))?;
    db::migrate(&pool)
        .await
        .map_err(|e| format!("migrations failed: {e}"))?;
    println!("migrations applied");
    Ok(())
}

fn healthcheck() -> Result<(), String> {
    let port = std::env::var("CACHEPASS_BIND_ADDR")
        .ok()
        .and_then(|a| a.parse::<SocketAddr>().ok())
        .map_or(8080, |a| a.port());
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(b"GET /health/ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .map_err(|e| e.to_string())?;
    let mut response = String::new();
    stream.read_to_string(&mut response).map_err(|e| e.to_string())?;
    if response.starts_with("HTTP/1.1 200") {
        Ok(())
    } else {
        Err("not ready".to_owned())
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let command = std::env::args().nth(1).unwrap_or_else(|| "serve".to_owned());
    let result = match command.as_str() {
        "serve" => serve().await,
        "migrate" => migrate().await,
        "openapi" => {
            println!("{}", openapi::json());
            Ok(())
        }
        "healthcheck" => healthcheck(),
        other => Err(format!(
            "unknown command: {other} (expected serve, migrate, openapi or healthcheck)"
        )),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
