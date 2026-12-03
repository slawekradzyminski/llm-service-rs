//! `llm-service-rs [healthcheck]`: serves the Ollama API on `SERVER_PORT` (4007) until SIGTERM or
//! Ctrl-C. Any other argument (Compose files pass JVM options) is ignored.

use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

use llm_service_rs::config::Config;
use llm_service_rs::{AppState, bugs, logging, routes, telemetry};

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        return healthcheck();
    }
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("Application run failed: {error}");
            return ExitCode::FAILURE;
        }
    };
    logging::init(&config.logging);
    bugs::init(config.bug_mode);
    if config.bug_mode {
        tracing::warn!("Bug mode is ON: planted defects are active (training only)");
    }
    logging::install_panic_hook();
    // The OTLP exporter's blocking HTTP client must be built outside the async runtime.
    let tracer = telemetry::init(&config.tracing);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::error!("Application run failed: {error}");
            return ExitCode::FAILURE;
        }
    };
    let code = runtime.block_on(serve(config));
    if let Some(tracer) = tracer {
        let _ = tracer.shutdown();
    }
    code
}

async fn serve(config: Config) -> ExitCode {
    let port = config.server.port;
    let state = AppState::new(config);
    let listener = match tokio::net::TcpListener::bind(("0.0.0.0", port)).await {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!("Cannot listen on port {port}: {error}");
            return ExitCode::FAILURE;
        }
    };
    tracing::info!("llm-service-rs started on port {port} (http)");
    let app = routes::app(&state).into_make_service_with_connect_info::<SocketAddr>();
    match axum::serve(listener, app)
        .with_graceful_shutdown(shutdown())
        .await
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("Server failed: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Resolves on SIGTERM (`docker stop`) or Ctrl-C; in-flight requests then finish.
async fn shutdown() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("Commencing graceful shutdown. Waiting for active requests to complete");
}

/// Compose healthchecks run `["CMD", "/llm-service-rs", "healthcheck"]` (no shell in the image).
fn healthcheck() -> ExitCode {
    use std::io::{Read, Write};
    let port = std::env::var("SERVER_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(llm_service_rs::config::DEFAULT_PORT);
    let attempt = || -> std::io::Result<bool> {
        let address = SocketAddr::from(([127, 0, 0, 1], port));
        let mut stream = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(3))?;
        stream.set_read_timeout(Some(Duration::from_secs(4)))?;
        stream.write_all(b"GET /actuator/health HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
        let mut head = [0u8; 12];
        stream.read_exact(&mut head)?;
        Ok(head.starts_with(b"HTTP/1.1 200") || head.starts_with(b"HTTP/1.0 200"))
    };
    match attempt() {
        Ok(true) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}
