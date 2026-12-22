use std::path::Path;

use streaming_pii_proxy::config::{ProxyConfig, RedactMode};
use streaming_pii_proxy::error::ProxyError;
use streaming_pii_proxy::proxy::{AppState, build_router};
use tokio::net::TcpListener;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;

fn load_config_from_env_and_args() -> Result<ProxyConfig, ProxyError> {
    let args: Vec<String> = std::env::args().collect();

    let mut config_path = std::env::var("PROXY_CONFIG").ok();
    let mut listen_override = std::env::var("PROXY_LISTEN").ok();
    let mut upstream_override = std::env::var("PROXY_UPSTREAM").ok();
    let mut mode_override = std::env::var("PROXY_MODE").ok();

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--config" if i + 1 < args.len() => {
                config_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--listen" if i + 1 < args.len() => {
                listen_override = Some(args[i + 1].clone());
                i += 2;
            }
            "--upstream" if i + 1 < args.len() => {
                upstream_override = Some(args[i + 1].clone());
                i += 2;
            }
            "--mode" if i + 1 < args.len() => {
                mode_override = Some(args[i + 1].clone());
                i += 2;
            }
            _ => i += 1,
        }
    }

    let mut cfg = match config_path {
        Some(path) => ProxyConfig::from_file(Path::new(&path))?,
        None => ProxyConfig::default(),
    };

    if let Some(listen) = listen_override {
        cfg.listen_addr = listen;
    }
    if let Some(upstream) = upstream_override {
        cfg.upstream_url = upstream;
    }
    if let Some(raw_mode) = mode_override {
        cfg.mode = RedactMode::parse(&raw_mode)
            .ok_or_else(|| ProxyError::Config(format!("invalid mode '{raw_mode}'")))?;
    }

    cfg.validate()?;
    Ok(cfg)
}

#[tokio::main]
async fn main() -> Result<(), ProxyError> {
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(env_filter)
        .with_target(true)
        .init();

    let cfg = load_config_from_env_and_args()?;
    let listen_addr = cfg.listen_addr.clone();
    let upstream_url = cfg.upstream_url.clone();
    let mode_str = cfg.mode.as_str();

    let state = AppState::new(cfg)?;
    let app = build_router(state).layer(TraceLayer::new_for_http());

    let listener = TcpListener::bind(&listen_addr).await?;
    tracing::info!(
        listen_addr = %listen_addr,
        upstream_url = %upstream_url,
        mode = mode_str,
        "streaming-pii-proxy started"
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("shutdown signal received");
        })
        .await?;

    Ok(())
}
