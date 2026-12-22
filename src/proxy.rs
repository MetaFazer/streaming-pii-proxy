use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use futures_util::stream::{self, StreamExt};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::audit::AuditDirection;
use crate::config::{ProxyConfig, RedactMode};
use crate::detector::{DetectionPipeline, RuleKind};
use crate::error::ProxyError;
use crate::sse::SseFrameParser;
use crate::stream_redactor::{RedactionStats, StreamRedactor, rule_kind_index};
use crate::vault::Vault;

/// Lock-free atomic metrics exported on `GET /metrics`.
#[derive(Debug, Default)]
pub struct ProxyMetrics {
    pub total_requests: AtomicU64,
    pub active_streams: AtomicU64,
    pub total_redactions: AtomicU64,
    pub total_restorations: AtomicU64,
    pub total_truncated: AtomicU64,
    pub total_inbound_us: AtomicU64,
    pub total_inbound_redactions: AtomicU64,
    pub total_outbound_scan_us: AtomicU64,
    pub by_rule: [AtomicU64; 7],
}

impl ProxyMetrics {
    pub fn record_stats(&self, stats: RedactionStats) {
        self.total_redactions
            .fetch_add(stats.redacted_count, Ordering::Relaxed);
        self.total_restorations
            .fetch_add(stats.restored_count, Ordering::Relaxed);
        self.total_truncated
            .fetch_add(stats.truncated_count, Ordering::Relaxed);
        for (i, count) in stats.by_rule.iter().enumerate() {
            if *count > 0 {
                self.by_rule[i].fetch_add(*count, Ordering::Relaxed);
            }
        }
    }

    pub fn snapshot(&self) -> Value {
        json!({
            "total_requests": self.total_requests.load(Ordering::Relaxed),
            "active_streams": self.active_streams.load(Ordering::Relaxed),
            "total_redactions": self.total_redactions.load(Ordering::Relaxed),
            "total_restorations": self.total_restorations.load(Ordering::Relaxed),
            "total_truncated": self.total_truncated.load(Ordering::Relaxed),
            "total_inbound_us": self.total_inbound_us.load(Ordering::Relaxed),
            "total_inbound_redactions": self.total_inbound_redactions.load(Ordering::Relaxed),
            "total_outbound_scan_us": self.total_outbound_scan_us.load(Ordering::Relaxed),
            "by_rule": {
                RuleKind::PemKey.as_str(): self.by_rule[rule_kind_index(RuleKind::PemKey)].load(Ordering::Relaxed),
                RuleKind::Jwt.as_str(): self.by_rule[rule_kind_index(RuleKind::Jwt)].load(Ordering::Relaxed),
                RuleKind::ApiKey.as_str(): self.by_rule[rule_kind_index(RuleKind::ApiKey)].load(Ordering::Relaxed),
                RuleKind::Email.as_str(): self.by_rule[rule_kind_index(RuleKind::Email)].load(Ordering::Relaxed),
                RuleKind::Card.as_str(): self.by_rule[rule_kind_index(RuleKind::Card)].load(Ordering::Relaxed),
                RuleKind::Phone.as_str(): self.by_rule[rule_kind_index(RuleKind::Phone)].load(Ordering::Relaxed),
                RuleKind::Ipv4.as_str(): self.by_rule[rule_kind_index(RuleKind::Ipv4)].load(Ordering::Relaxed),
            }
        })
    }
}

/// RAII guard tracking live streaming responses; decrements on normal completion,
/// upstream errors, and mid-stream client aborts.
struct ActiveStreamGuard {
    metrics: Arc<ProxyMetrics>,
}

impl ActiveStreamGuard {
    fn new(metrics: Arc<ProxyMetrics>) -> Self {
        metrics.active_streams.fetch_add(1, Ordering::Relaxed);
        Self { metrics }
    }
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.metrics.active_streams.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Shared lock-free state cloned per Axum request handler.
#[derive(Clone)]
pub struct AppState {
    pub pipeline: Arc<DetectionPipeline>,
    pub client: reqwest::Client,
    pub config: ProxyConfig,
    pub metrics: Arc<ProxyMetrics>,
}

impl AppState {
    pub fn new(config: ProxyConfig) -> Result<Self, ProxyError> {
        config.validate()?;
        let pipeline = Arc::new(DetectionPipeline::new(config.rules)?);
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(config.request_timeout_secs))
            .build()
            .map_err(|e| ProxyError::Internal(format!("failed to build HTTP client: {e}")))?;

        Ok(Self {
            pipeline,
            client,
            config,
            metrics: Arc::new(ProxyMetrics::default()),
        })
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .route("/v1/chat/completions", post(chat_completions))
        .with_state(state)
}

async fn health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "streaming-pii-proxy"
    }))
}

async fn metrics(State(state): State<AppState>) -> Json<Value> {
    Json(state.metrics.snapshot())
}

fn error_response(status: StatusCode, msg: &str) -> Response {
    (
        status,
        Json(json!({
            "error": {
                "message": msg,
                "type": "proxy_error"
            }
        })),
    )
        .into_response()
}

