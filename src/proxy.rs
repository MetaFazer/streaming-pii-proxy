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

fn parse_mode_header(headers: &HeaderMap, default_mode: RedactMode) -> Result<RedactMode, String> {
    match headers.get("x-redaction-mode") {
        None => Ok(default_mode),
        Some(val) => {
            let raw = val
                .to_str()
                .map_err(|_| "X-Redaction-Mode header must be valid ASCII".to_string())?;
            RedactMode::parse(raw)
                .ok_or_else(|| format!("invalid X-Redaction-Mode '{raw}'; expected 'redact' or 'restore'"))
        }
    }
}

/// Redacts all string content fields inside `messages[]` (both string content
/// and OpenAI multimodal `[{ "type": "text", "text": "..." }]` parts).
fn redact_inbound_messages(payload: &mut Value, redactor: &mut StreamRedactor) {
    let Some(messages) = payload.get_mut("messages").and_then(Value::as_array_mut) else {
        return;
    };

    for msg in messages {
        let Some(content) = msg.get_mut("content") else {
            continue;
        };
        match content {
            Value::String(s) => {
                let scrubbed = redactor.redact_full(s);
                *s = scrubbed;
            }
            Value::Array(parts) => {
                for part in parts {
                    if part.get("type").and_then(Value::as_str) == Some("text")
                        && let Some(Value::String(text)) = part.get_mut("text")
                    {
                        let scrubbed = redactor.redact_full(text);
                        *text = scrubbed;
                    }
                }
            }
            _ => {}
        }
    }
}

/// Redacts `choices[].message.content` for non-streaming chat completion responses.
fn redact_non_streaming_response(payload: &mut Value, redactor: &mut StreamRedactor) {
    let Some(choices) = payload.get_mut("choices").and_then(Value::as_array_mut) else {
        return;
    };
    for choice in choices {
        if let Some(Value::String(content)) = choice
            .get_mut("message")
            .and_then(Value::as_object_mut)
            .and_then(|m| m.get_mut("content"))
        {
            let scrubbed = redactor.redact_full(content);
            *content = scrubbed;
        }
    }
}

fn attach_proxy_headers(headers: &mut HeaderMap, request_id: &str, inbound_redacted: u64) {
    if let Ok(v) = HeaderValue::from_str(request_id) {
        headers.insert("x-request-id", v);
    }
    if let Ok(v) = HeaderValue::from_str(&inbound_redacted.to_string()) {
        headers.insert("x-inbound-redacted", v);
    }
}

async fn chat_completions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut payload): Json<Value>,
) -> Response {
    let request_id = Uuid::new_v4().to_string();
    state.metrics.total_requests.fetch_add(1, Ordering::Relaxed);

    let mode = match parse_mode_header(&headers, state.config.mode) {
        Ok(m) => m,
        Err(msg) => return error_response(StatusCode::BAD_REQUEST, &msg),
    };

    let is_stream = payload
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    // Inbound redaction using a fresh per-request Vault.
    let inbound_start = Instant::now();
    let mut inbound_redactor = StreamRedactor::new(
        Arc::clone(&state.pipeline),
        Vault::new(),
        state.config.holdback,
        RedactMode::Redact,
        AuditDirection::In,
        request_id.clone(),
        state.config.audit_enabled,
    );
    redact_inbound_messages(&mut payload, &mut inbound_redactor);
    let inbound_us = inbound_start.elapsed().as_micros() as u64;
    let inbound_stats = inbound_redactor.stats();
    let vault = inbound_redactor.into_vault();

    state
        .metrics
        .total_inbound_us
        .fetch_add(inbound_us, Ordering::Relaxed);
    state
        .metrics
        .total_inbound_redactions
        .fetch_add(inbound_stats.redacted_count, Ordering::Relaxed);
    state.metrics.record_stats(inbound_stats);

    let upstream_url = format!(
        "{}/v1/chat/completions",
        state.config.upstream_url.trim_end_matches('/')
    );
    let mut req_builder = state.client.post(&upstream_url).json(&payload);
    if let Some(auth) = headers.get(header::AUTHORIZATION) {
        req_builder = req_builder.header(header::AUTHORIZATION, auth);
    }

    let upstream_resp = match req_builder.send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(
                request_id = %request_id,
                error = %e,
                "upstream request failed"
            );
            return error_response(StatusCode::BAD_GATEWAY, "upstream request failed");
        }
    };

    let upstream_status = upstream_resp.status();
    if !upstream_status.is_success() {
        let code = StatusCode::from_u16(upstream_status.as_u16())
            .unwrap_or(StatusCode::BAD_GATEWAY);
        let mut resp = error_response(code, "upstream returned non-success status");
        attach_proxy_headers(resp.headers_mut(), &request_id, inbound_stats.redacted_count);
        return resp;
    }

    if !is_stream {
        let body_bytes = match upstream_resp.bytes().await {
            Ok(b) => b,
            Err(_) => {
                return error_response(StatusCode::BAD_GATEWAY, "failed reading upstream response");
            }
        };

        let mut outbound_redactor = StreamRedactor::new(
            Arc::clone(&state.pipeline),
            vault,
            state.config.holdback,
            mode,
            AuditDirection::Out,
            request_id.clone(),
            state.config.audit_enabled,
        );

        let mut resp = match serde_json::from_slice::<Value>(&body_bytes) {
            Ok(mut json_val) => {
                redact_non_streaming_response(&mut json_val, &mut outbound_redactor);
                (StatusCode::OK, Json(json_val)).into_response()
            }
            Err(_) => {
                let raw_text = String::from_utf8_lossy(&body_bytes);
                let scrubbed = outbound_redactor.redact_full(&raw_text);
                (StatusCode::OK, scrubbed).into_response()
            }
        };

        let out_stats = outbound_redactor.stats();
        state.metrics.record_stats(out_stats);
        state
            .metrics
            .total_outbound_scan_us
            .fetch_add(out_stats.total_scan_us, Ordering::Relaxed);
        attach_proxy_headers(resp.headers_mut(), &request_id, inbound_stats.redacted_count);
        return resp;
    }

    // Streaming SSE response.
    let outbound_redactor = StreamRedactor::new(
        Arc::clone(&state.pipeline),
        vault,
        state.config.holdback,
        mode,
        AuditDirection::Out,
        request_id.clone(),
        state.config.audit_enabled,
    );

    let guard = ActiveStreamGuard::new(Arc::clone(&state.metrics));
    let metrics_ref = Arc::clone(&state.metrics);
    let upstream_stream = upstream_resp.bytes_stream().boxed();

    struct StreamState {
        upstream: futures_util::stream::BoxStream<'static, Result<Bytes, reqwest::Error>>,
        parser: SseFrameParser,
        redactor: StreamRedactor,
        pending: VecDeque<Bytes>,
        upstream_done: bool,
        stats_recorded: bool,
        metrics: Arc<ProxyMetrics>,
        _guard: ActiveStreamGuard,
    }

    impl Drop for StreamState {
        fn drop(&mut self) {
            if !self.stats_recorded {
                let s = self.redactor.stats();
                self.metrics.record_stats(s);
                self.metrics
                    .total_outbound_scan_us
                    .fetch_add(s.total_scan_us, Ordering::Relaxed);
                self.stats_recorded = true;
            }
        }
    }

    let initial = StreamState {
        upstream: upstream_stream,
        parser: SseFrameParser::new(),
        redactor: outbound_redactor,
        pending: VecDeque::new(),
        upstream_done: false,
        stats_recorded: false,
        metrics: metrics_ref,
        _guard: guard,
    };

    let body_stream = stream::unfold(initial, |mut st| async move {
        loop {
            if let Some(frame) = st.pending.pop_front() {
                return Some((Ok::<Bytes, std::io::Error>(frame), st));
            }
            if st.upstream_done {
                return None;
            }

            match st.upstream.next().await {
                Some(Ok(chunk)) => {
                    match st.parser.push_bytes(&chunk, &mut st.redactor) {
                        Ok(frames) => st.pending.extend(frames),
                        Err(e) => {
                            st.upstream_done = true;
                            return Some((Err(std::io::Error::other(e.to_string())), st));
                        }
                    }
                }
                Some(Err(e)) => {
                    st.upstream_done = true;
                    return Some((Err(std::io::Error::other(e.to_string())), st));
                }
                None => {
                    st.upstream_done = true;
                    match st.parser.finish(&mut st.redactor) {
                        Ok(frames) => st.pending.extend(frames),
                        Err(e) => {
                            return Some((Err(std::io::Error::other(e.to_string())), st));
                        }
                    }
                }
            }
        }
    });

    let mut response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache")
        .header("x-accel-buffering", "no")
        .body(Body::from_stream(body_stream))
        .unwrap_or_else(|_| error_response(StatusCode::INTERNAL_SERVER_ERROR, "response build error"));

    attach_proxy_headers(
        response.headers_mut(),
        &request_id,
        inbound_stats.redacted_count,
    );
    response
}
