use std::convert::Infallible;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use streaming_pii_proxy::config::{ProxyConfig, RedactMode};
use streaming_pii_proxy::proxy::{AppState, build_router};
use tokio::net::TcpListener;

async fn spawn_mock_upstream(
    captured_inbound: Arc<Mutex<Vec<String>>>,
    delay_ms: u64,
    chunk_chars: usize,
) -> String {
    #[derive(Clone)]
    struct MockState {
        captured: Arc<Mutex<Vec<String>>>,
        delay_ms: u64,
        chunk_chars: usize,
    }

    async fn handler(State(st): State<MockState>, Json(payload): Json<Value>) -> Response {
        let content = payload["messages"][0]["content"]
            .as_str()
            .unwrap_or("")
            .to_string();
        st.captured.lock().unwrap().push(content.clone());

        let is_stream = payload["stream"].as_bool().unwrap_or(false);
        let model = payload["model"].as_str().unwrap_or("mock-leak");

        let reply = match model {
            "mock-echo-and-leak" => {
                format!("Echo: {content} new=sk-proj-z9Y8x7W6v5U4t3S2r1Q0p9O8n7M6l5")
            }
            "mock-echo" => content,
            _ => "Leaked: sk-proj-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH card 4532-0151-1283-0366 mail leak@example.test".to_string(),
        };

        if !is_stream {
            return Json(json!({
                "id": "chatcmpl-test",
                "object": "chat.completion",
                "created": 1,
                "model": model,
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": reply },
                    "finish_reason": "stop"
                }]
            }))
            .into_response();
        }

        let chars: Vec<char> = reply.chars().collect();
        let mut items: Vec<String> = chars
            .chunks(st.chunk_chars.max(1))
            .map(|c| {
                let s: String = c.iter().collect();
                json!({
                    "id": "chatcmpl-test",
                    "object": "chat.completion.chunk",
                    "created": 1,
                    "model": model,
                    "choices": [{
                        "index": 0,
                        "delta": { "content": s },
                        "finish_reason": Value::Null
                    }]
                })
                .to_string()
            })
            .collect();
        items.push("[DONE]".to_string());

        let delay = Duration::from_millis(st.delay_ms);
        let s = stream::unfold((items.into_iter(), delay), |(mut it, d)| async move {
            let data = it.next()?;
            if !d.is_zero() {
                tokio::time::sleep(d).await;
            }
            Some((Ok::<Event, Infallible>(Event::default().data(data)), (it, d)))
        });
        Sse::new(s).into_response()
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/v1/chat/completions", post(handler))
        .with_state(MockState {
            captured: captured_inbound,
            delay_ms,
            chunk_chars,
        });

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

async fn spawn_proxy(upstream_url: String, mode: RedactMode) -> (String, AppState) {
    let cfg = ProxyConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        upstream_url,
        mode,
        audit_enabled: true,
        ..ProxyConfig::default()
    };
    let state = AppState::new(cfg).unwrap();
    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state)
}

fn collect_sse_content(raw_sse: &str) -> String {
    let mut out = String::new();
    for line in raw_sse.lines() {
        if let Some(rest) = line.strip_prefix("data: ") {
            if rest == "[DONE]" {
                continue;
            }
            let v: Value = serde_json::from_str(rest).unwrap();
            if let Some(c) = v["choices"][0]["delta"]["content"].as_str() {
                out.push_str(c);
            }
        }
    }
    out
}

#[tokio::test]
async fn test_redact_mode_scrubs_inbound_and_outbound() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let upstream = spawn_mock_upstream(Arc::clone(&captured), 0, 2).await;
    let (proxy, _) = spawn_proxy(upstream, RedactMode::Redact).await;

    let inbound_key = "sk-proj-iNbOuNd9x8y7z6w5v4u3t2s1r0aB";
    let inbound_email = "user.inbound@example.test";
    let inbound_card = "4532-0151-1283-0366";

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{proxy}/v1/chat/completions"))
        .json(&json!({
            "model": "mock-leak",
            "stream": true,
            "messages": [{
                "role": "user",
                "content": format!("key={inbound_key} email={inbound_email} card={inbound_card}")
            }]
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    assert!(resp.headers().contains_key("x-request-id"));
    assert_eq!(resp.headers().get("x-inbound-redacted").unwrap(), "3");

    let body = resp.text().await.unwrap();
    let text = collect_sse_content(&body);

    // Inbound never reached upstream raw.
    let seen = captured.lock().unwrap()[0].clone();
    assert!(!seen.contains(inbound_key));
    assert!(!seen.contains(inbound_email));
    assert!(!seen.contains(inbound_card));
    assert!(seen.contains("<API_KEY_1>"));
    assert!(seen.contains("<EMAIL_1>"));
    assert!(seen.contains("<CARD_1>"));

    // Outbound leaked secrets never reached client raw.
    // Inbound already consumed <API_KEY_1>, <EMAIL_1>, and <CARD_1> in this request vault.
    assert!(!text.contains("sk-proj-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH"));
    assert!(!text.contains("4532-0151-1283-0366"));
    assert!(!text.contains("leak@example.test"));
    assert!(text.contains("<API_KEY_2>"));
    assert!(text.contains("<EMAIL_2>"));
    assert!(text.contains("<CARD_1>"));
}

#[tokio::test]
async fn test_restore_mode_restores_email_and_redacts_new_leak() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let upstream = spawn_mock_upstream(Arc::clone(&captured), 0, 2).await;
    let (proxy, _) = spawn_proxy(upstream, RedactMode::Redact).await;

    let orig_email = "alice.restore@example.test";
    let new_leak = "sk-proj-z9Y8x7W6v5U4t3S2r1Q0p9O8n7M6l5";

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{proxy}/v1/chat/completions"))
        .header("X-Redaction-Mode", "restore")
        .json(&json!({
            "model": "mock-echo-and-leak",
            "stream": true,
            "messages": [{
                "role": "user",
                "content": format!("Reach me at {orig_email}")
            }]
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    let text = collect_sse_content(&body);

    let seen = captured.lock().unwrap()[0].clone();
    assert!(!seen.contains(orig_email));
    assert!(seen.contains("<EMAIL_1>"));

    assert!(text.contains(orig_email), "expected restored email: {text}");
    assert!(!text.contains(new_leak), "new leak must be redacted: {text}");
    assert!(text.contains("<API_KEY_1>"));
}

#[tokio::test]
async fn test_non_streaming_json_redacts_both_directions() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let upstream = spawn_mock_upstream(Arc::clone(&captured), 0, 2).await;
    let (proxy, _) = spawn_proxy(upstream, RedactMode::Redact).await;

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{proxy}/v1/chat/completions"))
        .json(&json!({
            "model": "mock-leak",
            "stream": false,
            "messages": [{ "role": "user", "content": "email secret@example.test" }]
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let val: Value = resp.json().await.unwrap();
    let content = val["choices"][0]["message"]["content"].as_str().unwrap();

    assert!(!captured.lock().unwrap()[0].contains("secret@example.test"));
    assert!(!content.contains("sk-proj-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH"));
    assert!(!content.contains("leak@example.test"));
    assert!(!content.contains("4532-0151-1283-0366"));
}

#[tokio::test]
async fn test_twenty_concurrent_requests_have_zero_cross_vault_leakage() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let upstream = spawn_mock_upstream(Arc::clone(&captured), 0, 3).await;
    let (proxy, _) = spawn_proxy(upstream, RedactMode::Restore).await;

    let client = reqwest::Client::new();
    let mut handles = Vec::new();
    for i in 0..20usize {
        let c = client.clone();
        let p = proxy.clone();
        handles.push(tokio::spawn(async move {
            let my_email = format!("tenant{i:02}@isolation.test");
            let resp = c
                .post(format!("{p}/v1/chat/completions"))
                .json(&json!({
                    "model": "mock-echo",
                    "stream": true,
                    "messages": [{ "role": "user", "content": format!("hi {my_email}") }]
                }))
                .send()
                .await
                .unwrap();
            let body = resp.text().await.unwrap();
            let text = collect_sse_content(&body);
            (i, my_email, text)
        }));
    }

    for h in handles {
        let (i, my_email, text) = h.await.unwrap();
        assert!(text.contains(&my_email), "req {i} missing its own email: {text}");
        for j in 0..20usize {
            if j != i {
                let other = format!("tenant{j:02}@isolation.test");
                assert!(!text.contains(&other), "cross-vault leak from {j} into {i}");
            }
        }
    }
}

#[tokio::test]
async fn test_client_abort_returns_active_streams_to_zero() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let upstream = spawn_mock_upstream(Arc::clone(&captured), 25, 2).await;
    let (proxy, state) = spawn_proxy(upstream, RedactMode::Redact).await;

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{proxy}/v1/chat/completions"))
        .json(&json!({
            "model": "mock-leak",
            "stream": true,
            "messages": [{ "role": "user", "content": "trigger slow stream" }]
        }))
        .send()
        .await
        .unwrap();

    let mut s = resp.bytes_stream();
    // Read just one chunk, then abort by dropping the stream early.
    let _ = s.next().await;
    drop(s);

    tokio::time::sleep(Duration::from_millis(80)).await;
    let metrics = state.metrics.snapshot();
    assert_eq!(metrics["active_streams"], 0);
}

#[derive(Clone)]
struct BufWriter(Arc<Mutex<Vec<u8>>>);

impl Write for BufWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn test_audit_logs_never_contain_raw_secrets() {
    let log_buf = Arc::new(Mutex::new(Vec::new()));
    let make_writer = {
        let b = Arc::clone(&log_buf);
        move || BufWriter(Arc::clone(&b))
    };

    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(make_writer)
        .with_max_level(tracing::Level::INFO)
        .finish();
    let _ = tracing::subscriber::set_global_default(subscriber);

    let captured = Arc::new(Mutex::new(Vec::new()));
    let upstream = spawn_mock_upstream(Arc::clone(&captured), 0, 4).await;
    let (proxy, _) = spawn_proxy(upstream, RedactMode::Redact).await;

    let raw_key = "sk-proj-AUDITCHECK9a8b7c6d5e4f3g2h1j";
    let raw_email = "audit.secret@example.test";

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{proxy}/v1/chat/completions"))
        .json(&json!({
            "model": "mock-leak",
            "stream": true,
            "messages": [{ "role": "user", "content": format!("{raw_key} {raw_email}") }]
        }))
        .send()
        .await
        .unwrap();
    let _ = resp.text().await.unwrap();

    let logs = String::from_utf8(log_buf.lock().unwrap().clone()).unwrap();
    assert!(!logs.contains(raw_key), "audit log leaked inbound key!");
    assert!(!logs.contains(raw_email), "audit log leaked inbound email!");
    assert!(
        !logs.contains("sk-proj-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH"),
        "audit log leaked outbound key!"
    );
    assert!(
        !logs.contains("4532-0151-1283-0366"),
        "audit log leaked outbound card!"
    );
    assert!(
        logs.contains("redaction_event"),
        "expected audit event in logs, got: {logs:?}"
    );
}
