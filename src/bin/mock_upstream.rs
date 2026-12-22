use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const SYNTHETIC_LEAK_RESPONSE: &str = concat!(
    "Sure, here is the synthetic config for testing:\n",
    "API key: sk-proj-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH\n",
    "JWT: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\n",
    "Email: leak.synthetic@example.test\n",
    "Card: 4532-0151-1283-0366\n",
    "Phone: +1-415-555-0199\n",
    "IP: 10.24.18.92\n",
    "-----BEGIN RSA PRIVATE KEY-----\n",
    "MIIEowIBAAKCAQEAsyntheticFakeKeyBodyForDemo\n",
    "-----END RSA PRIVATE KEY-----\n",
    "End of synthetic response."
);

const SYNTHETIC_SECONDARY_LEAK: &str = " [leaked=sk-proj-z9Y8x7W6v5U4t3S2r1Q0p9O8n7M6l5]";

#[derive(Clone, Debug)]
struct MockConfig {
    listen: String,
    chunk_chars: usize,
    delay_ms: u64,
    echo_mode: bool,
}

impl Default for MockConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8001".to_string(),
            chunk_chars: 2,
            delay_ms: 0,
            echo_mode: false,
        }
    }
}

fn parse_args() -> MockConfig {
    let mut cfg = MockConfig::default();
    let args: Vec<String> = std::env::args().collect();
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" if i + 1 < args.len() => {
                cfg.listen = args[i + 1].clone();
                i += 2;
            }
            "--chunk-chars" if i + 1 < args.len() => {
                if let Ok(n) = args[i + 1].parse::<usize>() {
                    cfg.chunk_chars = n.max(1);
                }
                i += 2;
            }
            "--delay-ms" if i + 1 < args.len() => {
                if let Ok(ms) = args[i + 1].parse::<u64>() {
                    cfg.delay_ms = ms;
                }
                i += 2;
            }
            "--echo" => {
                cfg.echo_mode = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    cfg
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn extract_last_message_content(payload: &Value) -> String {
    payload
        .get("messages")
        .and_then(Value::as_array)
        .and_then(|arr| arr.last())
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn choose_response_text(cfg: &MockConfig, payload: &Value, model: &str) -> String {
    if model == "mock-echo-and-leak" {
        let echoed = extract_last_message_content(payload);
        format!("Echo: {echoed}{SYNTHETIC_SECONDARY_LEAK}")
    } else if cfg.echo_mode || model == "mock-echo" {
        extract_last_message_content(payload)
    } else {
        SYNTHETIC_LEAK_RESPONSE.to_string()
    }
}

fn slice_into_char_chunks(text: &str, chunk_chars: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return Vec::new();
    }
    chars
        .chunks(chunk_chars.max(1))
        .map(|c| c.iter().collect::<String>())
        .collect()
}

async fn health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "mock_upstream"
    }))
}

async fn chat_completions(
    State(cfg): State<Arc<MockConfig>>,
    Json(payload): Json<Value>,
) -> Response {
    let is_stream = payload
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let model = payload
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("mock-llm")
        .to_string();
    let created = unix_secs();
    let text = choose_response_text(&cfg, &payload, &model);
    let id = format!("chatcmpl-mock-{created}");

    if !is_stream {
        let body = json!({
            "id": id,
            "object": "chat.completion",
            "created": created,
            "model": model,
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": text
                },
                "finish_reason": "stop"
            }]
        });
        return (StatusCode::OK, Json(body)).into_response();
    }

    let chunks = slice_into_char_chunks(&text, cfg.chunk_chars);
    let delay = Duration::from_millis(cfg.delay_ms);

    let mut events_data: Vec<String> = Vec::with_capacity(chunks.len() + 3);
    // Initial role chunk matching OpenAI's streaming convention.
    events_data.push(
        json!({
            "id": id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [{
                "index": 0,
                "delta": { "role": "assistant" },
                "finish_reason": Value::Null
            }]
        })
        .to_string(),
    );

    for ch in chunks {
        events_data.push(
            json!({
                "id": id,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [{
                    "index": 0,
                    "delta": { "content": ch },
                    "finish_reason": Value::Null
                }]
            })
            .to_string(),
        );
    }

    events_data.push(
        json!({
            "id": id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [{
                "index": 0,
                "delta": {},
                "finish_reason": "stop"
            }]
        })
        .to_string(),
    );
    events_data.push("[DONE]".to_string());

    let s = stream::unfold((events_data.into_iter(), delay), |(mut iter, d)| async move {
        let item = iter.next()?;
        if !d.is_zero() && item != "[DONE]" {
            tokio::time::sleep(d).await;
        }
        Ok::<_, Infallible>(Event::default().data(item))
            .ok()
            .map(|ev| (Ok::<Event, Infallible>(ev), (iter, d)))
    });

    Sse::new(s).into_response()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = Arc::new(parse_args());
    let addr = cfg.listen.clone();

    let app = Router::new()
        .route("/health", get(health))
        .route("/v1/chat/completions", post(chat_completions))
        .with_state(cfg);

    let listener = TcpListener::bind(&addr).await?;
    println!("mock_upstream listening on http://{addr}");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
