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

