use std::sync::Arc;

use serde_json::Value;
use streaming_pii_proxy::audit::AuditDirection;
use streaming_pii_proxy::config::{HoldbackConfig, RedactMode, RuleConfig};
use streaming_pii_proxy::detector::DetectionPipeline;
use streaming_pii_proxy::sse::SseFrameParser;
use streaming_pii_proxy::stream_redactor::StreamRedactor;
use streaming_pii_proxy::vault::Vault;

fn new_redactor() -> StreamRedactor {
    let pipe = Arc::new(DetectionPipeline::new(RuleConfig::default()).unwrap());
    StreamRedactor::new(
        pipe,
        Vault::new(),
        HoldbackConfig::default(),
        RedactMode::Redact,
        AuditDirection::Out,
        "sse-test",
        false,
    )
}

fn build_sse_stream(contents: &[&str], delimiter: &str) -> Vec<u8> {
    let mut raw = String::new();
    for c in contents {
        let frame = serde_json::json!({
            "id": "chatcmpl-1",
            "object": "chat.completion.chunk",
            "created": 123,
            "model": "mock-llm",
            "choices": [{
                "index": 0,
                "delta": { "content": c },
                "finish_reason": Value::Null
            }]
        });
        raw.push_str("data: ");
        raw.push_str(&frame.to_string());
        raw.push_str(delimiter);
    }
    raw.push_str("data: [DONE]");
    raw.push_str(delimiter);
    raw.into_bytes()
}

fn parse_and_collect(raw: &[u8], chunk_sizes: &[usize]) -> (String, Vec<String>, bool) {
    let mut parser = SseFrameParser::new();
    let mut redactor = new_redactor();
    let mut frames_out = Vec::new();

    let mut pos = 0usize;
    let mut idx = 0usize;
    while pos < raw.len() {
        let step = chunk_sizes[idx % chunk_sizes.len()].max(1);
        let end = (pos + step).min(raw.len());
        let produced = parser.push_bytes(&raw[pos..end], &mut redactor).unwrap();
        frames_out.extend(produced);
        pos = end;
        idx += 1;
    }
    frames_out.extend(parser.finish(&mut redactor).unwrap());

    let mut reconstructed = String::new();
    let mut raw_frames = Vec::new();
    let mut saw_done = false;

    for b in frames_out {
        let s = String::from_utf8(b.to_vec()).unwrap();
        raw_frames.push(s.clone());
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("data: ") {
                if rest == "[DONE]" {
                    saw_done = true;
                } else {
                    let v: Value = serde_json::from_str(rest).unwrap();
                    if let Some(c) = v
                        .get("choices")
                        .and_then(|c| c.get(0))
                        .and_then(|c| c.get("delta"))
                        .and_then(|d| d.get("content"))
                        .and_then(Value::as_str)
                    {
                        reconstructed.push_str(c);
                    }
                }
            }
        }
    }

    (reconstructed, raw_frames, saw_done)
}

#[test]
fn splits_sse_across_every_byte_boundary_and_preserves_valid_json() {
    let secret = "sk-proj-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH";
    let raw = build_sse_stream(
        &[
            "Hello \"quoted\" \\path\\ ",
            "sk-proj-a8F3",
            "kL9mQ2xR7vN4",
            "pT6wZ1bC5dE0gH",
            "\nTrailing key: alice@example.test",
        ],
        "\n\n",
    );

    let (baseline, _, baseline_done) = parse_and_collect(&raw, &[raw.len()]);
    assert!(baseline_done);
    assert!(!baseline.contains(secret));
    assert!(!baseline.contains("alice@example.test"));
    assert!(baseline.contains("<API_KEY_1>"));
    assert!(baseline.contains("<EMAIL_1>"));
    assert!(baseline.contains("\"quoted\""));
    assert!(baseline.contains("\\path\\"));

    // Split at every single 2-way byte offset (including mid-UTF-8/mid-JSON/mid-data:).
    for split in 0..=raw.len() {
        let mut parser = SseFrameParser::new();
        let mut redactor = new_redactor();
        let mut out = Vec::new();
        out.extend(parser.push_bytes(&raw[..split], &mut redactor).unwrap());
        out.extend(parser.push_bytes(&raw[split..], &mut redactor).unwrap());
        out.extend(parser.finish(&mut redactor).unwrap());

        let mut text = String::new();
        let mut done = false;
        for b in out {
            let s = String::from_utf8(b.to_vec()).unwrap();
            for line in s.lines() {
                if let Some(rest) = line.strip_prefix("data: ") {
                    if rest == "[DONE]" {
                        done = true;
                    } else {
                        let v: Value = serde_json::from_str(rest).unwrap();
                        if let Some(c) = v["choices"][0]["delta"]["content"].as_str() {
                            text.push_str(c);
                        }
                    }
                }
            }
        }
        assert!(done, "missing [DONE] at split {split}");
        assert!(!text.contains(secret), "secret leaked at byte split {split}");
        assert_eq!(text, baseline, "content mismatch at byte split {split}");
    }

    // Also test 1-byte and tiny prime chunk sizes.
    for size in [1usize, 2, 3, 5, 13] {
        let (got, _, done) = parse_and_collect(&raw, &[size]);
        assert!(done);
        assert_eq!(got, baseline, "mismatch for chunk size {size}");
    }
}

#[test]
fn handles_crlf_delimiters_comments_and_utf8_byte_splits() {
    let mut raw = Vec::new();
    raw.extend_from_slice(b": keepalive ping\r\n\r\n");
    raw.extend_from_slice(&build_sse_stream(&["🔑 email ", "bob@example.test"], "\r\n\r\n"));

    let (text, frames, done) = parse_and_collect(&raw, &[1]);
    assert!(done);
    assert!(frames.iter().any(|f| f.starts_with(": keepalive ping")));
    assert!(!text.contains("bob@example.test"));
    assert!(text.contains("🔑 email <EMAIL_1>"));
}

#[test]
fn done_marker_flushes_trailing_secret_before_done() {
    let raw = build_sse_stream(&["secret at end: 4532-0151-1283-0366"], "\n\n");
    let (text, frames, done) = parse_and_collect(&raw, &[7]);
    assert!(done);
    assert!(frames.last().unwrap().trim() == "data: [DONE]");
    assert!(!text.contains("4532-0151-1283-0366"));
    assert!(text.contains("<CARD_1>"));
}

#[test]
fn finish_reason_chunk_flushes_content_before_stop() {
    let raw = concat!(
        "data: {\"id\":\"1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"end 10.24.18.92\"},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n"
    )
    .as_bytes();

    let (text, frames, done) = parse_and_collect(raw, &[3]);
    assert!(done);
    assert_eq!(text, "end <IPV4_1>");

    let content_idx = frames.iter().position(|f| f.contains("<IPV4_1>")).unwrap();
    let stop_idx = frames
        .iter()
        .position(|f| f.contains("\"finish_reason\":\"stop\""))
        .unwrap();
    let done_idx = frames.iter().position(|f| f.contains("[DONE]")).unwrap();
    assert!(content_idx < stop_idx && stop_idx < done_idx);
}
