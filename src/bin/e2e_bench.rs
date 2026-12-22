use std::collections::{BTreeMap, HashSet};
use std::convert::Infallible;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::response::sse::{Event, Sse};
use axum::routing::post;
use axum::{Json, Router};
use futures_util::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use streaming_pii_proxy::audit::AuditDirection;
use streaming_pii_proxy::config::{HoldbackConfig, ProxyConfig, RedactMode, RuleConfig};
use streaming_pii_proxy::detector::{DetectionPipeline, RuleKind};
use streaming_pii_proxy::error::ProxyError;
use streaming_pii_proxy::proxy::{AppState, build_router};
use streaming_pii_proxy::stream_redactor::StreamRedactor;
use streaming_pii_proxy::vault::Vault;
use tokio::net::TcpListener;

const STREAM_PAYLOAD: &str = concat!(
    "Here is a synthetic diagnostic output for benchmarking: ",
    "key=sk-proj-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH ",
    "email=bench.user@example.test card=4532-0151-1283-0366 ",
    "host=10.24.18.92 phone=+1-415-555-0199 ",
    "plus additional streaming prose to exercise the two-tier holdback window ",
    "across realistic SSE chunks without artificial sleep delays."
);

#[derive(Debug, Deserialize)]
struct ExpectedEntity {
    kind: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct EvalRecord {
    text: String,
    expected: Vec<ExpectedEntity>,
}

#[derive(Debug, Serialize)]
struct RuleMetrics {
    tp: usize,
    fp: usize,
    fn_count: usize,
    precision: f64,
    recall: f64,
    f1: f64,
}

#[derive(Debug, Serialize)]
struct LatencyStats {
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    mean_ms: f64,
}

#[derive(Debug, Serialize)]
struct WorkloadResult {
    concurrency: usize,
    requests: usize,
    total_wall_ms: f64,
    throughput_req_per_s: f64,
    total_latency: LatencyStats,
    ttft: LatencyStats,
}

#[derive(Debug, Serialize)]
struct ThroughputResult {
    label: String,
    payload_bytes: usize,
    iterations: usize,
    throughput_mb_per_s: f64,
}

fn calc_rule_metrics(tp: usize, fp: usize, fn_count: usize) -> RuleMetrics {
    let precision = if tp + fp == 0 {
        1.0
    } else {
        tp as f64 / (tp + fp) as f64
    };
    let recall = if tp + fn_count == 0 {
        1.0
    } else {
        tp as f64 / (tp + fn_count) as f64
    };
    let f1 = if precision + recall == 0.0 {
        0.0
    } else {
        2.0 * precision * recall / (precision + recall)
    };
    RuleMetrics {
        tp,
        fp,
        fn_count,
        precision: round4(precision),
        recall: round4(recall),
        f1: round4(f1),
    }
}

fn round4(x: f64) -> f64 {
    (x * 10_000.0).round() / 10_000.0
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

fn percentile_stats(samples_ms: &mut [f64]) -> LatencyStats {
    if samples_ms.is_empty() {
        return LatencyStats {
            p50_ms: 0.0,
            p95_ms: 0.0,
            p99_ms: 0.0,
            mean_ms: 0.0,
        };
    }
    samples_ms.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = samples_ms.len();
    let pick = |pct: f64| -> f64 {
        let idx = ((pct * (n as f64 - 1.0)).round() as usize).min(n - 1);
        round2(samples_ms[idx])
    };
    let mean = samples_ms.iter().sum::<f64>() / n as f64;
    LatencyStats {
        p50_ms: pick(0.50),
        p95_ms: pick(0.95),
        p99_ms: pick(0.99),
        mean_ms: round2(mean),
    }
}

fn eval_accuracy(
    records: &[EvalRecord],
    use_validators: bool,
) -> Result<(BTreeMap<String, RuleMetrics>, RuleMetrics), ProxyError> {
    let pipe = DetectionPipeline::new(RuleConfig {
        use_validators,
        ..RuleConfig::default()
    })?;

    let mut counts: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    for k in RuleKind::ALL {
        counts.insert(k.as_str().to_string(), (0, 0, 0));
    }
    let mut t_tp = 0usize;
    let mut t_fp = 0usize;
    let mut t_fn = 0usize;

    for rec in records {
        let expected: HashSet<(String, String)> = rec
            .expected
            .iter()
            .map(|e| (e.kind.clone(), e.value.clone()))
            .collect();
        let predicted: HashSet<(String, String)> = pipe
            .scan(&rec.text)
            .into_iter()
            .map(|m| (m.kind.as_str().to_string(), rec.text[m.start..m.end].to_string()))
            .collect();

        for item in &predicted {
            let entry = counts.entry(item.0.clone()).or_default();
            if expected.contains(item) {
                entry.0 += 1;
                t_tp += 1;
            } else {
                entry.1 += 1;
                t_fp += 1;
            }
        }
        for item in &expected {
            if !predicted.contains(item) {
                counts.entry(item.0.clone()).or_default().2 += 1;
                t_fn += 1;
            }
        }
    }

    let by_rule = counts
        .into_iter()
        .map(|(k, (tp, fp, fn_c))| (k, calc_rule_metrics(tp, fp, fn_c)))
        .collect();
    Ok((by_rule, calc_rule_metrics(t_tp, t_fp, t_fn)))
}

fn measure_scan_throughput(pipe: Arc<DetectionPipeline>) -> Vec<ThroughputResult> {
    let block = concat!(
        "This is benign streaming assistant prose describing async Rust services, ",
        "bounded holdback windows, and structured audit telemetry for HTTP proxies. ",
        "Occasionally a synthetic secret leaks: sk-proj-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH ",
        "or an email like alice.synthetic@example.test or card 4532-0151-1283-0366 ",
        "or internal host 10.24.18.92 and support line +1-415-555-0199. ",
        "More normal text follows explaining UTF-8 boundary alignment and zero-copy framing.\n"
    );
    let mut payload = String::with_capacity(66_000);
    while payload.len() < 65_536 {
        payload.push_str(block);
    }
    let payload_bytes = payload.len();
    let mut results = Vec::new();

    // Full-buffer scan throughput.
    let iters = 200usize;
    let start = Instant::now();
    let mut sink = 0usize;
    for _ in 0..iters {
        sink = sink.wrapping_add(pipe.scan(&payload).len());
    }
    let elapsed = start.elapsed().as_secs_f64().max(1e-9);
    let mb_s = (payload_bytes as f64 * iters as f64) / (1024.0 * 1024.0) / elapsed;
    let _ = sink;
    results.push(ThroughputResult {
        label: "full_buffer_scan".to_string(),
        payload_bytes,
        iterations: iters,
        throughput_mb_per_s: round2(mb_s),
    });

    let holdback = HoldbackConfig::default();
    for chunk_size in [16usize, 64, 256, 4096] {
        let chunks: Vec<&str> = payload
            .as_bytes()
            .chunks(chunk_size)
            .filter_map(|c| std::str::from_utf8(c).ok())
            .collect();
        let stream_iters = if chunk_size <= 64 { 20 } else { 80 };
        let start = Instant::now();
        let mut out_sink = 0usize;
        for _ in 0..stream_iters {
            let mut r = StreamRedactor::new(
                Arc::clone(&pipe),
                Vault::new(),
                holdback,
                RedactMode::Redact,
                AuditDirection::Out,
                "bench",
                false,
            );
            for ch in &chunks {
                out_sink = out_sink.wrapping_add(r.push(ch).len());
            }
            out_sink = out_sink.wrapping_add(r.flush().len());
        }
        let elapsed = start.elapsed().as_secs_f64().max(1e-9);
        let mb_s = (payload_bytes as f64 * stream_iters as f64) / (1024.0 * 1024.0) / elapsed;
        let _ = out_sink;
        results.push(ThroughputResult {
            label: format!("stream_{chunk_size}B"),
            payload_bytes,
            iterations: stream_iters,
            throughput_mb_per_s: round2(mb_s),
        });
    }

    results
}

fn verify_chunk_split_leaks(pipe: Arc<DetectionPipeline>) -> (usize, usize) {
    let cases = [
        (
            "sk-proj-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH",
            "Token sk-proj-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH ok.",
        ),
        (
            "4532-0151-1283-0366",
            "Card 4532-0151-1283-0366 billed.",
        ),
        (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            "JWT eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c end.",
        ),
        (
            "MIIEowIBAAKCAQEAsyntheticFakeKeyBody",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsyntheticFakeKeyBody\n-----END RSA PRIVATE KEY-----",
        ),
        ("bench.user@example.test", "Mail bench.user@example.test sent."),
        ("+1-415-555-0199", "Tel +1-415-555-0199 ok."),
        ("10.24.18.92", "Host 10.24.18.92 up."),
    ];

    let holdback = HoldbackConfig::default();
    let mut trials = 0usize;
    let mut leaks = 0usize;

    for (secret, text) in cases {
        let chars: Vec<char> = text.chars().collect();
        for size in [1usize, 2, 3, 5, 7, 13] {
            let mut r = StreamRedactor::new(
                Arc::clone(&pipe),
                Vault::new(),
                holdback,
                RedactMode::Redact,
                AuditDirection::Out,
                "leak-check",
                false,
            );
            let mut out = String::new();
            for ch in chars.chunks(size) {
                let s: String = ch.iter().collect();
                out.push_str(&r.push(&s));
            }
            out.push_str(&r.flush());
            trials += 1;
            if out.contains(secret) {
                leaks += 1;
            }
        }
    }

    (trials, leaks)
}

