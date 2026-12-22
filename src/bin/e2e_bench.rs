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

async fn spawn_fast_mock_upstream() -> Result<String, ProxyError> {
    async fn handler(Json(_payload): Json<Value>) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
        let chars: Vec<char> = STREAM_PAYLOAD.chars().collect();
        let mut items: Vec<String> = chars
            .chunks(4)
            .map(|c| {
                let s: String = c.iter().collect();
                json!({
                    "id": "chatcmpl-bench",
                    "object": "chat.completion.chunk",
                    "created": 1,
                    "model": "mock-bench",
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

        let s = stream::iter(items.into_iter().map(|d| Ok::<Event, Infallible>(Event::default().data(d))));
        Sse::new(s)
    }

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let app = Router::new().route("/v1/chat/completions", post(handler));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(format!("http://{addr}"))
}

async fn spawn_proxy(upstream_url: String) -> Result<String, ProxyError> {
    let cfg = ProxyConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        upstream_url,
        mode: RedactMode::Redact,
        audit_enabled: false, // disable stdout JSON spam during latency bench
        ..ProxyConfig::default()
    };
    let state = AppState::new(cfg)?;
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(format!("http://{addr}"))
}

async fn run_workload(
    client: reqwest::Client,
    url: String,
    concurrency: usize,
    total_requests: usize,
) -> Result<WorkloadResult, ProxyError> {
    let sem = Arc::new(tokio::sync::Semaphore::new(concurrency));
    let body = json!({
        "model": "mock-bench",
        "stream": true,
        "messages": [{ "role": "user", "content": "Run benchmark with synthetic key sk-proj-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH" }]
    });

    // Warmup.
    let _ = client.post(&url).json(&body).send().await
        .map_err(|e| ProxyError::Upstream(e.to_string()))?
        .text()
        .await;

    let wall_start = Instant::now();
    let mut handles = Vec::with_capacity(total_requests);

    for _ in 0..total_requests {
        let permit = Arc::clone(&sem)
            .acquire_owned()
            .await
            .map_err(|e| ProxyError::Internal(e.to_string()))?;
        let c = client.clone();
        let u = url.clone();
        let b = body.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let req_start = Instant::now();
            let resp = c
                .post(&u)
                .json(&b)
                .send()
                .await
                .map_err(|e| ProxyError::Upstream(e.to_string()))?;
            let mut s = resp.bytes_stream();
            let mut ttft_ms = 0.0f64;
            let mut first = true;
            while let Some(chunk) = s.next().await {
                let bytes = chunk.map_err(|e| ProxyError::Upstream(e.to_string()))?;
                if first && !bytes.is_empty() {
                    ttft_ms = req_start.elapsed().as_secs_f64() * 1000.0;
                    first = false;
                }
            }
            let total_ms = req_start.elapsed().as_secs_f64() * 1000.0;
            Ok::<(f64, f64), ProxyError>((total_ms, ttft_ms))
        }));
    }

    let mut totals = Vec::with_capacity(total_requests);
    let mut ttfts = Vec::with_capacity(total_requests);
    for h in handles {
        let (t, f) = h.await.map_err(|e| ProxyError::Internal(e.to_string()))??;
        totals.push(t);
        ttfts.push(f);
    }

    let wall_ms = wall_start.elapsed().as_secs_f64() * 1000.0;
    let rps = total_requests as f64 / (wall_ms / 1000.0).max(1e-9);

    Ok(WorkloadResult {
        concurrency,
        requests: total_requests,
        total_wall_ms: round2(wall_ms),
        throughput_req_per_s: round2(rps),
        total_latency: percentile_stats(&mut totals),
        ttft: percentile_stats(&mut ttfts),
    })
}

#[tokio::main]
async fn main() -> Result<(), ProxyError> {
    let raw_jsonl = fs::read_to_string("data/eval_corpus.jsonl")?;
    let records: Vec<EvalRecord> = raw_jsonl
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;

    let (raw_by_rule, raw_overall) = eval_accuracy(&records, false)?;
    let (val_by_rule, val_overall) = eval_accuracy(&records, true)?;

    let pipe = Arc::new(DetectionPipeline::new(RuleConfig::default())?);
    let throughput = measure_scan_throughput(Arc::clone(&pipe));
    let (split_trials, leaks_detected) = verify_chunk_split_leaks(pipe);

    let upstream_url = spawn_fast_mock_upstream().await?;
    let proxy_url = spawn_proxy(upstream_url.clone()).await?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| ProxyError::Internal(e.to_string()))?;

    let direct_endpoint = format!("{upstream_url}/v1/chat/completions");
    let proxied_endpoint = format!("{proxy_url}/v1/chat/completions");

    let direct_c1 = run_workload(client.clone(), direct_endpoint.clone(), 1, 50).await?;
    let proxied_c1 = run_workload(client.clone(), proxied_endpoint.clone(), 1, 50).await?;
    let direct_c16 = run_workload(client.clone(), direct_endpoint, 16, 64).await?;
    let proxied_c16 = run_workload(client, proxied_endpoint, 16, 64).await?;

    let metrics = json!({
        "corpus_size": records.len(),
        "accuracy_ablation": {
            "raw_rules_only": {
                "overall": raw_overall,
                "by_rule": raw_by_rule
            },
            "full_pipeline": {
                "overall": val_overall,
                "by_rule": val_by_rule
            }
        },
        "chunk_split_leak_check": {
            "trials": split_trials,
            "leaks_detected": leaks_detected
        },
        "scan_throughput": throughput,
        "e2e_overhead": {
            "concurrency_1": {
                "direct": direct_c1,
                "proxied": proxied_c1,
                "p50_delta_ms": round2(proxied_c1.total_latency.p50_ms - direct_c1.total_latency.p50_ms),
                "p95_delta_ms": round2(proxied_c1.total_latency.p95_ms - direct_c1.total_latency.p95_ms),
                "ttft_p50_delta_ms": round2(proxied_c1.ttft.p50_ms - direct_c1.ttft.p50_ms)
            },
            "concurrency_16": {
                "direct": direct_c16,
                "proxied": proxied_c16,
                "p50_delta_ms": round2(proxied_c16.total_latency.p50_ms - direct_c16.total_latency.p50_ms),
                "p95_delta_ms": round2(proxied_c16.total_latency.p95_ms - direct_c16.total_latency.p95_ms),
                "ttft_p50_delta_ms": round2(proxied_c16.ttft.p50_ms - direct_c16.ttft.p50_ms)
            }
        }
    });

    let out_path = Path::new("benchmarks/results/metrics.json");
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_path, serde_json::to_string_pretty(&metrics)?)?;

    println!("=== streaming-pii-proxy E2E Benchmark Summary ===");
    println!("Corpus size: {}", records.len());
    println!(
        "Accuracy (Raw):       P={:.4} R={:.4} F1={:.4} (FP={})",
        raw_overall.precision, raw_overall.recall, raw_overall.f1, raw_overall.fp
    );
    println!(
        "Accuracy (Validated): P={:.4} R={:.4} F1={:.4} (FP={})",
        val_overall.precision, val_overall.recall, val_overall.f1, val_overall.fp
    );
    println!("Chunk-split leak check: {split_trials} trials, {leaks_detected} leaks");
    println!("\nScan Throughput:");
    for t in &throughput {
        println!("  {:<20} {:>8.2} MB/s", t.label, t.throughput_mb_per_s);
    }
    println!("\nE2E Streaming Overhead (c=1, 50 reqs):");
    println!(
        "  Direct  p50={:.2}ms p95={:.2}ms p99={:.2}ms | TTFT p50={:.2}ms | {:.1} req/s",
        direct_c1.total_latency.p50_ms,
        direct_c1.total_latency.p95_ms,
        direct_c1.total_latency.p99_ms,
        direct_c1.ttft.p50_ms,
        direct_c1.throughput_req_per_s
    );
    println!(
        "  Proxied p50={:.2}ms p95={:.2}ms p99={:.2}ms | TTFT p50={:.2}ms | {:.1} req/s",
        proxied_c1.total_latency.p50_ms,
        proxied_c1.total_latency.p95_ms,
        proxied_c1.total_latency.p99_ms,
        proxied_c1.ttft.p50_ms,
        proxied_c1.throughput_req_per_s
    );
    println!("\nE2E Streaming Overhead (c=16, 64 reqs):");
    println!(
        "  Direct  p50={:.2}ms p95={:.2}ms p99={:.2}ms | TTFT p50={:.2}ms | {:.1} req/s",
        direct_c16.total_latency.p50_ms,
        direct_c16.total_latency.p95_ms,
        direct_c16.total_latency.p99_ms,
        direct_c16.ttft.p50_ms,
        direct_c16.throughput_req_per_s
    );
    println!(
        "  Proxied p50={:.2}ms p95={:.2}ms p99={:.2}ms | TTFT p50={:.2}ms | {:.1} req/s",
        proxied_c16.total_latency.p50_ms,
        proxied_c16.total_latency.p95_ms,
        proxied_c16.total_latency.p99_ms,
        proxied_c16.ttft.p50_ms,
        proxied_c16.throughput_req_per_s
    );
    println!("\nSaved verified results to {}", out_path.display());
    Ok(())
}
