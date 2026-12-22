use std::hint::black_box;
use std::sync::Arc;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use streaming_pii_proxy::audit::AuditDirection;
use streaming_pii_proxy::config::{HoldbackConfig, RedactMode, RuleConfig};
use streaming_pii_proxy::detector::DetectionPipeline;
use streaming_pii_proxy::stream_redactor::StreamRedactor;
use streaming_pii_proxy::vault::Vault;

fn build_mixed_payload() -> String {
    let block = concat!(
        "This is benign streaming assistant prose describing async Rust services, ",
        "bounded holdback windows, and structured audit telemetry for HTTP proxies. ",
        "Occasionally a synthetic secret leaks: sk-proj-a8F3kL9mQ2xR7vN4pT6wZ1bC5dE0gH ",
        "or an email like alice.synthetic@example.test or card 4532-0151-1283-0366 ",
        "or internal host 10.24.18.92 and support line +1-415-555-0199. ",
        "More normal text follows explaining UTF-8 boundary alignment and zero-copy framing. ",
        "Everything remains linear-time with aho-corasick and regex-automata.\n"
    );
    let mut out = String::with_capacity(66_000);
    while out.len() < 65_536 {
        out.push_str(block);
    }
    out
}

fn bench_redaction(c: &mut Criterion) {
    let pipe = Arc::new(DetectionPipeline::new(RuleConfig::default()).unwrap());
    let payload = build_mixed_payload();
    let payload_bytes = payload.len() as u64;

    let mut group = c.benchmark_group("redaction_throughput");
    group.throughput(Throughput::Bytes(payload_bytes));

    group.bench_function("full_buffer_scan", |b| {
        b.iter(|| {
            let matches = pipe.scan(black_box(&payload));
            black_box(matches.len())
        });
    });

    let holdback = HoldbackConfig::default();
    for chunk_size in [16usize, 64, 256, 4096] {
        // Align slices to char boundaries (payload is pure ASCII here, safe either way).
        let chunks: Vec<&str> = payload
            .as_bytes()
            .chunks(chunk_size)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();

        group.bench_with_input(
            BenchmarkId::new("stream_redactor", format!("{chunk_size}B")),
            &chunks,
            |b, chs| {
                b.iter(|| {
                    let mut redactor = StreamRedactor::new(
                        Arc::clone(&pipe),
                        Vault::new(),
                        holdback,
                        RedactMode::Redact,
                        AuditDirection::Out,
                        "bench",
                        false,
                    );
                    let mut out_len = 0usize;
                    for ch in chs.iter() {
                        out_len += redactor.push(black_box(ch)).len();
                    }
                    out_len += redactor.flush().len();
                    black_box(out_len)
                });
            },
        );
    }

    group.finish();
}

criterion_group!(benches, bench_redaction);
criterion_main!(benches);
