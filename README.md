# `streaming-pii-proxy`

A standalone, async **Rust (Tokio + Axum)** reverse proxy that scrubs **secrets and structured PII** in real time for OpenAI-compatible streaming LLM endpoints (`POST /v1/chat/completions`, SSE `data: ...` ending with `data: [DONE]`).

It runs completely standalone with an included **`mock_upstream`** binary—no external API keys required—and scrubs traffic both **inbound** (request messages -> upstream) and **outbound** (live SSE token stream -> client) without breaking SSE framing, splitting UTF-8 codepoints, or buffering entire responses.

---

## Architecture

```mermaid
flowchart LR
    Client["Client (SSE / JSON)"]
    subgraph Proxy["streaming-pii-proxy (Axum + Tokio)"]
        Inbound["Inbound Redactor\n(messages[].content)"]
        Vault["Per-Request Vault\n(Zeroizing<String>)"]
        Pipeline["Arc<DetectionPipeline>\n(aho-corasick + regex-automata\n+ Luhn + Shannon Entropy)"]
        SseParser["SseFrameParser\n(delta.content only)"]
        OutRedactor["StreamRedactor\n(Two-Tier Holdback\n+ Optional Restore)"]
        Audit["Metadata-Only\nJSON Audit Logger"]
    end
    Upstream["Upstream LLM / mock_upstream"]

    Client -->|"POST /v1/chat/completions"| Inbound
    Inbound <--> Vault
    Inbound --> Pipeline
    Inbound --> Audit
    Inbound -->|"Scrubbed Prompt"| Upstream
    Upstream -->|"Fragmented SSE Chunks"| SseParser
    SseParser --> OutRedactor
    OutRedactor <--> Vault
    OutRedactor --> Pipeline
    OutRedactor --> Audit
    OutRedactor -->|"Valid Scrubbed SSE"| Client
```

- **Lock-free shared scanning:** `DetectionPipeline` is immutable and shared across all Tokio worker tasks behind `Arc`.
- **Per-request isolation:** Each HTTP request allocates its own `Vault` mapping secrets to monotonic placeholders (`<API_KEY_1>`, `<EMAIL_1>`, `<CARD_1>`, etc.), with zero cross-request sharing.
- **Zero `unsafe` & typed errors:** No `unsafe` blocks and no `.unwrap()` / `.expect()` on runtime, network, or parsing paths (`thiserror` + `?` propagation).

---

## Why Naive Per-Chunk Regex Fails (Two-Tier Holdback Worked Trace)

When an LLM streams tokens as 1–3 character SSE chunks, secrets are routinely split across chunk boundaries:

| Chunk | Raw `delta.content` | Naive Per-Chunk Regex Output | `StreamRedactor` Buffer State | Emitted Safe Output |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `"Key: "` | `"Key: "` | `"Key: "` (held in Tier-1 tail) | `""` |
| 2 | `"sk-"` | `"sk-"` (**miss**) | `"Key: sk-"` (Tier-2 open prefix `sk-`) | `""` |
| 3 | `"proj-a8F3"` | `"proj-a8F3"` (**leak**) | `"Key: sk-proj-a8F3"` | `""` |
| 4 | `"kL9mQ2xR7vN4pT6wZ1bC5dE0gH"` | raw key (**leak**) | `"Key: sk-proj-a8F3...gH"` | `""` |
| 5 | `" done."` | `" done."` | closed -> scan & replace | `"Key: <API_KEY_1> done."` (once outside tail) |
| EOF | `[DONE]` | — | `flush()` remaining tail | trailing bytes flushed before `data: [DONE]` |

How the **two-tier holdback buffer** works (`src/stream_redactor.rs`):
1. **Tier 1 — Bounded UTF-8 tail (`tail_bytes = 128`):** Always keeps at least the trailing `tail_bytes`, stepping **backward** to a valid `is_char_boundary` so multibyte characters (emojis, Devanagari, CJK) can never panic or split.
2. **Tier 2 — Open-prefix holdback:** Uses `aho-corasick` to detect potentially unclosed prefixes (`-----BEGIN`, `eyJ`, `sk-`, `AKIA`, `ghp_`, `github_pat_`, `AIza`) and, in `restore` mode, unclosed `<API_KEY_...` placeholder prefixes, pulling the safe split back to the candidate start.
3. **Hard cap / Fail-closed (`max_hold_bytes = 4096`):** If an adversarial stream sends an unclosed `-----BEGIN PRIVATE KEY-----` longer than `max_hold_bytes`, it fails **closed** by emitting `<PEM_KEY_TRUNCATED>` and dropping the key body while keeping memory bounded.
4. **Overlap-safe emission & EOF flush:** Never emits past a match that crosses `safe_end`. On `finish_reason: "stop"` or `data: [DONE]`, `SseFrameParser` flushes the remaining buffer before forwarding the terminal frame.

---

## Verified Benchmarks & Evaluation

All numbers below come directly from executed runs on this repository (`benchmarks/results/metrics.json` and `cargo bench --bench redaction_bench`). The evaluation corpus (`data/eval_corpus.jsonl`) contains **184 strictly synthetic examples** (120 positives across 7 rule kinds + 64 hard-negative decoys).

### 1. Accuracy & Validator Ablation (`data/eval_corpus.jsonl`)

| Mode | TP | FP | FN | Precision | Recall | F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Raw rules only** (`use_validators = false`) | 123 | 43 | 1 | 0.7410 | 0.9919 | 0.8483 |
| **Full pipeline** (`use_validators = true`: Luhn + entropy + IPv4 octet check) | 123 | **0** | 1 | **1.0000** | 0.9919 | **0.9960** |

False-positive reduction by rule:
- `api_key`: `14 -> 0` FP (Shannon entropy + character-class gating filters phrases like `sk-test-token-example` and `sk-my-demo-variable-here`)
- `card`: `17 -> 0` FP (Luhn mod-10 rejects invalid 16-digit tracking/order IDs)
- `ipv4`: `12 -> 0` FP (octet range check rejects `999.1.1.1`, `256.10.20.30`, etc.)
- `phone`: `0` FP, `1` FN (`Recall = 0.9474`, `F1 = 0.9730`)

### 2. Chunk-Split Leakage Verification

- `e2e_bench` leak check: **42 trials, 0 leaks** across all 7 rule kinds and chunk sizes `1, 2, 3, 5, 7, 13` chars.
- `tests/stream_redactor_tests.rs`: 0 leaks across single-char splits, every 2-way char boundary split, fixed sizes (`2, 3, 7, 16, 64`), and **500 seeded random chunk schedules** per secret type.
- `tests/sse_tests.rs`: 0 leaks and valid JSON on every frame across every 2-way raw byte split (including mid-line, mid-JSON, and mid-UTF-8).

### 3. Scan Throughput (~64 KiB Mixed Payload)

| Workload | `e2e_bench` (MB/s) | Criterion `redaction_bench` (MiB/s) | Criterion Mean Time |
| :--- | ---: | ---: | ---: |
| Full-buffer scan | 71.42 MB/s | 79.11 MiB/s | 796.17 µs |
| Streaming (`16 B` chunks) | 3.85 MB/s | 4.37 MiB/s | 14.42 ms |
| Streaming (`64 B` chunks) | 11.40 MB/s | 14.14 MiB/s | 4.46 ms |
| Streaming (`256 B` chunks) | 23.64 MB/s | 31.03 MiB/s | 2.03 ms |
| Streaming (`4096 B` chunks) | 53.37 MB/s | 67.72 MiB/s | 930.14 µs |

*Small-chunk streaming trades throughput for minimal latency because each incoming chunk re-scans the active holdback window.*

### 4. End-to-End Proxy Latency Overhead (0 ms `mock_upstream`, 4-char SSE chunks)

| Concurrency | Path | p50 | p95 | p99 | TTFT p50 | Req/s |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `c = 1` (50 reqs) | Direct | 0.36 ms | 0.54 ms | 0.74 ms | 0.28 ms | 2,573.4 |
| `c = 1` (50 reqs) | Proxied | 1.74 ms (**+1.38 ms**) | 2.47 ms (**+1.93 ms**) | 3.09 ms | 0.91 ms (**+0.63 ms**) | 539.0 |
| `c = 16` (64 reqs) | Direct | 1.01 ms | 2.16 ms | 2.30 ms | 0.81 ms | 11,356.6 |
| `c = 16` (64 reqs) | Proxied | 7.65 ms (**+6.64 ms**) | 9.73 ms (**+7.57 ms**) | 9.93 ms | 4.93 ms (**+4.12 ms**) | 1,860.9 |

---

## Design Tradeoffs & Non-Goals

- **Deterministic detection only:** Targets secrets (`sk-`, `AKIA`, `ghp_`, `github_pat_`, `AIza`, JWTs, PEM private keys) and structured PII (emails, phone numbers, IPv4, Luhn-validated cards). **Free-form NLP/NER entities** (human names, street addresses, unstructured medical notes) are explicit non-goals.
- **Synthetic evaluation corpus:** Accuracy/F1 metrics reflect performance on the included 184-record synthetic corpus, not arbitrary production traffic distributions.
- **Memory hygiene boundary (`zeroize`):** Secrets stored in the per-request `Vault` are wrapped in `zeroize::Zeroizing<String>` and explicitly zeroized on `Drop`. This limits heap lifetime inside the vault, but cannot guarantee erasure of transient copies held by the OS kernel, allocator free lists, JSON parsers, TLS/HTTP buffers, or upstream/downstream sockets.
- **Metadata-only audit logs:** Audit events (`target: "audit"`) record `request_id`, `direction`, `rule_type`, `action`, `byte_offset`, `match_len`, and `latency_us`—never raw secrets, tokens, or prompt/response bodies.
- **TTFT vs. safety:** Tier-1/Tier-2 holdback buffers introduce small first-token latency proportional to the trailing window until enough bytes arrive or an open candidate closes.
- **Fail-closed truncation:** Unclosed PEM blocks exceeding `max_hold_bytes` are replaced with `<PEM_KEY_TRUNCATED>` rather than letting memory grow unbounded.

---

## Quickstart

### Run Tests & Benchmarks

**PowerShell:**
```powershell
cargo test --all-targets
cargo test --release --test accuracy_eval_test -- --nocapture
cargo bench --bench redaction_bench
cargo run --release --bin e2e_bench
```

**Bash:**
```bash
cargo test --all-targets
cargo test --release --test accuracy_eval_test -- --nocapture
cargo bench --bench redaction_bench
cargo run --release --bin e2e_bench
```

### Live Standalone Demo (`mock_upstream` + `streaming-pii-proxy`)

Terminal 1 — start the built-in mock SSE upstream (slices fake secrets into 2-char chunks):
```bash
cargo run --release --bin mock_upstream -- --listen 127.0.0.1:8001 --chunk-chars 2 --delay-ms 10
```

Terminal 2 — start the redaction proxy:
```bash
cargo run --release --bin streaming-pii-proxy -- --listen 127.0.0.1:8080 --upstream http://127.0.0.1:8001 --mode redact
```

Terminal 3 — send a streaming chat completion request and inspect metrics:

**PowerShell:**
```powershell
curl.exe -N -X POST http://127.0.0.1:8080/v1/chat/completions `
  -H "Content-Type: application/json" `
  -d '{"model":"mock-leak","stream":true,"messages":[{"role":"user","content":"My key is sk-proj-dEmO9x8y7z6w5v4u3t2s1r0aB and email demo@example.test"}]}'

curl.exe http://127.0.0.1:8080/metrics
```

**Bash:**
```bash
curl -N -X POST http://127.0.0.1:8080/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{"model":"mock-leak","stream":true,"messages":[{"role":"user","content":"My key is sk-proj-dEmO9x8y7z6w5v4u3t2s1r0aB and email demo@example.test"}]}'

curl http://127.0.0.1:8080/metrics
```

To test **restore mode** per request, pass `-H "X-Redaction-Mode: restore"` with `"model": "mock-echo-and-leak"`: the proxy restores your original inbound email placeholder while still redacting any newly leaked secret injected by upstream.

---

## Configuration

See [config.example.toml](config.example.toml) for all TOML options (`listen_addr`, `upstream_url`, `mode`, `holdback.tail_bytes`, `holdback.max_hold_bytes`, and per-rule toggles including `use_validators` and `min_entropy`). CLI flags (`--config`, `--listen`, `--upstream`, `--mode`) and environment variables (`PROXY_CONFIG`, `PROXY_LISTEN`, `PROXY_UPSTREAM`, `PROXY_MODE`) override defaults.

## Endpoints

| Method | Path | Description |
| :--- | :--- | :--- |
| `POST` | `/v1/chat/completions` | OpenAI-compatible streaming (`stream: true`) and JSON (`stream: false`) redacting proxy. Supports `X-Redaction-Mode: redact\|restore`. Returns `X-Request-Id` and `X-Inbound-Redacted`. |
| `GET` | `/health` | Liveness check (`{"status":"ok"}`). |
| `GET` | `/metrics` | Lock-free JSON counters (`total_requests`, `active_streams`, `total_redactions`, `total_restorations`, `total_truncated`, `by_rule`). |
