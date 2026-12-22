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

