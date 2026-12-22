use bytes::Bytes;
use serde_json::{Value, json};

use crate::error::ProxyError;
use crate::stream_redactor::StreamRedactor;

/// Incremental parser for OpenAI-compatible Server-Sent Events (SSE) streams.
///
/// Buffers raw bytes across arbitrary TCP chunk splits (including mid-line,
/// mid-JSON, and mid-UTF-8 sequences), feeds only extracted `delta.content`
/// strings into [`StreamRedactor`], and re-serializes JSON-safe SSE frames.
#[derive(Debug, Default)]
pub struct SseFrameParser {
    raw_buf: Vec<u8>,
    last_id: String,
    last_model: String,
    last_created: u64,
    flushed: bool,
    saw_done: bool,
}

impl SseFrameParser {
    pub fn new() -> Self {
        Self {
            raw_buf: Vec::new(),
            last_id: "chatcmpl-proxy".to_string(),
            last_model: "unknown".to_string(),
            last_created: 0,
            flushed: false,
            saw_done: false,
        }
    }

    /// Feed raw bytes from the upstream HTTP stream and return zero or more
    /// complete, valid, scrubbed SSE frames ready to forward to the client.
    pub fn push_bytes(
        &mut self,
        chunk: &[u8],
        redactor: &mut StreamRedactor,
    ) -> Result<Vec<Bytes>, ProxyError> {
        self.raw_buf.extend_from_slice(chunk);
        let mut out = Vec::new();

        while let Some((event_end, delim_len)) = find_event_delimiter(&self.raw_buf) {
            let block_bytes: Vec<u8> = self.raw_buf.drain(..event_end).collect();
            self.raw_buf.drain(..delim_len);

            let block = std::str::from_utf8(&block_bytes)
                .map_err(|e| ProxyError::SseParse(format!("invalid UTF-8 in SSE frame: {e}")))?;

            let frames = self.process_event_block(block, redactor)?;
            out.extend(frames);
        }

        Ok(out)
    }

    /// Handle end-of-stream when the upstream closes without sending `[DONE]`.
    /// Flushes any remaining partial buffer and redactor holdback safely.
    pub fn finish(&mut self, redactor: &mut StreamRedactor) -> Result<Vec<Bytes>, ProxyError> {
        let mut out = Vec::new();

        if !self.raw_buf.is_empty() {
            let remaining = std::mem::take(&mut self.raw_buf);
            let block = std::str::from_utf8(&remaining)
                .map_err(|e| ProxyError::SseParse(format!("invalid UTF-8 trailing SSE: {e}")))?;
            if !block.trim().is_empty() {
                out.extend(self.process_event_block(block, redactor)?);
            }
        }

        if !self.flushed {
            let tail = redactor.flush();
            self.flushed = true;
            if !tail.is_empty() {
                out.push(self.build_content_frame(&tail)?);
            }
        }

        Ok(out)
    }

    pub fn saw_done(&self) -> bool {
        self.saw_done
    }

    fn process_event_block(
        &mut self,
        block: &str,
        redactor: &mut StreamRedactor,
    ) -> Result<Vec<Bytes>, ProxyError> {
        let mut data_lines = Vec::new();
        let mut comment_lines = Vec::new();
        let mut other_lines = Vec::new();

        for raw_line in block.split('\n') {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            if line.is_empty() {
                continue;
            }
            if line.starts_with(':') {
                comment_lines.push(line);
            } else if let Some(rest) = line.strip_prefix("data:") {
                let value = rest.strip_prefix(' ').unwrap_or(rest);
                data_lines.push(value);
            } else {
                other_lines.push(line);
            }
        }

        let mut out = Vec::new();

        // Pass keepalive comments through verbatim.
        if data_lines.is_empty() && !comment_lines.is_empty() {
            let mut frame = String::new();
            for c in comment_lines {
                frame.push_str(c);
                frame.push('\n');
            }
            frame.push('\n');
            out.push(Bytes::from(frame));
            return Ok(out);
        }

        if data_lines.is_empty() {
            return Ok(out);
        }

        let payload = data_lines.join("\n");
        if payload.trim() == "[DONE]" {
            self.saw_done = true;
            if !self.flushed {
                let tail = redactor.flush();
                self.flushed = true;
                if !tail.is_empty() {
                    out.push(self.build_content_frame(&tail)?);
                }
            }
            out.push(Bytes::from_static(b"data: [DONE]\n\n"));
            return Ok(out);
        }

        let mut parsed: Value = match serde_json::from_str(&payload) {
            Ok(v) => v,
            Err(e) => {
                return Err(ProxyError::SseParse(format!(
                    "malformed JSON in SSE data frame: {e}"
                )));
            }
        };

        // Capture metadata from upstream chunk so flushed frames match shape.
        if let Some(id) = parsed.get("id").and_then(Value::as_str) {
            self.last_id = id.to_string();
        }
        if let Some(model) = parsed.get("model").and_then(Value::as_str) {
            self.last_model = model.to_string();
        }
        if let Some(created) = parsed.get("created").and_then(Value::as_u64) {
            self.last_created = created;
        }

        let mut has_finish_reason = false;
        let mut extracted_content: Option<String> = None;
        let mut has_non_content_delta = false;

        if let Some(choice) = parsed
            .get_mut("choices")
            .and_then(Value::as_array_mut)
            .and_then(|arr| arr.first_mut())
        {
            has_finish_reason = choice
                .get("finish_reason")
                .is_some_and(|v| !v.is_null());

            if let Some(delta) = choice.get_mut("delta").and_then(Value::as_object_mut) {
                if let Some(content_val) = delta.get("content").and_then(Value::as_str) {
                    extracted_content = Some(content_val.to_string());
                }
                has_non_content_delta = delta.keys().any(|k| k != "content");
            }
        }

        if let Some(content) = extracted_content {
            let safe = redactor.push(&content);
            if has_finish_reason {
                let mut combined = safe;
                if !self.flushed {
                    combined.push_str(&redactor.flush());
                    self.flushed = true;
                }
                if !combined.is_empty() {
                    out.push(self.build_content_frame(&combined)?);
                }
                if let Some(delta) = parsed
                    .get_mut("choices")
                    .and_then(Value::as_array_mut)
                    .and_then(|arr| arr.first_mut())
                    .and_then(|c| c.get_mut("delta"))
                    .and_then(Value::as_object_mut)
                {
                    delta.remove("content");
                }
                out.push(serialize_sse_json(&parsed, &other_lines)?);
            } else if !safe.is_empty() || has_non_content_delta {
                if let Some(delta) = parsed
                    .get_mut("choices")
                    .and_then(Value::as_array_mut)
                    .and_then(|arr| arr.first_mut())
                    .and_then(|c| c.get_mut("delta"))
                    .and_then(Value::as_object_mut)
                {
                    if safe.is_empty() {
                        delta.remove("content");
                    } else {
                        delta.insert("content".to_string(), Value::String(safe));
                    }
                }
                out.push(serialize_sse_json(&parsed, &other_lines)?);
            }
            // Otherwise holdback absorbed the content; skip emitting empty intermediate frame.
            return Ok(out);
        }

        if has_finish_reason && !self.flushed {
            let tail = redactor.flush();
            self.flushed = true;
            if !tail.is_empty() {
                out.push(self.build_content_frame(&tail)?);
            }
        }

        out.push(serialize_sse_json(&parsed, &other_lines)?);
        Ok(out)
    }

    fn build_content_frame(&self, content: &str) -> Result<Bytes, ProxyError> {
        let frame_json = json!({
            "id": self.last_id,
            "object": "chat.completion.chunk",
            "created": self.last_created,
            "model": self.last_model,
            "choices": [{
                "index": 0,
                "delta": { "content": content },
                "finish_reason": Value::Null
            }]
        });
        serialize_sse_json(&frame_json, &[])
    }
}

fn serialize_sse_json(value: &Value, extra_lines: &[&str]) -> Result<Bytes, ProxyError> {
    let encoded = serde_json::to_string(value)?;
    let mut frame = String::with_capacity(encoded.len() + 12);
    for line in extra_lines {
        frame.push_str(line);
        frame.push('\n');
    }
    frame.push_str("data: ");
    frame.push_str(&encoded);
    frame.push_str("\n\n");
    Ok(Bytes::from(frame))
}

/// Finds the earliest SSE event boundary (`\r\n\r\n` or `\n\n`).
fn find_event_delimiter(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0usize;
    while i + 1 < buf.len() {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some((i, 2));
        }
        if i + 3 < buf.len()
            && buf[i] == b'\r'
            && buf[i + 1] == b'\n'
            && buf[i + 2] == b'\r'
            && buf[i + 3] == b'\n'
        {
            return Some((i, 4));
        }
        i += 1;
    }
    None
}
