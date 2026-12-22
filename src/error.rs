use thiserror::Error;

/// Typed errors across the streaming PII/secret redaction proxy.
#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TOML parse error: {0}")]
    TomlParse(#[from] toml::de::Error),

    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("detection engine build error: {0}")]
    DetectorBuild(String),

    #[error("invalid SSE frame: {0}")]
    SseParse(String),

    #[error("upstream HTTP error: {0}")]
    Upstream(String),

    #[error("invalid request: {0}")]
    BadRequest(String),

    #[error("internal error: {0}")]
    Internal(String),
}
