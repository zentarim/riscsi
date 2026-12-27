//! Control protocol and stream errors.

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("control stream closed")]
    StreamClosed,

    #[error("unsupported schema id: {0}")]
    UnsupportedSchemaId(String),
}

#[cfg(test)]
mod tests;
