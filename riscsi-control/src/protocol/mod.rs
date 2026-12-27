//! Control protocol wire types (ADR-0003).

use serde::{Deserialize, Serialize};

/// Current control protocol schema id (ADR-0003).
pub const CURRENT_SCHEMA_ID: &str = "riscsi-control/1";

/// Negotiated control protocol schema id (ADR-0003).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SchemaId(pub String);

impl SchemaId {
    pub fn current() -> Self {
        Self(CURRENT_SCHEMA_ID.to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for SchemaId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

/// Hello exchange payload; initiates a control stream (ADR-0003).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub schema: SchemaId,
}

/// Control command envelope (ADR-0003).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Command {
    pub layer: String,
    pub op: String,
    pub id: String,
    pub params: serde_json::Value,
}

/// Stable snake_case error code with a human-readable message (ADR-0003).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlError {
    pub code: String,
    pub message: String,
}

/// Control response envelope (ADR-0003).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub ok: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error: Option<ControlError>,
}

impl Response {
    pub fn success(id: impl Into<String>, ok: serde_json::Value) -> Self {
        Self {
            id: id.into(),
            ok: Some(ok),
            error: None,
        }
    }

    pub fn failure(id: impl Into<String>, error: ControlError) -> Self {
        Self {
            id: id.into(),
            ok: None,
            error: Some(error),
        }
    }
}

#[cfg(test)]
mod tests;
