//! JSON-lines control stream codec.
//!
//! A control connection opens with the **hello** exchange (ADR-0003). After
//! it, each non-empty line is one JSON object (command or response). The
//! server reads and writes the lines; this module encodes and decodes them.

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::Error;

/// Serializes `value` as one JSON-lines frame (payload + `\n`).
pub fn encode_line(value: &impl Serialize) -> Result<Vec<u8>, Error> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    Ok(line)
}

/// Deserializes one JSON-lines frame payload (without trailing `\n`).
pub fn decode_line<T: DeserializeOwned>(payload: &[u8]) -> Result<T, Error> {
    Ok(serde_json::from_slice(payload)?)
}

#[cfg(test)]
mod tests;
