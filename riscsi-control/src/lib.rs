//! Control protocol wire types and the JSON-lines codec `riscsi-server` uses.
//!
//! The control client users run is the Python package `riscsi-cmd`, which
//! implements this protocol on its own (ADR-0079).

pub mod error;
pub mod protocol;
pub mod stream;

pub use error::Error;
pub use protocol::{CURRENT_SCHEMA_ID, Command, ControlError, Hello, Response, SchemaId};
pub use stream::{decode_line, encode_line};
