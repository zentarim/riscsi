//! Backing file formats (ADR-0010).
//!
//! The QCOW2 header names at most one Backing file. Open follows those names to
//! build the Layers; the control plane does not supply them.

use std::path::Path;

/// Whether a Backing file is another QCOW2 image or a raw-format file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackingKind {
    /// Unformatted bytes. Ends the Layers.
    Raw,
    /// Another QCOW2 image, which may name its own Backing file.
    Qcow2,
}

impl BackingKind {
    /// The name a `backing_format` header extension gives this format.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Qcow2 => "qcow2",
        }
    }
}

/// A Backing format guess (ADR-0145): the format open took from the extension
/// of a Backing file's name because the Layer above records none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackingGuess {
    /// The Layer the guess opened, counted from 0 at the Overlay.
    pub layer: usize,
    /// The Backing file's name as the Layer above writes it.
    pub name: String,
    pub format: BackingKind,
}

/// The extensions a guess knows, in the order an error lists them.
pub(crate) const GUESSED_EXTENSIONS: &str =
    ".qcow and .qcow2 are qcow2; .raw, .bin and .img are raw";

/// The Backing format the extension of `name` names, in any ASCII case, or
/// `None` for an extension no guess knows.
pub(crate) fn guess_format(name: &str) -> Option<BackingKind> {
    let extension = Path::new(name).extension()?.to_str()?;
    let is = |known: &str| extension.eq_ignore_ascii_case(known);
    if is("qcow") || is("qcow2") {
        Some(BackingKind::Qcow2)
    } else if is("raw") || is("bin") || is("img") {
        Some(BackingKind::Raw)
    } else {
        None
    }
}

#[cfg(test)]
mod tests;
