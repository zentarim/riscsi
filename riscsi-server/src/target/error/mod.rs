//! Why a Target thread refused a command from Main.

use std::fmt;

/// A Target command that did not take effect. The control plane picks its
/// response code from the variant, so a refusal it reports apart from the
/// rest has a variant of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetError {
    /// The Target is shutting down and takes no further commands.
    Closing,
    /// A data LUN with this number is already on the Target.
    LunExists(u64),
    /// No data LUN with this number is on the Target.
    LunNotFound(u64),
    /// The LUN cannot be removed while `holder` keeps it.
    LunInUse { lun: u64, holder: &'static str },
    /// The LUN gave up its Block Device, but the flush or the unregister
    /// that ends the binding failed (ADR-0058).
    UnboundWithError(String),
    /// Any other refusal, described for the operator.
    Refused(String),
}

impl fmt::Display for TargetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closing => formatter.write_str("target is closing"),
            Self::LunExists(lun) => write!(formatter, "LUN {lun} already exists"),
            Self::LunNotFound(lun) => write!(formatter, "LUN {lun} not found"),
            Self::LunInUse { lun, holder } => {
                write!(formatter, "LUN {lun} is still referenced: {holder}")
            }
            Self::UnboundWithError(message) => {
                write!(formatter, "Block Device unbound after an error: {message}")
            }
            Self::Refused(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for TargetError {}

impl From<String> for TargetError {
    fn from(message: String) -> Self {
        Self::Refused(message)
    }
}

impl From<&str> for TargetError {
    fn from(message: &str) -> Self {
        Self::Refused(message.to_owned())
    }
}

#[cfg(test)]
mod tests;
