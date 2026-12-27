//! Session classification for login and handoff.

/// Session classification (see `GLOSSARY.md`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionKind {
    /// Normal Session with an I_T Nexus.
    Normal,
    /// Discovery Session without a Target SCSI nexus.
    Discovery,
}
