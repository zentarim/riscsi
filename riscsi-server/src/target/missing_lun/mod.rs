//! The Missing LUNs each Session has addressed, so that each warns once per
//! Session (ADR-0143).
//!
//! The record lives beside the Session table, one entry per slot, so the
//! table every command indexes keeps its size (ADR-0083).

/// The most Missing LUNs one Session warns about. An initiator that sweeps
/// the LUN space would otherwise grow the record and the log without bound.
pub const MAX_MISSING_LUN_WARNINGS: usize = 64;

/// What a command on a Missing LUN is worth in the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingLunNote {
    /// The Session addressed this LUN before: no warning.
    Repeated,
    /// The first time the Session addresses this LUN: warn.
    First,
    /// The first LUN past [`MAX_MISSING_LUN_WARNINGS`]: warn, and say that
    /// later ones go unlogged.
    Last,
    /// Past the limit: no warning.
    Beyond,
}

/// The LUN fields of the Missing LUNs each Session slot has addressed.
#[derive(Debug)]
pub struct MissingLunWarnings {
    sessions: Vec<Vec<[u8; 8]>>,
}

impl MissingLunWarnings {
    pub fn new(slots: usize) -> Self {
        Self {
            sessions: vec![Vec::new(); slots],
        }
    }

    /// Forget what the Session that last held `session` addressed: a new
    /// Session warns afresh.
    pub fn open_session(&mut self, session: usize) {
        if let Some(seen) = self.sessions.get_mut(session) {
            *seen = Vec::new();
        }
    }

    /// Note that the Session at `session` addressed the Missing LUN `lun`.
    pub fn note(&mut self, session: usize, lun: [u8; 8]) -> MissingLunNote {
        let Some(seen) = self.sessions.get_mut(session) else {
            return MissingLunNote::Beyond;
        };
        if seen.contains(&lun) {
            return MissingLunNote::Repeated;
        }
        match seen.len() {
            len if len > MAX_MISSING_LUN_WARNINGS => MissingLunNote::Beyond,
            len => {
                seen.push(lun);
                if len == MAX_MISSING_LUN_WARNINGS {
                    MissingLunNote::Last
                } else {
                    MissingLunNote::First
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
