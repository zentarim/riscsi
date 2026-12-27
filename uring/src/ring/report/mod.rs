//! What a socket's zero-copy sends turned out to be.

use std::cell::Cell;
use std::rc::Rc;

/// Whether the kernel copied a zero-copy send after all, as it does when the
/// bytes go to a socket of the same host. One report serves every such send on
/// a socket, whose caller then has no reason to go on with them.
#[derive(Clone, Debug, Default)]
pub struct CopyReport(Rc<Cell<bool>>);

impl CopyReport {
    #[must_use]
    pub fn copied(&self) -> bool {
        self.0.get()
    }

    pub(crate) fn note_copied(&self) {
        self.0.set(true);
    }
}

#[cfg(test)]
mod tests;
