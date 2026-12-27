//! Keeps a freed host cluster from being reused under a transfer that still
//! reads or writes it (ADR-0058).
//!
//! A discard unmaps a cluster without looking for transfers that resolved it
//! earlier. Each transfer holds one of two epochs while its operation is in
//! flight. Freed clusters close the open epoch and are ready once its last
//! hold ends: a transfer that resolves the map later cannot reach them. So a
//! hold costs the data path one count, and no transfer names its clusters.

/// One of the two epochs, which take turns at being open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Epoch {
    Even,
    Odd,
}

impl Epoch {
    const fn other(self) -> Self {
        match self {
            Self::Even => Self::Odd,
            Self::Odd => Self::Even,
        }
    }
}

/// A transfer's operation on a mapped host cluster is in flight. It goes
/// back to [`super::Qcow2Image::let_go`] when that operation has ended.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "a hold that is not let go keeps freed clusters from reuse"]
pub struct Hold(Epoch);

/// The holds in flight, and the freed clusters that wait for them.
#[derive(Debug)]
pub(super) struct Grace {
    /// The holds of each epoch.
    holds: [u32; 2],
    /// The epoch a new hold joins.
    open: Epoch,
    /// The clusters that wait for the last hold of the closed epoch. It has
    /// holds only while there are some.
    closing: Vec<usize>,
    /// Clusters freed since, which wait for the open epoch after that.
    queued: Vec<usize>,
}

impl Grace {
    pub(super) const fn new() -> Self {
        Self {
            holds: [0; 2],
            open: Epoch::Even,
            closing: Vec::new(),
            queued: Vec::new(),
        }
    }

    pub(super) fn hold(&mut self) -> Hold {
        self.holds[self.open as usize] += 1;
        Hold(self.open)
    }

    /// End `hold`. True when it was the last one the closing clusters waited
    /// for: the caller then takes them with [`Self::take_ready`].
    pub(super) fn let_go(&mut self, hold: Hold) -> bool {
        let Hold(epoch) = hold;
        let left = &mut self.holds[epoch as usize];
        *left -= 1;
        *left == 0 && epoch != self.open
    }

    /// Wait for every hold there is before `clusters` are reused. Returns
    /// them at once when there is none.
    pub(super) fn retire(&mut self, clusters: Vec<usize>) -> Vec<usize> {
        if !self.closing.is_empty() {
            self.queued.extend(clusters);
            return Vec::new();
        }
        if clusters.is_empty() || self.holds[self.open as usize] == 0 {
            return clusters;
        }
        self.closing = clusters;
        self.open = self.open.other();
        Vec::new()
    }

    /// The clusters no transfer can reach any more, sorted, once
    /// [`Self::let_go`] returned true.
    pub(super) fn take_ready(&mut self) -> Vec<usize> {
        let mut ready = std::mem::take(&mut self.closing);
        let queued = std::mem::take(&mut self.queued);
        ready.extend(self.retire(queued));
        ready.sort_unstable();
        ready
    }
}

#[cfg(test)]
mod tests;
