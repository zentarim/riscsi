//! Live LUN on a Target thread.

use riscsi_scsi::LunNumber;

/// Where a Block Device binding sits in its Target's binding table
/// (ADR-0081). A LUN and its commands hold this, not the device name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceSlot(usize);

impl DeviceSlot {
    pub fn new(index: usize) -> Self {
        Self(index)
    }

    pub fn index(self) -> usize {
        self.0
    }
}

/// Power condition of a data LU. Not saved, so a new server starts Active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Power {
    #[default]
    Active,
    /// Stopped, and the flush of that stop is still running. Never stored: it
    /// is read from the live commands, so an aborted flush cannot leave it set.
    Stopping,
    Stopped,
}

/// Where a data LU stands with FORMAT UNIT. Not saved either.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FormatState {
    #[default]
    Idle,
    /// Refusing new commands while older ones finish. Nothing is erased yet.
    Draining,
    /// Erasing. `progress` is a numerator over 65536.
    InProgress { progress: u16 },
    /// A format failed or was aborted, so part of the LU may be erased.
    Corrupt,
}

impl FormatState {
    /// A format holds the LU, with this progress.
    #[must_use]
    pub fn running(self) -> Option<u16> {
        match self {
            Self::Draining => Some(0),
            Self::InProgress { progress } => Some(progress),
            Self::Idle | Self::Corrupt => None,
        }
    }
}

/// Whether the medium of a data LU is in. Kept apart from power, because a
/// start leaves an ejected medium out (SBC-4 5.29). Not saved, so a new
/// server starts Loaded, and no reset changes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Medium {
    #[default]
    Loaded,
    /// An initiator ejected a removable medium (ADR-0100).
    Ejected,
    /// The Block Device's host storage is gone, and the LU has said so on
    /// every I_T_L Nexus (ADR-0109). It lasts until the Block Device
    /// unbinds.
    Lost,
}

/// State an LU keeps for all of its I_T_L Nexuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LuState {
    pub power: Power,
    pub format: FormatState,
    pub medium: Medium,
}

/// One logical unit living in the Target thread LUN vector.
#[derive(Debug)]
pub struct Lun {
    number: LunNumber,
    kind: LunKind,
}

#[derive(Debug)]
enum LunKind {
    Administrative,
    Data {
        binding: Option<DeviceSlot>,
        state: LuState,
        /// Reports RMB=1 (ADR-0100). Fixed from `lun add` on.
        removable: bool,
    },
}

impl Lun {
    /// Mandatory administrative LUN 0 (ADR-0017).
    pub fn administrative() -> Self {
        Self {
            number: LunNumber::ADMINISTRATIVE,
            kind: LunKind::Administrative,
        }
    }

    /// Data LUN, optionally bound to the Block Device in `binding`.
    pub fn data(
        number: LunNumber,
        binding: Option<DeviceSlot>,
        removable: bool,
    ) -> Result<Self, String> {
        if number.is_administrative() {
            return Err("LUN 0 is administrative and cannot be a data LUN".into());
        }
        Ok(Self {
            number,
            kind: LunKind::Data {
                binding,
                state: LuState::default(),
                removable,
            },
        })
    }

    pub fn number(&self) -> LunNumber {
        self.number
    }

    pub fn is_administrative(&self) -> bool {
        matches!(self.kind, LunKind::Administrative)
    }

    pub fn binding(&self) -> Option<DeviceSlot> {
        match self.kind {
            LunKind::Administrative => None,
            LunKind::Data { binding, .. } => binding,
        }
    }

    /// The LU reports a removable medium. LUN 0 does not.
    pub fn removable(&self) -> bool {
        match self.kind {
            LunKind::Administrative => false,
            LunKind::Data { removable, .. } => removable,
        }
    }

    /// State of a data LU. LUN 0 has none.
    pub fn state(&self) -> Option<LuState> {
        match &self.kind {
            LunKind::Administrative => None,
            LunKind::Data { state, .. } => Some(*state),
        }
    }

    pub fn state_mut(&mut self) -> Option<&mut LuState> {
        match &mut self.kind {
            LunKind::Administrative => None,
            LunKind::Data { state, .. } => Some(state),
        }
    }

    /// Bind a data LUN that has no binding. The Target thread counts the
    /// LUNs on each binding.
    pub fn bind(&mut self, slot: DeviceSlot) {
        if let LunKind::Data { binding, .. } = &mut self.kind {
            *binding = Some(slot);
        }
    }

    /// Clear the binding. The Target thread counts the LUNs on each binding.
    pub fn take_binding(&mut self) -> Option<DeviceSlot> {
        match &mut self.kind {
            LunKind::Administrative => None,
            LunKind::Data { binding, .. } => binding.take(),
        }
    }
}

#[cfg(test)]
mod tests;
