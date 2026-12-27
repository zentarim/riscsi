//! Unit attention conditions pending on the I_T_L Nexuses of one Session.

use riscsi_scsi::{LunNumber, SenseData};

/// One kind of unit attention condition (SAM-3 5.9.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitAttention {
    /// The I_T_L is new: its Session or its LU began, with no past to hear
    /// of (SAM-3 6.3.4, ADR-0128).
    PowerOnOccurred,
    ReportedLunsDataHasChanged,
    /// Another Session aborted tasks of this one (SAM-3 5.7.3, ADR-0078).
    CommandsClearedByAnotherInitiator,
    /// LOGICAL UNIT RESET reset the logical unit (SAM-3 6.3.3, ADR-0086).
    LogicalUnitReset,
    /// Another Session ejected the medium, or `lun remove_medium` took it out
    /// (SBC-4 4.4, ADR-0100).
    MediumRemoved,
    /// Another Session loaded the medium, or `lun insert_medium` put one in.
    NotReadyToReadyChange,
    /// `lun insert_medium` or `lun remove_medium` changed the VPD pages of the
    /// LU (SPC-4 6.6.1, ADR-0135).
    InquiryDataHasChanged,
    /// A rescan changed the capacity of the bound Block Device (SBC-4 4.10,
    /// ADR-0131).
    CapacityDataHasChanged,
    /// The Persistent reservation of a Registrants Only or All Registrants
    /// type was released, for a registered Initiator port (SPC-3 5.6.10.2,
    /// ADR-0118).
    ReservationsReleased,
    /// Another Initiator port cleared every Registration and the
    /// Persistent reservation, for a registered Initiator port (SPC-3
    /// 5.6.10.6, ADR-0118).
    ReservationsPreempted,
    /// Another Initiator port preempted this port's Registration, and any
    /// Persistent reservation it held (SPC-3 5.6.10.4, ADR-0118).
    /// `aborted_tasks` marks a PREEMPT AND ABORT that took a task of this
    /// Session with it (SPC-3 5.6.10.5).
    RegistrationsPreempted {
        aborted_tasks: bool,
    },
    /// Stands in for the kinds a later change adds, so tests can show that
    /// clearing one kind leaves another alone.
    #[cfg(test)]
    Other,
}

impl UnitAttention {
    /// One of the reset conditions SAM-3 5.3.2 reports before RESERVATION
    /// CONFLICT.
    #[must_use]
    pub const fn is_reset(self) -> bool {
        matches!(self, Self::PowerOnOccurred | Self::LogicalUnitReset)
    }

    /// The sense data that reports this condition.
    pub fn sense(self) -> SenseData {
        match self {
            Self::PowerOnOccurred => SenseData::power_on_occurred(),
            Self::ReportedLunsDataHasChanged => SenseData::reported_luns_data_has_changed(),
            Self::CommandsClearedByAnotherInitiator => {
                SenseData::commands_cleared_by_another_initiator()
            }
            Self::LogicalUnitReset => SenseData::bus_device_reset_function_occurred(),
            Self::MediumRemoved => SenseData::medium_removed(),
            Self::NotReadyToReadyChange => SenseData::not_ready_to_ready_change(),
            Self::InquiryDataHasChanged => SenseData::inquiry_data_has_changed(),
            Self::CapacityDataHasChanged => SenseData::capacity_data_has_changed(),
            Self::ReservationsReleased => SenseData::reservations_released(),
            Self::ReservationsPreempted => SenseData::reservations_preempted(),
            Self::RegistrationsPreempted { .. } => SenseData::registrations_preempted(),
            #[cfg(test)]
            Self::Other => SenseData::no_sense(),
        }
    }
}

/// The conditions a status clears once it is certain to go out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Clearing {
    /// The condition this status reported, on the one I_T_L it reported it for.
    Reported { lun: LunNumber, kind: UnitAttention },
    /// REPORTED LUNS DATA HAS CHANGED on every I_T_L of the I_T Nexus
    /// (SPC-3 6.21).
    Inventory,
    /// The deferred error this status reported, on its I_T_L (SPC-4 4.5.7).
    /// A unit attention goes first, so no status reports both.
    Deferred { lun: LunNumber },
}

impl Clearing {
    /// This status is the first to tell a Third-party Session of its aborted
    /// tasks, or the first to tell any Session of a reset, so it carries a
    /// Response Fence (RFC 7143 4.2.2.3.4 a, ADR-0086).
    #[must_use]
    pub const fn needs_fence(self) -> bool {
        matches!(
            self,
            Self::Reported {
                kind: UnitAttention::CommandsClearedByAnotherInitiator
                    | UnitAttention::LogicalUnitReset
                    | UnitAttention::RegistrationsPreempted {
                        aborted_tasks: true
                    },
                ..
            }
        )
    }
}

/// The conditions pending on one Session, oldest first. SAM-3 5.9.7 allows
/// queuing, so an I_T_L can hold several, one of each kind. That also bounds
/// the list to the I_T_Ls of the Session times the kinds.
#[derive(Debug, Default)]
pub struct PendingAttentions(Vec<(LunNumber, UnitAttention)>);

impl PendingAttentions {
    /// The conditions of a new Session: POWER ON OCCURRED on each of its
    /// I_T_Ls (ADR-0128).
    pub fn powered_on(itl: &[LunNumber]) -> Self {
        Self(
            itl.iter()
                .map(|lun| (*lun, UnitAttention::PowerOnOccurred))
                .collect(),
        )
    }

    /// Establish a condition. One already pending stays where it is: the
    /// initiator has yet to hear of it, and hearing once covers both events.
    /// An I_T_L holds one reset condition. A logical unit reset takes the place of a pending POWER ON OCCURRED,
    /// since SAM-3 6.2 asks for the most specific code. A change of medium
    /// drops a pending one the other way, so the last condition reported says
    /// where the medium is.
    pub fn raise(&mut self, lun: LunNumber, kind: UnitAttention) {
        let undone = match kind {
            UnitAttention::MediumRemoved => Some(UnitAttention::NotReadyToReadyChange),
            UnitAttention::NotReadyToReadyChange => Some(UnitAttention::MediumRemoved),
            _ => None,
        };
        if let Some(undone) = undone {
            self.0
                .retain(|(pending, held)| *pending != lun || *held != undone);
        }
        let pending = self.0.iter_mut().find(|(pending, held)| {
            *pending == lun && (same_kind(*held, kind) || held.is_reset() && kind.is_reset())
        });
        match (pending, kind) {
            (Some((_, held @ UnitAttention::PowerOnOccurred)), UnitAttention::LogicalUnitReset) => {
                *held = kind
            }
            (
                Some((
                    _,
                    UnitAttention::RegistrationsPreempted {
                        aborted_tasks: held,
                    },
                )),
                UnitAttention::RegistrationsPreempted { aborted_tasks },
            ) => *held |= aborted_tasks,
            (Some(_), _) => {}
            (None, _) => self.0.push((lun, kind)),
        }
    }

    /// The condition to report next on the I_T_L of `lun`.
    pub fn oldest(&self, lun: LunNumber) -> Option<UnitAttention> {
        self.0
            .iter()
            .find(|(pending, _)| *pending == lun)
            .map(|(_, kind)| *kind)
    }

    pub fn clear(&mut self, clearing: Clearing) {
        match clearing {
            Clearing::Reported { lun, kind } => {
                self.0
                    .retain(|(pending, held)| *pending != lun || !same_kind(*held, kind));
            }
            Clearing::Inventory => self
                .0
                .retain(|(_, kind)| *kind != UnitAttention::ReportedLunsDataHasChanged),
            Clearing::Deferred { .. } => {}
        }
    }

    /// The I_T_L of `lun` is gone, and its conditions go with it.
    pub fn forget_lun(&mut self, lun: LunNumber) {
        self.0.retain(|(pending, _)| *pending != lun);
    }
}

/// One kind, whatever a reset condition says of lost tasks, so the status
/// that reports a reset clears it.
pub fn same_kind(held: UnitAttention, kind: UnitAttention) -> bool {
    std::mem::discriminant(&held) == std::mem::discriminant(&kind)
}

#[cfg(test)]
mod tests;
