//! SCSI status codes for command completion.

/// SCSI status: GOOD.
pub const STATUS_GOOD: u8 = 0x00;

/// SCSI status: CHECK CONDITION.
pub const STATUS_CHECK_CONDITION: u8 = 0x02;

/// SCSI status: RESERVATION CONFLICT. A PERSISTENT RESERVE OUT whose
/// RESERVATION KEY is not the one its I_T nexus holds (SPC-3 6.12.3).
pub const STATUS_RESERVATION_CONFLICT: u8 = 0x18;

/// SCSI status: TASK SET FULL / QUEUE FULL (SAM).
///
/// Used when the Target refuses to admit a new SCSI command (full task set or
/// Connection PDU buffer pool exhausted at admission; ADR-0041).
pub const STATUS_TASK_SET_FULL: u8 = 0x28;

#[cfg(test)]
mod tests;
