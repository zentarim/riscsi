//! SCSI CDB parsing and shared SCSI types for the target.
//!
//! [`Cdb`] is the catalog of opcodes this crate parses; the README lists what
//! is implemented. LUN numbering
//! (administrative LUN 0 is ADR-0017) and INQUIRY identity defaults
//! live here. Live LUN objects live in `riscsi-server` (ADR-0038).

pub mod cdb;
pub mod config;
pub mod copy;
pub mod inquiry;
pub mod lba_status;
pub mod lun;
pub mod mode;
pub mod opcodes;
pub mod persistent_reserve;
pub mod sense;
pub mod status;
pub mod write_same;

pub use cdb::{
    ByteCheck, Cdb, CdbError, DataDirection, FormatHeader, MAX_UNMAP_BLOCK_DESCRIPTOR_COUNT,
    PrinServiceAction, ProutAction, UnmapRange, check_format_header, format_header_len,
    format_ranges, parse_cdb, parse_unmap_parameter_list,
};
pub use config::{DEFAULT_LUN0_PERIPHERAL_TYPE, ScsiGlobalConfig};
pub use copy::{
    BlockSegment, CopyDesignator, CopyList, CopyManagerStatus, CopyProgress, CopyTarget,
    copy_status, failed_segment_details, operating_parameters, parse_copy_parameter_list,
};
pub use inquiry::{
    DataLunVpd, INQUIRY_PRODUCT_ADMIN, INQUIRY_PRODUCT_BLOCK, INQUIRY_REVISION, INQUIRY_VENDOR,
    InquiryData, InquiryIdentityDefaults, PERIPHERAL_DIRECT_ACCESS, PERIPHERAL_NOT_SUPPORTED,
    STANDARD_INQUIRY_LEN, build_inquiry, logical_unit_scsi_name,
};
pub use lba_status::{
    LBA_STATUS_DESCRIPTOR_LEN, LBA_STATUS_HEADER_LEN, LbaProvisioning, LbaStatusExtent,
    LbaStatusFound, ReportType, lba_status_data, lba_status_descriptors_for,
};
pub use lun::{LunNumber, MAX_LUN_NUMBER, lun_from_iscsi, lun_to_iscsi, report_luns_data};
pub use mode::{
    ModeDisk, ModeForm, ModeSenseAsk, PageControl, build_mode_sense, check_mode_select,
};
pub use opcodes::{
    CommandSet, Reporting, Runs, SUPPORTED_COMMANDS, SupportedCommand, supported_operation_codes,
};
pub use persistent_reserve::{
    BASIC_PARAMETER_LIST_LEN, Excluded, FullStatus, PreemptList, READ_KEYS_HEADER_LEN,
    RegisterList, ReservationType, Restriction, iscsi_port_transport_id, parse_preempt_list,
    parse_register_list, parse_reservation_list, read_full_status_data, read_keys_data,
    read_reservation_data, report_capabilities_data, reservation_conflict,
};
pub use sense::{CdbField, CopyAbort, FieldPointer, SenseData, SenseKey, TargetStatus};
pub use status::{
    STATUS_CHECK_CONDITION, STATUS_GOOD, STATUS_RESERVATION_CONFLICT, STATUS_TASK_SET_FULL,
};
pub use write_same::{SameCursor, SameStep, max_write_same_blocks};
