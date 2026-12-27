//! Block device trait and backends.
//!
//! A **Block Device** is a named, first-class backend that the server opens at
//! apply time (canonical fd). LUNs bind by name; the Target thread owns a
//! [`BufferedIO`] per bound disk, holding the Target's duplicate of each layer
//! descriptor (ADR-0081), one medium Buffer region, and a scratch region when
//! the backend needs one (ADR-0048). A guest transfer schedules on
//! that Target's IORing (ADR-0057). For QCOW2, one Block Device corresponds
//! to one image file; differencing is via that file's backing chain (ADR-0010).

mod block_device_api;
mod buffered_io;
mod error;
mod host_block_device;
mod identity;
mod lba_status;
mod lost;
mod page_cache;
mod qcow2;
mod raw_file;
mod transfer;
mod writeback;

pub use block_device_api::{
    BlockDevice, BlockDeviceBackendKind, LogicalBlockSize, Provisioning, RotationRate,
};
pub use buffered_io::{BufferedIO, IoBuf, ZeroCopy};
pub use error::Error;
pub use host_block_device::{HostBlockDevice, HostBlockDeviceConfig};
pub use identity::BlockDeviceName;
pub use lba_status::{LbaExtent, LbaState, LbaStatusAsk, LbaStatusScan, read_lba_status};
pub use lost::LostFlag;
pub use qcow2::{
    DEFAULT_L2_CACHE_MAX, MetadataCacheSizes, Qcow2BlockDevice, Qcow2BlockDeviceConfig,
};
pub use raw_file::{RawFileBlockDevice, RawFileBlockDeviceConfig};
pub use transfer::{MediumTransfer, TransferStep};
#[cfg(feature = "test-util")]
pub use writeback::GateHold;
pub use writeback::Writeback;
