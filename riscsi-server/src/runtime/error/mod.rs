//! Why a control-plane change to the server's state did not take effect.

use std::fmt;
use std::io;

use super::PortalKey;
use crate::target::TargetError;

/// A refused or failed change to Targets, LUNs, Block Devices or portals.
/// Each message names the object that failed, and the control plane picks
/// the response code from the variant.
#[derive(Debug)]
pub enum RuntimeError {
    /// The request itself is invalid, whatever the server holds.
    InvalidRequest(String),
    TargetExists(String),
    TargetNotFound(String),
    /// The Target still has LUNs bound to Block Devices.
    TargetHasBindings(String),
    /// The Target thread refused `action`.
    Target {
        action: &'static str,
        error: TargetError,
    },
    LunExists {
        target: String,
        lun: u64,
    },
    LunNotFound {
        target: String,
        lun: u64,
    },
    BlockDeviceNotFound(String),
    /// A LUN names a Block Device the server has not opened.
    BlockDeviceNotOpened(String),
    /// A LUN still holds the Block Device.
    BlockDeviceInUse(String),
    /// Another LUN binds the Block Device too, so `export destroy` cannot
    /// close it (ADR-0149).
    BlockDeviceShared(String),
    /// Every data LUN number of the Target names a LUN (ADR-0149).
    NoFreeLun(String),
    /// `export destroy` refuses a LUN that is no Export (ADR-0149).
    NotAnExport {
        target: String,
        lun: u64,
        reason: &'static str,
    },
    /// `export destroy` removed the LUN and closed its Block Device, but
    /// the last flush failed (ADR-0058, ADR-0149).
    ExportFlushFailed {
        target: String,
        lun: u64,
        block_device: String,
        reason: String,
    },
    /// `export destroy` removed the LUN, but its Block Device did not close
    /// (ADR-0149).
    ExportLeftOpen {
        target: String,
        lun: u64,
        block_device: String,
        reason: String,
    },
    /// No random name could be drawn for an Export's Block Device.
    NameUnavailable(io::Error),
    /// A QCOW2 Block Device binds to one LUN only.
    Qcow2AlreadyBound(String),
    /// The host storage under the Block Device is gone (ADR-0109).
    BlockDeviceLost(String),
    /// A format on an LU of each of `targets` kept the capacity there, while
    /// every other Target serves the rescanned one (ADR-0131).
    CapacityRescanBusy {
        block_device: String,
        targets: Vec<String>,
    },
    /// Layer `layer` of the Block Device at `path` is a file that Block Device
    /// `holder` has open, and one of the two writes it.
    FileInUse {
        path: String,
        layer: usize,
        holder: String,
    },
    PortalExists(PortalKey),
    PortalNotFound(PortalKey),
    /// The portal's listen socket could not be set up.
    PortalIo {
        portal: String,
        error: io::Error,
    },
    /// The Block Device could not be opened.
    BlockDevice(riscsi_blockdev::Error),
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(message) => formatter.write_str(message),
            Self::TargetExists(name) => write!(formatter, "target already exists: {name}"),
            Self::TargetNotFound(name) => write!(formatter, "target not found: {name}"),
            Self::TargetHasBindings(name) => {
                write!(formatter, "target {name} still has bound Block Devices")
            }
            Self::Target { action, error } => write!(formatter, "{action} failed: {error}"),
            Self::LunExists { target, lun } => {
                write!(formatter, "LUN {lun} already exists on target {target}")
            }
            Self::LunNotFound { target, lun } => {
                write!(formatter, "LUN {lun} not found on target {target}")
            }
            Self::BlockDeviceNotFound(name) => write!(formatter, "block device not found: {name}"),
            Self::BlockDeviceNotOpened(name) => {
                write!(formatter, "block device {name} is not opened on the server")
            }
            Self::BlockDeviceInUse(name) => write!(
                formatter,
                "block device {name} is still referenced by one or more LUNs"
            ),
            Self::BlockDeviceShared(name) => {
                write!(formatter, "block device {name} is bound by another LUN too")
            }
            Self::NoFreeLun(target) => write!(formatter, "no free LUN on target {target}"),
            Self::NotAnExport {
                target,
                lun,
                reason,
            } => write!(
                formatter,
                "LUN {lun} on target {target} is no Export: {reason}"
            ),
            Self::ExportFlushFailed {
                target,
                lun,
                block_device,
                reason,
            } => write!(
                formatter,
                "LUN {lun} removed from target {target} and block device {block_device} \
                 closed; the last flush failed: {reason}"
            ),
            Self::ExportLeftOpen {
                target,
                lun,
                block_device,
                reason,
            } => write!(
                formatter,
                "LUN {lun} removed from target {target}, but block device {block_device} \
                 is still open: {reason}"
            ),
            Self::NameUnavailable(error) => {
                write!(formatter, "no random block device name: {error}")
            }
            Self::Qcow2AlreadyBound(name) => {
                write!(
                    formatter,
                    "qcow2 block device {name} is already bound to a LUN"
                )
            }
            Self::BlockDeviceLost(name) => {
                write!(formatter, "block device {name} has lost its medium")
            }
            Self::CapacityRescanBusy {
                block_device,
                targets,
            } => write!(
                formatter,
                "a format keeps the old capacity of block device {block_device} on {}; \
                 rescan again once it ends",
                targets.join(", ")
            ),
            Self::FileInUse {
                path,
                layer: 0,
                holder,
            } => write!(formatter, "{path} is already open in block device {holder}"),
            Self::FileInUse {
                path,
                layer,
                holder,
            } => write!(
                formatter,
                "layer {layer} of {path} is a file that block device {holder} writes"
            ),
            Self::PortalExists(key) => write!(formatter, "portal already exists: {key}"),
            Self::PortalNotFound(key) => write!(formatter, "portal not found: {key}"),
            Self::PortalIo { portal, error } => write!(formatter, "portal {portal}: {error}"),
            Self::BlockDevice(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for RuntimeError {}

impl From<riscsi_blockdev::Error> for RuntimeError {
    fn from(error: riscsi_blockdev::Error) -> Self {
        Self::BlockDevice(error)
    }
}

#[cfg(test)]
mod tests;
