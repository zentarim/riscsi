//! QCOW2 format errors.

use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid image path: {0}")]
    InvalidPath(String),

    #[error("image not found: {}", .0.display())]
    NotFound(PathBuf),

    #[error("invalid qcow2 image: {0}")]
    InvalidImage(String),

    /// The caller broke a rule of this API, such as storing an L2 table no
    /// L1 entry names. The image itself may be fine.
    #[error("invalid qcow2 request: {0}")]
    InvalidRequest(String),

    /// No host cluster is free. Clusters that discards unmapped become
    /// free once a flush writes them, so a flush may make room.
    #[error("refcount table has no free cluster")]
    NoFreeCluster,

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

impl Error {
    /// A write or discard reached a cluster whose L2 entry lacks the COPIED
    /// bit, so its refcount is not 1: the cluster may be shared and is left
    /// alone.
    pub fn shared_cluster() -> Self {
        Self::InvalidImage("qcow2 cluster is shared: its refcount is not 1".into())
    }

    /// A read, write, discard or repair reached a compressed cluster.
    pub fn compressed_cluster() -> Self {
        Self::InvalidImage("compressed clusters are not supported".into())
    }
}

#[cfg(test)]
mod tests;
