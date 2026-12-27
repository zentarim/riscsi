//! Block Device layer errors.

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid block device name: {0}")]
    InvalidName(String),

    #[error("invalid image path: {0}")]
    InvalidPath(String),

    #[error("image not found: {0}")]
    NotFound(String),

    #[error("invalid block device option: {0}")]
    InvalidOption(String),

    #[error("invalid I/O request: {0}")]
    InvalidIo(String),

    #[error("transfer of {len} bytes is longer than its {buffer}-byte buffer")]
    TooLong { len: usize, buffer: usize },

    #[error("block device busy: {0}")]
    Busy(String),

    #[error("buffer pool exhausted")]
    PoolExhausted,

    #[error("I/O out of range: {0}")]
    OutOfRange(String),

    #[error("qcow2: {0}")]
    Qcow2(#[from] riscsi_qcow2::Error),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

#[cfg(test)]
mod tests;
