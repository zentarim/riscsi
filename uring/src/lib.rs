//! io_uring for riscsi Targets.
//!
//! [`IORing`] owns one io_uring on the Target thread and parks in `wait_next`.
//! Tasks await one ring operation at a time.

#[cfg(any(test, feature = "test-util"))]
pub mod alloc_count;

mod direct;
mod ring;
mod runtime;
#[cfg(test)]
mod test_thread;

pub use direct::{send_direct, send_direct_more};
pub use ring::{
    Buffer, BufferRegionId, Buffers, CheckoutError, CopyReport, IORING_MAX_REG_BUFFERS, Issue,
    MAX_SEND_RANGES, RegionError, RegionSpec, SpecError, Transfer, TransferError,
};
pub use runtime::{
    Carried, Completion, IORing, IoResult, JoinHandle, OpFut, SendResult, Transferred, Wake,
    futex_wake_all,
};
