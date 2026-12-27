//! QCOW2 image format support.
//!
//! One [`Qcow2Image`] corresponds to one Overlay path (ADR-0010). Opening follows
//! the Backing file names recorded inside each QCOW2 image; the control plane does
//! not configure the Layers.

mod backing;
mod cluster;
mod direct;
mod error;
#[cfg(any(test, feature = "test-util"))]
mod fixture;
mod header;
mod image;
mod refcount;
#[cfg(test)]
mod test_dir;

pub use backing::{BackingGuess, BackingKind};
pub use direct::{DirectIoAlignment, direct_io_alignment};
pub use error::Error;
#[cfg(any(test, feature = "test-util"))]
pub use fixture::{ImageSpec, write_image};
pub use image::{
    ClusterView, Discard, FlushWrite, Freed, Hold, LayerFormat, MetaId, OpenOptions, Qcow2Image,
    Release, Reservation, Reserve, SpanView, check_image_path,
};
