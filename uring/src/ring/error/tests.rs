use std::io;
use std::ptr::NonNull;

use super::super::pending::Held;
use super::{AbortError, CheckoutError, RegionError, ReturnError, ScheduleError, WaitError};
use crate::ring::buffer::{Buffer, BufferRegionId};
use crate::ring::region::BufferError;
use crate::ring::table::TableError;

fn buffer_over(storage: &mut [u8], index: u32) -> Buffer {
    let ptr = NonNull::new(storage.as_mut_ptr()).expect("non-null");
    Buffer::new(
        BufferRegionId::new(0, 1),
        index,
        ptr,
        u32::try_from(storage.len()).expect("test storage fits u32"),
    )
}

#[test]
fn table_errors_map_onto_region_errors() {
    assert!(matches!(
        RegionError::from(TableError::Full),
        RegionError::TableFull
    ));
    assert!(matches!(
        RegionError::from(TableError::OutOfMemory),
        RegionError::OutOfMemory
    ));
    assert!(matches!(
        RegionError::from(TableError::UnknownRegion),
        RegionError::UnknownRegion
    ));
    assert!(matches!(
        RegionError::from(TableError::Busy),
        RegionError::Busy
    ));
}

#[test]
fn errors_display_and_chain_sources() {
    use std::error::Error as _;

    assert_eq!(
        RegionError::TableFull.to_string(),
        "maximum region count reached"
    );
    assert!(RegionError::Busy.source().is_none());
    assert_eq!(
        RegionError::Io(io::Error::other("boom")).to_string(),
        "fixed-buffer registration: boom"
    );

    assert_eq!(CheckoutError::Exhausted.to_string(), "region exhausted");
    assert_eq!(CheckoutError::UnknownRegion.to_string(), "unknown region");

    let mut storage = [0u8; 4];
    let err = ReturnError {
        error: BufferError::Foreign,
        buffer: buffer_over(&mut storage, 1),
    };
    assert!(
        err.to_string()
            .ends_with("buffer does not belong to its region")
    );
    assert!(err.source().is_some());
    std::mem::forget(err.buffer);

    let err = ScheduleError {
        error: io::Error::other("full"),
        held: Held::Nothing,
    };
    assert_eq!(err.to_string(), "schedule refused: submit: full");
    assert!(err.source().is_some());

    assert_eq!(
        WaitError::Idle.to_string(),
        "no operation queued or in flight"
    );
    assert!(WaitError::Idle.source().is_none());
    let err = WaitError::Io(io::Error::other("enter"));
    assert_eq!(err.to_string(), "ring wait: enter");
    assert!(err.source().is_some());

    assert_eq!(
        AbortError::Unknown.to_string(),
        "operation is not in flight"
    );
    assert!(AbortError::Unknown.source().is_none());
    let err = AbortError::Io(io::Error::other("full"));
    assert_eq!(err.to_string(), "abort submit: full");
    assert!(err.source().is_some());
}
