use super::*;

const ALL: LbaStatusAsk = LbaStatusAsk {
    mapped: true,
    deallocated: true,
    unknown: true,
    extents: 64,
};

fn extent(lba: u64, blocks: u64, state: LbaState) -> LbaExtent {
    LbaExtent { lba, blocks, state }
}

/// Feed `runs` of bytes from byte `offset` and read back what the log wrote.
fn scan(
    ask: LbaStatusAsk,
    block_size: u64,
    offset: u64,
    runs: &[(u64, LbaState)],
) -> LbaStatusScan {
    let mut buf = vec![0xEE_u8; 4096];
    let mut log = ExtentLog::new(ask, block_size, offset, buf.len());
    for &(len, state) in runs {
        log.add(&mut buf, len, state);
    }
    log.finish(&mut buf);
    read_lba_status(&buf).expect("the log wrote a readable buffer")
}

#[test]
fn whole_blocks_make_extents_and_merge() {
    let found = scan(
        ALL,
        512,
        0,
        &[
            (1024, LbaState::Mapped),
            (512, LbaState::Mapped),
            (2048, LbaState::Deallocated),
            (512, LbaState::Unknown),
        ],
    );
    assert_eq!(found.end_lba, 8);
    assert_eq!(
        found.extents,
        vec![
            extent(0, 3, LbaState::Mapped),
            extent(3, 4, LbaState::Deallocated),
            extent(7, 1, LbaState::Unknown),
        ]
    );
}

#[test]
fn a_scan_from_a_later_lba_names_its_blocks() {
    let found = scan(ALL, 512, 5 * 512, &[(1024, LbaState::Deallocated)]);
    assert_eq!(found.end_lba, 7);
    assert_eq!(found.extents, vec![extent(5, 2, LbaState::Deallocated)]);
}

#[test]
fn a_block_with_any_mapped_byte_is_mapped() {
    // 4096-byte blocks over 512-byte runs, as on QCOW2 with small clusters.
    let found = scan(
        ALL,
        4096,
        0,
        &[
            (3584, LbaState::Deallocated),
            (512, LbaState::Mapped),
            (4096, LbaState::Deallocated),
            (1024, LbaState::Deallocated),
            (1024, LbaState::Unknown),
            (2048, LbaState::Deallocated),
        ],
    );
    assert_eq!(found.end_lba, 3);
    assert_eq!(
        found.extents,
        vec![
            extent(0, 1, LbaState::Mapped),
            extent(1, 1, LbaState::Deallocated),
            extent(2, 1, LbaState::Unknown),
        ]
    );
}

#[test]
fn a_block_the_scan_ends_inside_is_left_out() {
    let found = scan(
        ALL,
        4096,
        0,
        &[(4096, LbaState::Mapped), (1024, LbaState::Deallocated)],
    );
    assert_eq!(found.end_lba, 1);
    assert_eq!(found.extents, vec![extent(0, 1, LbaState::Mapped)]);
}

#[test]
fn unasked_states_are_left_out_and_split_the_rest() {
    let ask = LbaStatusAsk {
        mapped: false,
        unknown: false,
        ..ALL
    };
    let found = scan(
        ask,
        512,
        0,
        &[
            (512, LbaState::Deallocated),
            (512, LbaState::Mapped),
            (1024, LbaState::Deallocated),
        ],
    );
    assert_eq!(found.end_lba, 4);
    assert_eq!(
        found.extents,
        vec![
            extent(0, 1, LbaState::Deallocated),
            extent(2, 2, LbaState::Deallocated),
        ]
    );
}

#[test]
fn a_full_log_ends_the_scan_where_the_next_extent_would_start() {
    let ask = LbaStatusAsk { extents: 2, ..ALL };
    let found = scan(
        ask,
        512,
        0,
        &[
            (512, LbaState::Mapped),
            (1024, LbaState::Deallocated),
            (512, LbaState::Deallocated),
            (512, LbaState::Mapped),
            (512, LbaState::Deallocated),
        ],
    );
    assert_eq!(found.end_lba, 4);
    assert_eq!(
        found.extents,
        vec![
            extent(0, 1, LbaState::Mapped),
            extent(1, 3, LbaState::Deallocated),
        ]
    );
}

#[test]
fn the_buffer_caps_the_extents() {
    let mut buf = vec![0_u8; HEADER_LEN + 2 * EXTENT_LEN + 5];
    let mut log = ExtentLog::new(ALL, 512, 0, buf.len());
    for state in [LbaState::Mapped, LbaState::Deallocated, LbaState::Mapped] {
        log.add(&mut buf, 512, state);
    }
    assert!(log.is_full());
    log.finish(&mut buf);
    let found = read_lba_status(&buf).unwrap();
    assert_eq!(found.end_lba, 2);
    assert_eq!(found.extents.len(), 2);
}

#[test]
fn found_says_whether_an_asked_extent_has_started() {
    let ask = LbaStatusAsk {
        mapped: false,
        unknown: false,
        ..ALL
    };
    let mut buf = vec![0_u8; 4096];
    let mut log = ExtentLog::new(ask, 512, 0, buf.len());
    log.add(&mut buf, 512, LbaState::Mapped);
    assert!(!log.found());
    log.add(&mut buf, 512, LbaState::Deallocated);
    assert!(log.found());
}

#[test]
fn a_malformed_buffer_is_an_error() {
    assert!(read_lba_status(&[0_u8; 4]).is_err());
    let mut buf = vec![0_u8; HEADER_LEN + EXTENT_LEN];
    buf[8] = 2;
    assert!(read_lba_status(&buf).is_err());
    buf[8] = 1;
    buf[HEADER_LEN + 16] = 9;
    assert!(read_lba_status(&buf).is_err());
}

#[test]
fn block_states_combine_toward_mapped() {
    use LbaState::{Deallocated, Mapped, Unknown};
    assert_eq!(Deallocated.with(Deallocated), Deallocated);
    assert_eq!(Deallocated.with(Unknown), Unknown);
    assert_eq!(Unknown.with(Mapped), Mapped);
    assert_eq!(Mapped.with(Deallocated), Mapped);
}
