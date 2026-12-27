use std::ptr::NonNull;

use super::{BufferError, HUGE_PAGE_BYTES, MAX_REGION_BYTES, Region, RegionSpec, SpecError};
use crate::ring::buffer::{Buffer, BufferRegionId};

fn spec(buffer_size: usize, buffer_count: usize, alignment: usize) -> RegionSpec {
    RegionSpec::new(buffer_size, buffer_count, alignment).expect("valid spec")
}

fn region(buffer_size: usize, buffer_count: usize) -> Region {
    Region::allocate(
        spec(buffer_size, buffer_count, 16),
        BufferRegionId::new(0, 1),
    )
    .expect("allocation")
}

fn refused(region: &mut Region, buffer: Buffer) -> BufferError {
    let (err, buffer) = region.give_back(buffer).expect_err("refused");
    std::mem::forget(buffer);
    err
}

#[test]
fn spec_new_accepts_aligned_multiples_and_exposes_fields() {
    let spec = spec(4096, 8, 512);
    assert_eq!(spec.buffer_size(), 4096);
    assert_eq!(spec.buffer_count(), 8);
    assert_eq!(spec.alignment(), 512);
    assert_eq!(spec.total_bytes(), 4096 * 8);
    assert!(RegionSpec::new(48, 4, 16).is_ok());
    assert!(RegionSpec::new(1, 1, 1).is_ok());
    assert!(RegionSpec::new(MAX_REGION_BYTES, 1, 1).is_ok());
}

#[test]
fn spec_aligned_takes_the_greatest_power_of_two_divisor() {
    assert_eq!(RegionSpec::aligned(48, 4), Ok(spec(48, 4, 16)));
    assert_eq!(RegionSpec::aligned(52, 4), Ok(spec(52, 4, 4)));
    assert_eq!(RegionSpec::aligned(512, 4), Ok(spec(512, 4, 512)));
    assert_eq!(
        RegionSpec::aligned(262_144, 1),
        Ok(spec(262_144, 1, 262_144))
    );
    assert_eq!(RegionSpec::aligned(0, 1), Err(SpecError::ZeroBufferSize));
}

#[test]
fn spec_new_rejects_bad_parameters() {
    assert_eq!(RegionSpec::new(0, 1, 1), Err(SpecError::ZeroBufferSize));
    assert_eq!(RegionSpec::new(16, 0, 1), Err(SpecError::ZeroBufferCount));
    assert_eq!(
        RegionSpec::new(16, 4, 24),
        Err(SpecError::AlignmentNotPowerOfTwo)
    );
    assert_eq!(
        RegionSpec::new(48, 4, 32),
        Err(SpecError::SizeNotMultipleOfAlignment)
    );
    assert_eq!(
        RegionSpec::new(MAX_REGION_BYTES, 2, 1),
        Err(SpecError::TooLarge)
    );
    assert_eq!(
        RegionSpec::new(usize::MAX, 2, 1),
        Err(SpecError::TooLarge),
        "overflowing total is too large"
    );
    assert_eq!(
        RegionSpec::new(1, u32::MAX as usize + 1, 1),
        Err(SpecError::TooManyBuffers)
    );
}

#[test]
fn allocated_region_is_aligned_and_zeroed() {
    let region =
        Region::allocate(spec(512, 4, 512), BufferRegionId::new(2, 5)).expect("allocation");
    assert_eq!(region.id(), BufferRegionId::new(2, 5));
    assert_eq!(region.len(), 2048);
    assert_eq!(region.buffer_size(), 512);
    assert_eq!(region.free_count(), 4);
    assert!(region.is_idle());
    let addr = region.base().as_ptr() as usize;
    assert_eq!(addr % 512, 0);
    assert_eq!(addr % super::page_size(), 0);
    // Safety: freshly allocated region of `len` bytes.
    let bytes = unsafe { std::slice::from_raw_parts(region.base().as_ptr(), region.len()) };
    assert!(bytes.iter().all(|byte| *byte == 0));
}

/// Whether the kernel was asked for huge pages at `address`.
fn asked_for_huge_pages(address: usize) -> bool {
    let smaps = std::fs::read_to_string("/proc/self/smaps").expect("read smaps");
    let mut inside = false;
    for line in smaps.lines() {
        let first = line.split(' ').next().unwrap_or_default();
        if let Some((start, end)) = first.split_once('-') {
            let bound = |text| usize::from_str_radix(text, 16).expect("a mapping's bound");
            inside = (bound(start)..bound(end)).contains(&address);
        } else if inside && first == "VmFlags:" {
            return line.split(' ').any(|flag| flag == "hg");
        }
    }
    panic!("no mapping holds {address:#x}");
}

#[test]
fn a_large_region_asks_for_whole_huge_pages() {
    let quarter = HUGE_PAGE_BYTES / 4;
    let region = region(quarter, 9);
    let base = region.base().as_ptr() as usize;
    assert!(base.is_multiple_of(HUGE_PAGE_BYTES));
    assert_eq!(region.len(), 9 * quarter);
    // A kernel built without them refuses the advice.
    if std::fs::exists("/sys/kernel/mm/transparent_hugepage").expect("look for huge pages") {
        assert!(asked_for_huge_pages(base));
        let last = base + region.len().next_multiple_of(HUGE_PAGE_BYTES) - 1;
        assert!(asked_for_huge_pages(last), "past the last buffer");
    }
}

#[test]
fn a_region_below_a_huge_page_asks_for_none() {
    let region = region(HUGE_PAGE_BYTES / 4, 3);
    assert!(!asked_for_huge_pages(region.base().as_ptr() as usize));
}

#[test]
fn every_byte_of_a_large_region_is_usable_and_zeroed() {
    let mut region = region(HUGE_PAGE_BYTES / 4, 9);
    let mut held = Vec::new();
    let zeros = vec![0; HUGE_PAGE_BYTES / 4];
    while let Some(mut buffer) = region.checkout() {
        assert!(buffer.as_slice() == zeros);
        buffer.as_mut_slice().fill(0xa5);
        held.push(buffer);
    }
    assert_eq!(held.len(), 9);
    for buffer in held {
        region.give_back(buffer).expect("give back");
    }
    assert!(region.is_idle());
}

#[test]
fn checkout_hands_out_distinct_buffers_until_exhausted() {
    let mut region = region(64, 3);
    let first = region.checkout().expect("first");
    let second = region.checkout().expect("second");
    let third = region.checkout().expect("third");
    assert!(region.checkout().is_none());
    assert!(!region.is_idle());
    assert_eq!(region.free_count(), 0);
    let mut indices = [first.index(), second.index(), third.index()];
    indices.sort_unstable();
    assert_eq!(indices, [0, 1, 2]);
    for buffer in [&first, &second, &third] {
        assert_eq!(buffer.len(), 64);
        assert_eq!(buffer.region(), region.id());
        let expected = region
            .base()
            .as_ptr()
            .wrapping_add(buffer.index() as usize * 64);
        assert_eq!(buffer.ptr().as_ptr(), expected);
    }
    region.give_back(first).expect("return first");
    region.give_back(second).expect("return second");
    region.give_back(third).expect("return third");
    assert!(region.is_idle());
}

#[test]
fn give_back_rejects_foreign_handles() {
    let mut region = region(64, 2);
    let mut other_storage = [0u8; 64];
    let other_ptr = NonNull::new(other_storage.as_mut_ptr()).expect("non-null");
    let foreign = Buffer::new(region.id(), 0, other_ptr, 64);
    assert_eq!(refused(&mut region, foreign), BufferError::Foreign);

    let held = region.checkout().expect("checkout");
    let wrong_len = Buffer::new(held.region(), held.index(), held.ptr(), 32);
    assert_eq!(refused(&mut region, wrong_len), BufferError::Foreign);

    let other_region = Buffer::new(BufferRegionId::new(9, 9), held.index(), held.ptr(), 32);
    assert_eq!(
        refused(&mut region, other_region),
        BufferError::UnknownRegion
    );

    let out_of_range = Buffer::new(held.region(), 7, held.ptr(), 32);
    assert_eq!(refused(&mut region, out_of_range), BufferError::Foreign);

    region.give_back(held).expect("the real handle returns");
}

#[test]
fn leak_does_not_free_the_memory() {
    let region = region(16, 1);
    let base = region.base();
    region.leak();
    // Safety: leaked memory stays mapped; reading it is defined.
    let byte = unsafe { base.as_ptr().read() };
    assert_eq!(byte, 0);
}

#[test]
fn errors_display() {
    assert_eq!(
        SpecError::SizeNotMultipleOfAlignment.to_string(),
        "buffer size must be a multiple of the alignment"
    );
    assert_eq!(
        BufferError::Foreign.to_string(),
        "buffer does not belong to its region"
    );
}

#[test]
fn a_spec_fills_the_huge_pages_it_takes_anyway() {
    let eighth = HUGE_PAGE_BYTES / 8;
    let filled = |count| {
        spec(eighth, count, eighth)
            .filling_huge_pages()
            .buffer_count()
    };
    assert_eq!(filled(33), 40);
    assert_eq!(filled(8), 8);
    assert_eq!(filled(7), 7, "too small to ask for a huge page");
    let most = spec(MAX_REGION_BYTES / 2, 2, 1);
    assert_eq!(most.filling_huge_pages(), most);
}

#[test]
fn a_huge_page_holds_whole_buffers_or_one_longer() {
    let count = |size| {
        RegionSpec::one_huge_page(size)
            .expect("valid spec")
            .buffer_count()
    };
    assert_eq!(count(256 * 1024), 8);
    assert_eq!(count(300 * 1024), 6);
    assert_eq!(count(3 * HUGE_PAGE_BYTES), 1);
    assert_eq!(RegionSpec::one_huge_page(0), Err(SpecError::ZeroBufferSize));
}

#[test]
fn a_region_counts_its_zero_copy_buffers_until_they_come_back() {
    let mut region = region(4096, 3);
    let [first, second, third] = [(); 3].map(|()| region.checkout().expect("checkout"));
    region.note_zero_copy(&first);
    region.note_zero_copy(&second);
    region.give_back(third).expect("give back");
    assert_eq!(region.zero_copy_count(), 2);
    region.give_back(first).expect("give back");
    assert_eq!(region.zero_copy_count(), 1);
    region.give_back(second).expect("give back");
    assert_eq!(region.zero_copy_count(), 0);
}

#[test]
fn only_a_region_on_huge_pages_says_so() {
    assert!(!region(4096, 3).is_on_huge_pages(), "too small to ask");
    let region = region(HUGE_PAGE_BYTES / 4, 9);
    assert!(!region.is_on_huge_pages(), "it has no page yet");
    let bytes = region.len().next_multiple_of(HUGE_PAGE_BYTES);
    // SAFETY: the region's mapping holds this many bytes from its base.
    unsafe { region.base().as_ptr().write_bytes(1, bytes) };
    let smaps = std::fs::read_to_string("/proc/self/smaps").expect("read smaps");
    let start = format!("{:x}-", region.base().as_ptr() as usize);
    let huge_kib = smaps
        .split_once(&start)
        .and_then(|(_, rest)| rest.split_once("AnonHugePages:"))
        .and_then(|(_, rest)| rest.split_whitespace().next()?.parse::<usize>().ok())
        .expect("the region's huge pages");
    assert_eq!(region.is_on_huge_pages(), huge_kib * 1024 == bytes);
}
