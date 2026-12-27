use super::*;

/// The bit-at-a-time layout: entry `index` takes bits `index * bits` on,
/// most significant bit first in each byte and in each value.
fn reference_block(entries: &[u64], bits: usize, len: usize) -> Vec<u8> {
    let mut bytes = vec![0_u8; len];
    for (index, value) in entries.iter().copied().enumerate() {
        for bit in 0..bits {
            if (value >> (bits - 1 - bit)) & 1 == 1 {
                let dest = index * bits + bit;
                bytes[dest / 8] |= 1 << (7 - dest % 8);
            }
        }
    }
    bytes
}

#[test]
fn get_and_set_follow_the_bit_layout_of_every_order() {
    for order in 0..=6_u32 {
        let bits = 1_usize << order;
        let max = if bits == 64 {
            u64::MAX
        } else {
            (1 << bits) - 1
        };
        let entries: Vec<u64> = (0..16_u64)
            .map(|index| {
                if index == 3 {
                    max
                } else {
                    (index * 37 + 5) & max
                }
            })
            .collect();
        let len = 16 * bits / 8;
        let mut block = vec![0xa5_u8; len.max(1)];
        for (index, value) in entries.iter().copied().enumerate() {
            set(&mut block, index, order, value).unwrap();
        }
        assert_eq!(
            block,
            reference_block(&entries, bits, len.max(1)),
            "order {order}"
        );
        for (index, value) in entries.iter().copied().enumerate() {
            assert_eq!(
                get(&block, index, order),
                value,
                "order {order} entry {index}"
            );
        }
    }
}

#[test]
fn set_refuses_a_count_too_wide_for_its_order() {
    let mut block = vec![0_u8; 2];
    assert!(set(&mut block, 0, 2, 16).is_err());
    assert_eq!(block, [0, 0]);
}
