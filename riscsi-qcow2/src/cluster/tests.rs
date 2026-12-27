use super::*;

#[test]
fn maps_guest_offsets_for_512_byte_clusters() {
    let geometry = Geometry::new(9).unwrap();
    assert_eq!(geometry.cluster_size, 512);
    assert_eq!(geometry.l2_entries, 64);
    assert_eq!(geometry.l1_index(0), 0);
    assert_eq!(geometry.l2_index(0), 0);
    assert_eq!(geometry.l2_index(512), 1);
    assert_eq!(geometry.l1_index(64 * 512), 1);
    assert_eq!(geometry.offset_in_cluster(100), 100);
}

#[test]
fn classifies_standard_zero_and_compressed_entries() {
    assert_eq!(classify(0), ClusterKind::Unallocated);
    assert_eq!(classify(ZERO), ClusterKind::Zero { offset: None });
    assert_eq!(
        classify(standard_entry(0x200) | ZERO),
        ClusterKind::Zero {
            offset: Some(0x200)
        }
    );
    assert_eq!(classify(COMPRESSED | 0x200), ClusterKind::Compressed);
    assert_eq!(
        classify(standard_entry(0x200)),
        ClusterKind::Standard { offset: 0x200 }
    );
    assert_eq!(table_offset(standard_entry(0x400)), Some(0x400));
    assert_eq!(table_offset(0), None);
}

#[test]
fn table_bytes_round_trip() {
    let entries = vec![0, standard_entry(512)];
    let parsed = parse_table(&encode_table(&entries)).unwrap();
    assert_eq!(parsed, entries);
}
