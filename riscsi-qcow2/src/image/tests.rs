use super::*;
use std::os::unix::fs::FileExt;
use std::path::Path;

use crate::backing::{BackingGuess, BackingKind};
use crate::fixture::{ImageSpec, write_image};
use crate::test_dir::TempDir;

#[test]
fn the_opened_image_can_cross_to_the_target_thread() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Qcow2Image>();
}

#[test]
fn open_rejects_empty_path() {
    let error = Qcow2Image::open("").unwrap_err();
    assert!(matches!(error, Error::InvalidPath(_)));
}

#[test]
fn open_rejects_missing_file() {
    let error = Qcow2Image::open("/no/such/riscsi-qcow2-image.qcow2").unwrap_err();
    assert!(matches!(error, Error::NotFound(_)));
}

#[test]
fn open_rejects_directory() {
    let error = Qcow2Image::open("/").unwrap_err();
    assert!(matches!(error, Error::InvalidPath(_)));
}

#[test]
fn open_rejects_version_2_url_and_missing_format() {
    let dir = TempDir::new("image");
    let path = dir.path().join("bad.qcow2");
    let mut spec = ImageSpec::empty(512);
    spec.version = 2;
    write_image(&path, &spec).unwrap();
    assert!(Qcow2Image::open(&path).is_err());

    spec.version = 3;
    spec.backing_name = Some("nbd://host/disk".into());
    spec.backing_kind = Some(BackingKind::Raw);
    write_image(&path, &spec).unwrap();
    let error = Qcow2Image::open(&path).unwrap_err();
    assert!(error.to_string().contains("remote"));

    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = None;
    write_image(&path, &spec).unwrap();
    let error = Qcow2Image::open(&path).unwrap_err();
    let message = error.to_string();
    assert!(
        message.contains("base.raw is missing backing_format"),
        "{message}"
    );
    assert!(message.contains("guess_backing_format"), "{message}");
}

/// Options that guess the Backing format of a Layer that records none.
fn guessing() -> OpenOptions {
    OpenOptions {
        guess_backing_format: true,
        ..OpenOptions::default()
    }
}

/// Write an Overlay at `dir/overlay.qcow2` naming `backing` with `format`.
fn overlay_naming(dir: &Path, backing: &str, format: Option<BackingKind>) -> PathBuf {
    let overlay = dir.join("overlay.qcow2");
    let mut spec = ImageSpec::empty(512);
    spec.backing_name = Some(backing.into());
    spec.backing_kind = format;
    write_image(&overlay, &spec).unwrap();
    overlay
}

#[test]
fn a_guess_opens_a_raw_format_backing_file_named_img_in_any_case() {
    let dir = TempDir::new("image");
    std::fs::write(dir.path().join("base.IMG"), vec![0x22_u8; 512]).unwrap();
    let overlay = overlay_naming(dir.path(), "base.IMG", None);
    let (image, _, guesses) = Qcow2Image::open_with_guesses(&overlay, guessing()).unwrap();
    assert_eq!(
        image.layer_format(1).unwrap(),
        LayerFormat::RawFormat { len: 512 }
    );
    assert_eq!(
        guesses,
        [BackingGuess {
            layer: 1,
            name: "base.IMG".into(),
            format: BackingKind::Raw,
        }]
    );
}

#[test]
fn a_guess_opens_a_qcow2_backing_file_named_qcow() {
    let dir = TempDir::new("image");
    write_image(&dir.path().join("base.qcow"), &ImageSpec::empty(512)).unwrap();
    let overlay = overlay_naming(dir.path(), "base.qcow", None);
    let (image, _, guesses) = Qcow2Image::open_with_guesses(&overlay, guessing()).unwrap();
    assert_eq!(
        image.layer_format(1).unwrap(),
        LayerFormat::Qcow2 { cluster_size: 512 }
    );
    assert_eq!(guesses.len(), 1);
    assert_eq!(guesses[0].format, BackingKind::Qcow2);
}

#[test]
fn a_guess_reaches_a_layer_below_the_overlay() {
    let dir = TempDir::new("image");
    std::fs::write(dir.path().join("base.bin"), vec![0_u8; 512]).unwrap();
    let mut middle = ImageSpec::empty(512);
    middle.backing_name = Some("base.bin".into());
    write_image(&dir.path().join("middle.qcow2"), &middle).unwrap();
    let overlay = overlay_naming(dir.path(), "middle.qcow2", Some(BackingKind::Qcow2));
    let error = Qcow2Image::open(&overlay).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("middle.qcow2: backing file base.bin")
    );
    let (image, _, guesses) = Qcow2Image::open_with_guesses(&overlay, guessing()).unwrap();
    assert_eq!(image.layer_count(), 3);
    assert_eq!(
        guesses,
        [BackingGuess {
            layer: 2,
            name: "base.bin".into(),
            format: BackingKind::Raw,
        }]
    );
}

#[test]
fn a_recorded_backing_format_wins_over_the_name() {
    let dir = TempDir::new("image");
    std::fs::write(dir.path().join("base.qcow2"), vec![0_u8; 512]).unwrap();
    let overlay = overlay_naming(dir.path(), "base.qcow2", Some(BackingKind::Raw));
    let (image, _, guesses) = Qcow2Image::open_with_guesses(&overlay, guessing()).unwrap();
    assert_eq!(
        image.layer_format(1).unwrap(),
        LayerFormat::RawFormat { len: 512 }
    );
    assert!(guesses.is_empty());
}

#[test]
fn a_guess_refuses_a_name_with_no_known_extension() {
    let dir = TempDir::new("image");
    std::fs::write(dir.path().join("base.vmdk"), vec![0_u8; 512]).unwrap();
    let overlay = overlay_naming(dir.path(), "base.vmdk", None);
    let error = Qcow2Image::open_with(&overlay, guessing()).unwrap_err();
    assert!(matches!(error, Error::InvalidImage(_)));
    assert!(error.to_string().contains("no format to guess"), "{error}");
}

#[test]
fn a_guessed_raw_format_file_that_starts_with_the_qcow2_magic_is_refused() {
    let dir = TempDir::new("image");
    write_image(&dir.path().join("base.img"), &ImageSpec::empty(512)).unwrap();
    let overlay = overlay_naming(dir.path(), "base.img", None);
    let error = Qcow2Image::open_with(&overlay, guessing()).unwrap_err();
    assert!(matches!(error, Error::InvalidImage(_)));
    assert!(error.to_string().contains("QCOW2 magic"), "{error}");
    overlay_naming(dir.path(), "base.img", Some(BackingKind::Raw));
    Qcow2Image::open_with(&overlay, guessing()).unwrap();
}

#[test]
fn open_follows_a_raw_format_and_a_qcow2_backing_file() {
    let dir = TempDir::new("image");
    let raw = dir.path().join("base.raw");
    std::fs::write(&raw, vec![0_u8; 512]).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(512);
    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = Some(BackingKind::Raw);
    write_image(&overlay, &spec).unwrap();
    let image = Qcow2Image::open(&overlay).unwrap().0;
    assert_eq!(image.layer_count(), 2);
    assert_eq!(
        image.layer_format(1).unwrap(),
        LayerFormat::RawFormat { len: 512 }
    );

    let base = dir.path().join("base.qcow2");
    let mut base_spec = ImageSpec::empty(512);
    base_spec.data_guest = Some(0);
    base_spec.data = vec![0xab; 512];
    write_image(&base, &base_spec).unwrap();
    spec.backing_name = Some("base.qcow2".into());
    spec.backing_kind = Some(BackingKind::Qcow2);
    write_image(&overlay, &spec).unwrap();
    let image = Qcow2Image::open(&overlay).unwrap().0;
    assert_eq!(image.layer_count(), 2);
    assert_eq!(
        image.layer_format(1).unwrap(),
        LayerFormat::Qcow2 { cluster_size: 512 }
    );
    assert!(matches!(
        image.resolve(1, 0).unwrap(),
        ClusterView::NeedL2 { .. }
    ));
}

#[test]
fn open_hands_back_each_layer_file_in_layer_order() {
    use std::os::unix::fs::MetadataExt;
    let dir = TempDir::new("image");
    let raw = dir.path().join("base.raw");
    std::fs::write(&raw, vec![0_u8; 512]).unwrap();
    let middle = dir.path().join("middle.qcow2");
    let mut middle_spec = ImageSpec::empty(512);
    middle_spec.backing_name = Some("base.raw".into());
    middle_spec.backing_kind = Some(BackingKind::Raw);
    write_image(&middle, &middle_spec).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(512);
    spec.backing_name = Some("middle.qcow2".into());
    spec.backing_kind = Some(BackingKind::Qcow2);
    write_image(&overlay, &spec).unwrap();
    let (image, files) = Qcow2Image::open(&overlay).unwrap();
    assert_eq!(image.layer_count(), 3);
    let opened: Vec<u64> = files
        .iter()
        .map(|file| file.metadata().unwrap().ino())
        .collect();
    let named: Vec<u64> = [&overlay, &middle, &raw]
        .iter()
        .map(|path| std::fs::metadata(path).unwrap().ino())
        .collect();
    assert_eq!(opened, named);
}

#[test]
fn a_dirty_read_only_backing_file_opens_unrepaired_and_unwritten() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("image");
    let base = dir.path().join("base.qcow2");
    let mut base_spec = ImageSpec::empty(512);
    base_spec.data_guest = Some(0);
    base_spec.data = vec![0x44; 512];
    base_spec.dirty = true;
    base_spec.data_refcount = 0;
    write_image(&base, &base_spec).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o444)).unwrap();
    let before = std::fs::read(&base).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(512);
    spec.backing_name = Some("base.qcow2".into());
    spec.backing_kind = Some(BackingKind::Qcow2);
    write_image(&overlay, &spec).unwrap();
    let image = Qcow2Image::open(&overlay).unwrap().0;
    let ClusterView::NeedL2 { host_offset } = image.resolve(1, 0).unwrap() else {
        panic!("the Backing file's L2 table loads on demand");
    };
    let start = host_offset as usize;
    image
        .store_l2(1, host_offset, &before[start..start + 512])
        .unwrap();
    let ClusterView::Data { host_offset, .. } = image.resolve(1, 0).unwrap() else {
        panic!("the Backing file holds guest cluster 0");
    };
    let start = host_offset as usize;
    assert_eq!(before[start..start + 512], [0x44; 512]);
    assert_eq!(
        std::fs::read(&base).unwrap(),
        before,
        "the dirty bit stays set"
    );
}

#[test]
fn room_stops_at_the_smallest_cluster_of_the_layers_passed() {
    let dir = TempDir::new("image");
    let base = dir.path().join("base.qcow2");
    let mut base_spec = ImageSpec::empty(4096);
    base_spec.cluster_bits = 9;
    write_image(&base, &base_spec).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.cluster_bits = 10;
    spec.backing_name = Some("base.qcow2".into());
    spec.backing_kind = Some(BackingKind::Qcow2);
    write_image(&overlay, &spec).unwrap();
    let image = Qcow2Image::open(&overlay).unwrap().0;
    assert_eq!(image.largest_cluster_size(), 1024);
    assert_eq!(image.room(0, 100).unwrap(), 924);
    assert_eq!(image.room(1, 100).unwrap(), 412);
    assert_eq!(image.room(1, 600).unwrap(), 424);
    assert!(image.room(2, 0).is_err());
}

#[test]
fn allocated_cluster_resolves_after_l2_is_cached() {
    let dir = TempDir::new("image");
    let path = dir.path().join("data.qcow2");
    let mut spec = ImageSpec::empty(512);
    spec.data_guest = Some(0);
    spec.data = vec![0x5a; 512];
    write_image(&path, &spec).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    let ClusterView::NeedL2 { host_offset } = image.resolve(0, 0).unwrap() else {
        panic!("l2 should be loaded on demand");
    };
    let file = std::fs::File::open(&path).unwrap();
    let mut bytes = vec![0_u8; 512];
    file.read_exact_at(&mut bytes, host_offset).unwrap();
    image.store_l2(0, host_offset, &bytes).unwrap();
    match image.resolve(0, 0).unwrap() {
        ClusterView::Data {
            host_offset,
            copied,
        } => {
            assert_eq!(host_offset, 5 * 512);
            assert!(copied);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn compressed_cluster_is_reported_not_opened() {
    let dir = TempDir::new("image");
    let path = dir.path().join("compressed.qcow2");
    let mut spec = ImageSpec::empty(512);
    spec.data_guest = Some(0);
    spec.compressed = true;
    write_image(&path, &spec).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    let ClusterView::NeedL2 { host_offset } = image.resolve(0, 0).unwrap() else {
        panic!("need l2");
    };
    let bytes = std::fs::read(&path).unwrap();
    image
        .store_l2(0, host_offset, &bytes[host_offset as usize..][..512])
        .unwrap();
    assert_eq!(image.resolve(0, 0).unwrap(), ClusterView::Compressed);
}

#[test]
fn dirty_image_is_repaired_before_open_returns() {
    let dir = TempDir::new("image");
    let path = dir.path().join("dirty.qcow2");
    let mut spec = ImageSpec::empty(512);
    spec.data_guest = Some(0);
    spec.dirty = true;
    spec.data_refcount = 0;
    write_image(&path, &spec).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    assert_eq!(image.refcount_of_host(5 * 512).unwrap(), 1);
    let bytes = std::fs::read(&path).unwrap();
    let features = u64::from_be_bytes(bytes[72..80].try_into().unwrap());
    assert_eq!(features & 1, 0);
}

#[test]
fn a_dirty_read_only_overlay_opens_unrepaired_and_unwritten() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("image");
    let path = dir.path().join("dirty.qcow2");
    let mut spec = ImageSpec::empty(512);
    spec.data_guest = Some(0);
    spec.data = vec![0x55; 512];
    spec.dirty = true;
    spec.data_refcount = 0;
    write_image(&path, &spec).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
    let before = std::fs::read(&path).unwrap();
    assert!(
        Qcow2Image::open(&path).is_err(),
        "a read-write open needs write permission"
    );
    let (image, files) = Qcow2Image::open_read_only(&path).unwrap();
    let ClusterView::NeedL2 { host_offset } = image.resolve(0, 0).unwrap() else {
        panic!("the Overlay's L2 table loads on demand");
    };
    let start = host_offset as usize;
    image
        .store_l2(0, host_offset, &before[start..start + 512])
        .unwrap();
    let ClusterView::Data { host_offset, .. } = image.resolve(0, 0).unwrap() else {
        panic!("the Overlay holds guest cluster 0");
    };
    let start = host_offset as usize;
    assert_eq!(before[start..start + 512], [0x55; 512]);
    assert!(!image.is_dirty(), "nothing waits for a flush");
    drop((image, files));
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "the dirty bit stays set"
    );
}

/// A dirty `qemu-img` default image: its refcount table names 8192 blocks
/// of 32 768 counts each, and every cluster it references sits in block 0.
#[test]
fn repair_of_a_dirty_default_64k_image_holds_only_the_block_it_touches() {
    let dir = TempDir::new("image");
    let path = dir.path().join("dirty.qcow2");
    let cluster = 65_536_u64;
    let mut spec = ImageSpec::empty(64 << 30);
    spec.cluster_bits = 16;
    spec.data_guest = Some(0);
    spec.dirty = true;
    spec.data_refcount = 0;
    write_image(&path, &spec).unwrap();
    // A leaked count, which repair must clear.
    let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.write_all_at(&3_u16.to_be_bytes(), 2 * cluster + 7 * 2)
        .unwrap();
    let options = OpenOptions {
        write: false,
        ..OpenOptions::default()
    };
    let opened = open_qcow2_file(&path, &mut Vec::new(), false, options, None).unwrap();
    let entries_per_block = refcount::entries_per_block(cluster, opened.header.refcount_order);
    let offsets = load_refcount_table(
        &opened.file,
        opened.alignment,
        &opened.header,
        &opened.geometry,
    )
    .unwrap();
    assert_eq!(offsets.len(), 8192);
    let counts = recount(
        &opened.file,
        opened.alignment,
        &opened.header,
        &opened.geometry,
        entries_per_block,
        &opened.l1,
        &offsets,
    )
    .unwrap();
    assert_eq!(counts.keys().copied().collect::<Vec<_>>(), [0]);
    assert_eq!(counts[&0].len(), 65_536);
    let image = Qcow2Image::open(&path).unwrap().0;
    assert_eq!(image.refcount_cached_bytes(), 0);
    assert_eq!(image.refcount_of_host(5 * cluster).unwrap(), 1);
    assert_eq!(image.refcount_of_host(7 * cluster).unwrap(), 0);
    let bytes = std::fs::read(&path).unwrap();
    let features = u64::from_be_bytes(bytes[72..80].try_into().unwrap());
    assert_eq!(features & 1, 0);
}

#[test]
fn repair_fails_the_open_on_a_referenced_cluster_with_no_refcount_block() {
    let dir = TempDir::new("image");
    let path = dir.path().join("unblocked.qcow2");
    let mut spec = ImageSpec::empty(512);
    spec.data_guest = Some(0);
    spec.dirty = true;
    write_image(&path, &spec).unwrap();
    // 16-bit counts in 512-byte clusters: block 1, absent, counts cluster 300.
    let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.write_all_at(
        &((300 * 512) | crate::cluster::COPIED).to_be_bytes(),
        4 * 512,
    )
    .unwrap();
    let error = Qcow2Image::open(&path).unwrap_err();
    assert!(matches!(error, Error::InvalidImage(_)), "{error:?}");
    assert!(
        error
            .to_string()
            .contains("cluster 153600 has no refcount block"),
        "{error}"
    );
    let bytes = std::fs::read(&path).unwrap();
    let features = u64::from_be_bytes(bytes[72..80].try_into().unwrap());
    assert_eq!(features & 1, 1, "the dirty bit stays set");
}

#[test]
fn allocate_guest_dirties_l2_until_ack() {
    let dir = TempDir::new("image");
    let path = dir.path().join("empty.qcow2");
    write_image(&path, &ImageSpec::empty(65_536)).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    assert!(matches!(image.resolve(0, 0).unwrap(), ClusterView::Hole));
    let host = image.allocate_guest(0).unwrap();
    assert!(host > 0);
    let pending = image.pending_flush().unwrap();
    assert!(
        pending
            .iter()
            .any(|write| matches!(write.id, MetaId::L2(_)))
    );
    assert!(
        pending
            .iter()
            .any(|write| matches!(write.id, MetaId::L1 { last: true }))
    );
    for write in &pending {
        image.ack_flush(write.id, write.generation);
    }
    assert!(image.pending_flush().unwrap().is_empty());
}

fn cache_l2(image: &Qcow2Image, path: &Path) {
    let ClusterView::NeedL2 { host_offset } = image.resolve(0, 0).unwrap() else {
        panic!("l2 should be loaded on demand");
    };
    let file = std::fs::File::open(path).unwrap();
    let mut bytes = vec![0_u8; image.cluster_size() as usize];
    file.read_exact_at(&mut bytes, host_offset).unwrap();
    image.store_l2(0, host_offset, &bytes).unwrap();
}

fn ack_all(image: &Qcow2Image) {
    for write in image.pending_flush().unwrap() {
        image.ack_flush(write.id, write.generation);
    }
}

fn write_pending(image: &Qcow2Image, path: &Path) -> Vec<MetaId> {
    let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    let writes = image.pending_flush().unwrap();
    let ids = writes.iter().map(|write| write.id).collect();
    for write in writes {
        file.write_all_at(&write.bytes, write.offset).unwrap();
        image.ack_flush(write.id, write.generation);
    }
    ids
}

#[test]
fn allocation_past_the_first_refcount_block_survives_a_reopen() {
    let dir = TempDir::new("image");
    let path = dir.path().join("grown.qcow2");
    // 512-byte clusters: one refcount block counts 256 clusters.
    let cluster = 512_u64;
    let guests = 300_u64;
    write_image(&path, &ImageSpec::empty(guests * cluster)).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    let hosts: Vec<u64> = (0..guests)
        .map(|index| image.allocate_guest(index * cluster).unwrap())
        .collect();

    let ids = write_pending(&image, &path);
    let table = ids
        .iter()
        .position(|id| matches!(id, MetaId::RefcountTable { last: true }))
        .expect("the new block must be published");
    let last_block = ids
        .iter()
        .rposition(|id| matches!(id, MetaId::Refcount(_)))
        .expect("refcount blocks");
    let first_l2 = ids
        .iter()
        .position(|id| matches!(id, MetaId::L2(_)))
        .expect("L2 tables");
    assert!(last_block < table && table < first_l2);
    assert!(image.pending_flush().unwrap().is_empty());

    let reopened = Qcow2Image::open(&path).unwrap().0;
    let mut sorted = hosts.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), hosts.len(), "a host cluster was reused");
    for host in hosts {
        assert_eq!(reopened.refcount_of_host(host).unwrap(), 1, "host {host}");
    }
}

#[test]
fn a_new_refcount_block_is_not_handed_to_the_guest() {
    let dir = TempDir::new("image");
    let path = dir.path().join("self.qcow2");
    write_image(&path, &ImageSpec::empty(300 * 512)).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    let hosts: Vec<u64> = (0..300)
        .map(|index| image.allocate_guest(index * 512).unwrap())
        .collect();
    let block = image
        .overlay
        .map
        .with(|body| body.refcount_block_offsets[1]);
    assert_eq!(block, 256 * 512, "the block counts itself");
    assert!(!hosts.contains(&block));
    assert_eq!(image.refcount_of_host(block).unwrap(), 1);
}

/// Write the map as a flush does, then release and write the refcounts
/// its discards dropped.
fn flush_all(image: &Qcow2Image) {
    let mark = image.flush_mark();
    ack_all(image);
    let (writes, freed) = image.release_loading(mark).unwrap();
    for write in writes {
        image.ack_flush(write.id, write.generation);
    }
    image.reuse_freed(freed);
}

#[test]
fn a_discarded_cluster_is_freed_after_the_map_and_reused_after_its_refcount() {
    let dir = TempDir::new("image");
    let path = dir.path().join("data.qcow2");
    let mut spec = ImageSpec::empty(2048);
    spec.data_guest = Some(0);
    spec.data = vec![0x5a; 512];
    write_image(&path, &spec).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    let Discard::NeedL2 { .. } = image.discard_cluster(0).unwrap() else {
        panic!("l2 is not cached yet");
    };
    cache_l2(&image, &path);
    let ClusterView::Data { host_offset, .. } = image.resolve(0, 0).unwrap() else {
        panic!("allocated");
    };
    give_up(&image, 0, host_offset);
    assert_eq!(image.resolve(0, 0).unwrap(), ClusterView::Zero);
    // The disk still maps the cluster, so it is neither freed nor reused.
    assert_eq!(image.refcount_of_host(host_offset).unwrap(), 1);
    assert!(
        image
            .pending_flush()
            .unwrap()
            .iter()
            .all(|write| matches!(write.id, MetaId::L2(_)))
    );
    let other = image.allocate_guest(512).unwrap();
    assert_ne!(other, host_offset);
    let mark = image.flush_mark();
    give_up(&image, 512, other);
    ack_all(&image);
    let (writes, freed) = image.release_loading(mark).unwrap();
    assert!(matches!(
        writes[..],
        [FlushWrite {
            id: MetaId::Refcount(0),
            ..
        }]
    ));
    assert_eq!(image.refcount_of_host(host_offset).unwrap(), 0);
    // Discarded after the mark, so not in that flush's map yet.
    assert_eq!(image.refcount_of_host(other).unwrap(), 1);
    // Its refcount is not on disk yet, so the cluster is not reused.
    let third = image.allocate_guest(1024).unwrap();
    assert_ne!(third, host_offset);
    for write in writes {
        image.ack_flush(write.id, write.generation);
    }
    image.reuse_freed(freed);
    assert_eq!(image.allocate_guest(1536).unwrap(), host_offset);
    flush_all(&image);
    assert_eq!(image.refcount_of_host(other).unwrap(), 0);
    assert!(image.pending_flush().unwrap().is_empty());
}

/// Discard the guest cluster at `guest`, which `host` holds, and give that
/// host cluster up.
fn give_up(image: &Qcow2Image, guest: u64, host: u64) {
    assert_eq!(
        image.discard_cluster(guest).unwrap(),
        Discard::Done {
            unmapped: Some(host)
        }
    );
    image.free_clusters(host..host + image.cluster_size());
}

#[test]
fn a_flush_does_not_free_a_cluster_that_was_not_given_up_yet() {
    let dir = TempDir::new("image");
    let path = dir.path().join("disk.qcow2");
    write_image(&path, &ImageSpec::empty(2048)).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    let host = image.allocate_guest(0).unwrap();
    assert_eq!(
        image.discard_cluster(0).unwrap(),
        Discard::Done {
            unmapped: Some(host)
        }
    );
    flush_all(&image);
    assert_eq!(image.refcount_of_host(host).unwrap(), 1);
    assert!(!image.has_frees());
    image.free_clusters(host..host + 512);
    assert!(image.is_dirty(), "a detach must flush it");
    flush_all(&image);
    assert_eq!(image.refcount_of_host(host).unwrap(), 0);
}

#[test]
fn discard_of_unallocated_installs_a_zero_only_over_a_backing_file() {
    let dir = TempDir::new("image");
    let alone = dir.path().join("alone.qcow2");
    write_image(&alone, &ImageSpec::empty(65_536)).unwrap();
    let image = Qcow2Image::open(&alone).unwrap().0;
    let nothing = Discard::Done { unmapped: None };
    assert_eq!(image.discard_cluster(0).unwrap(), nothing);
    assert!(matches!(image.resolve(0, 0).unwrap(), ClusterView::Hole));
    assert!(image.pending_flush().unwrap().is_empty());

    let raw = dir.path().join("base.raw");
    std::fs::write(&raw, vec![0x22_u8; 512]).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(512);
    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = Some(BackingKind::Raw);
    write_image(&overlay, &spec).unwrap();
    let image = Qcow2Image::open(&overlay).unwrap().0;
    assert_eq!(image.discard_loading(0).unwrap(), nothing);
    assert_eq!(image.resolve(0, 0).unwrap(), ClusterView::Zero);
    assert!(!image.pending_flush().unwrap().is_empty());
    assert_eq!(std::fs::read(&raw).unwrap(), vec![0x22_u8; 512]);
}

#[test]
fn discard_rejects_a_compressed_cluster_and_a_shared_refcount() {
    let dir = TempDir::new("image");
    let compressed_path = dir.path().join("compressed.qcow2");
    let mut spec = ImageSpec::empty(512);
    spec.data_guest = Some(0);
    spec.compressed = true;
    write_image(&compressed_path, &spec).unwrap();
    let image = Qcow2Image::open(&compressed_path).unwrap().0;
    cache_l2(&image, &compressed_path);
    let error = image.discard_cluster(0).unwrap_err();
    assert!(error.to_string().contains("compressed"));
    assert_eq!(image.resolve(0, 0).unwrap(), ClusterView::Compressed);

    let shared_path = dir.path().join("shared.qcow2");
    let mut spec = ImageSpec::empty(512);
    spec.data_guest = Some(0);
    spec.data = vec![0x5a; 512];
    spec.data_refcount = 2;
    write_image(&shared_path, &spec).unwrap();
    let image = Qcow2Image::open(&shared_path).unwrap().0;
    cache_l2(&image, &shared_path);
    let error = image.discard_cluster(0).unwrap_err();
    assert!(error.to_string().contains("refcount"));
    match image.resolve(0, 0).unwrap() {
        ClusterView::Data { copied, .. } => assert!(!copied, "refcount 2 is not COPIED"),
        other => panic!("unexpected {other:?}"),
    }
}

/// An image whose guest cluster 0 is a preallocated zero cluster at host
/// cluster 5, holding stale 0x5a bytes.
fn preallocated_zero_image(path: &Path, refcount: u64, dirty: bool) {
    let mut spec = ImageSpec::empty(512);
    spec.data_guest = Some(0);
    spec.data = vec![0x5a; 512];
    spec.preallocated_zero = true;
    spec.data_refcount = refcount;
    spec.dirty = dirty;
    write_image(path, &spec).unwrap();
}

#[test]
fn allocation_reuses_the_host_cluster_of_a_preallocated_zero_cluster() {
    let dir = TempDir::new("image");
    let path = dir.path().join("zero.qcow2");
    preallocated_zero_image(&path, 1, false);
    let image = Qcow2Image::open(&path).unwrap().0;
    cache_l2(&image, &path);
    assert_eq!(image.resolve(0, 0).unwrap(), ClusterView::Zero);
    assert_eq!(image.allocate_guest(0).unwrap(), 5 * 512);
    assert_eq!(
        image.resolve(0, 0).unwrap(),
        ClusterView::Data {
            host_offset: 5 * 512,
            copied: true
        }
    );
    let pending = image.pending_flush().unwrap();
    assert!(
        pending
            .iter()
            .all(|write| matches!(write.id, MetaId::L2(_)))
    );
    // No refcount changed, but the guest bytes must still land first.
    assert!(pending[0].barrier);
}

#[test]
fn discard_frees_the_host_cluster_of_a_preallocated_zero_cluster() {
    let dir = TempDir::new("image");
    let path = dir.path().join("zero.qcow2");
    preallocated_zero_image(&path, 1, false);
    let image = Qcow2Image::open(&path).unwrap().0;
    cache_l2(&image, &path);
    give_up(&image, 0, 5 * 512);
    assert_eq!(image.resolve(0, 0).unwrap(), ClusterView::Zero);
    assert_eq!(
        image.discard_cluster(0).unwrap(),
        Discard::Done { unmapped: None }
    );
    assert_eq!(image.refcount_of_host(5 * 512).unwrap(), 1);
    flush_all(&image);
    assert_eq!(image.refcount_of_host(5 * 512).unwrap(), 0);
}

#[test]
fn a_shared_preallocated_zero_cluster_is_neither_reused_nor_discarded() {
    let dir = TempDir::new("image");
    let path = dir.path().join("shared.qcow2");
    preallocated_zero_image(&path, 2, false);
    let image = Qcow2Image::open(&path).unwrap().0;
    cache_l2(&image, &path);
    let error = image.allocate_guest(0).unwrap_err();
    assert!(error.to_string().contains("is shared"), "{error}");
    let error = image.discard_cluster(0).unwrap_err();
    assert!(error.to_string().contains("is shared"), "{error}");
    assert_eq!(image.resolve(0, 0).unwrap(), ClusterView::Zero);
    assert_eq!(image.refcount_of_host(5 * 512).unwrap(), 2);
    assert!(image.pending_flush().unwrap().is_empty());
}

#[test]
fn repair_counts_the_host_cluster_of_a_preallocated_zero_cluster() {
    let dir = TempDir::new("image");
    let path = dir.path().join("dirty.qcow2");
    preallocated_zero_image(&path, 0, true);
    let image = Qcow2Image::open(&path).unwrap().0;
    assert_eq!(image.refcount_of_host(5 * 512).unwrap(), 1);
}

/// Write a 1024-byte-cluster image with one data cluster, then overwrite
/// the big-endian `value` at file offset `at`, `width` bytes wide.
fn patched_image(path: &Path, at: u64, value: u64, width: usize) {
    let mut spec = ImageSpec::empty(4096);
    spec.cluster_bits = 10;
    spec.data_guest = Some(0);
    write_image(path, &spec).unwrap();
    let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    file.write_all_at(&value.to_be_bytes()[8 - width..], at)
        .unwrap();
}

#[test]
fn open_rejects_an_l1_table_that_does_not_cover_the_virtual_size() {
    let dir = TempDir::new("image");
    let path = dir.path().join("short.qcow2");
    patched_image(&path, 36, 0, 4);
    let error = Qcow2Image::open(&path).unwrap_err();
    assert!(matches!(error, Error::InvalidImage(_)));
    assert!(error.to_string().contains("does not cover"), "{error}");
}

#[test]
fn open_rejects_tables_that_are_not_cluster_aligned() {
    let dir = TempDir::new("image");
    let path = dir.path().join("unaligned.qcow2");
    let cases = [
        (40, 3 * 1024 + 512, 8, "L1 table offset"),
        (48, 1024 + 512, 8, "refcount table offset"),
        (
            3 * 1024,
            (4 * 1024 + 512) | cluster::COPIED,
            8,
            "L2 table offset",
        ),
        (1024, 2 * 1024 + 512, 8, "refcount block offset"),
    ];
    for (at, value, width, name) in cases {
        patched_image(&path, at, value, width);
        let error = Qcow2Image::open(&path).unwrap_err();
        assert!(matches!(error, Error::InvalidImage(_)), "{name}: {error}");
        assert!(
            error
                .to_string()
                .contains(&format!("{name} {:#x}", value & !cluster::COPIED)),
            "{name}: {error}"
        );
    }
}

#[test]
fn store_l2_refuses_an_offset_no_l1_entry_names() {
    let dir = TempDir::new("image");
    let path = dir.path().join("data.qcow2");
    let mut spec = ImageSpec::empty(512);
    spec.data_guest = Some(0);
    write_image(&path, &spec).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    let error = image.store_l2(0, 5 * 512, &[0; 512]).unwrap_err();
    assert!(matches!(error, Error::InvalidRequest(_)), "{error}");
    assert!(matches!(
        image.resolve(0, 0).unwrap(),
        ClusterView::NeedL2 { .. }
    ));
}

#[test]
fn caller_mistakes_are_invalid_requests() {
    let dir = TempDir::new("image");
    let path = dir.path().join("empty.qcow2");
    write_image(&path, &ImageSpec::empty(512)).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    let errors = [
        image.resolve(1, 0).unwrap_err(),
        image.allocate_guest(512).unwrap_err(),
        image.discard_cluster(512).unwrap_err(),
    ];
    for error in errors {
        assert!(matches!(error, Error::InvalidRequest(_)), "{error}");
    }
}

#[test]
fn a_backing_file_that_is_not_a_regular_file_gets_the_overlay_message() {
    let dir = TempDir::new("image");
    std::fs::create_dir(dir.path().join("base.raw")).unwrap();
    let path = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(512);
    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = Some(BackingKind::Raw);
    write_image(&path, &spec).unwrap();
    let error = Qcow2Image::open(&path).unwrap_err();
    assert!(matches!(error, Error::InvalidPath(_)), "{error}");
    assert!(
        error
            .to_string()
            .starts_with("invalid image path: not a regular file: "),
        "{error}"
    );
}

#[test]
fn a_qcow2_backing_file_reads_as_a_hole_past_its_virtual_size() {
    let dir = TempDir::new("image");
    write_image(&dir.path().join("base.qcow2"), &ImageSpec::empty(512)).unwrap();
    let path = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(65_536);
    spec.backing_name = Some("base.qcow2".into());
    spec.backing_kind = Some(BackingKind::Qcow2);
    write_image(&path, &spec).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    // Past the base's only L1 entry, which covers 32 KiB.
    assert_eq!(image.resolve(1, 40_960).unwrap(), ClusterView::Hole);
}

#[test]
fn an_ack_leaves_metadata_dirty_that_changed_after_its_snapshot() {
    let dir = TempDir::new("image");
    let path = dir.path().join("empty.qcow2");
    write_image(&path, &ImageSpec::empty(65_536)).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    image.allocate_guest(0).unwrap();
    let snapshot = image.pending_flush().unwrap();
    let [first_l2] = snapshot
        .iter()
        .filter_map(|write| match write.id {
            MetaId::L2(offset) => Some(offset),
            _ => None,
        })
        .collect::<Vec<_>>()[..]
    else {
        panic!("one L2 table is dirty");
    };
    // Guest 32 KiB is under the second L1 entry, so it gets its own L2
    // table, and the L1 table and the refcount block change again.
    image.allocate_guest(32_768).unwrap();
    for write in &snapshot {
        image.ack_flush(write.id, write.generation);
    }
    let ids: Vec<MetaId> = image
        .pending_flush()
        .unwrap()
        .iter()
        .map(|write| write.id)
        .collect();
    assert!(ids.contains(&MetaId::Refcount(0)), "{ids:?}");
    assert!(ids.contains(&MetaId::L1 { last: true }), "{ids:?}");
    assert!(!ids.contains(&MetaId::L2(first_l2)), "{ids:?}");
    assert_eq!(
        ids.iter().filter(|id| matches!(id, MetaId::L2(_))).count(),
        1
    );
    image.allocate_guest(512).unwrap();
    assert!(
        image
            .pending_flush()
            .unwrap()
            .iter()
            .any(|write| write.id == MetaId::L2(first_l2))
    );
    ack_all(&image);
    assert!(image.pending_flush().unwrap().is_empty());
}

/// Every L2 entry a pending flush would write, by guest cluster.
fn pending_l2_entries(image: &Qcow2Image) -> Vec<u64> {
    image
        .pending_flush()
        .unwrap()
        .iter()
        .filter(|write| matches!(write.id, MetaId::L2(_)))
        .flat_map(|write| cluster::parse_table(&write.bytes).unwrap())
        .collect()
}

#[test]
fn a_reserved_cluster_is_mapped_only_when_linked() {
    let dir = TempDir::new("image");
    let path = dir.path().join("empty.qcow2");
    write_image(&path, &ImageSpec::empty(4096)).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    let reservation = image.reserve_loading(600).unwrap();
    assert_eq!(image.refcount_of_host(reservation.host()).unwrap(), 1);
    assert_eq!(image.resolve(0, 512).unwrap(), ClusterView::Hole);
    // The new L2 table and the refcount block are dirty, but no entry
    // names the reserved cluster yet.
    assert!(pending_l2_entries(&image).iter().all(|entry| *entry == 0));
    image.link_guest(reservation).unwrap();
    assert_eq!(
        image.resolve(0, 512).unwrap(),
        ClusterView::Data {
            host_offset: reservation.host(),
            copied: true
        }
    );
    assert_eq!(
        pending_l2_entries(&image)[1],
        standard_entry(reservation.host())
    );
}

#[test]
fn a_link_after_the_guest_cluster_changed_fails_and_its_release_frees_the_cluster() {
    let dir = TempDir::new("image");
    let path = dir.path().join("empty.qcow2");
    write_image(&path, &ImageSpec::empty(4096)).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    let first = image.reserve_loading(0).unwrap();
    let second = image.reserve_loading(0).unwrap();
    assert_ne!(first.host(), second.host());
    image.link_guest(second).unwrap();
    let error = image.link_guest(first).unwrap_err();
    assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
    assert_eq!(
        image.resolve(0, 0).unwrap(),
        ClusterView::Data {
            host_offset: second.host(),
            copied: true
        }
    );
    image.release_guest(first).unwrap();
    assert_eq!(image.refcount_of_host(first.host()).unwrap(), 0);
    assert_eq!(image.reserve_loading(512).unwrap().host(), first.host());
}

#[test]
fn releasing_a_preallocated_zero_reservation_keeps_its_host_cluster() {
    let dir = TempDir::new("image");
    let path = dir.path().join("zero.qcow2");
    preallocated_zero_image(&path, 1, false);
    let image = Qcow2Image::open(&path).unwrap().0;
    cache_l2(&image, &path);
    let reservation = image.reserve_loading(0).unwrap();
    assert_eq!(reservation.host(), 5 * 512);
    image.release_guest(reservation).unwrap();
    assert_eq!(image.resolve(0, 0).unwrap(), ClusterView::Zero);
    assert_eq!(image.refcount_of_host(5 * 512).unwrap(), 1);
    assert!(image.pending_flush().unwrap().is_empty());
}

/// A waker that counts its wakes.
struct CountWakes(std::sync::atomic::AtomicUsize);

impl std::task::Wake for CountWakes {
    fn wake(self: std::sync::Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

#[test]
fn a_claimed_cluster_wakes_its_waiters_once_settled() {
    let dir = TempDir::new("image");
    let path = dir.path().join("empty.qcow2");
    write_image(&path, &ImageSpec::empty(4096)).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    let count = std::sync::Arc::new(CountWakes(std::sync::atomic::AtomicUsize::new(0)));
    let waker = Waker::from(std::sync::Arc::clone(&count));
    assert!(!image.wait_guest(600, &waker));
    assert!(image.claim_guest(600));
    assert!(image.is_claimed(512));
    assert!(!image.claim_guest(1000));
    assert!(image.claim_guest(1024), "another cluster is free");
    assert!(image.wait_guest(700, &waker));
    assert!(image.wait_guest(700, &waker));
    image.settle_guest(512);
    assert_eq!(count.0.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert!(!image.is_claimed(600));
    assert!(image.claim_guest(600));
}

/// The writes of a flush between its barriers, one group per fsync before
/// them. The first group holds the writes no barrier precedes.
fn barrier_groups(pending: &[FlushWrite]) -> Vec<Vec<MetaId>> {
    let mut groups = vec![Vec::new()];
    for write in pending {
        if write.barrier {
            groups.push(Vec::new());
        }
        groups.last_mut().unwrap().push(write.id);
    }
    groups
}

fn all_are(ids: &[MetaId], kind: impl Fn(&MetaId) -> bool) -> bool {
    !ids.is_empty() && ids.iter().all(kind)
}

#[test]
fn a_flush_after_a_new_l2_table_fsyncs_before_the_table_and_before_l1() {
    let dir = TempDir::new("image");
    let path = dir.path().join("empty.qcow2");
    write_image(&path, &ImageSpec::empty(65_536)).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    image.allocate_guest(0).unwrap();
    let pending = image.pending_flush().unwrap();
    let groups = barrier_groups(&pending);
    let [refcounts, map, l1] = &groups[..] else {
        panic!("a barrier before L2 and one before L1 expected: {pending:?}");
    };
    assert!(all_are(refcounts, |id| matches!(id, MetaId::Refcount(_))));
    assert!(all_are(map, |id| matches!(id, MetaId::L2(_))));
    assert!(all_are(l1, |id| matches!(id, MetaId::L1 { .. })));
}

#[test]
fn a_flush_after_a_new_refcount_block_fsyncs_before_the_refcount_table() {
    let dir = TempDir::new("image");
    let path = dir.path().join("grown.qcow2");
    // 512-byte clusters: one refcount block counts 256 clusters.
    write_image(&path, &ImageSpec::empty(300 * 512)).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    for index in 0..300 {
        image.allocate_guest(index * 512).unwrap();
    }
    let pending = image.pending_flush().unwrap();
    let groups = barrier_groups(&pending);
    let [blocks, table, map, l1] = &groups[..] else {
        panic!("barriers before the refcount table, L2 and L1 expected: {pending:?}");
    };
    assert!(all_are(blocks, |id| matches!(id, MetaId::Refcount(_))));
    assert!(all_are(table, |id| matches!(
        id,
        MetaId::RefcountTable { .. }
    )));
    assert!(all_are(map, |id| matches!(id, MetaId::L2(_))));
    assert!(all_are(l1, |id| matches!(id, MetaId::L1 { .. })));
}

#[test]
fn a_flush_into_an_existing_l2_table_fsyncs_only_before_the_map() {
    let dir = TempDir::new("image");
    let path = image_with_tables(&dir, 1);
    let image = Qcow2Image::open(&path).unwrap().0;
    load_l2(&image, &path, 512);
    image.allocate_guest(512).unwrap();
    let pending = image.pending_flush().unwrap();
    let groups = barrier_groups(&pending);
    let [refcounts, map] = &groups[..] else {
        panic!("one barrier, before the map, expected: {pending:?}");
    };
    assert!(all_are(refcounts, |id| matches!(id, MetaId::Refcount(_))));
    assert!(all_are(map, |id| matches!(id, MetaId::L2(_))));
}

#[test]
fn a_dirty_refcount_table_alone_still_waits_for_a_barrier() {
    let dir = TempDir::new("image");
    let path = dir.path().join("grown.qcow2");
    write_image(&path, &ImageSpec::empty(300 * 512)).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    for index in 0..300 {
        image.allocate_guest(index * 512).unwrap();
    }
    // An earlier flush wrote everything but the refcount table, with no
    // fsync after it.
    for write in image.pending_flush().unwrap() {
        if !matches!(write.id, MetaId::RefcountTable { .. }) {
            image.ack_flush(write.id, write.generation);
        }
    }
    let pending = image.pending_flush().unwrap();
    assert!(!pending.is_empty());
    assert!(pending[0].barrier, "{pending:?}");
    assert!(all_are(
        &pending.iter().map(|write| write.id).collect::<Vec<_>>(),
        |id| matches!(id, MetaId::RefcountTable { .. })
    ));
}

/// Guest bytes one L2 table of a 512-byte-cluster image maps.
const TABLE_SPAN: u64 = 64 * 512;

/// Read the Overlay L2 table that maps `guest` from disk into the cache.
fn load_l2(image: &Qcow2Image, path: &Path, guest: u64) {
    let ClusterView::NeedL2 { host_offset } = image.resolve(0, guest).unwrap() else {
        panic!("the table that maps {guest} is cached already");
    };
    let file = std::fs::File::open(path).unwrap();
    let mut bytes = vec![0_u8; image.cluster_size() as usize];
    file.read_exact_at(&mut bytes, host_offset).unwrap();
    image.store_l2(0, host_offset, &bytes).unwrap();
}

fn needs_l2(image: &Qcow2Image, guest: u64) -> bool {
    matches!(image.resolve(0, guest).unwrap(), ClusterView::NeedL2 { .. })
}

/// An image whose first `tables` L2 tables are on disk, each mapping one
/// cluster.
fn image_with_tables(dir: &TempDir, tables: u64) -> std::path::PathBuf {
    let path = dir.path().join("tables.qcow2");
    write_image(&path, &ImageSpec::empty(8 * TABLE_SPAN)).unwrap();
    let (image, _files) = Qcow2Image::open(&path).unwrap();
    for table in 0..tables {
        image.allocate_guest(table * TABLE_SPAN).unwrap();
    }
    write_pending(&image, &path);
    path
}

#[test]
fn a_capped_l2_cache_keeps_dirty_tables_until_a_flush_cleans_them() {
    let dir = TempDir::new("image");
    let path = dir.path().join("tables.qcow2");
    write_image(&path, &ImageSpec::empty(8 * TABLE_SPAN)).unwrap();
    let (image, _files) = Qcow2Image::open(&path).unwrap();
    image.limit_l2_cache(2 * 512);
    for table in 0..3 {
        image.allocate_guest(table * TABLE_SPAN).unwrap();
    }
    assert_eq!(
        image.l2_cached_bytes(),
        3 * 512,
        "dirty tables stay past the cap"
    );
    assert!(image.l2_cache_overfull());
    write_pending(&image, &path);
    assert!(!image.l2_cache_overfull(), "every table is clean");
    let host = image.allocate_guest(3 * TABLE_SPAN).unwrap();
    assert_eq!(image.l2_cached_bytes(), 2 * 512, "clean tables made room");
    assert!(needs_l2(&image, 0) && needs_l2(&image, TABLE_SPAN));
    load_l2(&image, &path, 0);
    assert!(matches!(
        image.resolve(0, 0).unwrap(),
        ClusterView::Data { copied: true, .. }
    ));
    assert!(
        matches!(
            image.resolve(0, 3 * TABLE_SPAN).unwrap(),
            ClusterView::Data { host_offset, .. } if host_offset == host
        ),
        "the dirty table stays"
    );
}

#[test]
fn a_capped_l2_cache_evicts_the_least_recent_table_no_claim_covers() {
    let dir = TempDir::new("image");
    let path = image_with_tables(&dir, 4);
    let (image, _files) = Qcow2Image::open(&path).unwrap();
    image.limit_l2_cache(2 * 512);
    load_l2(&image, &path, 0);
    load_l2(&image, &path, TABLE_SPAN);
    image.resolve(0, 0).unwrap();
    load_l2(&image, &path, 2 * TABLE_SPAN);
    assert!(
        needs_l2(&image, TABLE_SPAN),
        "the least recently used table goes"
    );
    assert!(image.claim_guest(2 * TABLE_SPAN + 512));
    image.resolve(0, 0).unwrap();
    load_l2(&image, &path, 3 * TABLE_SPAN);
    assert!(needs_l2(&image, 0), "a claim keeps the older table");
    assert_eq!(image.l2_cached_bytes(), 2 * 512);
    assert!(image.claim_guest(3 * TABLE_SPAN));
    load_l2(&image, &path, TABLE_SPAN);
    assert_eq!(
        image.l2_cached_bytes(),
        3 * 512,
        "with every table claimed the cache grows past its cap"
    );
    assert!(!image.l2_cache_overfull(), "no flush would make room");
    image.settle_guest(2 * TABLE_SPAN);
    image.settle_guest(3 * TABLE_SPAN);
    load_l2(&image, &path, 0);
    assert_eq!(
        image.l2_cached_bytes(),
        2 * 512,
        "settled tables are evicted"
    );
}

/// A `qemu-img` default image: 64 KiB clusters and 16-bit refcounts, so one
/// refcount table cluster names 8192 blocks of 32 768 counts each.
#[test]
fn a_default_64k_image_opens_with_no_refcount_block_loaded() {
    let dir = TempDir::new("image");
    let path = dir.path().join("default.qcow2");
    let mut spec = ImageSpec::empty(64 << 30);
    spec.cluster_bits = 16;
    write_image(&path, &spec).unwrap();
    let (image, _files) = Qcow2Image::open(&path).unwrap();
    assert_eq!(image.refcount_cached_bytes(), 0);
    let host = image.allocate_guest(0).unwrap();
    assert_eq!(
        image.refcount_cached_bytes(),
        65_536,
        "one block, loaded on use"
    );
    assert_eq!(image.refcount_of_host(host).unwrap(), 1);
}

#[test]
fn allocation_past_the_cached_blocks_survives_a_reopen() {
    let dir = TempDir::new("image");
    let path = dir.path().join("grown.qcow2");
    // 64-bit refcounts in 512-byte clusters: one block counts 64 clusters.
    let mut spec = ImageSpec::empty(1 << 20);
    spec.refcount_order = 6;
    write_image(&path, &spec).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    image.limit_refcount_cache(512);
    let mut hosts = Vec::new();
    for round in 0..3_u64 {
        for index in 0..100 {
            hosts.push(image.allocate_guest((round * 100 + index) * 512).unwrap());
        }
        assert!(
            image.refcount_cache_overfull(),
            "dirty blocks wait for a flush"
        );
        write_pending(&image, &path);
        image.shrink_caches();
        assert!(image.refcount_cached_bytes() <= 512, "round {round}");
    }
    let reopened = Qcow2Image::open(&path).unwrap().0;
    let mut sorted = hosts.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), hosts.len(), "a host cluster was reused");
    for host in hosts {
        assert_eq!(reopened.refcount_of_host(host).unwrap(), 1, "host {host}");
    }
}

#[test]
fn a_full_refcount_table_has_no_free_cluster() {
    let dir = TempDir::new("image");
    let path = dir.path().join("full.qcow2");
    // One table cluster of 64 blocks, each counting 64 clusters: 4096
    // clusters in all, fewer than the guest clusters plus their metadata.
    let mut spec = ImageSpec::empty(4096 * 512);
    spec.refcount_order = 6;
    write_image(&path, &spec).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    image.limit_refcount_cache(512);
    let error = (0..4096_u64)
        .map(|index| image.allocate_guest(index * 512))
        .find_map(Result::err)
        .expect("the table fills up");
    assert!(matches!(error, Error::NoFreeCluster), "{error:?}");
}

#[test]
fn a_span_of_an_unmapped_l2_table_is_a_hole_to_its_end() {
    let dir = TempDir::new("image");
    let path = dir.path().join("empty.qcow2");
    // 512-byte clusters: one L2 table maps 64 clusters, 32 KiB.
    write_image(&path, &ImageSpec::empty(65_536)).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    assert_eq!(image.resolve_span(0, 0).unwrap(), (SpanView::Hole, 32_768));
    assert_eq!(
        image.resolve_span(0, 1024).unwrap(),
        (SpanView::Hole, 31_744)
    );
    assert_eq!(
        image.resolve_span(0, 32_768).unwrap(),
        (SpanView::Hole, 32_768)
    );
    assert_eq!(
        image.resolve_span(0, 65_536).unwrap(),
        (SpanView::Hole, u64::MAX - 65_536)
    );
}

#[test]
fn a_span_of_a_cached_table_runs_while_the_entries_agree() {
    let dir = TempDir::new("image");
    let path = dir.path().join("data.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.data_guest = Some(1024);
    spec.data = vec![0x5a; 512];
    write_image(&path, &spec).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    let (SpanView::NeedL2 { host_offset }, 0) = image.resolve_span(0, 0).unwrap() else {
        panic!("the L2 table is not cached yet");
    };
    let file = std::fs::File::open(&path).unwrap();
    let mut bytes = vec![0_u8; 512];
    file.read_exact_at(&mut bytes, host_offset).unwrap();
    image.store_l2(0, host_offset, &bytes).unwrap();
    assert_eq!(image.resolve_span(0, 0).unwrap(), (SpanView::Hole, 1024));
    assert_eq!(image.resolve_span(0, 512).unwrap(), (SpanView::Hole, 512));
    assert_eq!(
        image.resolve_span(0, 1024).unwrap(),
        (SpanView::Allocated, 512)
    );
    assert_eq!(
        image.resolve_span(0, 1100).unwrap(),
        (SpanView::Allocated, 436)
    );
    // The table maps 32 KiB, but the image ends at 4 KiB.
    assert_eq!(image.resolve_span(0, 1536).unwrap(), (SpanView::Hole, 2560));
}

#[test]
fn a_span_of_a_zero_cluster_is_zero() {
    let dir = TempDir::new("image");
    let path = dir.path().join("zero.qcow2");
    preallocated_zero_image(&path, 1, false);
    let image = Qcow2Image::open(&path).unwrap().0;
    cache_l2(&image, &path);
    assert_eq!(image.resolve_span(0, 0).unwrap(), (SpanView::Zero, 512));
}

#[test]
fn a_span_of_a_compressed_cluster_is_allocated() {
    let dir = TempDir::new("image");
    let path = dir.path().join("compressed.qcow2");
    let mut spec = ImageSpec::empty(512);
    spec.data_guest = Some(0);
    spec.compressed = true;
    write_image(&path, &spec).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    cache_l2(&image, &path);
    assert_eq!(
        image.resolve_span(0, 0).unwrap(),
        (SpanView::Allocated, 512)
    );
}

#[test]
fn a_span_of_a_raw_format_backing_file_is_allocated_to_its_end() {
    let dir = TempDir::new("image");
    let raw = dir.path().join("base.raw");
    std::fs::write(&raw, vec![0_u8; 1024]).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = Some(BackingKind::Raw);
    write_image(&overlay, &spec).unwrap();
    let image = Qcow2Image::open(&overlay).unwrap().0;
    assert_eq!(
        image.resolve_span(1, 0).unwrap(),
        (SpanView::Allocated, 1024)
    );
    assert_eq!(
        image.resolve_span(1, 1000).unwrap(),
        (SpanView::Allocated, 24)
    );
    assert_eq!(
        image.resolve_span(1, 1024).unwrap(),
        (SpanView::Hole, u64::MAX - 1024)
    );
}

#[test]
fn a_span_of_a_qcow2_backing_file_needs_its_own_table() {
    let dir = TempDir::new("image");
    let base = dir.path().join("base.qcow2");
    let mut base_spec = ImageSpec::empty(1024);
    base_spec.data_guest = Some(0);
    base_spec.data = vec![0xab; 512];
    write_image(&base, &base_spec).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.backing_name = Some("base.qcow2".into());
    spec.backing_kind = Some(BackingKind::Qcow2);
    write_image(&overlay, &spec).unwrap();
    let image = Qcow2Image::open(&overlay).unwrap().0;
    let (SpanView::NeedL2 { host_offset }, 0) = image.resolve_span(1, 0).unwrap() else {
        panic!("the Backing file's L2 table is not cached yet");
    };
    let file = std::fs::File::open(&base).unwrap();
    let mut bytes = vec![0_u8; 512];
    file.read_exact_at(&mut bytes, host_offset).unwrap();
    image.store_l2(1, host_offset, &bytes).unwrap();
    assert_eq!(
        image.resolve_span(1, 0).unwrap(),
        (SpanView::Allocated, 512)
    );
    assert_eq!(image.resolve_span(1, 512).unwrap(), (SpanView::Hole, 512));
    // Past the Backing file's virtual size.
    assert_eq!(
        image.resolve_span(1, 1024).unwrap(),
        (SpanView::Hole, u64::MAX - 1024)
    );
}

/// The bytes of the dirty Overlay at `path` with the dirty bit set.
fn dirty_overlay(path: &Path, spec: &mut ImageSpec) -> Vec<u8> {
    spec.dirty = true;
    write_image(path, spec).unwrap();
    std::fs::read(path).unwrap()
}

#[test]
fn a_dirty_overlay_is_not_repaired_when_its_backing_file_fails_to_open() {
    let dir = TempDir::new("image");
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(512);
    spec.backing_name = Some("missing.qcow2".into());
    spec.backing_kind = Some(BackingKind::Qcow2);
    let before = dirty_overlay(&overlay, &mut spec);
    assert!(matches!(
        Qcow2Image::open(&overlay),
        Err(Error::NotFound(_))
    ));
    assert_eq!(std::fs::read(&overlay).unwrap(), before);
}

#[test]
fn a_virtual_size_the_logical_block_size_does_not_divide_fails_before_repair() {
    let dir = TempDir::new("image");
    let overlay = dir.path().join("overlay.qcow2");
    let before = dirty_overlay(&overlay, &mut ImageSpec::empty(1536));
    let options = OpenOptions {
        logical_block_size: 1024,
        ..OpenOptions::default()
    };
    let Err(Error::InvalidImage(message)) = Qcow2Image::open_with(&overlay, options) else {
        panic!("1024 does not divide 1536");
    };
    assert_eq!(
        message,
        "virtual size 1536 is not a multiple of logical_block_size 1024"
    );
    assert_eq!(std::fs::read(&overlay).unwrap(), before);
}

/// The L1 table of a 64 KiB image with 512-byte clusters is two entries,
/// 16 bytes, inside its cluster.
#[test]
fn a_flush_pads_the_last_l1_piece_to_the_write_alignment() {
    let dir = TempDir::new("image");
    let path = dir.path().join("empty.qcow2");
    write_image(&path, &ImageSpec::empty(65_536)).unwrap();
    for (pad, len) in [(1, 16), (512, 512)] {
        let mut image = Qcow2Image::open(&path).unwrap().0;
        image.overlay.write_alignment = pad;
        image.allocate_guest(0).unwrap();
        let pending = image.pending_flush().unwrap();
        let [l1] = &pending
            .iter()
            .filter(|write| matches!(write.id, MetaId::L1 { .. }))
            .collect::<Vec<_>>()[..]
        else {
            panic!("one L1 write");
        };
        assert_eq!(l1.bytes.len(), len);
        let first = u64::from_be_bytes(l1.bytes[..8].try_into().unwrap());
        assert_ne!(first, 0, "the first entry names the new L2 table");
        assert!(l1.bytes[8..].iter().all(|byte| *byte == 0));
    }
}

/// Whether `file` was opened with `O_DIRECT`.
fn opened_direct(file: &File) -> bool {
    use std::os::fd::AsRawFd;
    // SAFETY: `file` is open for the whole call, and `F_GETFL` reads only
    // the descriptor's flags.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0, "{}", std::io::Error::last_os_error());
    flags & libc::O_DIRECT != 0
}

/// A direct open checks every file of the chain before it repairs the
/// Overlay. Runs where the build directory reports a direct I/O alignment;
/// elsewhere the open is refused for the lack of one.
#[test]
fn a_direct_chain_checks_every_file_against_its_alignment() {
    let build = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target");
    let dir = TempDir::new_in(&build, "image");
    let base = dir.path().join("base.qcow2");
    let overlay = dir.path().join("overlay.qcow2");
    let probe_path = dir.path().join("probe");
    std::fs::write(&probe_path, [0_u8; 512]).unwrap();
    let probe = File::open(&probe_path).unwrap();
    let direct = |logical_block_size| OpenOptions {
        direct: true,
        logical_block_size,
        ..OpenOptions::default()
    };
    let Some(alignment) = direct_io_alignment(&probe) else {
        write_image(&overlay, &ImageSpec::empty(65_536)).unwrap();
        let Err(Error::InvalidPath(message)) = Qcow2Image::open_with(&overlay, direct(512)) else {
            panic!("a file system without an alignment refuses direct I/O");
        };
        assert!(
            message.ends_with("reports no direct I/O alignment"),
            "{message}"
        );
        return;
    };
    let alignment = alignment.unwrap();
    let unit = u64::from(alignment.offset.max(alignment.memory)).max(512);
    assert!(unit <= 1 << 21, "{alignment:?}");
    let cluster_bits = unit.trailing_zeros();
    let virtual_size = 4 * unit;

    let mut base_spec = ImageSpec::empty(virtual_size);
    base_spec.cluster_bits = cluster_bits;
    base_spec.data_guest = Some(0);
    base_spec.data = vec![0xab; unit as usize];
    write_image(&base, &base_spec).unwrap();
    let mut spec = ImageSpec::empty(virtual_size);
    spec.cluster_bits = cluster_bits;
    spec.backing_name = Some("base.qcow2".into());
    spec.backing_kind = Some(BackingKind::Qcow2);
    dirty_overlay(&overlay, &mut spec);
    let (image, files) = Qcow2Image::open_with(&overlay, direct(unit)).unwrap();
    assert_eq!(image.layer_count(), 2);
    assert!(files.iter().all(opened_direct));
    let features = std::fs::read(&overlay).unwrap()[72..80].to_vec();
    assert_eq!(features, [0; 8], "repair cleared the dirty bit");
    drop(files);

    let before = dirty_overlay(&overlay, &mut spec);
    if alignment.offset > 1 {
        let half = u64::from(alignment.offset) / 2;
        let Err(Error::InvalidPath(message)) = Qcow2Image::open_with(&overlay, direct(half)) else {
            panic!("a logical block size below the alignment is refused");
        };
        assert!(message.contains("logical_block_size"), "{message}");
        assert_eq!(std::fs::read(&overlay).unwrap(), before, "nothing repaired");
    }
    if unit > 512 {
        base_spec.cluster_bits = 9;
        write_image(&base, &base_spec).unwrap();
        let Err(Error::InvalidPath(message)) = Qcow2Image::open_with(&overlay, direct(unit)) else {
            panic!("a cluster below the alignment is refused");
        };
        assert!(message.contains("cluster_size 512"), "{message}");
        assert_eq!(std::fs::read(&overlay).unwrap(), before, "nothing repaired");
    }

    if alignment.offset > 1 {
        let raw = dir.path().join("base.raw");
        let offset = u64::from(alignment.offset);
        std::fs::write(&raw, vec![0_u8; (offset + offset / 2) as usize]).unwrap();
        spec.backing_name = Some("base.raw".into());
        spec.backing_kind = Some(BackingKind::Raw);
        write_image(&overlay, &spec).unwrap();
        let Err(Error::InvalidPath(message)) = Qcow2Image::open_with(&overlay, direct(unit)) else {
            panic!("a raw-format Backing file of a partial unit is refused");
        };
        assert!(
            message.contains("is not a multiple of the direct I/O offset alignment"),
            "{message}"
        );
    }
}

#[test]
fn a_direct_file_must_suit_the_block_size_and_every_cluster_above_it() {
    let path = Path::new("/images/base.qcow2");
    let alignment = DirectIoAlignment {
        memory: 512,
        offset: 4096,
    };
    let above = |cluster_size| Above {
        cluster_size,
        path: PathBuf::from("/images/overlay.qcow2"),
    };
    assert!(check_alignment(path, alignment, 4096, None).is_ok());
    assert!(check_alignment(path, alignment, 4096, Some(&above(65_536))).is_ok());
    let Err(Error::InvalidPath(message)) = check_alignment(path, alignment, 512, None) else {
        panic!("4096 does not divide a 512-byte block");
    };
    assert_eq!(
        message,
        "/images/base.qcow2: logical_block_size 512 is not a multiple of the direct I/O \
         offset alignment 4096"
    );
    let Err(Error::InvalidPath(message)) =
        check_alignment(path, alignment, 4096, Some(&above(512)))
    else {
        panic!("4096 does not divide a 512-byte cluster above");
    };
    assert_eq!(
        message,
        "/images/base.qcow2: cluster_size 512 of /images/overlay.qcow2 is not a multiple of \
         the direct I/O offset alignment 4096"
    );
}
