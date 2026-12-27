use super::*;

#[test]
fn guesses_qcow2_from_qcow_and_qcow2_in_any_case() {
    for name in [
        "base.qcow",
        "base.qcow2",
        "dir/base.QCOW2",
        "/abs/Base.Qcow",
    ] {
        assert_eq!(guess_format(name), Some(BackingKind::Qcow2), "{name}");
    }
}

#[test]
fn guesses_raw_from_raw_bin_and_img_in_any_case() {
    for name in [
        "base.raw",
        "base.bin",
        "base.img",
        "dir/base.IMG",
        "base.Raw",
    ] {
        assert_eq!(guess_format(name), Some(BackingKind::Raw), "{name}");
    }
}

#[test]
fn knows_no_format_for_other_names() {
    for name in [
        "base",
        "base.vmdk",
        "base.qcow2.bak",
        "dir.qcow2/base",
        ".qcow2",
        "base.",
    ] {
        assert_eq!(guess_format(name), None, "{name}");
    }
}
