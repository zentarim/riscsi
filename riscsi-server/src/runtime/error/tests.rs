use super::*;

#[test]
fn each_failure_names_its_object() {
    let portal = || PortalKey::new("127.0.0.1".parse().unwrap(), 3260);
    let cases = [
        (
            RuntimeError::InvalidRequest("LUN 0 is administrative".into()),
            "LUN 0 is administrative",
        ),
        (
            RuntimeError::TargetExists("iqn.a".into()),
            "target already exists: iqn.a",
        ),
        (
            RuntimeError::TargetNotFound("iqn.a".into()),
            "target not found: iqn.a",
        ),
        (
            RuntimeError::TargetHasBindings("iqn.a".into()),
            "target iqn.a still has bound Block Devices",
        ),
        (
            RuntimeError::Target {
                action: "remove data LUN",
                error: TargetError::LunNotFound(2),
            },
            "remove data LUN failed: LUN 2 not found",
        ),
        (
            RuntimeError::LunExists {
                target: "iqn.a".into(),
                lun: 2,
            },
            "LUN 2 already exists on target iqn.a",
        ),
        (
            RuntimeError::LunNotFound {
                target: "iqn.a".into(),
                lun: 2,
            },
            "LUN 2 not found on target iqn.a",
        ),
        (
            RuntimeError::BlockDeviceNotFound("disk0".into()),
            "block device not found: disk0",
        ),
        (
            RuntimeError::BlockDeviceNotOpened("disk0".into()),
            "block device disk0 is not opened on the server",
        ),
        (
            RuntimeError::BlockDeviceInUse("disk0".into()),
            "block device disk0 is still referenced by one or more LUNs",
        ),
        (
            RuntimeError::Qcow2AlreadyBound("disk0".into()),
            "qcow2 block device disk0 is already bound to a LUN",
        ),
        (
            RuntimeError::FileInUse {
                path: "/a.raw".into(),
                layer: 0,
                holder: "disk0".into(),
            },
            "/a.raw is already open in block device disk0",
        ),
        (
            RuntimeError::FileInUse {
                path: "/b.qcow2".into(),
                layer: 1,
                holder: "disk0".into(),
            },
            "layer 1 of /b.qcow2 is a file that block device disk0 writes",
        ),
        (
            RuntimeError::PortalExists(portal()),
            "portal already exists: 127.0.0.1:3260",
        ),
        (
            RuntimeError::PortalNotFound(portal()),
            "portal not found: 127.0.0.1:3260",
        ),
        (
            RuntimeError::PortalNotFound(PortalKey::new("::1".parse().unwrap(), 3260)),
            "portal not found: [::1]:3260",
        ),
        (
            RuntimeError::PortalIo {
                portal: "127.0.0.1:3260".into(),
                error: io::Error::from(io::ErrorKind::AddrInUse),
            },
            "portal 127.0.0.1:3260: address in use",
        ),
        (
            RuntimeError::BlockDevice(riscsi_blockdev::Error::NotFound("/a.raw".into())),
            "image not found: /a.raw",
        ),
        (
            RuntimeError::BlockDeviceLost("disk0".into()),
            "block device disk0 has lost its medium",
        ),
        (
            RuntimeError::CapacityRescanBusy {
                block_device: "disk0".into(),
                targets: vec!["iqn.a".into(), "iqn.b".into()],
            },
            "a format keeps the old capacity of block device disk0 on iqn.a, iqn.b; \
             rescan again once it ends",
        ),
    ];
    for (error, message) in cases {
        assert_eq!(error.to_string(), message);
    }
}
