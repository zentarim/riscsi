# A Block Device follows a capacity change on rescan

An operator who grows or shrinks the storage under a Raw File or a Host Block Device, by extending the file or resizing the LV, partition or loop device, runs `block_device rescan` to have riscsi serve the new capacity. Main refuses a lost Block Device (ADR-0109) and a QCOW2 one. It reads the size through the canonical descriptor, with `fstat` for a Raw File and `lseek(SEEK_END)` for a Host Block Device, never through the path, which may name another file by now (ADR-0109). A size of zero, or one that is not a whole number of logical blocks, is refused as `add` refuses it, and the old capacity stays. Otherwise the size becomes the device's capacity, which `block_device show` and `list` report as `capacity_bytes` and which a Target binding the device later starts from.

**Each Target applies it.** Main sends the size to every Target, one at a time, and answers once each has replied, so a rescan that succeeded is served everywhere. A Target that binds the device keeps its own copy of the capacity in its `BufferedIO` (ADR-0081), which every range check, READ CAPACITY and the MODE SENSE block descriptor read, so the I/O path reads no value shared between threads. The Target applies the size between commands. A command planned before it keeps the range it was planned with, and each Ring operation it schedules after the change is checked against the new capacity. A Target whose copy holds the size already changes nothing.

**Unit attention.** A Target that changes its copy establishes CAPACITY DATA HAS CHANGED (06/2A/09) on every I_T_L Nexus of each of its LUs that binds the device and has a medium, neither ejected nor lost. SBC-4 4.10 leaves out only the I_T Nexus whose command caused the change, and no command caused this one, so no I_T Nexus is left out. The condition queues beside a pending condition of another kind, a POWER ON OCCURRED included (ADR-0128). An ejected medium hears NOT READY TO READY CHANGE when it is loaded, and reads the new capacity then (ADR-0100).

**A format holds it off.** A Target with a format running on an LU that binds the device keeps its copy and answers `busy`, because the format works through ranges it built from the old capacity (ADR-0099). The other Targets apply the size, and the rescan answers `busy`, naming each Target that kept the old capacity. A later rescan finishes the change: the Targets that applied it change nothing and raise nothing again.

**A shrink is accepted.** The data past the new end is gone, and riscsi cannot bring it back. A Ring operation already submitted past the new end completes as the host storage answers it: a read of a Raw File there fails, and a write extends the file again. A later operation of the same command fails the range check, and the command ends in MEDIUM ERROR. A command planned after the change and addressed past the new end is refused with LOGICAL BLOCK ADDRESS OUT OF RANGE. The operator shrinks storage only once no initiator uses the range.

A Block Device used to read its capacity once, at `block_device add`, and served it until it was destroyed and added again, which went because a grown file or LV could not be used without taking down every LUN that bound it.

## Considered options

- **Watch the file or the device.** Rejected: inotify `IN_MODIFY` fires for every write to a Raw File, a host block device has no inotify event for a resize, and a netlink uevent listener was rejected in ADR-0109.
- **Look again at each TEST UNIT READY or READ CAPACITY**, as ADR-0109 probes for a loss. Rejected: an initiator that sends neither would never hear of the change, and the size would be read on the Target thread for commands that need no I/O.
- **riscsi resizes the image itself**, as QEMU's `block_resize` does. Rejected: it covers a Raw File only, because a Host Block Device is resized by its volume manager, so an operator would still need a rescan.
- **A rescan of a QCOW2 Block Device.** Rejected: its capacity is the virtual size in the image header, which riscsi reads at open with the L1 table, and `qemu-img resize` on an image riscsi holds open rewrites both behind riscsi's cached metadata.
- **Refuse a shrink and keep the old capacity.** Rejected: the old capacity would serve LBAs that no longer exist, and a write to them would extend a Raw File again.
- **All Targets or none, in two phases**: a first step that checks every Target and holds off FORMAT UNIT on the device's LUs, then a commit. Rejected: it adds a hold, and an answer for a FORMAT UNIT that arrives during it, for a case that needs a written device bound on two Targets, which ADR-0034 means for short read-only use, while a format runs on one of them.
- **No format hold.** Rejected: a format would write past a shrunk end and extend a Raw File again.

## Consequences

- An initiator learns of the change through the unit attention. Linux logs it and sends a uevent, and reads the new capacity only when told to rescan, as with `iscsiadm -m session -R`.
- Main logs the device's old and new capacity, and the same for each Target whose copy changed.
- The opt-in `make host-block-device-test` grows and shrinks the backing file of the test device when it is a loop device, and checks that a rescan follows it.
