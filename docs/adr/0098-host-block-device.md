# Host Block Device backend

A Host Block Device is a third Block Device backend, `backend = "host_block_device"`, whose medium is a host block special file: a disk, a partition, an NVMe namespace or a device-mapper volume. It reads, writes, flushes and punches through the same Ring operations as a Raw File, in its own module, and like a Raw File it may be bound on any number of LUNs (ADR-0034).

**Exclusive claim.** `block_device add` opens the device with `O_RDWR | O_EXCL`, or `O_RDONLY | O_EXCL` for a read-only Block Device, which on Linux takes the kernel's exclusive claim on it either way. The open is refused with `busy` when the device is mounted, held by device-mapper or md, is a disk with a claimed partition or a partition of a claimed disk, or is held by another Block Device. A block special file is known by the device it names (`st_rdev`), not by its inode, so a second Block Device on any node of the same device is refused by the in-use check of ADR-0034 before the open, with the holder's name. `O_EXCL` does not stop a host process that opens the device without it.

**Size and block size.** The capacity is the descriptor's `lseek(SEEK_END)`. The logical block size defaults to the device's logical sector size (`queue/logical_block_size` in sysfs) instead of 512; a size that the sector size does not divide is refused, because the kernel refuses a punch-hole or an `O_DIRECT` transfer that is not aligned to a sector. As for a Raw File, a capacity that is not a whole number of logical blocks is refused. A device whose sysfs `ro` is set is refused unless the Block Device is read-only, and so is one the server cannot open for writing when it is not. `direct` takes the same `STATX_DIOALIGN` check as a Raw File (ADR-0082).

**Provisioning.** The default is `full`. `thin` is accepted only when the device's `queue/write_zeroes_max_bytes` (its disk's for a partition) is not 0, or when the Block Device is read-only and so writes nothing, and refused at `add` otherwise. On a block device, `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)` is a write-zeroes request that may deallocate and never falls back to writing, so a thin Host Block Device unmaps by punching, as a Raw File does (ADR-0061), unless `punch_holes` is false (ADR-0150), and an unmapped LBA reads zeros, as `LBPRZ` promises. A device that takes no write-zeroes request fails every punch, so `thin` on it would advertise UNMAP and then fail it with MEDIUM ERROR. A punch under the exclusive claim, buffered or direct, was checked on a loop device on Linux 7.2.

## Considered options

- **Widen Raw File to accept block special files**, as tgt's `rdwr` backing store does. Rejected: size, identity, the default block size, the default provisioning and the write-zeroes check all differ, and the glossary defines a Raw File as a regular file.
- **Open without `O_EXCL`**, as tgt and QEMU do; QEMU takes OFD byte-range locks instead, which only other QEMU processes honour. Rejected: an initiator writing a mounted partition, or the PV under a live LV, corrupts the host, and only the kernel's claim sees partitions and stacked devices.
- **Deallocate with `BLKDISCARD`** or with io_uring's discard command. Rejected: a discarded block need not read zeros, so `LBPRZ` would have to be 000b, which the SBC-4 Basic provisioning 2016 feature set (I.4) forbids and which thin FORMAT UNIT (ADR-0069) cannot honour. The ioctl would also block the Target thread, and the Ring has no discard operation. `FALLOC_FL_NO_HIDE_STALE`, the old `fallocate` route to a discard, is a reserved value in the Linux 7.2 headers.
- **Default `thin`, as Raw File and QCOW2 do (ADR-0072).** Rejected: many devices take no write-zeroes request, so `add` would fail on them unless the operator named `full`. QEMU's default `discard=ignore` and tgt's `thin_provisioning=0` deallocate nothing either.
- **A logical block size of 512 by default.** Rejected: on a 4Kn device every unmap and every direct transfer would fail.

## Consequences

- An omitted `provisioning` means `full` for a Host Block Device and `thin` for the other backends.
- A Host Block Device whose kernel claim another holder already has cannot be added until that holder lets go, and a Host Block Device holds its claim until `block_device destroy`.
- A device that is hot-removed leaves its Block Device with a lost medium (ADR-0109).
- A device that grows or shrinks later keeps its old capacity until `block_device rescan` (ADR-0131).
- READ CAPACITY (16) reports the device's physical sector size as the Physical block size, so a 512e device does not look like a 512n one (ADR-0132).
- The opt-in test target `make host-block-device-test` runs the device tests on the device named by `RISCSI_TEST_HOST_BLOCK_DEVICE`, which it overwrites; without it those tests pass without running.
