# A Block Device reports its physical block size

Every LUN bound to a Block Device reports the device's Physical block size in READ CAPACITY (16), as the LOGICAL BLOCKS PER PHYSICAL BLOCK EXPONENT of SBC-4 5.20.2. A Linux initiator takes it as the disk's `physical_block_size`, raises its `io_min` to it, and aligns file systems and partitions to it, so a 512e disk behind riscsi is written in whole 4 KiB blocks.

**The `physical_block_size` option.** `block_device add` takes `physical_block_size` in bytes on every backend. `add` refuses a value that is not the logical block size times 2^k with k from 0 to 15, since the field holds four bits and a physical block is never smaller than a logical one (SBC-4 4.6). `block_device show` and `list` report the size in effect, whether named or read from the host, and the value is fixed until the Block Device is destroyed: `rescan` does not read it again (ADR-0131).

**Defaults.** A Host Block Device that names no size reads `queue/physical_block_size` from sysfs, its disk's for a partition, as QEMU's `BLKPBSZGET` probe does. The value is used only when it is the logical block size times 2^k with k from 1 to 15. Otherwise, or when sysfs cannot be read, the exponent is 0. So a 512e disk reports exponent 3, and the same disk with `logical_block_size 4096`, or `1536`, reports 0, because `add` takes any logical block size the sector size divides (ADR-0098). A Raw File or a QCOW2 Block Device that names no size reports exponent 0, as QEMU does for any image that is not a host device.

**Alignment.** LOWEST ALIGNED LOGICAL BLOCK ADDRESS is 0 on every LUN: LBA 0 starts a physical block.

## Considered options

- **The file system's `st_blksize` for a Raw File**, as tgt's `rdwr` and `aio` backing stores do. Rejected: it is not a write unit of the medium. NFS reports its transfer size, often 1 MiB, and ZFS its record size, so a probe would push `io_min` and the sector size of a `mkfs` on the initiator far beyond any device's physical sector.
- **The Cluster size for a QCOW2 Block Device.** Rejected: a Cluster is how the image maps guest bytes, not a unit the medium writes, and the 64 KiB default is beyond the 32 KiB sector size XFS allows.
- **The physical sector size of the disk under a Raw File's file system.** Rejected: the file system's own blocks sit between the file and the disk, and a file may span several disks, as on md or LVM.
- **An exponent option, as tgt's `lbppbe`.** Rejected: `logical_block_size` is already in bytes, as QEMU's `logical_block_size` and `physical_block_size` both are.
- **Refuse `add` when the size read from a Host Block Device does not fit the logical block size.** Rejected: `logical_block_size 4096` on a 512e disk, which works today, would fail.
- **Report LOWEST ALIGNED LOGICAL BLOCK ADDRESS from a partition's sysfs `alignment_offset`, or from a `la_lba` option as tgt does.** Rejected: partitioning tools align to 1 MiB, Linux reports `-1` for a misaligned partition, and once `logical_block_size` is overridden the offset may not be a whole number of logical blocks. QEMU's scsi-disk reports 0 too.
- **Report OPTIMAL TRANSFER LENGTH GRANULARITY in the Block Limits VPD page as well**, as QEMU does from its separate `min_io_size`. Rejected: Linux already raises `io_min` to the Physical block size, and riscsi claims no SBC-4 feature set that requires the field.

## Consequences

- The `iscsi-test-cu` suites run on LUNs that name no Physical block size, so `LBPPB=1` and the checks that skip on it skip (ADR-0009).
- Linux sets the `discard_granularity` of a LUN to at least the Physical block size.
