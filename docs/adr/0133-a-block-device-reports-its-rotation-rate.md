# A Block Device reports its rotation rate

Every LUN bound to a Block Device reports the device's rotation rate as the MEDIUM ROTATION RATE of the Block Device Characteristics VPD page (SBC-4 6.6.2). A Linux initiator treats a disk as non-rotational only when that field is 0001h, so without it every riscsi LUN looked like a spinning disk to the initiator's I/O scheduler and file systems, whatever stood behind it.

**The `rotation_rate` option.** `block_device add` takes `rotation_rate` on every backend, with the codes of SBC-4: 0 for not reported, 1 for a medium that does not rotate, and 1025 to 65534 for a speed in rpm. `add` refuses the reserved codes, 2 to 1024 and 65535, since an initiator would read them as a rotating disk. QEMU's scsi-disk and tgt take a `rotation_rate` with the same codes. `block_device show` and `list` report the rate in effect, and it is fixed until the Block Device is destroyed.

**Defaults.** A Host Block Device that names no rate reads `queue/rotational` from sysfs, its disk's for a partition: 0 there gives rate 1. A rotating disk gives no speed through sysfs, so it reports 0, as does a device whose sysfs cannot be read. A Raw File or a QCOW2 Block Device that names none reports 0, as QEMU and tgt do for every backend.

## Considered options

- **Report only what an operator names, as QEMU and tgt do.** Rejected: a Host Block Device is one disk whose kind the kernel knows, and an operator who did not name a rate would still have every SSD seen as rotating.
- **Read `queue/rotational` of the disk under a Raw File or a QCOW2 image.** Rejected: the file system between them may span several disks, and a file on tmpfs or NFS has no disk.
- **A made-up speed, such as 7200 rpm, for a rotating disk.** Rejected: an initiator that reads the field would be told a speed nobody measured, and Linux only tells 0001h from the rest.
- **A boolean `non_rotating` option.** Rejected: it could not carry a speed, and QEMU and tgt both take the SBC-4 code.

## Consequences

- riscsi claims no SBC-4 feature set, so a rate of 0 stays allowed. The SBC Base 2016 feature set (SBC-4 I.3.5.1) would need a non-zero one.
