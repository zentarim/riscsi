# An unmap gives its host space back

When a guest deallocates LBAs, the host gets their space back, on every backend. An UNMAP, a WRITE SAME with `UNMAP=1` or a FORMAT UNIT punches the range before it answers. A file keeps its length, and only its allocated size falls. The operator can turn that off per Block Device with `punch_holes = false`, because punched space has to be allocated again on the next write, which can fragment the file and can fail when the host has run full. The default is `true`.

QCOW2 used to reuse the clusters that discards freed and never returned them, so an image kept the size of the most data it had ever held.

**The option.** `punch_holes` sits on the Block Device, as `provisioning` does, and is fixed from `add` (ADR-0072). Only a thin Block Device has it. Naming it on a fully provisioned one is refused, and the refusal suggests `provisioning = "thin"` unless the host device cannot write zeroes, which thin needs (ADR-0098). `block_device show` reports it for a thin Block Device only.

**Raw File and Host Block Device.** They have no map of their own, so the operation that deallocates is also what makes the LBAs read zeros, and a failure is MEDIUM ERROR. With `false` the operation is `FALLOC_FL_ZERO_RANGE`, which keeps the space of the range, and may allocate what was a hole. A filesystem without it, such as tmpfs, fails every unmap. On a block device the kernel sends a write-zeroes request that forbids deallocation, or writes the zeros itself. Whether a punch releases anything there is up to the device.

**QCOW2.** The zero bit in the map already makes the LBAs read zeros, so a failed punch costs only host space. The command succeeds, and one warning per command names the first failure. When the filesystem has no punch-hole at all, riscsi warns once and stops punching for as long as the Block Device exists. Host clusters that adjoin are punched as one run. An unmap gives a cluster up for a flush to free only when its punch has ended, failed or been cancelled: given up earlier, the cluster could be allocated again, and the punch would erase its new bytes. An unmap that waits for another transfer, or needs a free cluster itself, first punches the clusters in hand, because the other transfer, or its own flush, may need them.

## Considered options

- **Punch during the flush, once the map is on disk.** Rejected: a guest that unmaps and never flushes would keep the space, and the flush, which other commands wait for, would take as long as every punch since the last one. The price of punching at once is that after a crash before the flush, LBAs that were unmapped may read zeros where they would have read their old data, which is data the guest had just discarded.
- **Punch clusters that are already free when the image opens, or shorten the file.** Rejected: the first needs a scan of every refcount block at open, and `qemu-img convert` does both for an image that is offline.
- **Limit the punches of one UNMAP.** Rejected: a punch of one scattered cluster takes about 27 us on ext4, so 4 GiB of scattered 64 KiB clusters takes about 2 s, and a limit would leave space behind with no one to return for it.
- **Ignore the option on a fully provisioned Block Device.** Rejected: the operator would believe space comes back that never does.

## Consequences

- A read of another Session that is in flight when the UNMAP arrives may return zeros for LBAs it names.
- A write in place that another Session started before the UNMAP may land after the punch. It allocates host space again in a cluster that no LBA maps, and a later allocation reuses the cluster (ADR-0058).
- On a Host Block Device, `punch_holes = false` can cost the device its write-zeroes support. When a device refuses the request that forbids deallocation, the loop driver sets `write_zeroes_max_bytes` to 0, and `sd` and device-mapper can do the same. Unmaps go on, because the kernel then writes the zeros, but a later `block_device add` refuses `thin` until the device is set up again (ADR-0098).
- With clusters smaller than a block of the host filesystem, a punch that covers only part of a block zeroes it and releases nothing.
