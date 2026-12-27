# WRITE SAME runs in slot-sized pieces and refuses a zero length

WRITE SAME (10/16) adds no Block Device method. One medium buffer is filled with the block repeated, and `begin_write` runs once per slot-sized piece until the range is done. Every backend gets it with no new state machine, each piece is an ordinary task-owned transfer (ADR-0057), and QEMU's scsi-disk splits a pattern write the same way. A backend `begin_write_same` that zeroes through fallocate is not built, because no load test has shown a need for faster zeroing. WRITE SAME is not an Uninterrupted sequence (ADR-0071), and it has no FUA bit, so no flush ends it.

`WSNZ=1`, as in QEMU, so a zero NUMBER OF LOGICAL BLOCKS is INVALID FIELD IN CDB. With `WSNZ=0` one short CDB would rewrite the rest of the disk. MAXIMUM WRITE SAME LENGTH is 1 GiB of logical blocks, and it covers written and unmapped ranges alike, so that each command stays well inside initiator timeouts. Beyond it is INVALID FIELD IN CDB.

Expected Data Transfer Length must be exactly one logical block, or zero with `NDOB=1`. Anything else is INVALID FIELD IN CDB before R2T, an exception to the residual rule of ADR-0056, except on a write-protected LU, which answers WRITE PROTECTED to a WRITE SAME whose CDB is valid and in range before it checks this length (ADR-0119). The R and W bits do not change this for `NDOB=1`: with one of them set, a length that is not zero is INVALID FIELD IN CDB too, and with both or neither set it closes the Connection (ADR-0123). `NDOB=1` acts as an all-zero block with no Data-Out, which I.3.3.7 requires once `UNMAP=1` is supported.

## Deallocation

On a thin-provisioned logical unit (ADR-0072), `UNMAP=1` with an all-zero block deallocates the cluster-aligned middle of the range and writes zeros to the unaligned head and tail. UNMAP may leave a partly covered cluster unchanged (ADR-0061), but after WRITE SAME reads must behave as if the block was written (SBC-4 5.50). A non-zero block is always written, as 4.7.3.4.4 requires, so riscsi does not deallocate for one. `UNMAP=0` always writes, so it allocates on a thin image. `ANCHOR=1` is INVALID FIELD IN CDB, because anchored LBAs are not supported.

A plain WRITE of zeros is always written, and riscsi does not turn it into deallocation as QEMU's `detect-zeroes` does, because no load test writes all-zero blocks to a thin image.
