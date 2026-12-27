# VERIFY reads, and compares without writing

VERIFY (10/12/16) is a medium command. It claims its range as a reader (ADR-0092), and MAXIMUM TRANSFER LENGTH bounds its VERIFICATION LENGTH as it bounds the TRANSFER LENGTH of a READ (SBC-4 4.36), whatever the byte check. A VERIFICATION LENGTH of zero is GOOD once the LBA is inside the capacity. riscsi has no protection information, so a VRPROTECT other than zero is INVALID FIELD IN CDB, and so is the reserved bit. DPO, the obsolete bit and GROUP NUMBER are ignored.

With BYTCHK `00b` the range is read into a medium buffer and dropped, and no data crosses the wire. A read that fails is MEDIUM ERROR. tgt and QEMU's scsi-disk answer GOOD without reading. WRITE AND VERIFY with `00b` does not read (ADR-0070), because the bytes it just wrote would come back from the cache. VERIFY has no write before it, so its read can find a medium that no longer reads, which is what a verify operation is for (SBC-4 5.34).

With `01b` the Data-Out is collected, the range is read, and the two are compared. Nothing is written and nothing is flushed. The command takes the path of the read of COMPARE AND WRITE (ADR-0071) without being an Uninterrupted sequence: both medium buffers are taken before R2T, so running out is TASK SET FULL with nothing read, and the read starts once the commands its claim must wait for have ended. Expected Data Transfer Length follows the residual rule of WRITE (ADR-0056): a short Data-Out is compared as far as it goes, and the rest is the residual. A difference is MISCOMPARE, `0x1D/00`, with no INFORMATION field.

With `11b` one block of Data-Out is compared with every block of the range. Only exactly one block means anything, so any other Expected Data Transfer Length is INVALID FIELD IN CDB before R2T, as for WRITE SAME (ADR-0073). libiscsi never sends `11b`. QEMU's scsi-disk refuses every byte check. `10b` is reserved, and is INVALID FIELD IN CDB.

Every data LUN serves the Block Device Characteristics VPD page, `0xB1`, with VBULS set to one, as SBC-4 6.6.2 recommends, the MEDIUM ROTATION RATE of its Block Device (ADR-0133), and every other field zero. With VBULS zero, a byte check over an unmapped LBA must end in MISCOMPARE VERIFY OF UNMAPPED LBA. With it set, a deallocated LBA is compared as the zeros it reads (ADR-0072).

## Considered options

- GOOD without a read for `00b`, as tgt and QEMU do. Rejected: it reports as verified a range that riscsi never looked at.
- VBULS zero, with MISCOMPARE VERIFY OF UNMAPPED LBA for an unmapped LBA. Rejected: a Host Block Device cannot say whether an LBA is mapped (ADR-0114), and on the other backends every byte check would have to look at the map first.
