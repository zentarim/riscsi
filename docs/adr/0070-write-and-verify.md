# WRITE AND VERIFY flushes, and BYTCHK reads back

WRITE AND VERIFY has no FUA bit, and riscsi has no Verify Error Recovery mode page, so SBC-3 5.36 leaves the verification criteria vendor specific. With BYTCHK `00b` the verification is a write followed by a flush: a flush that succeeds, with no writeback error its I_T_L owes (ADR-0124), is the host saying the data is on stable storage. A read here would only return cached bytes, so none is done.

With BYTCHK `01b` the standard's byte-by-byte comparison is a shall, so the flushed bytes are read back through the Block Device path and compared with the data that was written. A difference is MISCOMPARE, `0x1D/00`, and the write stays on the medium. The read usually comes from the host page cache, unless the Block Device is direct (ADR-0082), so it proves riscsi's own path and the QCOW2 mapping, and the flush is still what proves durability. A concurrent overlapping write from another Session can cause a false MISCOMPARE; ordering those is the application's job.

The compare needs a second medium buffer, and it is taken with the first before R2T, so running out is Task Set Full with nothing written. That is why a medium region has one slot more than the Target has tasks (ADR-0048): with only one slot per task, a Target with a task queue length of 1 would refuse this command forever, the same trap ADR-0094 avoids for oversize commands. On QCOW2 the write, the flush and the read-back each take a scratch slot only when scheduled, one after another, so the command never holds two.

Other BYTCHK values are reserved here and are INVALID FIELD IN CDB, which also covers SBC-3 r25, where the second bit is reserved.
