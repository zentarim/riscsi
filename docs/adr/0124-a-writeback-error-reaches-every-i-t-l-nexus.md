# A writeback error reaches every I_T_L Nexus

Linux keeps a writeback error per inode and reports it to one fsync per open file description, the first that gets there (`file_check_and_advance_wb_err` in Linux 7.2 `mm/filemap.c`). Every descriptor of a Block Device, Main's and each Target's, is a `dup` of one open file (ADR-0081), so the whole process hears of a failure once, through whichever fsync takes it: the flush of a SYNCHRONIZE CACHE, of a FUA write, of WRITE AND VERIFY, of a stop, of an unbind, or a QCOW2 barrier. The mode pages report WCE=1 (ADR-0066), so writes that other Sessions and other Targets left in that cache are lost with it, and their next flush would return GOOD.

So each Block Device counts its failed fsyncs, whatever the errno and whichever flush ran them, on any Target. An fsync the kernel cancelled before it ran is no failure and is not counted. The count is shared by every Target that binds the device and by Main.

A count alone leaves a gap. When two fsyncs overlap, the kernel can hand the error to one and return 0 to the other before riscsi has counted the failure, and the second flush would answer GOOD. So a Block Device runs one fsync at a time, across every Target, and counts a failure before the next fsync starts. A flush that arrives while an fsync is in flight waits for it, and is done by any fsync that started after it arrived, whichever Target ran it. The one in flight when it arrived does not cover it, since it may have started before the flush's writes. Under concurrent flushes the waiters share the next fsync, so the gate adds no fsync.

A flush waits with an io_uring futex wait on a word in the Block Device's shared state, which the thread that ends an fsync changes and then wakes. The wake is a Ring completion on the waiter's own thread, so no `Waker` crosses threads (ADR-0076). A flush that waits while its command is in the Task Set can be aborted: its wait is cancelled, and it leaves no fsync behind. An `IMMED=1` flush and the flush of a stop wait after their status as any flush does, and run to their end (ADR-0085). An fsync in flight runs to its end, and an aborted command whose fsync did run still has its failure counted.

## Reporting

Each Target keeps, for each Block Device it binds, the count it last caught up to and the I_T_L Nexuses that owe a report. An I_T_L that begins, at a login, a `lun add` or a `lun insert_medium`, starts at the count as it is then: the Target catches up first, so the I_T_L Nexuses already there owe any failure counted since, and the new one owes none. One that began earlier owes a report of a failure counted after it, even if it never wrote, since riscsi does not know whose writes the failure lost.

When a flush ends, the Target catches up, and a flush whose I_T_L owes a report fails as if its own fsync had, with the MEDIUM ERROR of a failed flush. That is the flush of a SYNCHRONIZE CACHE, a FUA write, WRITE AND VERIFY, the release of the last prevention of medium removal, and a stop. A flush after its status raises a deferred error instead (ADR-0085). A flush that failed on its own reports what its I_T_L owed with it. Either way the I_T_L then owes nothing, so it reports a failure once, and two failures before its next flush are one report. The flush that ends a FORMAT UNIT reports none: a failed format leaves the LU format corrupt, which writes lost on another I_T_L do not.

Each binding owes its own report, which the last flush before it unbinds gives, on a Block Device that flushes then, such as a QCOW2 one with dirty metadata (ADR-0081): the unbind fails to its control client when a failure was counted since the binding began, here or on another Target, even if that flush returned GOOD. The binding still unbinds. A Block Device that unbinds with no flush gives no report.

## Considered options

- **Reopen `/proc/self/fd/<n>` at each Target's binding**, so the kernel reports the error to each Target: rejected. A Host Block Device cannot be reopened with `O_EXCL`, because the kernel makes the new file the holder (`block/fops.c`), and the claim belongs to the original open. A reopen checks permissions again, so a `chmod` or a read-only remount after `block_device add` would fail a bind that a `dup` makes. Inside a Target, every I_T_L would still share one file, and a QCOW2 Block Device binds once and would gain nothing.
- **Reopen the file for each I_T_L**: rejected. It costs one open per Session login, with the same limits.
- **The count without the gate**: rejected, for the gap above.
- **Wake a waiting Target through its Inbox**: rejected. The gate would keep a list of waiting Targets and send each a message on every wake. The futex wait is one Ring operation and needs neither.
- **Report only to the I_T_L Nexuses that wrote since the last flush**: rejected. A write in flight on one I_T_L may be lost by the flush of another, and riscsi would have to track every write per I_T_L for a failure that is rare.

## Consequences

- A flush that waits adds one Ring operation, and every fsync that ends makes one futex wake system call.
- Flushes of one Block Device on different Targets wait for each other.
- A flush that ends reads the count once. Only one whose binding counted a failure since it last caught up walks the I_T_L Nexuses.
- After a writeback error, an initiator that only reads gets MEDIUM ERROR from its next flush.
- The opt-in `make writeback-error-test` runs as root: it serves a device-mapper volume as a buffered Host Block Device on two Targets, makes its writes fail with `flakey` `error_writes` under a write and a flush, and checks that the other I_T_L Nexuses, one on each Target, report the failure once.
- `IORING_OP_FUTEX_WAIT` came in Linux 6.7, below the 6.12 floor; the ring checks for it when it is set up, as it does for every opcode it uses.
