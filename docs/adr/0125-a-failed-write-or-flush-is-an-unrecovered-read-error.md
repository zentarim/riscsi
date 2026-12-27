# A failed write or flush is an unrecovered read error

A read, write or flush of the medium that fails ends with MEDIUM ERROR, UNRECOVERED READ ERROR (`0x03/0x11/0x00`), whatever the errno. That covers a failed SYNCHRONIZE CACHE, the flush of a FUA write, of WRITE AND VERIFY and of a stop, the deferred error of a flush or format after its status (ADR-0085, ADR-0099), and the report of a writeback error that another flush took (ADR-0124). A command whose transfer fails on a lost medium answers MEDIUM NOT PRESENT instead (ADR-0109).

The name says read, and SPC-4 Annex F.2 lists WRITE ERROR - AUTO REALLOCATION FAILED (`0x0C/0x02`) and WRITE ERROR - RECOMMEND REASSIGNMENT (`0x0C/0x03`) for direct access devices. The code is kept because of what an initiator does with it. Linux 7.2 (`scsi_check_sense` in `drivers/scsi/scsi_error.c`) ends a command with MEDIUM ERROR at once only when the ASC is `0x11`, `0x13` or `0x14`, and retries every other one, and `sd` gives a flush up to five retries. The kernel reports a writeback error to one fsync, and an I_T_L reports it once (ADR-0124). So a flush that answered a write error code would be retried, its retry would answer GOOD, and the initiator would never learn that its data was lost. A FUA write would be retried the same way, since its failure comes from its fsync. tgt's `rdwr` backing store answers every failed read, write and flush with `0x03/0x11/0x00` too.

## Considered Options

- **WRITE ERROR - AUTO REALLOCATION FAILED (`0x0C/0x02`) or WRITE ERROR - RECOMMEND REASSIGNMENT (`0x0C/0x03`)**: rejected. They are the codes SPC-4 lists for a disk, but Linux retries them, and a retried flush hides the failure.
- **WRITE ERROR (`0x0C/0x00`)**: rejected. SPC-4 lists it for tape and optical devices only, and Linux retries it.
- **ABORTED COMMAND, I/O PROCESS TERMINATED (`0x0B/0x00/0x06`)**, which QEMU's scsi-disk answers for EIO: rejected. Linux retries it, and it does not say that the medium failed.
- **NOT READY, LOGICAL UNIT COMMUNICATION FAILURE (`0x02/0x08/0x00`)**, which LIO answers for every failed read, write and flush: rejected. LIO chose it so that initiators retry.
- **HARDWARE ERROR, INTERNAL TARGET FAILURE (`0x04/0x44/0x00`)**: rejected. Linux does not retry it unless `retry_hwerror` is set, but it blames the target and not the medium.

## Consequences

- An initiator cannot tell a failed write or flush from a failed read by its sense; the command it sent tells it.
- A write that fails for lack of space, such as on a thin Raw File whose filesystem is full, answers `0x03/0x11/0x00` too. SBC-4 4.7.3.6.1 has a thin provisioned LU answer DATA PROTECT, SPACE ALLOCATION FAILED WRITE PROTECT (`0x07/0x27/0x07`), as QEMU does for ENOSPC, and riscsi does not.
- A Target thread test pins the sense bytes of a failed SYNCHRONIZE CACHE, so a change to the code fails it.
