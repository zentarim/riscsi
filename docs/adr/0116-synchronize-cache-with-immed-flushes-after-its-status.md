# SYNCHRONIZE CACHE with IMMED flushes after its status

SYNCHRONIZE CACHE (10) and (16) flush the whole Block Device, so the range is only validated. With `IMMED=0` status goes out after the flush. With `IMMED=1` GOOD goes out first and the flush runs once that GOOD is on the socket, as SBC-4 5.31 requires of a device server that supports the bit. SYNC_NV, bit 2 in SBC-3 and obsolete in SBC-4, is ignored, since every flush reaches the medium, and so is the obsolete bit 0. A reserved bit is INVALID FIELD IN CDB when the CDB is parsed.

GOOD for `IMMED=1` comes only where `IMMED=0` would start its flush, so every state of the LU answers first. A unit attention and a deferred error come first, as for every command (ADR-0085). Then a lost medium (ADR-0109), a format in progress (ADR-0099), an ejected medium (ADR-0100), a stopped LU (ADR-0068) and a format corrupt LU answer, then LUN 0 refuses the opcode (ADR-0017), an unbound LUN answers MEDIUM NOT PRESENT, a missing one LOGICAL UNIT NOT SUPPORTED, and a range past the capacity is LOGICAL BLOCK ADDRESS OUT OF RANGE. The command first waits for every older write of its Session, as Restricted reordering has it (ADR-0092), so the flush covers them. Other commands check most of their fields when the CDB is parsed, ahead of the state of the LU, and SAM-3 5.3.2 sets no order between them. The `NoMediaSBC` test of `iscsi-test-cu` sends both opcodes with `IMMED=1` to an ejected medium and expects NOT READY, MEDIUM NOT PRESENT.

The flush after that GOOD is a Background operation, as the flush after an `IMMED=1` stop is (ADR-0068). Both stay with the turn of their command's Connection (ADR-0085), and meet everything the same way:

- **Task slot:** it keeps its task slot until it ends, and gives its place in the Command window back with its GOOD. Its Connection goes on reading headers, and other commands, another SYNCHRONIZE CACHE included, run alongside it. With one task slot they get TASK SET FULL (ADR-0091). A START is not refused during it.
- **Response Fence:** on a fenced LU the flush goes first and the status after it, because a held status starts no transmit for the flush to run behind (ADR-0075).
- **Failure:** it is logged and becomes a deferred error, MEDIUM ERROR, on the I_T_L that sent the command (ADR-0085).
- **Task management and resets:** ABORT TASK, ABORT TASK SET, CLEAR TASK SET, LOGICAL UNIT RESET and both target resets leave it running and do not wait for it, since it is no task of the Task Set (ADR-0086, ADR-0095).
- **Connection close, Logout and Session reinstatement:** each waits for it to end, since I_T nexus loss does not abort it (SAM-3 5.5, ADR-0085, ADR-0047).
- **Shutdown, `lun destroy` and `lun remove_medium`:** each aborts it.

The Caching mode page reports SYNC_PROG `00b` (SBC-4 6.5.6), so commands go on during the flush and REQUEST SENSE reports no progress for it. riscsi claims SBC-3 (ADR-0111), which has IMMED but no SYNC_PROG field.

`IMMED=1` used to end with INVALID FIELD IN CDB after the state of the LU, as tgt answers it, and that went because the flush an `IMMED=1` stop runs after its GOOD already met every fence, task management function, reset, close, Logout and reinstatement, so SYNCHRONIZE CACHE needed only to start it.

## Considered Options

- **Ignore IMMED** and send status after the flush, as QEMU does. Rejected: SBC-4 5.31 says status goes out as soon as the CDB is validated, and an initiator that set the bit would not learn that it waited.
- **A per-Target or per-LUN option** that keeps the refusal. Rejected: the bit changes when status goes out, not what reaches the medium.
- **GOOD at admission, ahead of the older writes of its Session.** Rejected: the flush would then have to wait for them as a Background operation, which the flush after a stop never does, and an initiator that has its GOOD still has no promise of durability.

## Consequences

- An initiator that sets `IMMED=1` learns of a failed flush only from its next command on that I_T_L, and not at all once its Session has ended.
