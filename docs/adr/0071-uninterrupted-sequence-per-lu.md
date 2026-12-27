# An Uninterrupted sequence holds its LBA range on one LU

COMPARE AND WRITE and ORWRITE (16) must run as an uninterrupted sequence (SBC-4 4.27), and riscsi runs commands from many Sessions on one Target thread. Each of these commands claims its LBA range on the LU, and any other medium command that overlaps the range waits on its Connection.

The hold is per LU, in the Target thread, like the stop and format state (ADR-0068, ADR-0069). That covers every Session and portal into one Target, so multipath into a Target is safe. It does not cover a Block Device bound on two LUNs (ADR-0034): COMPARE AND WRITE on LUN 1 of one Target and LUN 3 of another can both succeed, so a cluster lock across two Targets is not safe. A hold across every LUN of a Block Device was rejected: SBC sets the rule per device server, and such a hold would need a handshake between Target threads, with a release on every way a command ends. A Raw File bound on more than one LUN is meant for short read-only use (ADR-0034).

A claim is made at admission and ends at status, which covers the flush of FUA. The command's own Session sees it from admission, and another Session once Data-Out is collected, so a slow initiator cannot pin a range of another Session (ADR-0092). The command then waits for older overlapping commands to finish and for any overlapping command that has started its medium work, and the others wait behind it. The turn that clears a range kicks the Connection of each waiter, which resumes in its own turn (ADR-0074), as a draining format does. One rule covers both commands, although table 29 lets some reads run during COMPARE AND WRITE: only ORWRITE needs them held off, and two rules would save little.

BUSY was rejected because a contended range would turn into initiator retries. Taking the whole LU was rejected because unrelated LBAs would stall behind one bitmap update.

## Consequences

- Both commands hold two medium buffers, taken before R2T, so running out is Task Set Full with nothing read or written (ADR-0070). On QCOW2 the read and the write each take a scratch slot only when scheduled, one after the other (ADR-0048).
- A waiting command holds a task slot and no Ring operation. Connection close, `lun destroy` and ABORT TASK all have to end it (ADR-0074).
- MAXIMUM COMPARE AND WRITE LENGTH is `min(255, slot_blocks / 2)`, because both instances must fit in one IoBuf. An unbound LUN reports 0.
- COMPARE AND WRITE needs an Expected Data Transfer Length of exactly 2N blocks, or the compare and write instances cannot be told apart. Anything else is INVALID FIELD IN CDB before R2T, an exception to ADR-0056, except on a write-protected LU, which answers WRITE PROTECTED to a COMPARE AND WRITE whose CDB is valid and in range before it checks this length (ADR-0119). ORWRITE keeps the WRITE residual rule.
- A miscompare reports the byte offset in the INFORMATION field, and leaves the medium unchanged.
- ORWRITE (32) is not planned: it needs an AHS, which riscsi does not accept, and it brings the ORWgeneration codes. ORWRITE (16) alone is always the set operation and stores nothing.
