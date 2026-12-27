# ABORT TASK, with a receive armed through every command

ABORT TASK is mandatory for every logical unit (SAM-3 7.2). A task can only be aborted while it runs, so one READ into the Receive buffer stays armed for the whole command, and the PDUs it brings are taken while the command runs, which is the model ADR-0040 describes. A Task Management Function, a Logout Request, a NOP-Out, a Text Request and a SCSI Command inside the Command window are handled while a command runs (ADR-0094).

Armed through the command, that READ can finish while the socket is sending; ADR-0091 holds what is read then, the back-pressure that stops reading, and the Transmit queue that answers wait in.

A Connection's turn is what polls its Ring operations and its socket, and an operation is submitted by the turn that first polls it. So one turn does not start work for another Connection, whose own turn is parked and would not poll it. A command held on another Connection is kicked instead, and it goes on in its own turn. This also covers a format resumed by an older command finishing on another Connection, which nothing polled before. A format whose `IMMED=1` GOOD has gone out belongs to no Connection, and the Background turn polls it (ADR-0099).

The abort reuses `abort_matching` from Connection close, so buffers come back the way they do there. What it does depends on where the task is:

- **Medium work running:** "Function complete" goes out only after the Ring operation has ended, and no SCSI Response follows (RFC 7143 11.5.1).
- **Collecting Data-Out:** the buffers are released, and Data-Out for that task already on the wire is dropped rather than treated as a protocol fault.
- **Waiting on an Uninterrupted sequence:** the task leaves the wait (ADR-0071).
- **FORMAT UNIT with `IMMED=0`:** the same as losing the Connection (ADR-0069).
- **WRITE SAME, ORWRITE or COMPARE AND WRITE during their write:** blocks already written stay written.

A task that has finished, or whose status has already gone out, gets "Task does not exist": its CmdSN is below the window (RFC 7143 11.6.1 c). The status precedes that response, so nothing follows it. This is also what `ALL.iSCSITMF.AbortTaskSimpleAsync` expects.

A Text Request answers on the socket as a side PDU, with the same CmdSN rule as a Task Management Function. A Reject for it (a tag that matches no open exchange, the tag of a command in flight on that Connection, keys that cannot be read, or a key riscsi knows declared twice, which gets reason Protocol Error and voids the request, so nothing it declared takes effect (6.4, 7.12)) leaves ExpCmdSN alone, because the CmdSN of a rejected command is not received (RFC 7143 7.3), and it takes a StatSN (11.17.3). ABORT TASK whose Referenced Task Tag is the tag of the open Text exchange (11.5.1) ends the exchange and answers "Function complete", before the LUN is looked at. Expired NOP-In pings still close a Connection with an open exchange, since an exchange has no timer.

A function that is not implemented gets response 5, "Task management function not supported", instead of closing the Connection. TASK REASSIGN gets response 4, "Task allegiance reassignment not supported", whatever its Referenced Task Tag and whether or not it is immediate: at `ErrorRecoveryLevel=0` (ADR-0011) no task changes its Connection allegiance, and RFC 7143 7.2.2 requires that answer. ABORT TASK SET is mandatory too (SAM-3 7.3), and ADR-0075 covers it. CLEAR TASK SET is mandatory because INQUIRY sets CMDQUE, which claims the full task management model (SAM-3 7.5, 8.3.2 e), and ADR-0078 covers it. LOGICAL UNIT RESET is mandatory (SAM-3 7.6), and ADR-0086 covers it. TARGET WARM RESET and TARGET COLD RESET are optional in RFC 7143, and ADR-0095 covers both.

## Consequences

- `resume_receive` must tolerate a socket receive that is already in flight, because every path that ends a command calls it.
