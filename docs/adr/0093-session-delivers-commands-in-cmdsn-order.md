# A Session delivers commands in CmdSN order

A Session has more than one Connection (ADR-0090) and a Command window above one (ADR-0094). Then a command can arrive ahead of one with a lower CmdSN: the two went out on different Connections, or the earlier one was lost with its Connection. RFC 7143 4.2.2.1 has the target deliver commands for execution in CmdSN order, and silently ignore a non-immediate command outside the window and a duplicate inside it. The Target used to take no CmdSN but ExpCmdSN and close the Connection on any other CmdSN of a PDU but a SCSI Command, which went because with several Connections and a wider window such a CmdSN is no error.

**Where its CmdSN puts a PDU.** One check covers every PDU that carries a CmdSN: SCSI Command, NOP-Out, Text Request, Logout Request and Task Management Function Request.

- An immediate PDU is taken at once, whatever CmdSN it carries, and takes no CmdSN. A Connection has one immediate SCSI Command in flight at a time (ADR-0094).
- A PDU whose CmdSN is ExpCmdSN is taken, and ExpCmdSN moves. A SCSI Command needs room in the Command window. Any other PDU is taken while commands fill it.
- A PDU inside the Command window and ahead of ExpCmdSN is held.
- A PDU outside the Command window, or with a CmdSN that is already held, is silently ignored.

**CmdSN gap.** A CmdSN from ExpCmdSN on that has not come, while a later one has. What came ahead of a gap is held on the Session: its header, and the data segment of a NOP-Out, a Text Request or a SCSI Command (ADR-0103). There is at most one held PDU for each CmdSN of the window. When ExpCmdSN reaches a held PDU, it is taken as if it had just been read, in the turn of the Connection that carried it. That Connection is kicked when the gap was filled on another one. A PDU that its Connection would not read at that moment, for one of the reasons a header waits (ADR-0091), stays held until the socket is free.

**A gap that never fills.** No timer runs on a gap. The initiator closes it:

- ABORT TASK whose tag names no task, with a RefCmdSN inside the Command window and below the function's own CmdSN, counts that CmdSN as received and answers "Function complete" (RFC 7143 11.6.1 b). A RefCmdSN outside the window, or not below the function's CmdSN, answers "Task does not exist" (11.6.1 c).
- ABORT TASK whose tag names a held command ends it. Its CmdSN counts as received and the answer is "Function complete".
- A command that comes later with a CmdSN that counts as received is ignored.
- A Connection that closes or logs out takes what was held for it along. Those CmdSNs are gaps again.

**ABORT TASK ahead of a gap.** ABORT TASK that is not immediate and comes ahead of ExpCmdSN is not held. It acts at once, because it may be what closes the gap it is behind (RFC 7143 7.11), and its own CmdSN counts as received. TARGET COLD RESET ahead of ExpCmdSN acts at once too, and its Session ends with the gap (ADR-0095).

**A function on a set of tasks ahead of ExpCmdSN.** The CmdSN of ABORT TASK SET, CLEAR TASK SET, LOGICAL UNIT RESET and TARGET WARM RESET (ADR-0095) marks the commands of the issuing Session the function affects: those below it. RFC 7143 4.2.3.3 b has the target wait until all of them have been received.

- One that is not immediate is held like a command, so every command below it has come when it is taken.
- An immediate one with a CmdSN ahead of ExpCmdSN aborts the tasks that exist, and stays Draining (ADR-0075) until ExpCmdSN reaches its CmdSN.
- A command of that Session on a logical unit the function reaches that arrives during that wait takes its CmdSN and ends without running. The Task Management Function Response is its end, and it gets no status. A NOP-In carries the MaxCmdSN it moved.
- An immediate command that arrives during that wait has no place in the CmdSN order, so the CmdSN it carries decides. Below the function's, it ends without running in the same way, but ExpCmdSN and MaxCmdSN do not move. Otherwise it runs.
- The wait is bounded by the `nop_response_timeout` of the function's Connection (ADR-0148), on the same clock as the wait for a sequence (ADR-0075), and expiry closes that Connection.
- An immediate one with a CmdSN behind ExpCmdSN closes the Connection. An initiator's CmdSN is never behind ExpCmdSN, and nothing tells the commands the function affects from the ones it must leave.

## Considered options

- Keep closing the Connection for a NOP-Out, Text Request, Logout Request or function whose CmdSN is not ExpCmdSN: with two Connections such a PDU is ordinary, and the RFC says to ignore the ones outside the window.
- Hold a PDU that is ahead of a gap by leaving it, and what follows, unread in its socket: the PDU that fills the gap, or the ABORT TASK that closes it, may be behind it on the same Connection.
- Take a held PDU in the turn of the Connection that filled the gap: a turn holds the socket operations of its own Connection only, and the held PDU may start a transmit or a read on another.
- Put a timer on a gap: it would be a new setting that guesses at the initiator's recovery. The initiator already has ABORT TASK with RefCmdSN, and Connection and Session recovery.
- Answer an immediate function on a set at once: a command below its CmdSN that arrives after the response would run, which 4.2.3.3 b rules out.
- Run the commands that arrive below a waiting function's CmdSN, and abort them afterwards: they could reach the medium after the function took effect. Ending them on arrival gives what the abort would.

## Consequences

- A NOP-Out, Text Request, Logout Request or Task Management Function Request that is not immediate and lies outside the Command window is ignored. An initiator whose CmdSN has gone wrong stalls until its own timeout, rather than reconnecting at once.
- An immediate ABORT TASK SET, CLEAR TASK SET, LOGICAL UNIT RESET or TARGET WARM RESET ahead of ExpCmdSN is answered only when the commands below it have come. If they never do, its Connection closes after `nop_response_timeout`.
- A held command holds no task slot and is not in flight, so it does not shrink the window. MaxCmdSN never moves back, so a held command finds room when ExpCmdSN reaches it.
- A Session keeps at most one header for each CmdSN of its window, and with a NOP-Out, a Text Request or a SCSI Command up to MaxRecvDataSegmentLength bytes of data.
- A command held for a Connection that closes is lost with it. The initiator sends it again on another Connection or aborts it, as it does for a command that never arrived (RFC 7143 7.11).
- ABORT TASK with a stale RefCmdSN that happens to lie in the window makes the Target ignore the command that later uses that CmdSN. RFC 7143 11.6.1 b asks for this.
