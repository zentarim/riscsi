# A Session runs commands up to its Command window

A Normal Session used to run one non-immediate command at a time, with MaxCmdSN at ExpCmdSN - 1 from a command's admission until its status went out, which went because an initiator at a queue depth above one got no concurrency from one Session. The Transmit queue (ADR-0091), Task attributes and Restricted reordering (ADR-0092) and CmdSN order (ADR-0093) give several commands of a Session what they need to run alongside each other, so the Command window holds the Task queue length, less the Session's non-immediate commands in flight.

**The window.** MaxCmdSN is ExpCmdSN - 1 + (`task_queue_length` - the Session's non-immediate commands in flight). A command, immediate or not, is in flight from its admission until its status, or the response that aborts it, goes on the socket. The window belongs to the Session and counts its non-immediate commands on all its Connections (ADR-0090). It is closed when MaxCmdSN is ExpCmdSN - 1. A held command (ADR-0093) holds no task slot and is not in flight.

**What carries it.** ExpCmdSN and MaxCmdSN are set when a PDU goes on the socket (ADR-0091), so every PDU that carries them carries the window as it is then: a SCSI Response, a Data-In, an R2T, a NOP-In, a Reject, a Text Response, a Logout Response and a Task Management Function Response. A status gives its command's place back before it is encoded, so it carries that place as free. A Data-In before the status and an R2T leave their command in flight. An abort has no status, so the Task Management Function Response that answers it carries the places the aborted tasks give back. The leading Login Response carries the whole window.

**Outside the window.** A non-immediate command outside the window is silently ignored (RFC 7143 4.2.2.1), and ADR-0093 holds the full rule.

**Immediate commands.** An immediate SCSI Command runs as any other: it takes a task slot and is ordered by its Task attribute (ADR-0092). It takes no CmdSN, so its CmdSN may lie anywhere (ADR-0093), and it takes no place in the window. A place would move MaxCmdSN back, because ExpCmdSN does not move with it. Initiators ignore a MaxCmdSN that goes back (RFC 7143 4.2.2.1), so a command sent into the window they still know would be ignored and stall. One is in flight per Connection at a time, the one 4.2.2.1 makes a target handle. The next gets a Reject with reason "too many immediate commands" (0x06, 11.17.1), its Immediate data is dropped, the Reject warns (ADR-0143), and the Connection goes on. A fault that ends the Session (ADR-0146) comes first and ends it whatever the I bit says. The Target used to close the Connection on an immediate SCSI Command, which went because 4.2.2.1 lets an initiator mark any command as immediate.

**Window update.** One Window update, a NOP-In with both tags reserved, goes out on a Connection whenever a task ends there with no PDU on that Connection to carry the place it frees: a task that a function from another Connection or another Session ends, and a command that ends under a waiting function (ADR-0093). When a Connection ends with non-immediate commands in flight, each other Connection of the Session gets one, since no status will give their places back. It waits until the socket is free, behind whatever the Transmit queue holds, and it is dropped if the window has filled again by then (RFC 7143 11.4, 11.19).

**Size.** A READ or WRITE whose byte count cannot fit in one IoBuf is CHECK CONDITION, invalid field in the CDB. TASK SET FULL stays a retryable admission refusal: no free task slot, or no free buffer. An oversize command would otherwise be retried forever, because it can never fit in the Target's `max_burst_length` (ADR-0048).

**Measured.** `load-testing/cpu_benchmark.py` from 24905ba to fef0935, eight passes, counts these user-mode instructions per command, base → head:

| Job | Raw | QCOW2 |
| --- | --- | --- |
| randread-4k-qd1 | 16 433 → 16 793 (+2.19%) | 17 417 → 17 777 (+2.07%) |
| randread-4k-qd32 | 16 433 → 18 820 (+14.53%) | 17 417 → 19 807 (+13.72%) |
| randwrite-4k-qd1 | 22 623 → 22 672 (+0.22%, no clear change) | 23 573 → 23 622 (+0.21%, no clear change) |
| randwrite-4k-qd32 | 22 623 → 24 029 (+6.22%) | 23 573 → 24 944 (+5.81%) |

Only depth 1 compares like with like. Above it the base still ran one command at a time, because its window was one, so the head's count includes a different amount of batching. The head's count grows with depth in admission and ordering, which look at every live task: the search for the tag and a free slot in `admission_slot`, and the waits of `must_wait`. IOPS are not judged on this host, which is bimodal: on the head they rose with depth, randread-4k from about 23 000 to about 62 000 at depth 32 and randwrite-4k from about 15 000 to about 53 000, while the base stayed flat. Kernel work, io_uring included, is not counted.

## Considered options

- Move ExpCmdSN only at the status: ExpCmdSN is what the Target can deliver for execution, and a command in flight has been delivered. Task management and the other PDUs also compare their CmdSN with it while commands run.
- Close the Connection on a SCSI Command outside the window: RFC 7143 4.2.2.1 has the target silently ignore it, and a conforming initiator never sends one. libiscsi's `iSCSICmdSnTooHigh` tolerates either behaviour, so it is no evidence for one.
- A fixed window of `task_queue_length` that does not shrink with commands in flight: ExpCmdSN moves at admission, so an initiator could keep more commands outstanding than the Target has task slots, and one Session alone would get TASK SET FULL.
- A window update only when the window was closed before the task ended: the initiator's view of MaxCmdSN lags the Target's. With a window of two, commands A and B are in flight. A's status advertises one place. Another Session's CLEAR TASK SET aborts B, which frees a second place, and nothing tells the initiator. It sends C into the one place it knows of, and now believes the window closed. C is aborted the same way. The window was not closed before C ended, so again no NOP-In. The initiator now waits on a closed window that the Target holds fully open, and no PDU is on its way.

- Reject every immediate SCSI Command: 4.2.2.1 has a target handle at least one per Connection that is not a task management function. LIO rejects them all, as an invalid PDU field.
- No limit on immediate commands, as in tgt: the window is what bounds a Session's commands, and it does not bound these, so one Connection could fill the task table.
- Hold a task slot back for immediate commands: every Session would lose a slot to a command that libiscsi and open-iscsi never send.

## Consequences

- A bug that wrongly ignores a command inside the window stalls the initiator instead of closing the Connection.
- An abort without a status costs at most one extra NOP-In, even while the window is open.
- The window is per Session, and the task table is per Target. Two Sessions at depth on one Target can each be inside their window and still get TASK SET FULL. An operator sizes `task_queue_length` for the sum of the depths. The live test `two_sessions_overrun_the_task_table` shows it.
- An immediate command takes a task slot that the window has already promised. While it runs, a command inside the window can get TASK SET FULL, and so can the immediate one when the window is full.
- A LUN's medium region has one buffer more than the task table. WRITE AND VERIFY with `BYTCHK=1`, VERIFY with a byte check, COMPARE AND WRITE and ORWRITE take a second buffer before their R2T (ADR-0070, ADR-0071, ADR-0089), so a full window of them can get TASK SET FULL.
- At a queue depth above one, a command does not wait for the one before it, so the Task attributes and Restricted reordering of ADR-0092 order the commands of one Session too.
