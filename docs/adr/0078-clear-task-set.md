# CLEAR TASK SET reaches Third-party Sessions, which hear of it by unit attention

CLEAR TASK SET is mandatory here: INQUIRY sets CMDQUE, which claims the full task management model (SAM-3 7.5, 8.3.2 e). TST=000 gives a logical unit one Task Set, so the function ends the tasks of every Session on the LU, where ABORT TASK SET ends only those of its own Session. On the issuing Session it is ABORT TASK SET: the same checks, the same refused overlap and the same three fence stages (ADR-0075). What it adds is what happens on a Third-party Session.

A task on a Third-party Session is aborted as ABORT TASK aborts it (ADR-0074), but in its own Connection's turn, which holds its Ring operation. So the function marks the task and kicks that Connection. The differences are:

- **Medium work running:** the issuer's Draining stage waits for the Ring operation to end, because the response may not go before the function has run (RFC 7143 11.6.1). The end of that operation kicks the issuing Connection.
- **Collecting Data-Out:** the task ends at once and nothing waits for the sequence. RFC 7143 4.2.3.3 a makes that wait optional for a third party, whose initiator has not been told, and a stall there would tie the issuer's response to an unrelated initiator. No further R2T goes out, and a Data-Out that lands afterwards is dropped. That holds even behind the Session's next command, since its initiator has not heard, so the aborted tag is kept until it is reused, or until as many newer aborted tags on its Connection as the Target has task slots push it out.
- **A status that has not started:** it is dropped, which is the pending status SAM-3 7.5 clears, and the task counts as aborted.
- **Data-In or a status that has started:** the task is spared and nothing is reported, as on the issuing Session. An R2T on the socket is not that: the task ends at once, the R2T still goes, and the Data-Out it solicits is dropped.
- **A task its own Session is already aborting:** it stays with that function, whose response is the notice. The issuer still waits for its Ring operation.
- **ABORT TASK from that Session after the function took the task:** "Task does not exist", as for a task being drained (ADR-0075).

TAS stays 0 (ADR-0066), so an aborted task gets no status (SAM-3 5.7.3). A Third-party Session that lost a task gets COMMANDS CLEARED BY ANOTHER INITIATOR on that I_T_L. The issuing Session gets nothing beyond its response (5.7.2), and neither does a Session that lost no task. Unit attentions already pending stay: each describes the logical unit to one I_T_L, and is not sense data of the Task Set. A pending deferred error stays for the same reason (ADR-0085).

An aborted task has no status to give its place in the window back, and a Third-party Session gets no Task Management Function Response to do it. So once the task has ended and the socket is free, behind whatever the Transmit queue holds, the Connection sends a Window update, a NOP-In with both tags reserved, which carries the new MaxCmdSN (RFC 7143 11.4, 11.19, ADR-0094). It asks for no reply and does not advance StatSN.

The first status that reports the condition, as a CHECK CONDITION or as REQUEST SENSE data, carries a Response Fence on that LU (RFC 7143 4.2.3.3 e, 4.2.2.3.4 a). This fence starts in the Fenced stage, and it clears, solicits and times out as ADR-0075 has it, on that Session's own Connection. It stands apart from the fence of a function that Session issued, so a Connection can hold one of each.

## Considered options

- TAS=1, with TASK ABORTED for each task: the initiator hears at once and the status opens the window, with no NOP-In. It changes a fixed mode page, adds a status path whose response must wait for the F bit when Data-Out is expected (RFC 7143 11.4), and QEMU's iSCSI client turns the status into `-EIO` without a retry. tgt also reports TAS=0.
- No third-party fence: with several commands in flight, a second status on the LU can follow the first before the initiator has acknowledged it.
- Wait for third-party Data-Out: RFC 7143 allows it, but a timeout there would close a Connection for a function that Session never asked for.

## Consequences

- An initiator with no other command outstanding hears nothing until its own timeout fires, then gets "Task does not exist" and the unit attention on its next command. That is the price of TAS=0, on a function that `iscsi-test-cu` does not exercise.
- LOGICAL UNIT RESET ends tasks across Sessions the same way, with a reset condition instead of COMMANDS CLEARED BY ANOTHER INITIATOR (SAM-3 5.7.3, ADR-0086).
- A task of the issuer's own Session on another of its Connections is not a Third-party Session's: it ends without a unit attention, as the function's response tells that Session (ADR-0090).
