# A Connection sends from a Transmit queue

Several commands of one Connection can finish while its socket sends, and a request can arrive at any moment of a send. A Connection used to hold one status and one Task Management Function Response behind a side PDU, and the next header until the socket was free, which went because that shape has room for one command. Every PDU the Target has ready for a Connection waits in one Transmit queue, and a header read stays armed while the socket sends.

**Reading.** A header is read and taken while a command's Data-In, an R2T or a side PDU is on the socket, and while the flush after an `IMMED=1` stop or SYNCHRONIZE CACHE runs. Its ExpStatSN is read first (ADR-0075). Reading stops only for back-pressure, so that the queue stays bounded:

- A NOP-Out that asks for a NOP-In, a Text Request or a Task Management Function Request waits while the answer to one of its kind is still in the queue. RFC 7143 4.2.2.1 sets a minimum: "An iSCSI target MUST be able to handle at least one immediate task management command and one immediate non-task-management iSCSI command per connection at any time." This Target takes exactly that minimum, one of each kind.
- A Task Management Function Request also waits while ABORT TASK waits for its Ring operation, which ends by itself.
- Every header waits while a Reject is still in the queue, since any PDU can earn one. A Reject is never fenced, so it waits only for the socket.
- Every header waits once a Logout Request or a TARGET COLD RESET has been accepted (ADR-0095).

A header held this way is taken, and reading resumes, as soon as what it waited for is on the socket. A Response Fence never holds a header: what clears it can only arrive if headers are read.

**Order.** First ready, first sent. A command's Data-In and its status go on the socket as one send run, and nothing else, not even another command's Data-In, goes between them. StatSN, ExpCmdSN and MaxCmdSN are set when a PDU goes on the socket, not when it is queued, so StatSN follows the socket. A PDU goes on the socket when it joins the Connection's Send batch (ADR-0152). A status on a fenced LU stays queued, and what is behind it passes. The fence covers the whole LU, so the statuses of one LU keep their order. An R2T is queued like any PDU. Its command collects from the moment the R2T is queued, so a Data-Out or a Task Management Function that comes early finds the task, and a queued R2T whose task has ended never goes. A status queued only for the socket keeps the IoBuf of its Data-In. One behind a fence copies it out, since it waits on the initiator (ADR-0087).

## Considered options

- Hold one status and one Task Management Function Response per Connection, each in a slot of its own, as the Connection used to: a second command's status would have nowhere to wait.
- Go on holding every header while the socket sends: the next command can land the moment the initiator has its status, a Data-Out would wait behind another command's long Data-In, and the Data-In of several commands would all wait on each write completion.
- Interleave the Data-In of several commands PDU by PDU: RFC 7143 allows it, but one socket gains nothing, and each command would need a send run of its own.
- Number a status when it is queued: a fenced status that others pass would leave StatSN out of socket order.

## Consequences

- A Logout Request taken while a send run is on the socket lets the run finish. Its Data-In and status go out whole ahead of the Logout Response, which waits for the socket even when it refuses the Logout at once, and the Logout also waits for the flush that a stop or SYNCHRONIZE CACHE with `IMMED=1` starts after its status. Commands and statuses that have not started end with no status (RFC 7143 11.14).

- A command that arrives during the flush after an `IMMED=1` stop or SYNCHRONIZE CACHE runs alongside it. With one task slot it gets TASK SET FULL. A LOGICAL UNIT RESET there is read during the flush (ADR-0086).
- ABORT TASK SET, CLEAR TASK SET and LOGICAL UNIT RESET drop the statuses of their LU that wait in the issuing Connection's queue: they have not started, and would follow the response (RFC 7143 11.6.1).
- A task another Session's CLEAR TASK SET takes ends at once even when its R2T is on the socket. The Data-Out that R2T solicits is dropped as an aborted task's.
- The status of a sequence whose Data-Out failed its digest queues behind the Reject at once (ADR-0089), without waiting for the Reject's transmit to end.
