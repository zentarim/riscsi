# FORMAT UNIT with IMMED=1 runs on a Background turn

`sg_format --format` sends FORMAT UNIT with `IMMED=1` in its parameter list header unless `--wait` is given, and then polls with TEST UNIT READY. With `IMMED=1` the device server returns status once it has checked the CDB and the header, and formats after that (SBC-4 5.4.2.2). SAM-3 5.5 says such a background operation "shall not be aborted by I_T nexus loss". riscsi used to refuse `IMMED=1`, because only a Connection's turn could drive a Ring operation, and a format that answered first would have had to outlive its Connection.

GOOD goes out as soon as the header is checked, and the LU is formatting from then on: new commands get FORMAT IN PROGRESS (ADR-0069). Until GOOD starts going out, the format is part of that status. A close, a Logout or a function on a set of tasks that drops the status from the Transmit queue takes the format with it: the initiator never got GOOD, nothing was erased, and the LU is as it was. Once GOOD has started, the initiator may have it, so a Connection that goes then leaves the format to run. The format keeps its task and its claim on the whole LU until it ends, so a command admitted behind it before its header arrived still waits for it, and so does an ORDERED command, as one behind a format with `IMMED=0` does.

Once GOOD is on the socket, or its Connection gave it up after it started, the format is a Background operation. Its task leaves its Connection, and the Background turn of the Target thread drives it: a turn with no socket, which polls the Ring operations of the Background operations no Connection owns and sleeps while there are none. The format waits there for the older commands on its LU, erases and flushes, as ADR-0069 has it. A Connection close, a Logout and a Session or Connection reinstatement neither wait for it nor end it. ABORT TASK, ABORT TASK SET, CLEAR TASK SET, LOGICAL UNIT RESET and both target resets leave it running, as they leave the flush after an `IMMED=1` stop (ADR-0086, ADR-0095): its status has gone out, so it is no task of the Task Set. Only shutdown stops it. `lun destroy` stays refused while it runs.

It keeps its task slot until it ends (ADR-0057), so it counts against `task_queue_length`. It counts against no Command window, because its GOOD gave its place back.

A failure after GOOD leaves the LU format corrupt, as a failed format with `IMMED=0` does, and sets a deferred error on the I_T_L that sent the format: response code `0x71`, MEDIUM ERROR `0x11/00` (ADR-0085). When that Session has ended, the failure is only logged, and the TSIH it had is forgotten, since a later Session may get it. TEST UNIT READY on a format corrupt LU is CHECK CONDITION with `0x31/00` (ADR-0069), so an initiator that polls sees the failure either way.

A format with `IMMED=0` stays a task, and its status follows it (ADR-0069).

## Considered options

- Let a Connection close wait for the format, as it waits for the flush after an `IMMED=1` stop: a reconnect or a Logout would stall for the whole format, and a Session reinstatement waits on the old Connections before its final Login Response (ADR-0047).
- End the format when its Connection goes: SAM-3 5.5 forbids it, and the LU would be format corrupt after its initiator was told GOOD.
- Hold the format until its GOOD is all on the socket, as the flush after an `IMMED=1` stop is held, and let a Connection that goes before then take it: the initiator may already have read that GOOD, and TEST UNIT READY would then answer GOOD for a format that never ran.
- Start the format while GOOD still waits in the Transmit queue: an initiator whose Connection dropped the status would find its LU erased with no answer, though nothing of the status had left.

## Consequences

- A Connection's turn polls nothing more. Only the Background turn looks for a format that no Connection owns, and it sleeps on a waker while there is none. The flush after an `IMMED=1` stop or SYNCHRONIZE CACHE stays with its Connection's turn (ADR-0085).
- Shutdown aborts a Background operation's Ring operation, and ends one that still waits for older commands. A format it catches in its status never starts. Either way its buffer of zeros goes back before the Block Device unbinds.
