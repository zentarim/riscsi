# Task attributes and Restricted reordering order the commands of an LU

A Session runs several commands at once (ADR-0094). INQUIRY sets CMDQUE, and the Control mode page reports TST=000, QAM=0 and QErr=00, which together promise that Task attributes are honoured and that the SIMPLE commands of one I_T Nexus leave the medium as if they had run in order. Nothing used to read the Task attribute, which went because only one command per Session made that promise true, by accident. The Target thread orders the tasks of each LU by four rules, and every one of them makes a task wait for other tasks to end.

A task is older than another when it was admitted earlier on the Target thread. A task has ended, for these rules, once its status is queued or it is aborted.

**Task attributes** (SAM-3 8.6). The Task Set is the LU's, so tasks of every Session count. A SIMPLE task waits for each older ORDERED and HEAD OF QUEUE task. An ORDERED task waits for every older task. A HEAD OF QUEUE task waits for none. An untagged command is SIMPLE. ACA and the reserved values 5 to 7 end the command with CHECK CONDITION, ILLEGAL REQUEST, INVALID MESSAGE ERROR (SAM-3 5.9.5): it enters no Task Set, waits for nothing and clears no condition. riscsi establishes no ACA condition (ADR-0107). A command for a LUN that does not exist enters no Task Set either.

**Restricted reordering** (QAM=0). A command waits for an older command of its own Session when their LBAs overlap and either one writes. Each command claims its LBAs when it is admitted:

- READ and VERIFY claim as readers.
- WRITE, WRITE AND VERIFY and WRITE SAME claim as writers, and so do COMPARE AND WRITE and ORWRITE.
- UNMAP claims the whole LU as a writer until its parameter list has arrived, and from then the LBAs the list names.
- EXTENDED COPY claims the whole LU as a writer, because its ranges on that LU are known only segment by segment (ADR-0113).
- SYNCHRONIZE CACHE waits for every older write of its Session and holds off nothing.
- PRE-FETCH and a command with no LBA range claim nothing.

A HEAD OF QUEUE command skips this wait.

**Uninterrupted sequences** (ADR-0071). The rule stays: a sequence and an overlapping command of any Session do not run together. The claim is the one made at admission. The Session of the command sees it from then. Another Session sees it once the command has all of its Data-Out, so a slow initiator still pins no range of another. That leaves one case open, which a second clause closes: a command also waits for an overlapping command that has started its medium work, older or not, when either is a sequence. A HEAD OF QUEUE command does not skip these waits, because SBC-4 4.27 requires the sequence.

**FORMAT UNIT** (ADR-0069) claims the whole LU as a sequence does, and waits for every older task, as an ORDERED command does. It does not wait for newer tasks. Those are refused with FORMAT IN PROGRESS, or wait for the format.

Every wait is for an older task, or for one whose medium work has started and which therefore waits for nothing. So no two tasks wait for each other.

**How a command waits.** A command that solicits Data-Out gets its R2T and collects whatever it waits for, and only its medium work waits, which SAM-3 8.5.2 allows. A command that solicits none is held with nothing but its header. When its wait ends it is planned on the LU as the commands ahead of it left it: a READ held behind a stop finds the LU stopped. It reports a unit attention or a deferred error only if that was pending when it arrived and no other command has reported it since. A condition raised while it waited goes to the next command.

**One condition, one command.** QErr stays 00: a CHECK CONDITION ends its own task and the others go on. A status clears the condition it reports when it goes on the socket, and it may wait in the Transmit queue first (ADR-0091). Until then a command that arrives on that I_T_L does not report the condition again.

## Considered options

- Treat every command as SIMPLE, or report QAM=1 as tgt does: the first leaves CMDQUE claiming a model the Target does not have, and the second changes a mode page value initiators have seen and leaves ordering to them.
- Send a waiting write its R2T only once it may run: it would hold no IoBuf while it waits, and pay a round trip after the wait.
- Keep the plan made when a held command arrived: a command held behind one that stops or formats the LU would run as if that had not happened.
- Show a sequence's claim to every Session from admission: one order for all waits, but an initiator that sends no Data-Out would pin a range of another Session, which ADR-0071 rules out.
- Skip the search for a holder while no task of the Target thread can hold another off, kept as a count of the tasks that are not SIMPLE or whose claim writes: at queue depth 32 it saved about 360 instructions per read, but only while no task on the Target thread wrote, and it cost every write about 40 instructions to keep the count.
- Count the claims on each region of an LU, and skip the search when no other claim shares a region with the waiter's and every task is SIMPLE: under callgrind, at queue depth 32, it saved about 720 of the 6,500 user-mode instructions of a random 4 KiB read, against about 360 for the scan of ADR-0055, but keeping the counts made a read at queue depth 1 about 50 dearer, and sequential commands share regions, so they still searched.
- Order sequences across Sessions by when their Data-Out arrived, as ADR-0071 did, beside the admission order within a Session: with two orders, three commands can wait for each other in a circle.

## Consequences

- A command that solicits Data-Out is planned when it arrives. One refused before its R2T, for its CDB or for lack of a buffer, ends at once, even where its attribute would make it wait. A stop or format that a held command starts later does not refuse it.
- A Data-Out that fails its Data-Digest still ends its command once the sequence is in, whatever the command waits for (RFC 7143 7.8).
- Every newer command of a Session that reaches LBAs waits while an UNMAP of that Session has no parameter list.
- A command of a Session waits for an older sequence of that Session from the sequence's admission.
- A waiting command holds a task slot and counts against its Session's Command window. Connection close, `lun destroy` and the Task Management Functions end it as they end a command that waits for a sequence (ADR-0071, ADR-0074).
