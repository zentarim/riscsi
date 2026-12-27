# Bursts follow the agreed MaxBurstLength

MaxBurstLength caps one Burst, not one command (RFC 7143 13.13): the Data-Out that one R2T solicits, or a run of Data-In that the F bit ends. A Session keeps the MaxBurstLength its leading login agreed (ADR-0011), and every Connection of the Session cuts a command's data into Bursts of at most that size. The medium slot caps a whole command (ADR-0048), so a command larger than the agreed value takes several Bursts, and one that fits takes one.

**The Target's setting.** Each Target has a `max_burst_length`, 262144 unless `target add --max-burst-length` or a `[[target]]` table sets it, from 65536 to 16777215. Login answers MaxBurstLength with the smaller of the offer and this value (ADR-0011), and the medium slot holds this many bytes rounded up to whole logical blocks, so it is also the most one command carries, which Block Limits reports as MAXIMUM TRANSFER LENGTH (ADR-0056). The floor keeps UNMAP's parameter list of 4095 descriptors, 65528 bytes, inside one slot; the ceiling is RFC 7143 13.13's. It is fixed for the Target's life: the slots of every bound disk are sized from it, so `target set` refuses it and merge reports a difference as a conflict (ADR-0008). `target show` reports it.

**Writes.** The first R2T solicits the first Burst, from where the command's Immediate data ended (ADR-0103). Each later one goes into the Transmit queue (ADR-0091) once the Burst before it has ended, so one R2T is outstanding at a time. An R2T solicits the smaller of MaxBurstLength and what is left, from where the last Burst ended, with R2TSN counting from 0 (11.8). A command keeps one Target Transfer Tag for all its R2Ts, since RFC 7143 sets no rule on it but 0xffffffff and only one is outstanding. Data-Out DataSN starts again at 0 in each Burst (11.7.5). A Data-Out whose DataSN is not the next one in its Burst does not continue it either: RFC 7143 7.9 reads it as a lost PDU, and with no recovery R2T at ErrorRecoveryLevel 0 the Target escalates to session recovery, which 7.8 allows, rather than drain the Burst and answer CHECK CONDITION. Only the F bit ends a Burst (11.7.1). A Data-Out may be empty (11.7.7): it moves no bytes, is checked and counts in DataSN as any other, and may carry the F bit once the Burst's bytes are all in, so a Data-Out that brings the last of them with the F bit clear leaves the command waiting. RFC 7143 bounds the bytes of a Burst and not its PDUs, so any number of empty ones is taken. A Data-Out that ends past the Burst, or carries the F bit before its end, does not continue it, and the Connection closes as for any Data-Out out of place.

**Reads.** No Data-In PDU crosses the end of a Burst. The last PDU of each Burst carries the F bit, DataSN counts on across them (11.7.1), and only the last PDU of the command carries the status. libiscsi 1.20.0 finishes a command only on a Data-In with both the F bit and the status, so one with the F bit alone leaves it waiting for more (`iscsi_process_scsi_data_in` in `lib/iscsi-command.c`).

**Ending early.** A Data-Out whose digest fails ends its command with the Burst it belongs to (ADR-0012): the bytes cannot be used, so no further Burst is solicited. A command whose LUN is destroyed (ADR-0089), or which a Response Fence drains (ADR-0075), reads only the Burst already solicited, whose R2T may still be queued.

The old design solicited a command's whole transfer with one R2T and sent a read as one Data-In sequence, and it went because an initiator that agreed on less than a transfer got Bursts larger than RFC 7143 11.8.4 allows. riscsi used to close the Connection on an empty Data-Out, and on one that filled its Burst with the F bit clear, which went because 11.7.7 makes a target take a sequence that ends with an empty Data-Out.

## Considered options

- **A daemon setting, as the capacities are (ADR-0042).** Rejected: the slots it sizes belong to one Target, the key applies to a whole Session, and tgt v1.0.85 keeps it per Target too (`session_param` of `struct iscsi_target`, `usr/iscsi/target.c`).
- **A `target set` for `max_burst_length`.** Rejected: live LUNs hold slots sized from it, and a Session keeps the value its login agreed.
- **Offer MaxBurstLength unprompted.** Rejected: an initiator that does not send the key keeps the default of 262144, and the slot already caps every Burst riscsi solicits.

- **Refuse a command larger than the agreed value**, with INVALID FIELD IN CDB. Rejected: the limit would differ per Session, while Block Limits reports one per logical unit, and an offer below one logical block would leave no command that moves data.
- **Fail a login that offers less than riscsi's value.** Rejected: RFC 7143 allows any value from 512.
- **Split writes only**, and send a read as one sequence. Rejected: a read past MaxBurstLength breaks the same rule.
- **A new Target Transfer Tag for each R2T.** Rejected: nothing requires it, and the Buffer Offset already tells a stale Data-Out from the next Burst's.

## Consequences

- A command no larger than the agreed MaxBurstLength is one Burst.
- One R2T is outstanding at a time, so login answers MaxOutstandingR2T with 1 (ADR-0011).
