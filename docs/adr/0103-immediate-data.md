# Commands carry Immediate data

A SCSI Command PDU may carry the first bytes of its command's Data-Out in its data segment (RFC 7143 4.2.5.2). riscsi takes them as the data at buffer offset 0 and solicits the rest by R2T. InitialR2T stays Yes, so no Data-Out comes unsolicited, and 4.2.5.2 lets a target enable immediate data without it.

**The Target's setting.** Each Target has an `immediate_data`, true unless `target add --immediate-data false` or a `[[target]]` table sets it. Login answers ImmediateData with the And of the offer and this value (13.11), and a Discovery login with the And of the offer and Yes. `target set` changes it for later logins, and a Session keeps the ImmediateData its leading login agreed, as it keeps its Initiator ACL decision (ADR-0006). A Normal login that leaves the key out gets a Target offer of `ImmediateData=No` when the setting is false, and agrees the RFC default of Yes when it is true (ADR-0126). `target show` reports it. riscsi-cmd's `target add` and `target set` always send it, true when `--immediate-data` is not given, so a `target set` without it turns it on. A Config merge sends `target set` when the document's value differs from the live one, and every `target set` it sends carries the live value when the document has none, so an absent key leaves it alone. FirstBurstLength caps the Immediate data of one command, and login answers it up to the agreed MaxBurstLength (ADR-0011), so a write of one Burst can come whole with its command.

**Taking it.** Every command that collects Data-Out takes Immediate data, on the one path they share: WRITE, WRITE AND VERIFY, WRITE SAME, UNMAP, MODE SELECT, FORMAT UNIT, COMPARE AND WRITE, ORWRITE and VERIFY with BYTCHK. A write's bytes go into its medium buffer as ADR-0136 says. Data that covers the transfer needs no R2T, and the command goes on as if its last Data-Out had come. Otherwise the first R2T solicits a whole MaxBurstLength from where the Immediate data ended, with R2TSN 0, and each later one the next MaxBurstLength (ADR-0097). Data past the CDB's byte count, within the Expected Data Transfer Length, is dropped, and the command reports the underflow ADR-0056 gives it. A command that a check refuses, that TASK SET FULL turns away, or that a function or Response Fence ends before it is planned drops its Immediate data too. A command held ahead of a CmdSN gap keeps a copy of its Immediate data with its header (ADR-0093), so the data buffer goes back to its Connection: that path allocates and copies once more, and it needs two Connections or a lost command. While its command is delivered the data buffer stays out of its region, and a close of its Connection gives it back first, since a region with a buffer out cannot be unregistered.

**Refusing it.** These iSCSI conditions end the command with CHECK CONDITION, ABORTED COMMAND, before any SCSI check, so a pending unit attention waits for the next command (11.4.7.2). The Connection goes on.

| Condition | ASC/ASCQ |
|---|---|
| Immediate data on a Session that agreed ImmediateData=No | 0Ch/0Ch Unexpected unsolicited data |
| Immediate data on a command without the W bit | 0Ch/0Ch Unexpected unsolicited data |
| More Immediate data than FirstBurstLength | 0Ch/0Dh Incorrect amount of data |
| More Immediate data than the Expected Data Transfer Length | 0Ch/0Dh Incorrect amount of data |

A data segment that fails its Data-Digest is a Reject, and the command is discarded with its CmdSN unused, so the initiator sends it again (ADR-0012). An F bit of 0 on the command is not checked: the unsolicited Data-Out it promises closes the Connection, as any Data-Out out of place does.

The old design answered ImmediateData=No to every offer and closed the Connection on a SCSI Command with a data segment, and it went because every write then waited for an R2T, a round trip that Immediate data spares it.

## Considered options

- **Always on.** Rejected: a Target that agrees No keeps an initiator to R2T alone.
- **FirstBurstLength of at most 65536**, the RFC default. Rejected: a 256 KiB write from libiscsi then carries 64 KiB with its command and still waits for an R2T for the rest. On the `cpu-benchmark` jobs it took 3.6% more user-mode instructions per command than with no Immediate data on a raw image and 5.7% more on qcow2, and an answer up to MaxBurstLength took 25% to 28% fewer than it.
- **Accept Immediate data on any Session and any command**, with no check against ImmediateData, FirstBurstLength or the Expected Data Transfer Length. Rejected: RFC 7143 4.2.5.2 calls more than FirstBurstLength an initiator error, and data past the Expected Data Transfer Length has no buffer to go to.
- **Close the Connection on each condition**, as the old design did. Rejected: 11.4.7.2 names the sense data for each, and the PDU itself is well framed.
- **Hold the data buffer of a command ahead of a gap.** Rejected: it would hold one of its Connection's data buffers until the gap closes, which may be never.
- **Align later Bursts to MaxBurstLength from offset 0.** Rejected: nothing requires it, and a whole Burst after the Immediate data takes fewer R2Ts.

## Consequences

- A write that fits in FirstBurstLength and MaxRecvDataSegmentLength puts one PDU on the wire and gets its status, with no R2T round trip.
- libiscsi offers FirstBurstLength=262144, so with the default `max_burst_length` each of its writes up to 256 KiB comes whole with its command.
