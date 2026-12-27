# An R/W bit that contradicts the CDB is a residual

A SCSI Command whose Expected Data Transfer Length is not zero gives its direction with the R and W bits (RFC 7143 11.3.1). When exactly one of them is set and it is not the direction the CDB moves data in, the command runs, and the Expected Data Transfer Length is taken as the Data-Out Buffer Size or Data-In Buffer Size of the direction the bit names (SAM-3 5.1). The direction the CDB needs gets none:

- A command that moves Data-In, sent with only the W bit, runs as with an Expected Data Transfer Length of zero. A READ checks its LBA, reads nothing and answers GOOD with an overflow of its SCSI-Presented Data Transfer Length (ADR-0056). INQUIRY sends no data and answers GOOD with an overflow of the bytes it would have sent.
- A command that moves Data-Out, sent with only the R bit, runs as with an Expected Data Transfer Length of zero too. A WRITE writes nothing and answers GOOD with that overflow.
- A command that moves no data, sent with the R or the W bit, runs and reports an underflow of the whole length, since none of it is used. A WRITE SAME with `NDOB=1` is the one that refuses such a length: it is INVALID FIELD IN CDB, as ADR-0073 has it.

No R2T goes out for such a command, and Immediate data that ADR-0103 accepts is discarded. Immediate data on a command without the W bit is still refused as ADR-0103 refuses it.

With an Expected Data Transfer Length that is not zero, two forms still close the Connection, because RFC 7143 11.3.1 forbids them outright: both bits set, since a bidirectional command needs the Bidirectional Read Expected Data Transfer Length AHS and riscsi rejects every AHS (ADR-0041), and neither bit set.

A command with one bit against the CDB used to close the Connection, as a protocol error, which went because RFC 7143 names no penalty for it, tgt 1.0.97 and LIO take the direction from the bits and run the command, and libiscsi's `iSCSI.iSCSIResiduals` expects GOOD from a READ (10) sent with only the W bit. A command that moves no data used to run with neither bit set, and that went because 11.3.1 forbids it as it forbids both.

## Considered Options

- **Close the Connection**: rejected, for the reasons above. An initiator that reconnects resends the command and loses the Connection again.
- **CHECK CONDITION, INVALID FIELD IN COMMAND INFORMATION UNIT**: rejected. The bits are a transport argument that the residual already reports, and libiscsi expects GOOD.
- **Run the command in the CDB's direction whatever the bits say**: rejected. The initiator has given no buffer for that direction, so its Expected Data Transfer Length describes the other one.

## Consequences

- The direction check stays one comparison on every command. Only a command that fails it takes the cold path, which zeroes its Expected Data Transfer Length and DataSegmentLength in a copy of the header that the rest of the planning reads.
- A unit attention or a deferred error pending on the I_T_L ends such a command like any other.
- A command that runs with no buffer reports every status with the residual of an Expected Data Transfer Length of zero, so a CHECK CONDITION it ends with carries none.
