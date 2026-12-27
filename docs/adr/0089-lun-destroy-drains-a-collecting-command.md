# `lun destroy` drains a command that collects Data-Out

A command that has sent its R2T and waits for Data-Out holds an IoBuf of its LUN's medium region, and a second one for the read of WRITE AND VERIFY or VERIFY with a byte check, COMPARE AND WRITE or ORWRITE, but no Ring operation. UNMAP, MODE SELECT and FORMAT UNIT collect their parameter lists the same way. `lun destroy` used to reach none of them, which went because the Block Device could not unbind while one collected.

So `lun destroy` gives those buffers back before the Block Device unbinds, and answers without waiting for the initiator. The command goes on reading the sequence it has solicited, or its unsolicited one, but keeps none of the bytes and sends no further R2T. The rules are those of a sequence a Response Fence drains (ADR-0075, RFC 7143 11.5.1): the F bit ends it, even before all the data, all the data without the F bit is not the end, and a Data-Out that does not continue it closes the Connection. Once the F bit is in, the command ends with CHECK CONDITION, ILLEGAL REQUEST / LOGICAL UNIT NOT SUPPORTED (25h/00h). RFC 7143 11.4 has a target that finds an error while data is still expected wait for that F bit before the SCSI Response. A command waiting on an Uninterrupted sequence already ends with the same code when its LUN goes. So does a command whose Ring operation `lun destroy` aborts. A command whose R2T is still on the socket is treated the same way, and the sequence of that R2T is the one read.

A Data-Out of that sequence whose digest fails gets a Reject and is discarded, as during any collect (RFC 7143 7.8). Its place in the sequence still counts, and so does its F bit, after which the status queues behind the Reject. The status still reports the gone LUN, not the digest error: the command could not have succeeded either way.

A command a Response Fence of its own Session already drains stays with that function. `lun destroy` only gives its buffers back, the F bit ends the fence's wait, and no status follows the function's response.

The command's task leaves its LU when its buffers go back. A LUN added under the same number is another logical unit, so ABORT TASK SET, CLEAR TASK SET, LOGICAL UNIT RESET, a FORMAT UNIT that waits for older commands, an Uninterrupted sequence and a second `lun destroy` on it never see the task. ABORT TASK that names it still reaches it, before the LUN is looked at: the task exists, so the function completes, no status follows, and a Data-Out already on the wire is dropped as an aborted task's (ADR-0074). A Response Fence its Connection keeps on that LUN number still holds its status, which costs only the wait for the initiator's next ExpStatSN.

tgt 1.0.98 reaches the same status another way. It hands a write to its LU only once all the data is in, in a buffer of the iSCSI task, so `tgtadm --op delete` finds nothing on the LU and succeeds. The write then looks its LU up, falls back to LUN 0 and gets 25h/00h. Because the lookup comes after the data, a LUN added under the same number in between receives the old command's write.

## Considered options

- Abort the command without a status, as CLEAR TASK SET aborts a Third-party Session's task (TAS=0, ADR-0078): its initiator would hear nothing until its own timeout fires.
- `lun destroy` waits for the command to end: a stalled initiator could hold the destroy up with no time limit. ADR-0087 refused this for reads.
- Copy the collected bytes into memory of the command's own and go on collecting: the bytes could never be written, so only an allocation is gained.
- Collect all of the data, as tgt does: a write of the full transfer length would be solicited only to be thrown away.

## Consequences

- `lun destroy` answers at once while a command collects, and that command's late Data-Out does not close its Connection.
- Target close gives those buffers back too, before the Block Devices unbind. No status goes out, since the Connections close.
- An initiator that ends the sequence early gets the status sooner. One that never ends it holds only its own task slot, not the Block Device.
