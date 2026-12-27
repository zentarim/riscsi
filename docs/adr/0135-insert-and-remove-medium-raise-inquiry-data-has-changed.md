# lun insert_medium and lun remove_medium raise INQUIRY DATA HAS CHANGED

`lun insert_medium` and `lun remove_medium` change the VPD pages of a removable LUN. A bound LUN reports the Block Device's limits in Block Limits (`0xB0`), its rotation rate in Block Device Characteristics (`0xB1`, ADR-0133) and its thin bits in Logical Block Provisioning (`0xB2`). An unbound LUN reports every field of those pages as zero, and a bound one always reports a non-zero MAXIMUM TRANSFER LENGTH. So every insert and every removal establishes INQUIRY DATA HAS CHANGED (06/3F/03) on every I_T_L Nexus of the LU, as SPC-4 6.6.1 requires whenever INQUIRY data changes, with no comparison of the old pages and the new. No initiator caused the change, so no I_T Nexus is left out. An eject, a load and `block_device rescan` leave every page as it was, and raise it on no I_T_L.

**After the medium condition.** An insert raises NOT READY TO READY CHANGE and then INQUIRY DATA HAS CHANGED. A removal raises MEDIUM NOT PRESENT and then INQUIRY DATA HAS CHANGED (ADR-0100). The initiator hears that the medium changed before it hears that the pages did, so the pages it reads again belong to the medium it was told of. A removal from an LU that has reported its medium lost raises no second MEDIUM NOT PRESENT (ADR-0109), and raises INQUIRY DATA HAS CHANGED alone, since the pages still lose the Block Device's limits.

**As a condition.** It is reported and cleared as any unit attention is: INQUIRY and REPORT LUNS run past it, REQUEST SENSE reports it in its data, and every other command reports it with CHECK CONDITION. It is not a reset condition, so it queues beside a pending POWER ON OCCURRED or logical unit reset, and goes after RESERVATION CONFLICT (ADR-0118). One that is still pending when the next insert or removal comes stays where it is, as every other kind does. So a removal followed by an insert, with no command between them, leaves INQUIRY DATA HAS CHANGED ahead of NOT READY TO READY CHANGE, because the insert drops the pending MEDIUM NOT PRESENT (ADR-0100). The pages the initiator reads on hearing it are the new Block Device's.

**Why.** The Linux initiator reads the VPD pages again when it hears INQUIRY DATA HAS CHANGED, through `scsi_rescan_device()`. NOT READY TO READY CHANGE only marks the medium changed, and Linux keeps the Block Limits it cached, so without this condition a Linux initiator would go on using the limits of the Block Device that left, or zeros for a LUN that was unbound when it attached.

## Considered options

- **Raise nothing, as QEMU does.** Its scsi-disk raises MEDIUM NOT PRESENT and then NOT READY TO READY CHANGE on a medium change. Rejected: SPC-4 6.6.1 requires the condition, and an initiator would keep the old limits.
- **Raise it only when the pages differ**, by building them before and after. Rejected: an unbound LUN reports zeros, so every insert and removal differs, and the comparison would never find two equal.
- **INQUIRY DATA HAS CHANGED before the medium condition.** Rejected: Linux would read the pages again before it heard that the medium changed.
- **Move a pending INQUIRY DATA HAS CHANGED behind the new medium condition.** Rejected: it needs a special case in the queue, and the pages the initiator then reads are current whichever it hears first.

## Consequences

- A command after an insert or a removal hears two unit attentions in turn before it runs, where it heard one.
- A Linux initiator rescans the device after each insert and removal, and logs "Inquiry data has changed".
