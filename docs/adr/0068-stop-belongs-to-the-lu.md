# Stop belongs to the LU and its flush follows IMMED

START STOP UNIT with START=0 puts a data LU in the stopped power condition, and START=1 takes it out. The state sits on the LU in the Target thread, not on a Session and not on the Block Device. One initiator's stop therefore turns away every Session on that LU, which is what SBC-3 4.18.4 specifies, and another LUN bound to the same disk keeps working. Stopped LUs answer TEST UNIT READY and logical block access commands with `0x04/0x02`, and everything else as usual. The state survives Session loss and does not survive a restart or a TARGET COLD RESET (ADR-0095). Treating stop as a no-op, as tgt and QEMU's scsi-disk do and the StartStopUnit.NoLoej test of `iscsi-test-cu` expects, would be simpler, but TEST UNIT READY would then report ready after a stop.

The LU changes before any flush, so new medium commands are refused while it flushes. Commands already running finish; a write that has no status yet has promised nothing about durability. `NO_FLUSH=1` skips the flush.

With `IMMED=1` status goes out first, as SBC-3 5.23 requires, and the flush runs after it while that Connection goes on taking commands (ADR-0091). A failure then has no status left on that command, so it is reported later as a deferred error (ADR-0085). Rejecting `IMMED=1` is not an option: Linux `sd` starts a disk with it, and a stopped LU tells it to.

While a stop with `IMMED=0` is flushing, a START is refused with `0x04/0x1A`. `Stopping` is never stored. It is read from the commands running now, because an aborted flush never reaches the code that would clear a stored value.

Power conditions are optional and are not supported, so a non-zero POWER CONDITION or MODIFIER is INVALID FIELD IN CDB. LIO refuses them the same way. QEMU's scsi-disk answers GOOD to any non-zero POWER CONDITION and changes nothing, reserved values included, and the StartStopUnit.PwrCnd test of `iscsi-test-cu` expects that; riscsi does not, because a GOOD would claim a transition that never happens.
