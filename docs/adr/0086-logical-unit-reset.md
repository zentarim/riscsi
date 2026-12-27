# LOGICAL UNIT RESET is CLEAR TASK SET with a reset condition on every I_T_L

LOGICAL UNIT RESET is mandatory for every logical unit (SAM-3 7.6), and RFC 7143 11.5.1 defers to SAM for what it does. At TST=000 its affected tasks are those of CLEAR TASK SET: every task of every Session on the LU (RFC 7143 4.2.3.2). So the tasks end exactly as ADR-0078 ends them, with the same checks, the same refused overlap, the same fence on the issuer, no wait for a third party's Data-Out, and the same spared tasks. A function that is already standing on the Connection makes the reset "Function rejected", and so does ABORT TASK that names the reset's tag (ADR-0075). LUN 0 and an unbound LUN are reset like any other. A LUN that is not in the Target gets "LUN does not exist".

What the reset adds is the logical unit reset condition of SAM-3 6.3.3, set up before the response can go:

- **Unit attention:** BUS DEVICE RESET FUNCTION OCCURRED (29h/03h), the most specific code SAM-3 6.2 has for it, on every I_T_L of the LU. That includes the issuer, which 5.7.2 names as hearing of "a reset unit attention", and Sessions that had nothing on the LU. A Session that logs in later hears of POWER ON OCCURRED instead (ADR-0128).
- **Response Fence:** on every Session that hears of the reset, the first status that reports the condition carries a Response Fence on the LU, which starts in the Fenced stage as the third-party fence of ADR-0078 does. RFC 7143 4.2.3.3 e asks it of a Third-party Session, and 4.2.2.3.4 a of the issuer too. A Session that lost no task gets it as well, so the condition need not say who lost one. The fence used to go only to a Session that lost a task; that went because 4.2.2.3.4 a names the issuer, which `TaskReporting=ResponseFence` binds riscsi to (ADR-0011).
- **Third-party Sessions:** the reset condition is their whole notice, because SAM-3 5.7.3 ties the sense code to the action. There is no COMMANDS CLEARED BY ANOTHER INITIATOR. One I_T_L holds one reset condition.
- **Conditions already pending:** they stay, and the reset condition queues behind them. A pending POWER ON OCCURRED is the exception: the reset condition takes its place (ADR-0128). A pending deferred error still comes after every unit attention (ADR-0085). Each describes the LU to one I_T_L, and a reset does not bring back data a failed flush lost.
- **Prevention:** every prevention on the LU ends (SBC-4 5.14 d), so `lun destroy` works afterwards. No flush runs first, which the standard's "if possible" allows. A reset has no task to flush with, as a lost Session has none (ADR-0100), and an initiator often sends a reset because the medium seems stuck.
- **Stop:** a stopped LU stays stopped and keeps answering `0x04/0x02` until a START (ADR-0068). SPC-4 5.11.3 lets a reset change the power condition, and SBC-4's SSU_PC state machine has no reset transition. A real disk does not spin up on a reset, and starting the LU would undo another initiator's stop.
- **Format:** format corrupt clears only when a format succeeds (SBC-4 4.35), so it survives the reset. A running FORMAT UNIT with `IMMED=0` is a task, so the reset aborts it as ADR-0074 has it. One still waiting for older commands leaves the LU as it was, and one that has started erasing leaves it format corrupt (ADR-0069). One with `IMMED=1` whose GOOD has gone out is no task of the Task Set, and runs on (ADR-0099).
- **The flush after an `IMMED=1` stop or SYNCHRONIZE CACHE:** its status has gone out, so it is no task of the Task Set. It keeps running, the reset does not wait for it, and a failure is still a deferred error (ADR-0085, ADR-0116). On the command's own Connection the reset is read during the flush too (ADR-0091).

Mode parameters revert to their defaults (SPC-4 7.5), which they never leave (ADR-0066). There is no ACA to clear, no RESERVE (6) reservation to release (ADR-0121) and no dependent LU to reset; a Persistent reservation and its Registrations survive the reset (ADR-0117, ADR-0118).

## Considered options

- POWER ON, RESET, OR BUS DEVICE RESET OCCURRED (29h/00h), as tgt 1.0.97 sends: SAM-3 6.2 asks for the most specific code the LU knows, and riscsi knows which reset it ran. Linux `sd` treats every 29h code alike.
- COMMANDS CLEARED BY ANOTHER INITIATOR as well as the reset condition: an initiator that lost tasks would hear the same event twice, and SAM-3 5.7.3 gives the action's own code. tgt raises the reset condition alone too.
- Flush before ending the preventions: the response would wait on a Ring operation with no time limit, and a failed flush would have no status to report on.
- Start a stopped LU: allowed by SPC-4 5.11.3, but nothing asked for it, and the initiator that stopped the LU would find it started.
- Abort the flush after an `IMMED=1` stop or SYNCHRONIZE CACHE, which SAM-3 5.5 allows: the data's durability would then be unknown, and that would have to be reported as a deferred error anyway.

## Consequences

- `iscsi-test-cu` runs `ALL.iSCSITMF.LUNResetSimpleAsync` (ADR-0009).
- A reset reaches only the Sessions the Target thread holds. The final Login Response goes out once the Target thread holds the Session (ADR-0040), so no Session an initiator knows of is missed.
- TARGET WARM RESET sets this condition on every LU of the Target (ADR-0095).
- A RESERVE (6) reservation is not released, since riscsi refuses RESERVE and RELEASE (ADR-0121), so `SCSI.Reserve6.LUNReset` does not run.
- On a Session of several Connections, the reset waits for every Connection's acknowledgement, as ADR-0075 says (ADR-0090).
