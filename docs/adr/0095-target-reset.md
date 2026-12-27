# TARGET WARM RESET resets every LU, and TARGET COLD RESET ends every Session of the Target

TARGET WARM RESET and TARGET COLD RESET are optional (RFC 7143 11.5.1), and riscsi runs both. The Linux initiator's `eh_target_reset` sends TARGET WARM RESET and falls back to a session reset when the Target does not support it. `iscsi-test-cu` sends both.

## TARGET WARM RESET

RFC 7143 makes TARGET WARM RESET the TARGET RESET of SAM-2, and SAM-2 6.7 makes that a logical unit reset on every logical unit. So the function is the LOGICAL UNIT RESET of ADR-0086 on every LUN of the Target, LUN 0 and unbound LUNs included, answered with one response. Each LU ends its tasks, sets the reset condition with BUS DEVICE RESET FUNCTION OCCURRED (29h/03h) on each of its I_T_Ls, ends its preventions and keeps its stop and format state, exactly as ADR-0086 has it. Every Session that hears of the reset on an LU, the issuer included, gets the fence of ADR-0086 on that LU.

The reset reaches "all LUs known by the issuing initiator" (RFC 7143 11.5.1). The Initiator ACL admits an initiator to every LUN of a Target or to none (ADR-0006), so that is every LUN of the Target, and response 6, "Function authorization failed", is never sent. The LUN field is reserved for both target resets (11.5.3), so it is ignored, and "LUN does not exist" never applies.

Sessions stay. RFC 7143 Appendix E clears neither StatSN nor CmdSN on a TARGET WARM RESET, and SAM-2 6.7 asks for no I_T nexus loss. Every Connection carries on after the response.

The function runs as the other set functions do (ADR-0075, ADR-0093):

- **CmdSN:** it waits for the commands of its Session below its CmdSN, and one below ExpCmdSN closes the Connection.
- **Overlap:** a function already standing on the Connection makes it "Function rejected", and a task another Session's function is already aborting stays with that function (ADR-0078).
- **Response Fence:** the issuer's fence covers every LU of the Target. Until the response is acknowledged, no status on any LU goes out on any Connection of the issuing Session.

## TARGET COLD RESET

TARGET COLD RESET is a power-on event that closes every TCP connection (RFC 7143 11.5.1), and Appendix E ends every Session with it. riscsi runs it as a power-on of the Target (SAM-3 6.3.1): every Session of the Target ends, with all of its Connections. Discovery Sessions, logins not yet in Full Feature Phase and every other Target are left alone. From the moment the reset is accepted, every Session of the Target is in Session closure: no login joins one, and a Connection reinstatement waiting on one answers `0x02/0x0a` (ADR-0090). A Session that only such a reinstatement kept goes at once.

It ends the way a Logout that closes the Session does:

1. Every task of the issuing Connection is aborted, and every other Connection of the Target closes, which aborts its tasks.
2. The response waits until each other Connection has gone and the issuer's Ring operations have ended, so no status of any Session follows it.
3. "Function complete" goes on the issuing Connection, and that Connection closes behind it.

The response goes out whole before the close (RFC 7143 11.6.1). An initiator that loses the Connection first cannot tell the reset from a failure: libiscsi cancels a function whose Connection drops before its response.

- **Response Fence:** none. No status can follow the response, since its Connection closes.
- **CmdSN:** the function does not wait for the commands of its Session below its CmdSN, which RFC 7143 4.2.3.3 b allows for target resets. It acts at once whether or not it is immediate, and what its Connection held ahead of a gap goes with the Session. One below ExpCmdSN closes the Connection, as for the set functions.
- **Overlap:** a set function standing on the Connection does not stop it. That function's fence goes, and its response never comes. An ABORT TASK that waits for its Ring operation holds every Task Management Function Request behind it (ADR-0091), and this one too.
- **Logout:** a Logout Request holds every header behind it (ADR-0091). A Logout that closes the Connection closes it with this function unread. One that leaves the Connection open answers first, and the reset runs after it.

Each LU that was stopped starts, as a power-on starts it: the stop is not saved (ADR-0068). The flush of an `IMMED=1` stop or SYNCHRONIZE CACHE runs on, as it does when its Connection closes, and a stop has already taken effect. So does a format with `IMMED=1` whose GOOD has gone out (ADR-0099). Format corrupt stays, because only a format that succeeds clears it (SBC-4 4.35). The preventions and deferred errors of every Session end with it (ADR-0085, ADR-0100).

The function raises no unit attention. No I_T nexus of the Target is left to carry one, and each login after it starts with POWER ON OCCURRED, as every new Session does (ADR-0128).

## Considered options

- End every Session, or the Third-party Sessions, on TARGET WARM RESET: Appendix E keeps StatSN and CmdSN, and ending Sessions is what TARGET COLD RESET is for.
- SCSI BUS RESET OCCURRED (29h/02h) for TARGET WARM RESET, the code SAM-3 6.2 gives a hard reset: a warm reset loses no I_T nexus, and the logical unit reset it runs on each LU has a more specific code.
- Plug the CmdSN gap below TARGET WARM RESET, which RFC 7143 4.2.3.3 b allows for target resets: a command that arrives later in the gap would have to be recognised and dropped. That needs state the other set functions do not have, and they wait.
- A per-Target option that refuses the target resets with response 6: any initiator that the Target's Initiator ACL authorizes (ADR-0006) can already reset every LUN with LOGICAL UNIT RESET. CHAP (ADR-0130) proves who logged in, and the ACL already decides who may.
- Send the TARGET COLD RESET response before any other Connection closes, which reads the RFC's "then close" literally: the other Connections would need a drain of their own while they stay open. The issuer still has the response before its own close.
- Answer TARGET COLD RESET with "Function rejected" while a function stands on the Connection: a power-on ends every task, that function's included.
- Wait for the CmdSN gap below TARGET COLD RESET: the Session ends with the reset, and the commands of the gap with it.
- A Response Fence for TARGET COLD RESET: nothing follows its response.
- Raise POWER ON OCCURRED (29h/01h) on the next login as part of the reset: every new I_T nexus starts with it already (ADR-0128).
- Keep a stop through TARGET COLD RESET: it would outlive a power-on.
- Clear format corrupt on TARGET COLD RESET: part of the LU may be erased, and a power-on does not restore it.

## Consequences

- The Linux initiator's target reset gets "Function complete" and keeps its Session.
- Of the `iscsi-test-cu` tests that send a target reset, `SCSI.PreventAllow.WarmReset` and `SCSI.PreventAllow.ColdReset` run in the Prevent Allow suite on a removable LUN (ADR-0009, ADR-0100). `SCSI.Reserve6.TargetWarmReset` and `SCSI.Reserve6.TargetColdReset` do not run, since riscsi refuses RESERVE and RELEASE (ADR-0121), and `SCSI.Sanitize.Reset` does not run, since riscsi refuses SANITIZE (ADR-0122).
- A Response Fence names the LUs it covers: one LU, or every LU of the Target.
- A Connection that closes for a Logout or for TARGET COLD RESET ends with the response the request asked for.
