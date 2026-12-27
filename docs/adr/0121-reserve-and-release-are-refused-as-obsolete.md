# RESERVE and RELEASE are refused as obsolete

riscsi runs neither RESERVE nor RELEASE, in the (6) or the (10) form. SPC-3 clause 1 c and d make all four obsolete, and SBC-2 5.1 lists 16h, 17h, 56h and 57h among the obsolete operation codes of a direct-access block device. A logical unit that several initiators share is fenced by the Persistent reservation instead (ADR-0118).

RESERVE (6), RELEASE (6), RESERVE (10) and RELEASE (10) answer CHECK CONDITION, ILLEGAL REQUEST, INVALID COMMAND OPERATION CODE (20h/00h) on every LUN, LUN 0 included, as any operation code riscsi does not run does. A Persistent reservation held by another Initiator port does not check them, so they never answer RESERVATION CONFLICT (ADR-0118). REPORT SUPPORTED OPERATION CODES does not list them (ADR-0120), and the CRH bit of REPORT CAPABILITIES is zero, since the exceptions of SPC-3 5.6.3 apply only to a device server that runs them (ADR-0117).

## Considered Options

- **RESERVE (6) and RELEASE (6) only, as tgt 1.0.97 runs them**: rejected. The reservation would belong to an I_T Nexus and end with it, and every command from another I_T Nexus would be checked against SPC-2 table 10 and annex B.1 as well as against the Persistent reservation. SPC-2 5.5.1 also makes the two methods conflict: while any Registration exists, every RESERVE and RELEASE conflicts, and while a RESERVE is held, every PERSISTENT RESERVE IN and OUT does. All of that is for a command the standard riscsi follows has made obsolete.
- **Both forms with CRH set to one, as LIO does**: rejected for the same reason, and RESERVE (10) adds the third-party reservations of SPC-2 7.21.3, which riscsi has no use for.

## Consequences

- `iscsi-test-cu` does not run `SCSI.Reserve6`: each of its tests logs `[SKIPPED]` on INVALID OPERATION CODE. Unit tests pin the refusal of all four operation codes.
- `SCSI.Sanitize.Reservations` would take out a RESERVE (6) before its SANITIZE commands, but `iscsi-test-cu` does not run `SCSI.Sanitize`, since riscsi refuses SANITIZE (ADR-0122).
