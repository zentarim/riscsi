# The Persistent reservation belongs to the I_T nexus on the LUN

PERSISTENT RESERVE OUT RESERVE and RELEASE make and end the one Persistent reservation of a LUN, of any of the six types of SPC-3 table 107, CLEAR ends it with every Registration of the LUN, PREEMPT ends the Registrations of one Reservation key and takes the reservation when that key is the holder's, PREEMPT AND ABORT also aborts the tasks of the I_T nexuses it preempts, and riscsi fences the commands of every other I_T nexus as SPC-3 table 31 and SBC-3 table 5 say. PERSISTENT RESERVE OUT used to refuse every service action but REGISTER and REGISTER AND IGNORE EXISTING KEY, and REPORT CAPABILITIES reported no type; that went because the `SCSI.ProutReserve` suite of `iscsi-test-cu`, and any cluster that fences a shared disk, needs RESERVE.

## Who holds it

The Reservation holder is the I_T nexus that reserved, the key a Registration has (ADR-0117), and for an All Registrants type every I_T nexus with a Registration on the LUN (SPC-3 5.6.9). The same Initiator port through another Target port is another I_T nexus, which the reservation fences as it fences any other. The reservation lives beside the Registrations of its LUN, so it lasts as long as they do (ADR-0117). It also ends when its holder unregisters, or for an All Registrants type when the last registrant does (SPC-3 5.6.10.3), at a CLEAR, and when a PREEMPT or a PREEMPT AND ABORT takes it.

## What riscsi supports

- **Types and scope:** all six types, and LU_SCOPE only, the one scope SPC-3 5.6.1 allows. Another SCOPE, or an obsolete or reserved TYPE, is INVALID FIELD IN CDB, for PREEMPT and PREEMPT AND ABORT only when they take the reservation.
- **RESERVE:** only from a registered I_T nexus with the key it holds, else RESERVATION CONFLICT. While a reservation is held, a holder that asks for its own type gets GOOD and changes nothing, and any other RESERVE conflicts (SPC-3 5.6.8).
- **RELEASE:** only from a registered I_T nexus with its key, else RESERVATION CONFLICT. With no reservation, or from a registrant that does not hold it, it is GOOD and changes nothing. A holder that names another type gets INVALID RELEASE OF PERSISTENT RESERVATION (26h/04h) (SPC-3 5.6.10.2).
- **CLEAR:** only from a registered I_T nexus with its key, else RESERVATION CONFLICT. It ends the reservation, if any, and every Registration of the LUN, and ignores SCOPE and TYPE (SPC-3 5.6.10.6).
- **PREEMPT:** only from a registered I_T nexus with its key, else RESERVATION CONFLICT, and a SERVICE ACTION RESERVATION KEY that no I_T nexus holds conflicts too. It follows SPC-3 table 38 and figure 3:
  - With no reservation, or one held under another key, it ends every Registration with that key, the issuer's own included when it names its own, and leaves the reservation alone (SPC-3 5.6.10.4.4). An All Registrants reservation ends with its last registrant.
  - The holder's key, or zero under an All Registrants type, preempts the reservation: every other I_T nexus with that key, or every other I_T nexus for zero, loses its Registration, and the issuer holds a new reservation of the TYPE it names (SPC-3 5.6.10.4.3). A holder that names its own key changes the type and keeps its Registration.
  - Zero with no reservation or one of another type is INVALID FIELD IN PARAMETER LIST.
  - SCOPE and TYPE are checked only when it takes the reservation: then another SCOPE, or an obsolete or reserved TYPE, is INVALID FIELD IN CDB after the parameter list, and changes nothing. A PREEMPT that only ends Registrations ignores them, as SPC-3 5.6.10.4.4 says.
- **PREEMPT AND ABORT:** as PREEMPT, and then as the section on it below says.
- **Parameter list:** RESERVE, RELEASE and CLEAR read RESERVATION KEY only, and PREEMPT and PREEMPT AND ABORT read it with SERVICE ACTION RESERVATION KEY. SPEC_I_PT, ALL_TG_PT and APTPL are ignored, and so is SERVICE ACTION RESERVATION KEY but for PREEMPT and PREEMPT AND ABORT, as SPC-3 table 116 says, and a reserved bit of byte 20 or 21 is INVALID FIELD IN PARAMETER LIST. RESERVE and RELEASE do not count in PRGENERATION, and a CLEAR, PREEMPT or PREEMPT AND ABORT that returns GOOD counts once (SPC-3 6.11.2).
- **READ RESERVATION and READ FULL STATUS:** the key of the holder and the type, with key zero for an All Registrants type, and `R_HOLDER=1` with the type in the descriptor of each holder.

## Which commands conflict

A command from an I_T nexus that does not hold the reservation is checked before it is enabled, so a command held behind an ORDERED task or another wait is checked when it goes on, against the reservation then (SPC-3 5.6.1). A command already enabled when a RESERVE or PREEMPT completes runs to its end, under the reservation it was checked against, which SPC-3 5.6.10.4.3 leaves vendor specific for a PREEMPT. A PREEMPT AND ABORT ends those of the I_T nexuses it preempts. The check reads the CDB bytes, so a malformed CDB of a fenced command conflicts as that command does. RESERVATION CONFLICT carries no sense data and comes before any Data-Out.

- **Allowed under every type:** TEST UNIT READY, REQUEST SENSE, INQUIRY, REPORT LUNS, READ CAPACITY (10) and (16), PERSISTENT RESERVE IN, PREVENT ALLOW MEDIUM REMOVAL with `PREVENT=0`, and START STOP UNIT with `START=1` and power condition 0h.
- **Allowed under the Write Exclusive types, a conflict under the Exclusive Access ones:** READ, VERIFY, PRE-FETCH and GET LBA STATUS.
- **A conflict under every type:** every other command riscsi runs, MODE SENSE, SYNCHRONIZE CACHE, EXTENDED COPY and RECEIVE COPY RESULTS among them.
- **PERSISTENT RESERVE OUT:** REGISTER and REGISTER AND IGNORE EXISTING KEY are allowed from any I_T nexus, RELEASE, CLEAR, PREEMPT and PREEMPT AND ABORT only from a registered one, and RESERVE only from the holder (SPC-3 table 32).
- **Registrants:** under a Registrants Only or All Registrants type, a registered I_T nexus runs every command but RESERVE.

A command riscsi does not run is not checked, and ends with INVALID OPERATION CODE or INVALID FIELD IN CDB as it would with no reservation. The tables are the standard's and not a per-device option, because a reservation is something the initiator asks for.

## Precedence

RESERVATION CONFLICT comes after a reset condition and before every other one, as SAM-3 5.3.2 orders them. The condition weighed is the one the I_T_L reports next. The reset conditions riscsi raises are the POWER ON OCCURRED each I_T_L starts with (ADR-0128) and the BUS DEVICE RESET FUNCTION OCCURRED of a logical unit reset, so they go first. REPORTED LUNS DATA HAS CHANGED, COMMANDS CLEARED BY ANOTHER INITIATOR, the medium conditions, RESERVATIONS RELEASED, RESERVATIONS PREEMPTED, REGISTRATIONS PREEMPTED, a deferred error, NOT READY of the LU's state, MEDIUM NOT PRESENT of an unbound LUN and an ILLEGAL REQUEST of the CDB all come after the conflict. A conflict clears no condition.

## RESERVATIONS RELEASED, RESERVATIONS PREEMPTED and REGISTRATIONS PREEMPTED

A RELEASE of a Registrants Only or All Registrants type raises RESERVATIONS RELEASED (2Ah/04h) for every other registered I_T nexus (SPC-3 5.6.10.2), and a holder that unregisters from a Registrants Only type raises it for every I_T nexus still registered (SPC-3 5.6.10.3). A CLEAR raises RESERVATIONS PREEMPTED (2Ah/03h) for every registered I_T nexus but the one that cleared (SPC-3 5.6.10.6). A PREEMPT raises REGISTRATIONS PREEMPTED (2Ah/05h) for every I_T nexus whose Registration it ended but the one that preempted (SPC-3 5.6.10.4.3 e, 5.6.10.4.4 d), and so does a PREEMPT AND ABORT. When it replaces a Registrants Only type with another type, every other I_T nexus still registered gets RESERVATIONS RELEASED, and the same type tells them nothing (SPC-3 5.6.10.1.2). Replacing any other type tells the I_T nexuses that keep their Registration nothing (SPC-3 5.6.10.1.3, 5.6.10.1.4). riscsi keeps unit attention conditions in the Session, so each condition goes to the live Session of each such I_T nexus, on its I_T_L of the LUN. An I_T nexus with no Session gets none: its next Session starts with POWER ON OCCURRED alone (ADR-0128).

## EXTENDED COPY

The copy manager reads a copy source and writes a copy destination for the I_T nexus that sent the EXTENDED COPY. Before each piece, and before the first piece of each segment, it checks the reservation of either end as a READ and a WRITE from that I_T nexus would be checked. A conflict ends the copy as ADR-0113 ends a copy target failure: COPY ABORTED, THIRD PARTY DEVICE FAILURE, with the segment number, the field pointer of that end's target descriptor, and RESERVATION CONFLICT as the status of that end with no sense. The pieces before it stay copied. The EXTENDED COPY itself conflicts on its own LUN under every type.

## PREEMPT AND ABORT

PREEMPT AND ABORT preempts as PREEMPT does, and then aborts every task on the LUN of the live Session of each I_T nexus that held the SERVICE ACTION RESERVATION KEY when it ran, or of every registered I_T nexus for zero under an All Registrants type. It aborts them whether the PREEMPT took the reservation or only ended Registrations (SPC-3 5.6.10.5). The issuer's own Session is among them when its I_T nexus held the key, and then loses every task on the LUN but the PROUT itself, newer ones included. PREEMPT AND ABORT used to be INVALID FIELD IN CDB, so no PREEMPT aborted a task; that went because cluster fencing, such as pacemaker's `fence_scsi`, sends it to keep a fenced node off the medium.

- **The abort:** each task ends as CLEAR TASK SET ends it (ADR-0078). TAS stays 0, so it gets no status. A task collecting Data-Out on a Third-party Session ends at once, and one whose Data-In or status has started is spared. On the issuer's own Connection a task collecting Data-Out keeps its slot until its sequence ends, as ADR-0075 has it.
- **The notices:** a Third-party Session that lost a task gets REGISTRATIONS PREEMPTED and then COMMANDS CLEARED BY ANOTHER INITIATOR on that I_T_L, since SAM-3 5.5 lets an initiator drop its tasks on the second and not on the first. The first is the first status after the abort, so it carries the Response Fence of RFC 7143 4.2.2.3.4 a, and the second carries one too. A Window update gives back the places of the lost tasks. The issuer's own Session hears of its lost tasks by the GOOD alone (SAM-3 5.7.2).
- **The status:** GOOD waits until the Ring operation of every aborted task has ended, and then for the acknowledgement of what the Session sent before, so that once the initiator has it, nothing a preempted I_T nexus sent reaches the medium. It does not wait for a Third-party Session's Data-Out, which is dropped. The command completes only then, so a status on the LU that goes while it waits precedes it, and one still queued on its Connection goes ahead of it. The GOOD carries a Response Fence on the LU (RFC 7143 4.2.2.3.4 f), as a Task Management Function Response does (ADR-0075).
- **One fence per Connection:** the wait takes the one function fence a Connection holds (ADR-0075). A PREEMPT AND ABORT whose Connection holds the fence of another function waits until it clears, and then runs against the Registrations of that moment. While a PREEMPT AND ABORT holds the fence, a function that aborts a set of tasks on that Connection gets "Function rejected", and so does an ABORT TASK that names the PROUT, until its GOOD has gone.
- **Medium removal:** each Session of a preempted I_T nexus ends its prevention of medium removal on the LUN, as PREVENT ALLOW MEDIUM REMOVAL with `PREVENT=0` would (SPC-3 6.13), with no flush, as a logical unit reset ends it (ADR-0086).
- **EXTENDED COPY:** a copy on the LUN sent by a preempted I_T nexus is a task there, and is aborted with its piece on the medium (SPC-3 6.3.4, ADR-0113). A copy on another LU sent by a preempted I_T nexus that has this LU for a copy target ends where it stands, with THIRD PARTY DEVICE FAILURE and a status of TASK ABORTED, and writes nothing more, not even the second half of the piece in flight. When that piece reads or writes this LU, the GOOD waits for it.
- **ACA:** riscsi refuses NACA=1, so no ACA condition exists, and the ACA steps of SPC-3 5.6.10.5 do not arise.

## An unbound LUN

Every PERSISTENT RESERVE OUT is NOT READY, MEDIUM NOT PRESENT on an unbound LUN (ADR-0117). A reservation made before `lun remove_medium` still holds there, and a fenced command conflicts before MEDIUM NOT PRESENT.

## Considered options

- **Keep unit attention conditions per I_T nexus**, so that an I_T nexus with no Session hears of a release at its next login: a second home for conditions that live in the Session, for a login that SAM-3 6.3.4 lets start with no history.
- **Leave EXTENDED COPY unchecked**: an I_T nexus that a reservation fences could still write the LU through a copy sent to another LUN.
- **Check only the opcodes, and conflict every unknown opcode**: an unknown opcode does nothing to fence, and INVALID OPERATION CODE says more.
- **The oldest reset condition before a conflict, wherever it is queued**: it would report a later condition ahead of an earlier one on that I_T_L.
- **Per-device options for the tables**: they change what the initiator asked for, not how the image is kept.
- **RESERVATIONS PREEMPTED for an I_T nexus a PREEMPT removes**: SPC-3 5.6.10.4 names REGISTRATIONS PREEMPTED, and keeps RESERVATIONS PREEMPTED for CLEAR.
- **RESERVATIONS RELEASED whenever a PREEMPT changes the type**, whatever the type: SPC-3 5.6.10.1.2 asks for it of the Registrants Only types only.
- **REGISTRATIONS PREEMPTED alone for an I_T nexus that PREEMPT AND ABORT took tasks from**: SAM-3 5.5 does not let an initiator drop its tasks on that condition, so they would stay pending until its own timeout.
- **Answer PREEMPT AND ABORT before the aborted Ring operations end**: a write of the fenced node could reach the medium after the GOOD that was to keep it off.
- **Spare the issuer's own Session in PREEMPT AND ABORT**: SPC-3 5.6.10.5 aborts every task of each nexus with the key but the PROUT, the issuer's included.
- **A fence of its own for PREEMPT AND ABORT, beside a function's**: the Connection would need rules to order two held responses, for a case an initiator can avoid by waiting.
- **Check SCOPE and TYPE of every PREEMPT in the CDB**, before any Data-Out, as RESERVE checks them: a PREEMPT that only ends Registrations ignores them (SPC-3 5.6.10.4.4), so a stricter check would refuse what the standard accepts.

## Consequences

- `iscsi-test-cu` runs `SCSI.ProutReserve.*` with a second Session under `--initiator-name-2`, which is another Initiator port.
- `riscsi-cmd lun show` reports the type of the Persistent reservation as `persistent_reservation`, the SPC-3 name in snake_case such as `write_exclusive_registrants_only`, or null when none is held, and marks each Reservation holder among the `registrations` with `holder = true` (ADR-0117).
- `iscsi-test-cu` runs `SCSI.ProutPreempt.RemoveRegistration`, which ends one I_T nexus's Registration from another with no reservation held.
- A PREEMPT leaves the commands already enabled of the I_T nexuses it preempts to run to their end, and an initiator that wants them ended sends PREEMPT AND ABORT.
- `iscsi-test-cu` has no test of PREEMPT AND ABORT. Live tests of `riscsi-server` cover it.
