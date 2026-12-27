# Registrations belong to the I_T nexus on the LUN

PERSISTENT RESERVE OUT REGISTER and REGISTER AND IGNORE EXISTING KEY keep a Reservation key for each I_T nexus that registers on a LUN (SPC-3 5.6.6). PERSISTENT RESERVE IN answers all four of its service actions: READ KEYS and READ FULL STATUS list the Registrations, READ RESERVATION reports the Persistent reservation, and REPORT CAPABILITIES reports what follows. The service actions that make, end and preempt that reservation are ADR-0118's, and REGISTER AND MOVE, the one service action of PERSISTENT RESERVE OUT riscsi does not run, is INVALID FIELD IN CDB.

## Who holds a Registration

A Registration is the key of one I_T nexus, and SPC-3 5.6.4.1 keeps it across hard reset, logical unit reset and I_T nexus loss by the initiator port name and the target port. So riscsi keys it by the I_T nexus, and not by the Session: the Initiator port, `InitiatorName,i,0x<ISID>`, and the Target port, by the TPGT of its Portal Group. A Logout, a lost Connection and a Session reinstatement (ADR-0047) all keep it, and the next Session from that InitiatorName and ISID through the same Target port holds it again. Another ISID is another Initiator port with a Registration of its own, and the same Initiator port through another Target port is another I_T nexus with one of its own. The relative target port identifier of a Target port is its TPGT (SPC-3 3.1.88).

A Registration belongs to the LUN on its Target, not to the Block Device under it. Two Targets that bind one Raw File hold separate Registrations: they are two logical units, with two LU designators, and a key on one fences nothing on the other.

## What riscsi supports

- **APTPL:** `APTPL=1` is INVALID FIELD IN PARAMETER LIST, as SPC-3 6.12.3 requires of a device server that keeps nothing through a power loss. Registrations live in memory only.
- **SPEC_I_PT:** `SPEC_I_PT=1` is INVALID FIELD IN PARAMETER LIST. riscsi registers no initiator port but the one the command came from, so it reads no TransportID.
- **ALL_TG_PT:** a REGISTER or REGISTER AND IGNORE EXISTING KEY with `ALL_TG_PT=1` goes on to the same Initiator port through each other Target port of the Target, as if it came through each (SPC-3 6.12.3). Through one where it would conflict, or find no room, it changes nothing, and the status is that of the I_T nexus it came through. Without it, only that I_T nexus registers.
- **Parameter list:** PARAMETER LIST LENGTH other than 24 is PARAMETER LIST LENGTH ERROR before any Data-Out (SPC-3 6.12.1). A reserved bit of byte 20 or 21 is INVALID FIELD IN PARAMETER LIST, and the obsolete bytes are ignored.
- **Cap:** a LUN holds at most 64 Registrations. A new I_T nexus past them is INSUFFICIENT REGISTRATION RESOURCES (55h/04h), and a nexus that holds a key can still change or end it. Registrations outlive their Sessions, so the cap is what bounds an initiator that keeps changing ISID.
- **PRGENERATION:** it counts every REGISTER and REGISTER AND IGNORE EXISTING KEY that returns GOOD once, one that registers nothing and one that registers through every Target port included, and none that returns RESERVATION CONFLICT or CHECK CONDITION (SPC-3 6.11.2). A LUN starts at zero.
- **REPORT CAPABILITIES:** ATP_C is one, because `ALL_TG_PT=1` is accepted and registers through every Target port there is. TMV is one over a PERSISTENT RESERVATION TYPE MASK of all six types (ADR-0118). CRH, SIP_C, PTPL_C and PTPL_A are zero: there is no RESERVE (6), and `SPEC_I_PT=1` and `APTPL=1` are refused.
- **READ FULL STATUS:** one full status descriptor per Registration, in the order they were made, with `ALL_TG_PT=0` and the RELATIVE TARGET PORT IDENTIFIER of its Target port, so a registration made with `ALL_TG_PT=1` shows once for each Target port. Its TransportID names the Initiator port in format 01b (SPC-3 7.5.4.6): the InitiatorName, `,i,0x`, the ISID as twelve lowercase hexadecimal digits, and nulls to a multiple of four bytes. Device Identification reports the same identifier for the Target port a command came through (ADR-0112).
- **RESERVATION CONFLICT:** a REGISTER whose RESERVATION KEY is not the key the I_T nexus holds, or is not zero for a nexus that holds none, has status RESERVATION CONFLICT (18h) and changes nothing.

## What ends a Registration

- `lun destroy` of its LUN, which Registrations do not refuse. A LUN added again at that number is a new LU, with PRGENERATION zero.
- The removal of its Target and the end of the server.
- TARGET COLD RESET, a power-on (ADR-0095), which with `APTPL=0` drops every Registration of the Target and sets PRGENERATION back to zero (SPC-3 6.11.2, 6.12.3).

LOGICAL UNIT RESET and TARGET WARM RESET keep every Registration (SPC-3 5.6.4.1), and so do an eject and a load (ADR-0100), `lun remove_medium`, and `lun insert_medium` of the same or another Block Device: the LUN keeps its LU designator through each.

## Which LUNs answer

PERSISTENT RESERVE IN answers on every data LUN, bound or not, in every state but a format in progress, which allows only INQUIRY, REPORT LUNS, REQUEST SENSE and RECEIVE COPY RESULTS (ADR-0069). A lost, ejected, stopped or format corrupt medium does not stop it, since a Registration is no medium state. PERSISTENT RESERVE OUT answers on a bound data LUN in the same states. On an unbound LUN it is NOT READY, MEDIUM NOT PRESENT, as MODE SELECT and UNMAP are there: its parameter list is collected into a medium buffer of the bound Block Device, which an unbound LUN has none of. An initiator reads the keys kept through `lun remove_medium` and changes them once a Block Device is bound. LUN 0 refuses both opcodes (ADR-0017), and a LUN number with no LU answers LOGICAL UNIT NOT SUPPORTED.

## Considered options

- **Key a Registration by the Session**: a new Session after a Logout or a reinstatement would lose its key, which SPC-3 5.6.4.1 keeps through I_T nexus loss.
- **Keep Registrations per Block Device**, so that Targets sharing one file fence each other: they are different logical units, with different designators, and an initiator never treats them as one device.
- **APTPL=1 with a state file per LUN**, written durably before status: a file per LUN to write, sync and read back at start, for a capability SPC-3 makes optional.
- **SPEC_I_PT=1 with iSCSI TransportIDs:** it registers ports that never sent the command, from TransportIDs riscsi would have to parse, and tgt refuses it too.
- **Refuse ALL_TG_PT=1**, as tgt does: ATP_C would be zero, and an initiator would have to register through each Target port of a Target on its own.
- **Keep Registrations through TARGET COLD RESET:** it is a power-on, and with `APTPL=0` a power-on keeps none.
- **Drop Registrations on `lun remove_medium`**, as if a new medium made a new LU: the LU keeps its designator, and a cluster that registered keeps its fencing state across the swap.
- **A Target-level buffer for parameter lists**, so that PERSISTENT RESERVE OUT works on an unbound LUN: one more Buffer region per Target, registered on its IORing (ADR-0050) and unregistered only once idle, for a LU that has no medium to fence.
- **Leave READ FULL STATUS out**: `SCSI.PrinServiceactionRange` expects GOOD from all four service actions, and the descriptor needs nothing riscsi does not keep.
- **TMV=0**: it says only that the mask means nothing, where the mask names the six types riscsi supports.
- **A configurable cap:** a constant bounds the table, and 64 Initiator ports on one LUN is more than a cluster of initiators registers.

## Consequences

- `iscsi-test-cu` sends READ KEYS when it starts every run, which now returns GOOD. A run without `--dataloss` that finds a key stops there, before any test, with "One or more persistent reservations keys have been registered".
- `riscsi-cmd lun show` reports the PRGENERATION of a data LUN as `prgeneration`, and each of its Registrations in the order they were made as `registrations`: the `initiator_port` in the form `InitiatorName,i,0x<ISID>` with twelve lowercase hexadecimal digits, the `tpgt` of its Target port, the `reservation_key`, which the Control reply carries as an integer and riscsi-cmd prints as an integer in JSON and as `0x` and sixteen lowercase hexadecimal digits in TOML, since a TOML integer holds no key past 2^63, and `holder`. A Registration whose Sessions have ended shows there too. The administrative LUN reports none of them.
