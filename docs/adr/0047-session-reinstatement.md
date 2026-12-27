# A leading login with a live InitiatorName and ISID reinstates that Session

The login table in RFC 7143 section 6.3.1 requires Session reinstatement for a TSIH=0 login with an existing ISID, and section 4.4.3 allows one Session per ISID between an initiator and a target portal group. So the Target thread matches a leading login against its Sessions through the same Portal Group by InitiatorName and ISID (ADR-0138). A match is reinstated: the old Session ends, and a new one, with a new TSIH, takes its place. The same ISID from another InitiatorName, on another Target, or through another Portal Group of the Target, is another Session.

The Target thread settles the login, as it settles every Normal login (ADR-0040, ADR-0090), and Main keeps no table of Normal Sessions. The old Session ends only once the new login is about to succeed. Each of its Connections closes as any Connection closes: its tasks end with no status, and the initiator gets no Logout Response and no Async Message, since RFC 7143 6.3.5 ends them "without further notice". The final Login Response waits until their Ring operations have finished, the flush of an `IMMED=1` stop or SYNCHRONIZE CACHE included (ADR-0085, ADR-0116). The new Connection takes its slot only then, so a Target with every Connection slot in use can still be reinstated.

Reinstatement is an I_T nexus loss (RFC 7143 6.3.5.1), and the new Session is a new Session in every respect. Preventions of medium removal, pending unit attention conditions and deferred errors go with the old one, as they do on Logout.

From the moment the old Session starts to end, no login finds it. A non-leading login on its TSIH, and a Connection reinstatement already waiting on it, answer `0x02/0x0a` (session does not exist). A second leading login with the same InitiatorName and ISID waits for the first and then reinstates the Session that one opened, so the latest login wins.

A login with a non-zero TSIH joins the live Session of that initiator and ISID through the same Portal Group, up to its MaxConnections, and a live CID reinstates that Connection (ADR-0090). A full Session answers `0x02/0x06` (too many connections). Any other TSIH answers `0x02/0x0a`. A login with a non-zero TSIH and no TargetName names a Discovery Session, and Main answers it by the same table (ADR-0090).

A Discovery Session is reinstated too, on Main, where Discovery Sessions live. An Unnamed Discovery Session, whose login carried no TargetName, has no Target to be matched against, and RFC 7143 7.4.2.1 identifies it by InitiatorName, ISID and TargetAddress. Main keeps the live Discovery Sessions in a table under that key. A leading Discovery login that is about to succeed ends the Session it finds there by the rules above: silently, and with the old Connection closed before the final Login Response goes out. The TargetAddress is the local IP address and TCP port of the Connection, so two addresses that one wildcard Network Portal serves hold independent Sessions, as 7.4.2.1 requires. A Normal login and an Unnamed Discovery login never reinstate each other. A Discovery login that carries a TargetName opens a Named Discovery Session, which 7.4.2.2 puts under the ISID rule of that Target's Normal Sessions. riscsi ignores that TargetName and treats the Session as Unnamed.

## Considered options

- Main tracks the live InitiatorName and ISID pairs: a second copy of state the Target thread already holds, to be kept in step across two threads.
- End the old Session on the first Login Request, as tgt does: a login that then fails, or one that fails CHAP (ADR-0130), would have ended a live Session.
- Take the new Connection's slot and buffers before ending the old Session: no failure could then follow the old Session's end, but a Target at `max_tcp_connections` could never be reinstated, and that is when an initiator recovering a Session needs it.
- Raise I_T NEXUS LOSS OCCURRED (29h/07h) on the reinstated Session: SAM-3 6.2 allows that code only when the logical unit kept all state of the lost nexus, and riscsi keeps only the Registrations of the Initiator port (ADR-0117). The reinstated Session starts with POWER ON OCCURRED instead, as every new Session does (ADR-0128).
- Refuse a second reinstating login while the first waits: an initiator that retries quickly would be turned away for a race it cannot see.
- Take the Network Portal as the TargetAddress of a Discovery Session: a wildcard portal serves several addresses, and Discovery Sessions to two of them would reinstate each other, which RFC 7143 7.4.2.1 forbids.
- Enforce the ISID rule for a Named Discovery Session (RFC 7143 7.4.2.2), so that it and a Normal Session with the same InitiatorName, ISID and Target reinstate each other: no initiator is known to send a TargetName on a Discovery login, LIO and tgt ignore it as riscsi does, and the rule would need the logins that Main settles and those the Target thread settles to be put in one order.

## Consequences

- After the old Session has ended, a login can still fail for want of Buffer regions. It answers `0x03/0x02`, and the initiator has neither Session.
- Main holds its control state while the Target thread settles a login, so a reinstatement that waits for a long flush holds up control commands for as long.
- Two clients that share an InitiatorName and an ISID end each other's Sessions. The live tests give each Session of the raw client its own ISID.
- A Discovery Session outlives its Network Portal. A login to the same address through a later portal still reinstates it.
