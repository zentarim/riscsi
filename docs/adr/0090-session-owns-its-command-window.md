# A Session owns its Command window and takes Connections up to `max_tcp_connections`

CmdSN is numbered per Session, across all its Connections (RFC 7143 4.2.2.1), and a Connection that joins a Session carries the Session's current CmdSN in its login. So ExpCmdSN, and with it the Command window, belong to the Session, not to one of its Connections; ADR-0094 holds the window.

A Session takes more than one Connection. Login offers `MaxConnections` as the Target's `max_tcp_connections`, and the Target's Connection slots stay the real limit, shared by all its Sessions. A non-leading login negotiates only the connection-only keys, HeaderDigest, DataDigest and MaxRecvDataSegmentLength. A Leading Only key on it fails the login with `0x02/0x00`: RFC 7143 says such a key MUST only be sent on the Leading Connection, and gives no reaction. Its InitiatorName, ISID and TargetName must be the Session's, and its Login Responses carry the Session's ExpCmdSN and MaxCmdSN, which only the Target thread knows.

A CID is unique within one Session, not across a Target (RFC 7143 11.12.7). The Target addresses each Connection by its Session's TSIH plus the wire CID, the same pair tgt uses for `conn_find` and admin close.

Main and the Target thread settle a non-leading login before its final Login Response goes out. A full Session answers `0x02/0x06`, and a Target with no free Connection slot `0x03/0x02`. A login with a live CID reinstates that Connection (RFC 7143 6.3.4): the old Connection ends only once the new login is about to succeed, its tasks end as Connection close ends them, and the final Login Response waits for their Ring operations to finish. The Session survives the swap, even when the old Connection was its only one. A Session in Session closure takes no Connection: a Session reinstatement (ADR-0047), a Logout that closes the Session or TARGET COLD RESET (ADR-0095) starts it, and from then on a non-leading login on that Session, and a Connection reinstatement waiting on it, answer `0x02/0x0a`. A leading login that reinstates a Session a Logout or TARGET COLD RESET is closing waits until that Session and the tasks of its Connections have gone, and the Logout or the reset still sends its response.

A Discovery Session has one Connection (RFC 7143 13.21) and no Target, so Main settles a non-leading login on it alone. A non-leading login that carries no TargetName names a Discovery Session, since `SessionType` is Leading Only and only a Discovery login may leave TargetName out. It is matched by InitiatorName, ISID, TargetAddress and TSIH (ADR-0047). The live CID reinstates the Connection by the same rules, and the Session keeps its TSIH and its ExpCmdSN while a pending SendTargets continuation goes with the old Connection. Any other CID answers `0x02/0x06`.

Login answers `DefaultTime2Retain=0` (ADR-0011), so a Session ends with its last Connection. No timer keeps a Session with no Connection.

## Considered options

- One window per Connection: CmdSN would no longer be numbered per Session, and a login that joins a Session could not be told which CmdSN to send next.
- `DefaultTime2Retain=20`, the RFC default: Session state would outlive its last Connection for 20 s, which needs a Session with no Connection and a timer, for a session continuation no initiator here uses.
- Ignore a Leading Only key on a non-leading login, or answer it with the Session's value: the RFC forbids the key there, and an initiator that sends it has the Session wrong.
- Reinstate by ending the old Connection as soon as the new login names its CID: a login that then fails would cost the initiator both Connections.
- A target-local id minted at Normal login handoff, with the wire CID discarded: it would also keep two CID 0 Sessions apart, but the Target would no longer hold the CID that identifies the Connection within its Session.

## Consequences

- Task management, Logout and the Response Fences of ADR-0075 and ADR-0078 reach across the Connections of a Session: ITTs are checked across the Session, and a group function waits for ExpStatSN on each of its Connections.
- libiscsi and open-iscsi never open a second Connection, so the live tests drive one with riscsi's own client.
