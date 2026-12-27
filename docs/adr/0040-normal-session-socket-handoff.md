# Normal Session TCP handed off as an OwnedFd

After Normal login, Main hands the Connection's TCP socket to the Target as an `OwnedFd` on the Target command channel. The login's final Login Responses go with it, unsent: the Target thread takes a Connection slot and opens the Session, or joins the Connection to its Session (ADR-0090), and only then sends them. A Target that cannot take the Connection answers `0x03/0x02` (out of resources) in their place. The Target-owned Connection slot is the exclusive byte owner of that descriptor. Its receives run on the Target ring, and the Target thread sends itself, through the ring only when the socket has no room (ADR-0152): one incoming PDU transfer stays outstanding, and one outgoing PDU transfer may be in flight at the same time. Many iSCSI tasks may be outstanding while those two transfers run; ADR-0094 records the limit.

Teardown aborts an in-flight PDU transfer, unregisters that Connection's Buffer regions (ADR-0041), then `schedule_close`s the descriptor. Portal accept, login, Discovery, and control remain on the Main runtime (ADR-0001).

## Considered options

- Main sends the final Login Response, then hands the socket over: the initiator hears of a success the Target may not honour, with only a dropped socket to tell it, and a Session exists for the initiator before the Target thread holds it.
