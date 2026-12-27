# The Target offers the keys an initiator leaves out

A leading login that leaves out a key whose RFC default riscsi cannot keep gets a Target offer of that key (RFC 7143 6.2). riscsi frees a Session with its last Connection, so it offers `DefaultTime2Wait=2` and `DefaultTime2Retain=0` to a login that leaves either out, Normal or Discovery (13.15, 13.16). A Normal login to a Target whose `immediate_data` is false is offered `ImmediateData=No` when it leaves that key out (13.11, ADR-0103). A non-leading login is offered nothing, since all three keys are Leading Only (ADR-0090).

**When.** riscsi offers in the response to the operational request that asks to go to Full Feature Phase, and only the keys that no request of this login has carried, in either stage. By then the initiator has proposed all it will, so a key it has not sent is one it left out. The response holds the T bit at 0, as 6.3 requires of a response whose keys need another Login Request, and stays in the operational stage.

**Answers.** The initiator's next requests answer the offer, and an answer takes no answer of its own.

| Key offered | Admissible answers | Result |
|---|---|---|
| `DefaultTime2Wait=2` | 2 to 3600 | the answer (Maximum) |
| `DefaultTime2Wait=2` | `Reject` | the default of 2 |
| `DefaultTime2Retain=0` | 0 | 0 (Minimum) |
| `ImmediateData=No` | `No`, or none | No (And) |

Any other answer fails the login with an initiator error, status detail 00h (7.12). That covers a `Reject` to `DefaultTime2Retain` or `ImmediateData`, which would leave the defaults of 20 and Yes, and `Irrelevant` or `NotUnderstood`, which 6.2 forbids for an RFC 7143 key. The answer to `ImmediateData=No` is optional, because And with No settles the key (6.2.2). A request that asks to go to Full Feature Phase while a Time2 offer still waits for its answer fails the login the same way, since offering the key again would negotiate it twice (6.3).

libiscsi (`lib/login.c`) and open-iscsi 2.1.11 (`usr/login.c`) send both Time2 keys in every leading login and `ImmediateData` in every Normal one, so neither gets a Target offer, and their logins take no extra exchange.

## Considered options

- **Offer every key whose value differs from its RFC default in the first operational response.** Rejected: an initiator that sends the key in a later request would then propose it while the offer is open, and the two proposals would cross.
- **Send `ImmediateData=No` in the final response with the T bit at 1.** 6.3 allows it, since the key needs no answer. Rejected: one rule, that a response with a Target offer holds the T bit at 0, lets the initiator see every offer before the login ends.
- **Offer `MaxBurstLength` too**, for a Target whose `max_burst_length` is below the default of 262144. Rejected for the reason ADR-0097 gives: the slot already caps every Burst riscsi solicits.

## Consequences

- An initiator that leaves out a Time2 key takes one more Login Request and Response.
- An initiator that cannot answer a Target offer fails its login, rather than getting a Session whose agreed DefaultTime2Retain riscsi would not honour.
- The raw test client sends both Time2 keys in a leading login, as libiscsi and open-iscsi do, unless a test asks for a login without them.
