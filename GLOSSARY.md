# riscsi

A userspace iSCSI target server for Linux that exports Raw File, Host Block Device and QCOW2 images as logical units. This glossary names what exists today.

## Language

### Programs

**riscsi-server**:
The long-running process that accepts control connections and serves iSCSI. A running process is a "server instance".
_Avoid_: riscsi-daemon, daemon (as the binary or instance name)

**riscsi-cmd**:
The command and Python library that build, validate, stack, merge, and print configuration and issue Control transactions to riscsi-server.
_Avoid_: admin tool, ctl

### Control plane

**Control endpoint**:
Where a control client connects to, or riscsi-server listens for, control connections: a Unix socket path, or stdin/stdout. riscsi-server listens on one or more; a control client connects to exactly one.
_Avoid_: control socket (as the domain name)

**Control transaction**:
One control command sent by a control client and the matching response from riscsi-server.
_Avoid_: control event, RPC (as the protocol name)

**Control turn**:
The exclusive hold during which one control command is applied. Connections are accepted concurrently and serialize only here.
_Avoid_: control lock (as the domain name), Control connection exclusivity

**Control message**:
One JSON object on the control stream.
_Avoid_: PDU (iSCSI), RPC call (as the type name)

**Control protocol schema id**:
The compatibility token negotiated at control-stream initiation, identifying the control message schema rather than the build.
_Avoid_: version hash, git commit, crate version (as the wire gate)

**Show output format**:
How `riscsi-cmd` prints gathered state: `json-line`, one compact JSON document per line for scripts; `json-indented`, the same document indented for people; or `toml`.
_Avoid_: yaml, human-readable, json

**Config document**:
The stacked TOML description of desired daemon settings, portals, Block Devices, Targets, and LUNs. Only `riscsi-cmd` reads it.
_Avoid_: control script, command list (as the TOML model)

**Config stacking**:
Combining Config documents in order into one, where a later document wins for the same key.
_Avoid_: overlay (the QCOW2 Layer), merge (for combining documents)

**Config directory**:
A directory whose `.toml` files are Config documents, stacked in name order.
_Avoid_: drop-in, include directory

**Config merge**:
Applying the Config document to a live riscsi-server: adding and changing what it names, and leaving the rest.
_Avoid_: sync, apply, reconcile (as the operation name)

### Runtimes and threads

**Main runtime**:
The process's single-threaded async runtime on the main thread, which handles control, portals, login, and Discovery Sessions.
_Avoid_: main Tokio multi-thread runtime

**Main wake**:
The signal that requests orderly process shutdown (Close all).
_Avoid_: Pass, events FD, eventfd (as the preferred name)

**Target thread**:
The one OS thread that owns a running Target and its IORing. That Target's Normal Sessions run on it, and every Medium transfer is driven from it; its I/O workers issue the kernel side of flushes and unmaps.
_Avoid_: Ring runner, worker, ring thread, executor

**I/O worker**:
A kernel thread of one Target's IORing that issues a flush, an unmap, or a medium read or write the kernel cannot start at once, for the Target thread, which still finishes the operation. A Target's own setting caps how many run at once.
_Avoid_: io-wq worker, `iou-wrk` thread, worker thread

**Target command**:
A request from Main that one Target apply or answer: a LUN or Connection change, a query, or close.
_Avoid_: Control message, Control transaction

**Inbox wake**:
The signal that tells a Target thread that a Target command is queued.
_Avoid_: Token, Notice

**Kick**:
The signal that tells one Connection's turn, or the Background turn, on a Target thread that a command held on it may go on.
_Avoid_: Inbox wake, Main wake

**Turn**:
One pass of the Target thread over one Connection, or over the Background operations, that takes one thing that has ended or may go on, and acts on it.
_Avoid_: tick, iteration, wakeup, Ring task (which takes one turn after another)

**Background turn**:
A turn that serves the Background operations no Connection owns.
_Avoid_: LU thread, worker

### Network and portals

**Network Portal**:
A target-side listen endpoint identified by IP address and TCP port. Existing on the server means listening.
_Avoid_: listen socket (as the domain name), portal endpoint, TPGT (as portal identity), configured-but-down portal, host name (as portal identity)

**Running portal**:
A Network Portal's listen entry on Main, which accepts TCP connections until it is destroyed.
_Avoid_: Portal accept task, PortalRuntime, client (when a Login task, Connection, or Session is meant)

**Portal interface**:
The network interface a Network Portal is bound to, if it names one. The portal then accepts only Connections that arrive on that interface. It is not part of the portal's identity.
_Avoid_: portal device, bound device, interface (as part of the portal key)

**TCP keepalive**:
TCP probes the kernel sends on an idle connection accepted through a Network Portal, set per Network Portal, which close the connection when the peer stops answering. It works below iSCSI, from accept on, so it also covers logins and Discovery Sessions; unlike a NOP-In ping, the initiator's iSCSI layer never sees it.
_Avoid_: NOP-In ping, keepalive (alone), heartbeat

**TCP user timeout**:
The per-Network Portal bound on how long data sent on an accepted connection may stay unacknowledged before the kernel closes it. When set, it also replaces the TCP keepalive probe count in deciding that an idle peer is gone.
_Avoid_: tcp_retries2 (the host-wide retransmission limit it overrides for these connections), Login timeout

**Portal Group**:
A part of one Target: a set of Network Portals that together form one SCSI target port for that Target, through which a Session's Connections may span. A Target is reachable only through its own Portal Groups, and a Network Portal is in at most one Portal Group of a Target, though it may be in a Portal Group of each of several Targets. A Target that names none has one, which holds every Running portal.
_Avoid_: multipath group, portal set, portal tag (as a property of a Network Portal)

**Target Portal Group Tag (TPGT)**:
The 16-bit identifier of a Portal Group within its Target. It is unique within the Target only: another Target may use the same tag for another Portal Group. The Portal Group a Target has when it names none has tag `1`.
_Avoid_: portal ID, listen-port tag

### Login

**Login Phase**:
The RFC 7143 period of Login Request and Response exchanges before a Session enters Full Feature Phase.
_Avoid_: login path, Full Feature Phase (as a login-negotiation stage)

**Security stage**:
The optional first stage of the Login Phase, where the two sides choose an AuthMethod and authenticate.
_Avoid_: SecurityNegotiation, auth phase, secneg

**Operational stage**:
The stage of the Login Phase where the two sides negotiate the operational login keys, before Full Feature Phase.
_Avoid_: LoginOperationalNegotiation, opneg, parameter negotiation

**Any-Stage key**:
A login key RFC 7143 section 13 allows in both the Security stage and the Operational stage, such as InitiatorName or TargetName. Every other login key belongs to one stage.
_Avoid_: identity key, common key

**Login path**:
The work a Login task owns, from its spawn until it returns a Login completion. It contains the Login Phase.
_Avoid_: Login Phase, portal accept, Full Feature Phase

**Login task**:
A short-lived Main-runtime task that owns the login path for one accepted TCP socket.
_Avoid_: Connection task

**Login timeout**:
The server-wide bound on how long one Login task may run. It is not a per-PDU timer and not a Full Feature Phase timeout.
_Avoid_: login idle timeout, session timeout, connection timeout

**Login completion**:
The Login task's outcome: Failed, or success naming a Session kind ready for Full Feature Phase.
_Avoid_: Full Feature Phase result, FFP result

**Login refusal**:
A Login Response with a non-zero Status-Class, which ends the login.
_Avoid_: login reject (a Reject is another PDU), login failure

**Negotiation sequence**:
The Login or Text Requests and Responses that negotiate keys together: in Full Feature Phase, those that share one ITT, up to the Response with the F bit set. Each side declares a key once per sequence.
_Avoid_: text exchange (in RFC 7143, one Request and its Response)

**Rejected key**:
A login or text key the Target answers with the value `Reject`. The key keeps its default and the negotiation goes on. It is neither a Reject PDU nor a Login refusal.
_Avoid_: key reject, refused key

**Login close**:
The end of a login that the Target closes the Connection on without a Login Response, for a PDU it cannot answer.
_Avoid_: login abort, dropped login

**Target offer**:
A login key the Target proposes in a leading login because the initiator left it out.
_Avoid_: unprompted key, Target-initiated negotiation

**AuthMethod**:
The iSCSI login key naming the authentication method: `CHAP` or `None` in riscsi.
_Avoid_: ACL

**Initiator ACL**:
A Target's setting naming the InitiatorNames it authorizes to log in to it and to see it in SendTargets, or `any`. An empty ACL authorizes nobody. It is not the SPC-3 access control list set by ACCESS CONTROL OUT, which riscsi does not implement.
_Avoid_: allow list, whitelist, initiator group, binding

**CHAP name**:
The name a party sends as `CHAP_N` in a CHAP exchange. It defaults to the InitiatorName or the TargetName, and may differ from it.
_Avoid_: CHAP user, username

**Initiator credential**:
The CHAP name and secret held for one InitiatorName, by a Target for an entry of its Initiator ACL or by the daemon for Discovery. A login from that InitiatorName, to that Target or to Discovery, must authenticate with CHAP.
_Avoid_: account, incoming user, password

**Target credential**:
The CHAP name and secret the Target side answers target authentication with: one per Target, and one for Discovery.
_Avoid_: mutual credential, outgoing user, reverse CHAP

**Discovery credential**:
The Initiator credential the daemon holds for one InitiatorName, which Discovery logins from it authenticate with. It is bound to no Target.
_Avoid_: discovery account, discovery user

**Discovery Target credential**:
The one Target credential that Discovery logins answer target authentication with.
_Avoid_: discovery mutual credential

### Sessions and nexuses

**Session**:
An iSCSI session, either Normal or Discovery, made up of one or more Connections (a Discovery Session has exactly one). A Normal Session is the relationship between an initiator (InitiatorName + ISID) and a Target portal group (TargetName + TPGT).
_Avoid_: connection (for the session itself)

**SessionType**:
The iSCSI login key that selects the Session kind. Omitted means Normal.
_Avoid_: Session kind (the classification; this is the wire key)

**Discovery Session task**:
A Main-runtime task that owns one Discovery Session's Connection for SendTargets and Logout.
_Avoid_: Login task, Connection task

**Unnamed Discovery Session**:
A Discovery Session whose login carried no TargetName. It is identified by its InitiatorName, ISID and TargetAddress.
_Avoid_: anonymous Discovery Session, portal Session

**Named Discovery Session**:
A Discovery Session whose login carried a TargetName. It shares the rule of one Session per InitiatorName and ISID with that Target's Normal Sessions.
_Avoid_: Target Discovery Session

**TargetAddress**:
The IP address and TCP port at which an initiator reached the server: the local address of its Connection. A wildcard Network Portal serves several.
_Avoid_: Network Portal (as the address of one Connection), portal address

**TSIH**:
The Target Session Identifying Handle, assigned on the last success Login Response of a new Session, Normal or Discovery. A later login names it to reach that Session.
_Avoid_: session id, ISID (initiator-side)

**SendTargets**:
The iSCSI Text key used on a Discovery Session to list Targets and their Network Portal addresses, and on a Normal Session to list its own Target only. It is not a SCSI command.
_Avoid_: REPORT LUNS

**Connection**:
A single TCP connection that belongs to a Session, identified within it by a Connection ID (CID). The Target addresses it by that Session's TSIH plus the CID.
_Avoid_: session, portal

**Leading Connection**:
The Connection whose login created its Session. Session-wide login keys are negotiated on it alone.
_Avoid_: first Connection, primary Connection

**Connection reinstatement**:
A login whose CID is live on its Session replaces that Connection. The old Connection ends, with its tasks, before the new one completes its login, and the Session stays through the swap. It is the only login a live Discovery Session takes.
_Avoid_: reconnect, connection recovery, session reinstatement

**Session reinstatement**:
A leading login whose InitiatorName and ISID are those of a live Session replaces that Session: a Normal Session on the same Target, or an Unnamed Discovery Session at the same TargetAddress. The old Session ends, with its Connections and their tasks, before the new one completes its login, and the new Session has a new TSIH. A new Normal Session is a new I_T Nexus.
_Avoid_: reconnect, session recovery, session continuation, Connection reinstatement

**Session closure**:
The end of a Session that a close-session Logout, a TARGET COLD RESET, a Session reinstatement or a Session-ending fault starts. From its start no login joins the Session, and it goes with its last Connection.
_Avoid_: ending Session, Session logout

**Session-ending fault**:
A PDU from the initiator that ends its whole Session, not only the Connection that carried it: a format error, a header field with illegal contents or fields that contradict each other (RFC 7143 7.7), or a Data-Out whose DataSN leaves a gap in its Burst. Every Connection of the Session closes for it.
_Avoid_: format error (for the whole class), session recovery, connection fault

**Command window**:
The range of CmdSN values, from ExpCmdSN to MaxCmdSN, in which a Session may send non-immediate commands. It belongs to the Session, not to one of its Connections. It holds as many commands as the Target has task slots, less the Session's non-immediate commands in flight. A command, immediate or not, is in flight from its admission until its status, or the response that aborts it, goes on the socket. The window is closed when MaxCmdSN is ExpCmdSN - 1.
_Avoid_: queue depth, Task queue length

**CmdSN gap**:
A CmdSN from ExpCmdSN on that has not come while a later one has. What came ahead of it is held on its Session until the gap fills, or until ABORT TASK with that RefCmdSN counts it as received.
_Avoid_: hole, out-of-order command, lost command

**Window update**:
A NOP-In with both tags reserved that carries a MaxCmdSN no other PDU will carry. It asks for no answer and takes no StatSN.
_Avoid_: window-update ping, unsolicited NOP-In

**Connection PDU buffers**:
The three Buffer regions one Connection owns for Normal Session PDU I/O: a header region, a data-segment region and a receive region.
_Avoid_: Target-wide shared PDU buffer pool, IoBuf, BufferedIO, login scratch buffers

**Receive buffer**:
The one buffer a Connection's PDUs arrive in, several at a time, before each is taken in order.
_Avoid_: header read, header buffer, read buffer

**PDU transfer**:
One direction of Normal Session PDU bytes on a Connection. A Connection has at most one incoming and one outgoing at a time.
_Avoid_: iSCSI task, medium read, medium write

**Transmit queue**:
The PDUs one Connection has ready to send and waiting for its socket, first ready, first sent. A status behind a Response Fence waits there while what follows it passes, and one command's Data-In and status leave it together.
_Avoid_: held slot, send buffer, side PDU (for a queued response)

**Send batch**:
The PDUs of one Connection that go on its socket together, in one send. Each takes its sequence numbers as it joins, and from then on it counts as on the socket: nothing goes ahead of it or drops it.
_Avoid_: pass, transmit batch, cork

**Zero-copy send**:
A send of a read's data straight from its IoBuf, which the kernel does not copy and keeps until the initiator has acknowledged the bytes.
_Avoid_: ZC, MSG_ZEROCOPY, pinned send

**I_T Nexus**:
The SCSI relationship embodied by a Normal Session. Discovery Sessions have none.
_Avoid_: treating Discovery as an I_T Nexus

**Initiator port**:
The SCSI initiator port of a Normal Session, named `InitiatorName,i,0x<ISID>`. Each Session it logs in through one Target port, one after another, is an I_T Nexus between the same two ports.
_Avoid_: initiator (for the port), I_T Nexus (for the port pair)

**Target port**:
The SCSI target port that one of a Target's Portal Groups forms, named `TargetName,t,0x<TPGT>`. A Target has one per Portal Group, and every Target port of a Target offers the same LUNs.
_Avoid_: Network Portal, TargetAddress

**I_T_L Nexus**:
The relationship between one Normal Session and one configured LUN, for the overlap of those lifetimes.
_Avoid_: session (when only one LUN is meant), the task queue

**I_T_L_Q Nexus**:
One in-flight SCSI task: an I_T_L Nexus plus the Initiator Task Tag.
_Avoid_: a lookup index beside the task

**Initiator Task Tag (ITT)**:
The initiator-assigned tag of one I_T_L_Q Nexus, unique among outstanding tasks of that I_T Nexus.
_Avoid_: the Target task-slot index

**iSCSI task**:
The I_T_L_Q Nexus while it occupies a slot of the Target's task queue.
_Avoid_: thread, future (as the domain name), Connection

**Task queue length**:
Server-wide capacity for how many concurrent iSCSI tasks one Target may hold. It is also how many commands the Command window of each of its Sessions holds.
_Avoid_: queue depth, MaxConnections

**Max TCP connections**:
Server-wide capacity for how many concurrent Normal Session Connections one Target may hold.
_Avoid_: MaxConnections, MaxSessions

**Max burst length**:
A Target's own setting, fixed when the Target is added: the largest MaxBurstLength its logins agree on. Rounded up to whole logical blocks, it is the most data one command may carry.
_Avoid_: MaxBurstLength (the negotiated key), maximum transfer length

**Maximum transfer length**:
What a logical unit reports in Block Limits as the most logical blocks one READ, WRITE, VERIFY, WRITE AND VERIFY or ORWRITE may name: its Target's Max burst length rounded up to whole logical blocks. A command naming more is refused, whatever its Expected Data Transfer Length.
_Avoid_: Max burst length, MaxBurstLength

**Task Management Function**:
A request to the task manager, carried in its own iSCSI PDU, that acts on tasks rather than on blocks. ABORT TASK ends one iSCSI task, ABORT TASK SET ends every task of one Session on a logical unit, CLEAR TASK SET ends every task in a Task Set, LOGICAL UNIT RESET ends every task on a logical unit and leaves a reset condition on each of its I_T_L Nexuses, TARGET WARM RESET does a LOGICAL UNIT RESET on every logical unit of the Target, TARGET COLD RESET ends every Session of the Target, as a power-on would, and TASK REASSIGN moves one task's Connection allegiance to the Connection it arrives on.
_Avoid_: CDB, Abort (the IORing operation)

**Connection allegiance**:
The Connection of its Session that carries a task's exchanges, from its command to its status. TASK REASSIGN moves it to another Connection after the first one is logged out for recovery.
_Avoid_: connection binding, task migration

**Response Fence**:
The rule that a response is sent after what precedes it has been acknowledged, and that further status on the logical units it covers waits for its own acknowledgement.
_Avoid_: barrier, the wait on ExpStatSN alone

**Task Set**:
The tasks of one logical unit that the TST field of the Control mode page groups together. riscsi reports TST=000, so a logical unit has one Task Set, shared by every Session.
_Avoid_: the task queue, a per-Target set

**Task attribute**:
The place a command asks for among the tasks of its Task Set: SIMPLE, ORDERED or HEAD OF QUEUE. An ORDERED command waits for every older task, a SIMPLE one for the older ORDERED and HEAD OF QUEUE tasks, and a HEAD OF QUEUE one for none. An untagged command is SIMPLE.
_Avoid_: priority, tag, queue type

**Restricted reordering**:
The rule that the commands of one Session leave the medium, and read it, as if they had run in the order they were admitted. A command waits for an older command of its Session when their LBAs overlap and either one writes. It is what QAM=0 in the Control mode page promises.
_Avoid_: ordered queueing, serialization, write barrier

**Third-party Session**:
A Normal Session that loses a task to a Task Management Function, or to a PERSISTENT RESERVE OUT PREEMPT AND ABORT, issued on another Session. Two Sessions from one initiator are third parties to each other.
_Avoid_: other initiator, foreign Session

**Task Set Full (QUEUE FULL)**:
SCSI status `0x28`, returned when the Target refuses to admit a new SCSI command for lack of a slot or buffer.
_Avoid_: dropping the TCP Connection, Busy (0x08)

### PDUs

**BHS (Basic Header Segment)**:
The fixed 48-byte header of an iSCSI PDU.
_Avoid_: BSH, header buffer

**AHS (Additional Header Segment)**:
Optional header segments between the BHS and the Header-Digest. riscsi does not accept them.
_Avoid_: ASH

**Data Segment**:
The variable-length payload of an iSCSI PDU, padded to four bytes on the wire.
_Avoid_: CDB

**CDB**:
The SCSI Command Descriptor Block, carried in the BHS of a SCSI Command PDU.
_Avoid_: Data Segment

**Header-Digest / Data-Digest**:
The optional 4-byte CRC32C trailers on a Full Feature Phase PDU, present when the matching login key selected `CRC32C`.
_Avoid_: HeaderDigest / DataDigest (those are the login keys)

**Reject**:
The PDU a target sends to refuse another PDU, carrying that PDU's header and a reason. The refused PDU is discarded, and a refused command leaves its CmdSN unused. Not the `Reject` value that answers one key in a negotiation.
_Avoid_: CHECK CONDITION, login reject

**Initiator ping**:
A NOP-Out with a real Initiator Task Tag, which asks the Target for a NOP-In response.
_Avoid_: NOP-Out ping (the NOP-Out that answers a NOP-In ping is not one)

**NOP-In ping**:
A Target-originated NOP-In that asks the initiator to answer with a NOP-Out.
_Avoid_: keepalive, TCP keepalive, NOP-In response

**NOP-In response**:
A Target NOP-In that answers an Initiator ping.
_Avoid_: NOP-In ping

**Quiet Connection**:
A Normal Connection on which no send or receive has completed for a while, whatever it is doing: an idle Connection is one kind, and so is one waiting for the rest of a PDU, for Data-Out, or for a send the initiator does not take.
_Avoid_: idle (alone), stalled, stuck

**NOP idle interval**:
The number of whole seconds, set per Network Portal, that a Normal Connection accepted through it may stay quiet before a NOP-In ping. Zero means no pings.
_Avoid_: NopIn interval, NOP send interval, TCP keepalive interval, nopin timeout

**NOP response timeout**:
The number of whole seconds, set per Network Portal, that an unanswered NOP-In ping on a Normal Connection accepted through it may wait while the Connection stays quiet, and that each wait of a Response Fence it holds may last, whichever portal the Session's other Connections came through.
_Avoid_: NopIn response timeout, Login timeout, Time2Wait, Time2Retain

### Login keys

**ErrorRecoveryLevel (ERL)**:
The login key selecting recovery capability. riscsi supports level 0.
_Avoid_: TCP keepalive

**HeaderDigest / DataDigest**:
The login keys selecting integrity digests: `None` or `CRC32C`.
_Avoid_: TCP checksum

**MaxConnections**:
The login key capping TCP Connections per Session. riscsi offers its Max TCP connections, and the smaller of both sides holds.
_Avoid_: MaxSessions, Max TCP connections

**InitialR2T**:
The login key controlling whether the target must issue R2T before Data-Out. riscsi negotiates `Yes`.
_Avoid_: ImmediateData

**ImmediateData**:
The login key controlling whether a command PDU may carry Immediate data. riscsi agrees Yes when the initiator offers Yes and the Target allows it.
_Avoid_: FirstBurstLength, Immediate data (the bytes)

**FirstBurstLength / MaxBurstLength**:
The login keys limiting unsolicited and per-R2T or Data-In burst sizes.
_Avoid_: MaxRecvDataSegmentLength

**Immediate data**:
The first bytes of a command's Data-Out, carried in the data segment of its SCSI Command PDU from buffer offset 0, before any R2T.
_Avoid_: unsolicited Data-Out, ImmediateData (the key)

**Burst**:
One iSCSI sequence of a command's data: the Data-Out PDUs that answer one R2T, or a run of Data-In PDUs. The F bit ends it, not its last byte. MaxBurstLength caps its bytes, and a command may take several.
_Avoid_: sequence (an Uninterrupted sequence is a SCSI term), chunk, transfer

**MaxRecvDataSegmentLength (MRDSL)**:
The login key declaring the largest data segment a side can receive in one PDU.
_Avoid_: MaxBurstLength

**DataPDUInOrder / DataSequenceInOrder**:
The login keys requiring in-order data PDUs and sequences. riscsi negotiates `Yes` for both.
_Avoid_: ERL

### Storage and SCSI addressing

**Block Device**:
A named storage object in the control plane. Applying one opens its image under the server instance. Any number of LUNs may reference a Raw File or a Host Block Device. One LUN may reference a QCOW2 image. No two Block Devices hold one file, or one host block special file, when either of them writes it.
_Avoid_: Block, block (use `block_device`), backing store, device file, disk image (for the runtime object), exclusive bind

**Raw File**:
A Block Device backend whose medium is a regular host file containing an unformatted byte image.
_Avoid_: raw, file

**Host Block Device**:
A Block Device backend whose medium is a host block special file: a disk, partition, NVMe namespace, or device-mapper volume. riscsi-server holds it exclusively while the Block Device exists.
_Avoid_: raw device, raw block device, disk, device file

**QCOW2**:
A disk image format supporting sparse allocation and differencing, exposed as a Block Device backend.
_Avoid_: qcow, raw

**Overlay**:
The QCOW2 file a QCOW2 Block Device names, at the top of its Layers. Guest writes land in it.
_Avoid_: top image, active image, child, qcow image

**Backing file**:
A local file in QCOW2 or raw format below the Overlay, named inside the Layer above it, that supplies the Clusters no Layer above it holds. It is never written, and it is not a Block Device.
_Avoid_: parent, backing store, backing disk, remote backing file, Raw File (for a raw-format backing file)

**Backing format**:
The format, QCOW2 or raw, that a Layer records for the Backing file it names.
_Avoid_: backing type, backing kind, backing_fmt

**Backing format guess**:
A Backing format taken from the extension of the Backing file's name, as the Layer above writes it, for a Layer that records none.
_Avoid_: probe, format detection, autodetection

**Layer**:
The Overlay or one of its Backing files, numbered from 0 at the Overlay downwards.
_Avoid_: parent, level, chain member, image (for one file of the chain)

**Cluster**:
The unit in which a QCOW2 file maps guest bytes to its own bytes, a power of two fixed per file. Layers may differ in cluster size.
_Avoid_: block, logical block, sector, page

**Copy-up**:
Filling the rest of a newly allocated Overlay Cluster from the Layers below when a write covers only part of it.
_Avoid_: copy-on-write (for the whole format), COW, promotion

**Metadata cache**:
The L2 tables of every Layer and the refcount blocks of the Overlay that a QCOW2 Block Device holds in memory, up to sizes set per Block Device. The rest stays on disk until it is needed.
_Avoid_: table cache, metadata buffer

**Logical block size**:
The SCSI block length in bytes for a Block Device and its bound LUNs.
_Avoid_: sector size, Cluster size

**Physical block size**:
The unit in bytes that a Block Device's medium writes whole, which its bound LUNs report so that an initiator aligns writes to it. It is the Logical block size times a power of two, and equals the Logical block size when nothing larger is known.
_Avoid_: physical sector size, Cluster size, lbppbe, exponent

**IoBuf**:
A checkout of one medium buffer of a BufferedIO, large enough for one command.
_Avoid_: UserBuffer, IoBuffer, ad hoc checkout

**BufferedIO**:
A Target's binding of one Block Device: its medium region, its scratch region if it has one, and the Target's own open handles on the device's files. Every LUN on that Target that binds the device shares it.
_Avoid_: descriptor, descriptor cache, treating this as the control-plane Block Device

**Spare IoBuf**:
An IoBuf of a BufferedIO beyond those its Target's commands need. Zero-copy sends hold no more IoBufs than there are spare ones.
_Avoid_: extra slot, zero-copy buffer, reserve

**Scratch region**:
The Buffer region of a BufferedIO that holds image metadata and partial clusters on their way to and from the medium, one cluster per buffer. Only a QCOW2 Block Device has one.
_Avoid_: medium region, bounce buffer, IoBuf

**Orphaned medium region**:
A medium region whose Block Device has unbound while some of its buffers are still out. It belongs to no BufferedIO, and it goes when its last buffer comes back.
_Avoid_: leaked region, zombie region, deferred unbind

**Medium transfer**:
One read, write, flush or unmap of a Block Device's medium on behalf of a SCSI command. The command's task owns it and drives it one IORing operation at a time until it finishes.
_Avoid_: PDU transfer, medium range, active transfer

**Export**:
A fixed data LUN and the Block Device that only it binds, made together in one Control transaction under a generated name and removed together in one.
_Avoid_: share, volume, mapping

**LUN**:
A Logical Unit on a Target, identified by a LUN number within that Target. It may be unbound or bound to one Block Device.
_Avoid_: device, volume, logicalunit

**Missing LUN**:
A LUN number that names no LUN on its Target.
_Avoid_: non-existing LUN, unbound LUN

**Administrative LUN**:
LUN 0, always present on a Target for SCSI administration. It never binds a Block Device.
_Avoid_: LUN 0 data disk

**Logical unit SCSI name**:
The RFC 7143 name of one LUN: the Target iSCSI Name, `,L,0x`, and sixteen hexadecimal digits of the LUN number.
_Avoid_: scsi_sn, scsi_id, tid

**LU designator**:
The short vendor specific identifier of a data LUN in its Device Identification page, derived from its Logical unit SCSI name.
_Avoid_: NAA, WWN, WWID

**Copy manager**:
The part of a data LU that carries out an EXTENDED COPY it receives, between the data LUs of its Target.
_Avoid_: XCOPY engine, copy offload

**Copy target**:
A data LU that an EXTENDED COPY reads from or writes to, named by its LU designator. The copy manager's own LU may be one.
_Avoid_: copy LUN, source LUN, CSCD

**List identifier**:
The number an initiator gives one EXTENDED COPY, unique among its copies running on one LU, and by which it asks for that copy's results.
_Avoid_: copy ID, task tag

**Copy results**:
What the copy manager keeps of a copy for the I_T_L that sent it: its progress, and how it ended. RECEIVE COPY RESULTS reads them.
_Avoid_: copy status (one service action's data), held data

### Ring I/O

**IORing**:
One io_uring instance owned and driven by the thread that created it, with Buffer regions registered on it.
_Avoid_: URing runtime, ring driver, io_uring (as the riscsi object name)

**Ring task**:
A future that one IORing polls on the thread that owns it, until it finishes.
_Avoid_: iSCSI task, SCSI task, Login task

**Buffer**:
One member of a Buffer region, held at any moment by its region, by the caller that checked it out, or by the IORing operation it was handed to. One read or write holds exactly one buffer, and one send holds the buffer of each of its ranges.
_Avoid_: buffer handle, buffer parts

**Buffer region**:
A set of equal-sized, aligned buffers registered with one IORing as a whole.
_Avoid_: buffer group, lazily grown pool, registered buffer table

**OpId**:
The ring's identity of one in-flight IORing operation.
_Avoid_: user_data, CQE

**Abort**:
A request to stop one in-flight IORing operation. The operation still ends in a Ring event.
_Avoid_: cancel, CQE

**Ring event**:
The completion of one IORing operation, with its outcome and the buffers it held, if any.
_Avoid_: CQE, handler callback

### Nodes and names

**Target**:
An iSCSI target node configured in riscsi, identified solely by its iSCSI Name. A running Target is the live embodiment of that node, with one Target thread.
_Avoid_: tid, target id, local name (as identity)

**iSCSI Name**:
The worldwide unique name of an iSCSI initiator or target node, in IQN, EUI, or NAA form.
_Avoid_: IQN (as if it were the only form)

### SCSI

**INQUIRY**:
A SCSI command that returns identification data for a logical unit, including Vital Product Data when EVPD is set.
_Avoid_: VPD request

**Vital Product Data (VPD)**:
INQUIRY pages selected by page code when EVPD=1.
_Avoid_: standard inquiry payload

**Standard INQUIRY data**:
The identification data INQUIRY returns when EVPD=0: the device type, the SPC level it follows, vendor, product and revision, and its version descriptors.
_Avoid_: inquiry page 0

**Version descriptor**:
A code in standard INQUIRY data that names one standard the logical unit claims to follow, such as SAM-3, iSCSI, SPC-3 or SBC-3.
_Avoid_: version (the VERSION field names only the SPC level)

**TEST UNIT READY**:
A SCSI command that reports through status and sense whether a logical unit is ready for medium access.
_Avoid_: ping

**REPORT LUNS**:
A SCSI command that returns the LUN numbers an I_T Nexus can reach on a Target.
_Avoid_: SendTargets

**Autosense**:
Sense data carried in the same response as a CHECK CONDITION status. The sense is cleared once it is returned.
_Avoid_: pending sense

**REQUEST SENSE**:
A SCSI command that returns sense data describing the present state of a logical unit, with GOOD status.
_Avoid_: reading the sense of the last command

**CONTROL byte**:
The last byte of a CDB. Its NACA bit asks for an ACA should the command end in CHECK CONDITION, and its LINK bit links the command to the next one.
_Avoid_: control field, flags byte

**ACA**:
A condition of a logical unit that a CHECK CONDITION on a command with NACA=1 sets up, and that holds back every task without the ACA attribute until it is cleared, as by CLEAR ACA. riscsi never sets one up.
_Avoid_: CA, contingent allegiance

**Unit Attention**:
A condition held per I_T_L Nexus that tells an initiator something changed on the logical unit without its asking. It persists until reported or cleared.
_Avoid_: Autosense, Asynchronous Message

**Background operation**:
Work a command started that runs on after its status went out, such as the flush after a START STOP UNIT or SYNCHRONIZE CACHE, or a FORMAT UNIT, with IMMED=1. It is no task of the Task Set.
_Avoid_: background task, detached command

**Deferred error**:
A condition held per I_T_L Nexus that reports the failure of work a command left running after it returned GOOD. It persists until reported.
_Avoid_: unit attention, Autosense

**Mode page**:
A named group of device parameters, read with MODE SENSE and written with MODE SELECT.
_Avoid_: VPD page

**MODE SENSE (6/10)**:
SCSI commands that return mode pages, and a block descriptor when the LUN has a medium.
_Avoid_: READ CAPACITY

**MODE SELECT (6/10)**:
SCSI commands that send mode pages to a logical unit, which refuses any value that is not changeable.
_Avoid_: lun add

**Write cache enable (WCE)**:
The Caching mode page bit saying that a write may complete before its data is on stable storage.
_Avoid_: FUA

**SYNCHRONIZE CACHE (10/16)**:
SCSI commands that put completed writes on stable storage: before status, or after it with IMMED=1.
_Avoid_: fsync

**Writeback error**:
A failure of the host to put on stable storage data that completed writes left in its cache, which the host reports to one flush only. Every I_T_L Nexus of the Block Device that began before it reports it once, and so does each Target's binding of the Block Device when it unbinds.
_Avoid_: lost medium, deferred error, fsync error

**READ CAPACITY (10)**:
A SCSI command that returns the last logical block address and the logical block length of a bound data LUN.
_Avoid_: MODE SENSE block descriptor

**READ CAPACITY (16)**:
READ CAPACITY with a 64-bit last logical block address, which also reports whether the LUN deallocates LBAs.
_Avoid_: MODE SENSE block descriptor

**READ (6/10/12/16)**:
SCSI commands that read logical blocks from a LUN.
_Avoid_: iSCSI Data-In

**WRITE (6/10/12/16)**:
SCSI commands that write logical blocks to a LUN.
_Avoid_: iSCSI Data-Out

**VERIFY (10/12/16)**:
SCSI commands that read logical blocks and return none of them, and with BYTCHK compare them with Data-Out.
_Avoid_: WRITE AND VERIFY, READ

**WRITE AND VERIFY (10/12/16)**:
SCSI commands that write logical blocks, put them on stable storage, and with BYTCHK compare them with what reads back.
_Avoid_: VERIFY, COMPARE AND WRITE

**Expected Data Transfer Length**:
The byte count a SCSI Command declares for that command. When it differs from the SCSI-Presented Data Transfer Length, the target reports a residual.
_Avoid_: EDTL, CDB transfer length

**SCSI-Presented Data Transfer Length**:
The byte count a command's CDB asks to transfer: the blocks it names times the logical block length for READ, WRITE, WRITE AND VERIFY and ORWRITE, twice that for COMPARE AND WRITE, one block for WRITE SAME (none with NDOB), the parameter list length for UNMAP, and the parameter list header for FORMAT UNIT with FMTDATA (none without).
_Avoid_: SPDTL, CDB transfer length, SCSI-presented length

**UNMAP**:
A SCSI command that requests deallocation of LBA ranges.
_Avoid_: DELETE LUN, discard (as the SCSI command name)

**Provisioning**:
The Block Device option that makes its LUNs thin-provisioned or fully provisioned.
_Avoid_: discard, thin_provisioning

**Punch**:
To give the host back the space under a deallocated range, leaving the file's length as it is.
_Avoid_: trim, shrink, discard, hole-punch (as a noun)

**Read-only Block Device**:
A Block Device whose medium riscsi-server never alters. Every LUN that binds it is write protected.
_Avoid_: read-only LUN, readonly, ro, write-protected Block Device

**Write protection**:
The state of a logical unit that refuses every command that would alter its medium, reported to initiators with the WP bit.
_Avoid_: read-only mode, protected LU, SWP (for this)

**Thin-provisioned logical unit**:
A logical unit that can deallocate LBAs.
_Avoid_: sparse file, thin LUN

**Fully provisioned logical unit**:
A logical unit that keeps every LBA mapped, so it never deallocates one.
_Avoid_: thick LUN, preallocated

**Deallocated LBA**:
An LBA that is not mapped to stored data. A read of it returns zeros.
_Avoid_: anchored LBA, hole

**Mapped LBA**:
An LBA that is mapped to stored data, its own or a Backing file's. A read of it returns that data.
_Avoid_: allocated block, written LBA

**GET LBA STATUS**:
A SCSI command that reports, extent by extent from a starting LBA, whether LBAs are mapped or deallocated.
_Avoid_: block status, SEEK_HOLE

**FORMAT UNIT**:
A SCSI command that reinitializes a logical unit so that every LBA reads as zeros.
_Avoid_: mkfs, SANITIZE

**Format corrupt**:
The condition of a logical unit whose format failed or was aborted, which refuses block access and TEST UNIT READY until a format succeeds.
_Avoid_: dirty image

**START STOP UNIT**:
A SCSI command that moves a logical unit into or out of the Stopped power condition, and that ejects or loads a Removable medium.
_Avoid_: spin down

**Stopped power condition**:
The condition of a logical unit that refuses TEST UNIT READY and block access until a start. It belongs to the logical unit, so it reaches every I_T_L Nexus.
_Avoid_: offline, unbound

**Fixed medium**:
A medium that cannot be removed, as a data LUN has unless it was created removable. An unbound LUN has no medium, not an ejected one.
_Avoid_: removable medium (for this)

**Removable medium**:
The medium of a data LUN created removable, which reports RMB=1, bound or not.
_Avoid_: hot-plug disk, Fixed medium

**Ejected medium**:
A Removable medium an initiator took out with START STOP UNIT. Its LUN keeps the Block Device, and a load puts the same medium back.
_Avoid_: unbound, removed medium, Stopped power condition

**Lost medium**:
The medium of a Block Device whose host storage is gone or can no longer be reached, as when its disk is removed or the filesystem that holds its file shuts down, which every LUN binding it reports as not present until the Block Device is destroyed.
_Avoid_: offline, failed device, dead disk, Ejected medium

**Capacity rescan**:
Reading a Block Device's capacity again after its host storage was grown or shrunk, so that every LUN binding it serves the new capacity and tells its initiators.
_Avoid_: resize, refresh, reload, rediscover

**PREVENT ALLOW MEDIUM REMOVAL**:
A SCSI command that starts or ends a Medium removal prevention.
_Avoid_: reservation

**Medium removal prevention**:
The hold one I_T_L Nexus places on the medium of a logical unit. While any exists, `lun destroy`, `lun remove_medium` and an eject are refused, unless the medium is lost.
_Avoid_: reservation, LUN lock

**PERSISTENT RESERVE IN / OUT**:
SCSI commands that read and change the Registrations and the Persistent reservation of a logical unit.
_Avoid_: RESERVE (6), PREVENT ALLOW MEDIUM REMOVAL

**RESERVE / RELEASE**:
The obsolete SPC-2 commands, in (6) and (10) forms, that reserve a whole logical unit for one I_T Nexus. riscsi does not run them.
_Avoid_: Persistent reservation, PERSISTENT RESERVE OUT RESERVE

**SANITIZE**:
The SCSI command that erases a logical unit so that none of its data can be recovered, from the medium or from any cache. riscsi does not run it.
_Avoid_: FORMAT UNIT, secure erase, wipe

**Registration**:
The Reservation key that one I_T nexus holds on one LUN: an Initiator port through one Target port. It belongs to the LUN, not to its Block Device, and outlives the Sessions between those ports.
_Avoid_: reservation, Medium removal prevention, Session state

**Reservation key**:
The eight-byte value an initiator registers on a LUN. Zero is no key.
_Avoid_: ISID, Initiator Task Tag

**Persistent reservation**:
The one hold of a LUN, of one of six types, that decides which I_T nexuses may read it and which may change it. Like the Registrations it belongs to the LUN, not to its Block Device, and outlives the Sessions between the ports.
_Avoid_: reservation (alone), RESERVE (6) reservation, Medium removal prevention, LUN lock

**Reservation holder**:
The I_T nexus that holds the Persistent reservation of a LUN: the one that reserved it, or, for an All Registrants type, every I_T nexus with a Registration on the LUN.
_Avoid_: reservation owner, reserving Session

**Preempt**:
To end the Registrations of other Initiator ports by naming their Reservation key, and to take the Persistent reservation when that key is the Reservation holder's.
_Avoid_: CLEAR, abort

**Preempt and abort**:
To preempt, and also end every task of the preempted Initiator ports on the logical unit.
_Avoid_: ABORT TASK SET, CLEAR TASK SET

**WRITE SAME (10/16)**:
SCSI commands that put one logical block on every LBA of a range, and that may deallocate an all-zero range.
_Avoid_: FORMAT UNIT, UNMAP

**COMPARE AND WRITE**:
A SCSI command that writes logical blocks only if what the medium holds matches the compare data, as an Uninterrupted sequence.
_Avoid_: WRITE AND VERIFY

**ORWRITE (16)**:
A SCSI command that ORs its data into what the medium holds, as an Uninterrupted sequence.
_Avoid_: WRITE

**PRE-FETCH (10/16)**:
SCSI commands that ask for logical blocks to be brought into a cache. riscsi has none of its own, so it reads nothing.
_Avoid_: READ

**Uninterrupted sequence**:
The read and write actions of one command on one LBA range, which no overlapping command on that logical unit runs between. It belongs to the logical unit, not to the Block Device.
_Avoid_: LBA lock, atomic write
