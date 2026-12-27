# A Target is reached through its own Portal Groups

Each Target has Portal Groups, and is reached only through the Network Portals they hold (RFC 7143 4.4). A Target that names none has one Portal Group, with tag 1, which holds every Running portal, now and later. A Target that names its groups gives each a Target Portal Group Tag and a set of portal keys, address and port, and a portal that none of them names does not reach it. A portal is in one Portal Group of a Target at most, and may be in a group of each of several Targets, with the same tag or another, as RFC 7143 Appendix C's examples show. An empty list of groups reaches the Target through no portal. Every Target used to be reached through every Running portal in one group of tag 1 (ADR-0046), so no Target could be kept off a network that another Target served.

A Portal Group forms one Target port (RFC 7143 4.4.2). Its tag is also the relative target port identifier of that Target port, where SPC-3 table 311 reserves 0, so a tag is 1 to 65535 (ADR-0117). Tags are unique within a Target. A group names one portal at least, and a portal on port 0, which never matches a Running portal, is refused. The LUNs of a Target are the same through every Target port.

## Which portal a Connection came through

A group names a portal by its key, and the key need not name a Running portal. Only Running portals reach the Target, and `portal destroy` and `portal add` do not look at groups. A Connection belongs to the group that names the key of the Network Portal that accepted it, not its local address: a group that names `192.0.2.1:3260` is not reached through a wildcard portal on `0.0.0.0:3260`, and one that names the wildcard is reached through every address it accepts on. To limit a Target to one address, run a portal on that address, or bind the wildcard portal to an interface (ADR-0129).

## Login

Main checks a Normal login's portal in the snapshot it takes at the first Login Request that names the Target (ADR-0044), after the TargetName lookup and before the Initiator ACL (ADR-0006). A portal in none of the Target's groups gets Login status 0203, Not found, which RFC 7143 11.13.5 gives for a Target Name that "does not exist at this address", and the refusal is logged at warn (ADR-0143). The login learns nothing more of the Target than an unknown name would. Discovery logins are not checked: a Discovery Session is served on every portal (RFC 7143 Appendix C).

The login declares the tag of the group it came through as `TargetPortalGroupTag`, and the Session keeps it. A Session is an I_T nexus with one Target port, so a non-leading login joins, and a leading login reinstates, only a Session of the same group (RFC 7143 4.4.3, ADR-0047). A TSIH of a Session in another group answers 0x020A, Session does not exist, and the same InitiatorName and ISID through another group opens a Session of its own.

## SendTargets

SendTargets gives each `TargetAddress` the tag of its group, and lists them by tag and then by address and port; ADR-0046 holds which Targets and portals it lists. A Discovery Session lists every Target the Initiator ACL authorizes, whichever portal it arrived on, as RFC 7143 Appendix C asks. A Normal Session lists every group of its own Target, so that an initiator can find the other Target ports.

Main keeps the groups on the Target's control handle. It pushes the Target thread the Running portals that reach it, with their tags, and the tag of each group, which a REGISTER with ALL_TG_PT registers through (ADR-0117), after every change of the Running portals and after every `target set` of the groups.

## Changes

`target add` takes `portal_groups`, `"all"` or a list of groups, each a `tag` and its `portals`, an `address` and a `port` that defaults to 3260. An omitted one is `"all"`. `target set` replaces the groups whole, and `target add`, `target set` and `target show` report them as `"all"` or by tag, each group's portals sorted. A change of groups is logged at info, and closes nothing: a live Session keeps its Connections and its Target port, gains no Connection through a portal its group no longer holds, and gets no unit attention, since neither its LUNs nor its Target port changed.

## Configuration

`riscsi-cmd target add` and `target set` take `--portal-groups all` or `none`, or one `--portal-group TAG=ADDRESS[:PORT],...` for each group, with port 3260 when it is left out. A `[[target]]` table takes `portal_groups`, `"all"` or a list of tables, each a `tag` and its `portals` written `ADDRESS[:PORT]`. Merge compares the groups whole, each portal parsed as a portal key, and sends the whole list with `target set` when they differ. A table that leaves `portal_groups` out leaves the live groups alone (ADR-0008).

## Considered options

- **A tag on each portal for each Target.** Rejected: RFC 7143 4.4 makes a portal group part of a node, and it would put Target settings on the `portal` layer.
- **LUNs mapped per Portal Group**, as LIO maps them per TPG, which SAM-3 4.13.3 allows. Rejected: REPORT LUNS, LUN 0, the unit attentions of each I_T_L, EXTENDED COPY within a Target and the `[[lun]]` merge would all depend on the group, while a second Target that binds the same Raw File gives a LUN on chosen portals. A QCOW2 image cannot be bound twice (ADR-0034), so it is offered on chosen portals by one Target alone.
- **Login status 0301, Service unavailable**, as LIO answers for a portal outside the Target's TPG. Rejected: it tells the initiator to try again later, and 0203 says the Target is not at this address.
- **Require a group's portal to be Running.** Rejected: `portal destroy` would be refused while a group names the portal, and a Config merge destroys portals before it sets Targets.
- **Match a group's portal against the Connection's local address too.** Rejected: one Running portal would be in several groups of one Target, against RFC 7143 4.4, and a wildcard key would still need a rule of its own.
- **A relative target port identifier of its own for each group**, as LIO allocates one per TPG. Rejected: the tag is already unique within the Target, and a second number would need a setting nothing else uses.
- **Top-level `[[portal_group]]` tables that name their Target.** Rejected: merge adds what the documents name and leaves the rest alone (ADR-0008), so a group in one document would close a Target that another document leaves on every portal, and no table could bring it back to `"all"`.
- **End the Sessions that a change of groups leaves outside them.** Rejected: as ADR-0006 has the Initiator ACL, the groups gate logins only.

## Consequences

- A Target can be kept off a network by naming only the portals of another. A Discovery Session on that network still lists it, with the addresses of its own portals, unless the Initiator ACL hides it or its portals are bound to other interfaces (ADR-0129).
- One initiator through two groups of one Target holds two I_T nexuses, with a Registration and unit attentions each (ADR-0117, ADR-0118).
