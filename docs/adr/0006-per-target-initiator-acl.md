# Per-Target Initiator ACL

Each Target has an Initiator ACL: `any`, or a set of InitiatorNames, which authorizes nobody when it is empty. `target add` takes it as `initiator_acl`, `"any"` or a list of names, and an omitted one is `any`. `target set` replaces it whole, and `target add`, `target set` and `target show` report it as `"any"` or the names sorted. Login used to be allow-all and Discovery listed every Target, which let a host on an internal network attach a Target meant for another host. An InitiatorName is authenticated on a Normal login only when its entry holds an Initiator credential, and on a Discovery login only when it holds a Discovery credential (ADR-0130); without one, the ACL guards against a misconfigured host, not an attacker.

**Login.** A Normal login whose InitiatorName the ACL does not authorize gets Login status 0202, Authorization failure (RFC 7143 11.13.5). Every Normal login is checked: a leading login, a Session reinstatement, a non-leading login and a Connection reinstatement alike. Main checks it in the login snapshot that it takes in a Control turn, at the first Login Request that names the Target (ADR-0044). An unknown Target, and a login through a portal outside the Target's Portal Groups (ADR-0138), answer 0203 before the ACL is looked at. The ACL comes before the check of the request's TSIH, so a login that it refuses learns nothing of the Target's Sessions. Discovery logins are not checked. The check does not wait for the Security Negotiation stage, which a login that starts in Operational Negotiation skips.

**A login that passed is accepted.** The check is made once. A login that passed it opens its Session even if `target set` changes the ACL before the Session opens. The ACL lives on Main alone, on the Target's control handle, and the Target thread never sees it.

**Live Sessions stay.** `target set` closes nothing. A live Session whose InitiatorName the new ACL does not authorize keeps its Connections. It gains no new one and cannot be reinstated, so it ends with its last Connection.

**Discovery.** SendTargets on a Discovery Session lists only the Targets whose ACL authorizes the Session's InitiatorName, as RFC 7143 Appendix C asks, and `SendTargets=<name>` for any other Target answers as for an unknown name. Each request reads the ACLs as they are then. A Normal Session answers SendTargets for its own Target only (ADR-0046).

**Names.** An entry must be an iSCSI name in the form RFC 7143 4.2.7 lets a target compare byte for byte. It has at most 223 bytes, of `a-z`, `0-9`, `.`, `-` and `:` only, and is `iqn.` with a `yyyy-mm.` date and a naming authority, `eui.` with 16 hex digits, or `naa.` with 16 or 32 hex digits. This is narrower than the RFC, which also allows lowercase non-ASCII characters in Normalization Form C. A name listed twice is refused. An entry is compared with the received InitiatorName byte for byte, so an initiator that sends uppercase hex in an `eui.` name, as the RFC's own example does, matches no entry.

**riscsi-cmd.** `target add` and `target set` take `--initiator-acl any|none|NAME[,NAME...]`, where `none` is the empty set. They always send the ACL, and `any` when the flag is not given, so a `target set` without it opens the Target and clears its Initiator credentials. In a Config document, `[[target]] initiator_acl` is `"any"` or a list of names, where an entry may also be a table that gives a name its CHAP credential (ADR-0130). A Config merge sends it with the `target add` of a new Target, and sends `any` when the document has no key. For a live Target, a merge sends `target set` when the document's names differ from the live ones in any but their order. Every `target set` it sends carries the ACL, the live one when the document has no key, so an absent key leaves the live ACL alone, as an absent `max_io_workers` does (ADR-0104), and opening a Target takes an explicit `"any"`. riscsi-cmd checks only that the value is `"any"` or a list of names and tables, and the server checks the names.

## Considered options

- **Match on initiator addresses**, as tgt's `initiator-address` does. Rejected: a firewall already does it, and multipath and NAT make an address ambiguous.
- **Refuse with 0203 Not found**, as tgt does. Rejected: SendTargets already hides the Target, and 0202 says what happened.
- **An empty list meaning everyone.** Rejected: removing the last name would open the Target.
- **An ACL per LUN**, or the SPC-3 access controls. Rejected: one Target per host gives the same effect.
- **End the live Sessions that a new ACL does not authorize.** Rejected: the Target thread would have to learn the ACL, and the ACL gates logins only, as tgt's does.
- **Check the ACL again when the login is handed over**, on Main or on the Target thread, to close the gap between the snapshot and the open. Rejected: a login that passed the check is accepted, and a second check is a second place to keep the ACL in step.
- **An absent key opening a live Target on a Config merge**, as an update by tgt-admin opens one that names no `initiator-address`. Rejected: tgt-admin rebuilds only an idle target from its file, while a merge patches a live Target, so a document that never names an ACL would open every Target it lists.
- **Accept non-ASCII iSCSI names.** Rejected: checking Normalization Form C and the stringprep output of RFC 3722 needs a new dependency.

## Consequences

- An initiator whose InitiatorName is not a lowercase ASCII iSCSI name can be admitted only by `any`.
- A host taken out of an ACL keeps its live Session until it logs out or its Connections drop.
- A refused login is logged at warn (ADR-0143) and each change of an ACL at info; a Target left out of SendTargets is not.
- `target add` checks a TargetName by the same rule (ADR-0127).
