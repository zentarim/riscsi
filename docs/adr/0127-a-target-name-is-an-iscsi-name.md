# A TargetName is an iSCSI name

`target add` refuses a TargetName that is not an iSCSI name in the form ADR-0006 asks of an Initiator ACL entry (RFC 7143 4.2.7). It answers `invalid_params` with `target name "<name>" <reason>`, for example `target name "iqn.example:t" an iqn. name needs a yyyy-mm. date`, and adds nothing. A name is refused, never rewritten: an uppercase name is not lowercased, since a `[[lun]]` that names its Target as the operator wrote it would then match no Target. Only the server checks the name, as it checks ACL entries, so riscsi-cmd sends a TargetName as it reads it.

**Why.** An initiator learns a TargetName from SendTargets and sends it back in its login, and the Target compares it byte for byte (RFC 7143 4.2.7.1), so a name that is not in the RFC's normalized form is one an initiator may not reproduce. The name also begins each logical unit's SCSI name, which VPD pages 80h and 83h carry with a one-byte length: a TargetName longer than 234 bytes made INQUIRY refuse page 83h and gave page 80h a length byte that wrapped. A name of at most 223 bytes always fits.

**Config documents.** The server keeps no state across a restart (ADR-0008), so a Target with such a name lives until the server stops. A Config document that holds one stops merging at that Target's `target add`, after the portals and Block Devices merge has applied, and merge exits with the refusal. Under the packaged unit, whose `ExecStartPost` runs the merge, the service then fails to start. The fix is to rename the Target in the document, which changes the SCSI name string and the vendor specific designator of each of its LUNs, so a host sees them as new logical units.

## Considered options

- **Check only the length and the `iqn.`, `eui.` or `naa.` prefix.** LIO checks only that the name is shorter than 224 bytes. Rejected: one rule for every iSCSI name riscsi stores, and the narrower form is the one the RFC lets a target compare byte for byte.
- **Lowercase a TargetName instead of refusing it.** Rejected: the stored name would differ from the one the operator wrote, and a `[[lun]]` would no longer find its Target.
- **An opt-out per Target**, a `target add` flag or a `[[target]]` key that keeps a name the check refuses. Rejected: it would be a second path through login, Discovery and VPD page 83h for every Target, kept for documents that can be fixed by renaming.
- **Log a warning and accept the name.** Rejected: an operator who never reads the log keeps a name an initiator may not reproduce.
- **Report a bad TargetName as a merge conflict in riscsi-cmd**, before merge sends anything. Rejected: a second copy of the rule, in Python, kept in step with the server's; a refused step is already how merge reports what the server will not take.

## Consequences

- A Config document whose TargetName is not an iSCSI name fails to merge until the Target is renamed, and renaming it changes the identity of its LUNs as a host sees it.
