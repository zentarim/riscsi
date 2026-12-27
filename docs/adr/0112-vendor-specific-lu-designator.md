# A data LUN carries a vendor specific designator

The Device Identification VPD page of a data LUN, with a medium or without, holds two designators with association to the logical unit. The first is the Logical unit SCSI name, a SCSI name string, which ends in a null and is padded with nulls to a multiple of four bytes (SPC-3 7.6.3.11). The second is a vendor specific designator (identifier type 0h, code set binary, SPC-3 7.6.3.3) of 16 bytes: the 128-bit FNV-1a hash of that name, big-endian. LUN 0 and a LUN number with no logical unit report the SCSI name string alone with that association. Every LUN then reports two designators with association to the Target port the command came through, with protocol identifier iSCSI: its relative target port identifier, which is the TPGT of its Portal Group (ADR-0138), and its SCSI name string, `TargetName,t,0x` and the TPGT in four hexadecimal digits (RFC 7143 4.4.2).

The second designator fits an EXTENDED COPY identification target descriptor, which names its copy target device by a designator of at most 20 bytes (SPC-3 6.3.6.2). libiscsi's `iscsi-test-cu` builds that descriptor only from a designator of type 0h, 1h, 2h or 3h. A Logical unit SCSI name is longer than 20 bytes. The hash is computed from the name alone, so the designator stays the same across restarts, rebinds and versions, and no configuration sets it. SPC-3 promises no global uniqueness for a vendor specific designator; at 128 bits, two LUNs of a Target are unlikely to share one.

## Considered Options

- **NAA 3h (Locally Assigned).** Rejected: SPC-3, which riscsi claims (ADR-0111), reserves NAA 3h. It is defined only from SPC-4 on.
- **NAA 2h, 5h or 6h, or EUI-64.** Rejected: each needs an IEEE company identifier, and riscsi has none.
- **T10 vendor ID based (1h).** Rejected: its T10 VENDOR IDENTIFICATION shall be one assigned by INCITS, and `RISCSI` is not. It would also change whenever an operator changed the INQUIRY vendor.

## Consequences

Host tools that derive a WWID from the Device Identification page may rank this designator above the SCSI name string. An existing LUN can then show a new identifier, such as a new `/dev/disk/by-id` link or multipath WWID, after an upgrade to a riscsi that reports it.

Linux ranks a SCSI name string above every other designator, and its sysfs `wwid` holds the whole SCSI name string designator, so the file shows the terminating and padding nulls before its newline. udev's `scsi_id` (systemd 259) builds `ID_SERIAL`, and so the `/dev/disk/by-id/scsi-` link, from the vendor specific designator, and gives the SCSI name string as `ID_SCSI_SERIAL` without the nulls.
