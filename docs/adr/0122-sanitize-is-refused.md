# SANITIZE is refused

riscsi does not run SANITIZE. A sanitize operation must leave the logical block data unrecoverable from the medium, including areas no longer used to store it, and from every cache (SBC-4 4.11.1). riscsi cannot ensure that for any image it serves:

- The host filesystem and the device under a Raw File or a QCOW2 image are out of its reach. An overwrite may land in new host blocks, a punched hole frees host blocks without erasing them, and an SSD below keeps old pages until it erases them itself.
- A QCOW2 discard punches the host clusters it frees out of the image file, which frees host blocks without erasing them. With `punch_holes = false`, or on a filesystem that cannot punch, data that an UNMAP or a FORMAT UNIT dropped stays in the image file until the cluster is used again (ADR-0150).
- A Backing file is read-only and may be shared by other images, so the data a QCOW2 Overlay inherits from it cannot be erased.
- riscsi stores nothing encrypted, so it has no key that a cryptographic erase could change.

SANITIZE (48h) answers CHECK CONDITION, ILLEGAL REQUEST, INVALID COMMAND OPERATION CODE (20h/00h) on every LUN, LUN 0 included, as any operation code riscsi does not run does. A Persistent reservation held by another Initiator port does not check it, so it never answers RESERVATION CONFLICT (ADR-0118). REPORT SUPPORTED OPERATION CODES does not list it (ADR-0120), and WABEREQ and WACEREQ in the Block Device Characteristics VPD page are zero, since they describe reads after a block erase or a cryptographic erase that riscsi never performs (SBC-4 6.6.2). tgt 1.0.97, the emulated backstores of LIO and QEMU's scsi-disk refuse SANITIZE in the same way.

FORMAT UNIT stays the command that makes every LBA read zeros (ADR-0069).

## Considered Options

- **OVERWRITE, BLOCK ERASE and EXIT FAILURE MODE, with CRYPTOGRAPHIC ERASE refused**: rejected. Clearing every free QCOW2 cluster as well as every LBA would still leave the data on the host storage and in Backing files, so a SANITIZE that completed with GOOD would promise more than riscsi did.
- **Every LBA only, as FORMAT UNIT alters them**: rejected for the same reason, with data left in every free QCOW2 cluster that was not punched too.

## Consequences

- `iscsi-test-cu` does not run `SCSI.Sanitize`. Its tests that check REPORT SUPPORTED OPERATION CODES first would log `[SKIPPED]`, and `InvalidServiceAction`, `BlockEraseReserved`, `CryptoEraseReserved` and `OverwriteReserved`, which expect INVALID FIELD IN CDB, would fail on INVALID OPERATION CODE. Unit tests pin the refusal.
