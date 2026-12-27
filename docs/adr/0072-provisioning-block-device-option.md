# Provisioning is a Block Device option

Whether a guest may deallocate blocks in an image is the operator's choice, so it is an option and not a fixed property of the backend: `provisioning = "thin" | "full"` in `[[block_device]]`, `--provisioning` on `block_device add`, and the matching control param. The default is `thin` for a Raw File and a QCOW2 image, which is what both did before the option existed, and `full` for a Host Block Device (ADR-0098).

The option sits on the Block Device, not the LUN, because a Raw File or a Host Block Device can back many LUNs (ADR-0034) and they must not disagree about what happens to it. It is fixed from `add` onward: there is no update verb, and initiators cache the VPD pages (ADR-0061).

- `thin`: `LBPME`, `LBPRZ`, `LBPU`, `LBPWS` and `LBPWS10` are set. UNMAP deallocates (ADR-0061), and so does WRITE SAME (ADR-0073).
- `full`: the LU is fully provisioned (SBC-4 4.7.2). All of those bits are clear and UNMAP is an invalid operation code. WRITE SAME with `UNMAP=1` or `ANCHOR=1` is INVALID FIELD IN CDB, and `NDOB=1` alone still writes zeros. FORMAT UNIT writes zeros (ADR-0069).

## Considered options

QEMU's `discard=ignore` keeps advertising UNMAP and answers GOOD with no action. SBC-4 4.7.3.4.3 allows that, because one unmap command may perform no unmap operations, but `fstrim` then reports space it never reclaimed. tgt's `thin_provisioning=0` hides the feature, and riscsi follows it. The name comes from SBC and not from QEMU, because someone who knows `discard=ignore` would expect the LU to stay advertised as thin.

SBC-4 5.50 also lets a fully provisioned LU ignore `UNMAP=1` and write. riscsi refuses instead, as tgt does: `SCSI.WriteSame10.UnmapVPD` and `SCSI.WriteSame16.UnmapVPD` read GOOD as "unmap works" and then fail on `LBPME=0`, and an initiator that sees `LBPME=0` has no reason to set the bit.

## Consequences

- SBC-4 4.7.2 requires enough mapping resources for the whole capacity. riscsi does not preallocate, so a sparse Raw File or a QCOW2 image with `full` can still run out of host space on a write.
- The backend does not decide whether an LU is thin; only the option does.
