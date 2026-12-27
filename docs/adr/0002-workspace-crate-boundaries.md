# Workspace crate boundaries

Prefer many small crates with clear, testable boundaries over a single melded library. Binaries depend on libraries; libraries do not depend on binaries.

- `riscsi-control`: control protocol wire types and the JSON-lines codec `riscsi-server` uses
- `riscsi-iscsi`: iSCSI PDU, login, and text-key machinery (no process policy)
- `riscsi-scsi`: CDB parsing, sense data, INQUIRY, and LUN numbering used above the Block Device layer
- `riscsi-blockdev`: the Block Device trait, the Raw File, QCOW2 and Host Block Device backends, and the guest transfers a Target schedules on its IORing (ADR-0057); Linux-only (ADR-0036)
- `riscsi-qcow2`: QCOW2 format library (including differencing disks), used by `riscsi-blockdev`
- `uring`: `IORing`, the ring a Target thread drives (ADR-0001, ADR-0050); Linux-only
- `riscsi-server`: server binary (Main runtime, Control turn, portals, Target threads, wiring); Linux-only

Outside the workspace, `riscsi-cmd` is a Python package, not a crate (ADR-0079): the control client and the config merge, validate and print tool, as a command and a library.
