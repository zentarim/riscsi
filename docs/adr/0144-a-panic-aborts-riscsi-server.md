# A panic aborts riscsi-server

The release profile builds with `panic = "abort"`, so a panic on any thread of `riscsi-server`, a Target thread or a Tokio task of the control socket, prints its message and ends the process with SIGABRT. The packaged unit restarts the server on failure, and the restarted server serves what `/etc/riscsi` configures (ADR-0108). A panic in riscsi is a broken invariant, not a runtime condition: a Waker woken on the wrong thread (ADR-0076), or a Ring operation dropped while in flight, whose buffers the kernel may still write (ADR-0001). The server used to unwind such a panic and carry on with the other Targets, though unwinding past an in-flight Ring operation can free memory the kernel still uses.

Without the unwind tables and landing pads, the cpu-benchmark gate (ADR-0083) showed fewer instructions per command on every job, with fat LTO on both sides, beyond the noise on all but the 256 KiB writes to a Raw File: randread-4k-qd1 9 945 to 9 134 (-8.15%) and randwrite-4k-qd1 10 697 to 9 880 (-7.64%) on a Raw File, -7.2% to -10.3% on QCOW2, with no IOPS change beyond the noise. The server binary is 14% smaller.

Debug builds and tests still unwind, so tests that catch a panic keep working.

## Considered options

- **Unwind.** Rejected: it costs 7% to 10% of the instructions per command, and it keeps a daemon running after a broken invariant, possibly beside a Ring operation whose memory was freed.
- **Abort without restarting the service.** Rejected: every Session would stay down until an operator noticed.
