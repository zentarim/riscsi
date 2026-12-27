# Direct medium reads and writes are not handed to I/O workers

Every medium read and write, direct or buffered, goes to the Medium transfer's IORing without `IOSQE_ASYNC`: io_uring first tries it inside `io_uring_enter` on the Target thread, and hands it to an I/O worker of that ring, a kernel thread of its io-wq, only when the kernel cannot start it there. Socket reads and writes are issued the same way. `uring` takes the choice as an `Issue` beside the `Offset` of `read_at` and `write_at`: `Issue::Worker` sets the flag, `Issue::Inline` does not, and every Block Device passes `Issue::Inline`.

Handing every direct read and write of a Raw File or Host Block Device (ADR-0082, ADR-0098) to an I/O worker was built and measured, and taken out again. At 4 KiB and queue depth 32 it gained 29% on reads, but it cost 3% to 4% more user-mode instructions per command at 4 KiB and 6% to 20% at 256 KiB, and queue depth 1 lost 6% to 7% of its IOPS.

**The Target's setting.** Each Target has a `max_io_workers`, 4 unless `target add --max-io-workers N` or a `[[target]]` table sets it, from 1 to 256. It caps the bounded I/O workers of the Target's IORing (`IORING_REGISTER_IOWQ_MAX_WORKERS`), per NUMA node, and leaves the unbounded ones alone. The Target thread applies it when the ring is created, and `target set` changes it on a running Target through a Target command, which the Target thread applies to the same ring. `target show` reports it, and a Config merge sends `target set` when the document's value differs from the live one, and leaves it alone when the document has none.

## Measured

fio's libiscsi engine with direct I/O on 2026-11-21, 6 rounds, a 1 GiB Raw File on ext4 over dm-crypt on NVMe, initiator on loopback. The 1-minute load was 1.8 to 8.5. IOPS are medians, with the spread between rounds for inline and for the cap of 4:

| Job | Inline | Worker, cap 4 | Worker, cap 16 | Spread |
|---|---:|---:|---:|---:|
| randread-4k-qd32 | 46 715 | 59 878 | 60 172 | 1.7%, 2.7% |
| randwrite-4k-qd32 | 73 757 | 77 137 | 75 754 | 11.3%, 14.9% |
| randread-4k-qd1 | 10 913 | 10 149 | 10 185 | 3.1%, 5.5% |
| randwrite-4k-qd1 | 14 208 | 12 408 | 12 313 | 9.5%, 13.6% |
| read-256k-qd32 | 6 769 | 6 858 | 6 886 | 4.3%, 3.8% |
| write-256k-qd32 | 17 028 | 16 920 | 16 958 | 2.6%, 7.6% |

`cpu_benchmark.py --image raw --direct on`, inline against the hand-off, two runs of 8 passes. Every change was significant at p 0.029:

| Job | Instructions per command | IOPS |
|---|---:|---:|
| randread-4k-qd32 | +3.0%, +3.1% | +29.4%, +29.5% |
| randwrite-4k-qd32 | +3.9%, +4.2% | +13.5%, +4.3% |
| read-256k-qd32 | +20.0%, +13.0% | +2.7%, +0.4% |
| write-256k-qd32 | +6.2%, +5.6% | -5.4%, -3.4% |

- Reads at queue depth 32 gained because the NVMe completion, its IOMMU unmapping and most of the submit left the Target thread, about 3.6 us of the 21.6 us a read cost there.
- Writes at queue depth 32 gained within the spread. On this stack a direct write already completed off the Target thread, in dm-crypt's own threads, so the hand-off moved only about 1.3 us of submit.
- A read at queue depth 1 waited about 7 us more, 91.0 us against 97.9 us on average.
- The extra instructions were in the Target thread's per-turn code (`poll_turn`, `take_scsi_into`, `must_wait`), not in the issue path, which got cheaper.
- The Target thread still ran at one CPU at queue depth 32. Of a read's 17.9 us there, 10.3 us was the socket send, which on loopback includes fio's TCP receive and two passes of the host firewall, 4.4 us was riscsi in user mode, and under 1 us was medium I/O.
- Caps of 4 and 16 measured the same: about five I/O workers ran.

## Considered options

- **Hand off every direct read and write.** Rejected: measured above, it costs more user-mode work per command at queue depth 32 and more latency at queue depth 1 than the read gain is worth.
- **Hand off buffered reads and writes too.** Rejected: io-wq serialises the buffered writes to one regular file on one worker, by inode, and a buffered read that hits the page cache costs less inline than a hand-off.
- **A setting that turns the hand-off on.** Rejected: queue depth decides which issue is cheaper, and it changes from command to command, so an operator has no fixed value to choose.
- **Keep an operation inline while no other medium operation of the Target is in flight.** Rejected: it wins back queue depth 1, but at queue depth 32 other operations are always in flight, so the extra instructions stay.
- **Hand off socket reads and writes.** Rejected: measured on 2026-11-21 with the direct hand-off in place, sends on I/O workers fell to 21 013 IOPS at randread-4k-qd32 and 42 768 at randwrite-4k-qd32. A Connection has one transmit in flight, and a 4 KiB read answer was then a header write and a data write, so each hand-off added to a chain that runs in series. The Target thread sends on the socket itself (ADR-0152).
- **Separate `inline_read_at` and `worker_read_at` methods on the IORing.** Rejected: they would double the four read and write entry points for one flag bit.
- **`0` as a cap that means inline issue.** Rejected: the kernel reads `0` as no change, and inline issue is not a cap.
- **The kernel's default cap**, the smaller of the ring's 256 submission entries and four per CPU. Rejected: one Target could then start a worker per operation in flight, 64 on a 16-CPU host.
- **`IORING_SETUP_SQPOLL`**, a kernel thread that submits for the ring. Rejected: it cannot be combined with `IORING_SETUP_DEFER_TASKRUN` (ADR-0050), and measured on 2026-11-22 against c567875, 6 rounds, it lost 8.8% at randread-4k-qd32 (58 876 against 64 583 IOPS) and 12.5% at randwrite-4k-qd32 (66 959 against 76 497). The Target thread fell from 15.5 us to 8.9 us per read, but the one SQ thread then ran at one CPU and cost 18.4 us per read. It gained 2% to 5% at queue depth 1, where the spinning SQ thread raised the server's CPU per command from 24 us to 98 us, and `cpu_benchmark.py` measured 3.5% more user-mode instructions per command at 4 KiB queue depth 32 and 9.9% at read-256k-qd32. A second, SQPOLL ring that carried only the sends did worse, 49 229 IOPS at randread-4k-qd32 in a two-round run: the Target thread ran at 0.73 CPU, since each send's completion crossed threads before the Connection's next PDU could go.
- **A send thread with an IORing of its own**, without SQPOLL, that puts every PDU on its socket. Rejected: measured on 2026-11-23 in a two-round run against c567875, with each PDU copied at hand-off and its send completed at once, so that no PDU waited for the one before it, it held 63 321 IOPS at randread-4k-qd32 and fell to 58 530 at randwrite-4k-qd32. The send thread took 8.4 us per command, but the Target thread got only 2 us cheaper per read and no cheaper per write, so the server spent 6 us to 9 us more CPU per command.
- **A second IORing on a thread of its own for medium I/O.** Rejected without a build: it would gain IOPS only where the Target thread is the bottleneck, and that does not pay for its cost. With the Send batch (ADR-0152), the Target thread is the bottleneck at 4 KiB queue depth 32 on loopback, but not with one Session over a 10 Gb/s cable (`docs/benchmarks/lio-20261227-809e82aa-link.md`). On loopback a kernel profile puts medium I/O at about 4.6 us of a read's 8.0 us, before the cost of a hand-off. A write on the stack measured above has little to move, since dm-crypt already completes it off the Target thread. Buffer regions are registered on one ring (ADR-0048, ADR-0050), and a Ring task's Waker stays on its thread (ADR-0076), so every buffer, completion and abort would cross threads explicitly.
- **More than one Target thread per Target**, for example one per Connection. Rejected without a build: every Connection of a Session would cross threads to reach its Task Set, and every Session to reach the state its LUs share, such as reservations. One CPU is the limit of one Target (ADR-0001), and an operator who needs more puts LUNs on several Targets, each with a thread of its own.

## Consequences

- fsync and fallocate always run on I/O workers, so the cap bounds the flushes and unmaps a Target runs at once on any Block Device. The rest wait in io-wq.
- A buffered write the kernel cannot start inline goes to an I/O worker, and io-wq queues those of one Raw File on one worker.
- Each I/O worker is a thread of the `riscsi-server` process, named `iou-wrk-<tid>`. Its CPU is charged to the server, not to the Target thread.
