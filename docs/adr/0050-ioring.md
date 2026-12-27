# IORing: Tokio-free ring with one registered slot per Buffer region

`uring` provides an `IORing`: one io_uring instance owned and driven by the thread that created it through a plain wait-next loop, with no Tokio underneath.

A Buffer region is one contiguous, aligned allocation registered as a single fixed-buffer slot (`IORING_REGISTER_BUFFERS` sparse table + `UPDATE`); the region's equal-sized buffers are slices of it. A read or write on an `IORing` holds exactly one buffer and is one `READ_FIXED` or `WRITE_FIXED` on the slot of that buffer's region, but for a socket receive into an IoBuf, which is one `RECV` that reaches its buffer by address (ADR-0136), and a Zero-copy send from one, which does too (ADR-0154). The one operation that holds several buffers is the send of what a direct send left over of a Send batch (ADR-0152). ADR-0041 keeps headers and data segments in separate Buffer regions, and one fixed operation reaches one region, so they go as one `SENDMSG` that is not a fixed operation.

A read or write used to take a series of buffers from one region as one `READV_FIXED` / `WRITEV_FIXED`, which went because every production transfer was one buffer, yet each one paid for the series: three heap allocations and an iovec array the kernel had to import. One buffer is not the rule: what the ring avoids is an allocation or reallocation per operation. A transfer that needs several buffers may take them, through an opcode path of its own that allocates nothing per operation, and git has the old series code.

## Huge pages

A region of at least 2 MiB starts on a 2 MiB boundary and asks for transparent huge pages (`MADV_HUGEPAGE`). A smaller one, such as a Connection's header region, does not.

On ordinary pages a 256 KiB IoBuf is up to 64 physical ranges, and the block layer, the medium's driver and the IOMMU handle each one. On a huge page it is one. A scratch build took 25% less of the Target thread's CPU per 256 KiB read over loopback and 32% less over a 10 Gb/s cable, and 8% and 19% less per 64 KiB read. The whole host spent less too, and no 4 KiB job changed beyond its spread (`docs/benchmarks/huge-pages-20261226-924e5e29.md`).

Whether the kernel gives huge pages is up to the host. It gives none when `/sys/kernel/mm/transparent_hugepage/enabled` is `never`, and can fail to find one when memory is fragmented. The region then works on ordinary pages, and nothing is logged.

The memory is rounded up to whole huge pages, which takes up to 2 MiB more per region: a medium region of 33 IoBufs of 256 KiB takes 10 MiB in place of 8.25, and a scratch region of 33 clusters of 64 KiB takes 4 MiB in place of 2.06. Leaving the end of a region on ordinary pages was rejected, because the kernel joins the pages of a registered buffer into ranges only when all of them are of one size (`io_try_coalesce_buffer` in Linux 6.12), so an end on ordinary pages would split the whole region into 4 KiB ranges again.

## Abort

Schedule returns an `OpId` (pending-slot index plus generation) so abort targets one in-flight operation even when slots are reused. Abort is not a Ring event: it queues `ASYNC_CANCEL` for that identity, and the original read, write, or sleep still completes (typically `ECANCELED`, or a normal success if the kernel could not abort) and returns every buffer it held.

A caller token was rejected; the slab slot is the identity. Abort-on-drop was rejected so Drop still drains. The abort SQE is not a pending slot (`user_data` `u64::MAX`, which the table never issues), and its CQEs are discarded inside `harvest`. Aborting a task walks the slab and requests abort for every live record whose waiter is that task. With `DEFER_TASKRUN` the request is queued until `wait_next`, except that a full submission queue may force an enter, same as schedule. A second abort of a still-live operation is `Ok` and does not queue another request. An unknown, already-completed, or stale `OpId` returns `Unknown`.

## Close

`schedule_close` takes `OwnedFd` because a queued `IORING_OP_CLOSE` drops the descriptor even when the completion is a flush error; returning it on that failure would double-close. The descriptor is returned only when the submission queue refuses the entry. Read, write, send, fsync, and fallocate take the descriptor number, and the caller keeps the descriptor open until the Ring event.

## Considered options

- No kernel registration at all: simplest, forfeits fixed buffers entirely.
- Reserved huge pages (`MAP_HUGETLB`): not built, because the operator would have to set them aside at boot or in `/proc/sys/vm/nr_hugepages`, while transparent ones need no setting.
- Registered files and a registered ring descriptor (`IOSQE_FIXED_FILE`, `IORING_REGISTER_RING_FDS`): rejected, because they added about 150 user-mode instructions to a 4 KiB command, while the kernel time they spare, at most about 1% of the Target thread's, did not show above the noise of a comparison with the Target thread pinned to a CPU of its own.

## Consequences

- A region is at most 1 GiB (kernel per-buffer limit) and counts against `RLIMIT_MEMLOCK` without `CAP_IPC_LOCK`. A huge page counts whole.
- The maximum region count is fixed at `IORing` creation (sparse table size, at most 16384).
- Every operation runs to completion and returns its buffers in the Ring event, including on failure, but for a Zero-copy send, whose buffer returns to its region by itself (ADR-0154). Dropping an `IORing` aborts live operations, drains them and gives their buffers back, then frees the memory of every region with no buffer checked out. A region whose buffer a caller still holds is leaked, so that handle stays valid. A buffer the kernel still reads after a Zero-copy send does not hold the drop up: its memory is unmapped, and the kernel keeps the pages (ADR-0154).
- A read or write needs no memory beyond its buffer, so a warmed-up one allocates nothing, and a pending record holds no kernel payload for it.
- The result of a read or write always carries its buffer, so the type says so. Polling such a future after its ring is gone panics, because no buffer could be returned.
- `READ_FIXED` measured 5.5% to 6.7% faster than `READV_FIXED` in a single-depth micro-benchmark on a file and a socket.
- The minimum kernel is Linux 6.12, the LTS kernel Debian 13 ships. A feature that needs a later kernel raises it.
- `sq_entries` is a non-zero power of two so the requested depth matches the kernel (no silent rounding).
- `IORing::new` probes for `READ_FIXED`, `WRITE_FIXED`, `SENDMSG`, `SEND_ZC`, `RECV`, `TIMEOUT`, `ASYNC_CANCEL`, `FSYNC`, `FALLOCATE`, `CLOSE`, and `FUTEX_WAIT` and fails closed (`ErrorKind::Unsupported`) if any is missing.
- The ring is created with `IORING_SETUP_SINGLE_ISSUER` and `IORING_SETUP_DEFER_TASKRUN` internally; those flags are not part of the public constructor.
