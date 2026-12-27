# Large reads are sent without copying them

The data segment of a large Data-In PDU goes on the socket in a Zero-copy send (`IORING_OP_SEND_ZC`): the network card reads the IoBuf itself, where a `sendmsg` copies it into socket pages. The rest of its Send batch, its header last, goes first with a direct send that sets `MSG_MORE`, so that the header and the data share their segments. No PDU goes on the socket until the ring's send has its result.

**Which PDUs.** One with at least 64 KiB of data that goes from an IoBuf (ADR-0087) and is the last to need it. A PDU copied for its data digest is never one, nor is one with more of its command behind it, whose IoBuf the next PDU needs. Everything else is sent as ADR-0152 says.

**The kernel keeps the IoBuf.** TCP may have to send the bytes again, so the kernel reads them until the initiator has acknowledged them. The send completes twice: with its result, which ends it for the Connection, and later with a notification that the kernel is done. The ring holds the IoBuf from one to the other and then returns it to its region, which wakes no turn. Nothing waits for that. A Connection closes, a Block Device unbinds and leaves an Orphaned medium region, and a Target closes and unmaps the memory, whose pages the kernel holds for as long as it reads them.

**Spare IoBufs.** An IoBuf the kernel keeps is one a command cannot get, so Zero-copy sends of a BufferedIO hold at most as many as it has beyond the `task_queue_length + 1` that commands need (ADR-0048). A PDU that finds every spare one out is copied. The first spares are what fills the huge pages of the medium region: 7 with the default 32 tasks and 256 KiB IoBufs. When they are all out, the PDU that wanted one is copied, and the BufferedIO registers one more huge page of them, 8 of 256 KiB, for as long as there are then no more spares than tasks: 31 at the defaults, in 6 MiB. They stay until the Block Device unbinds. A Target registers at most 256 such regions for all its Block Devices.

**Only from huge pages.** The medium region must be on huge pages (ADR-0050), which the kernel tells through `PAGEMAP_SCAN` once the region is registered, and so must every region of spares. A region of spares that is not is given up, and the BufferedIO asks for no more. From ordinary pages the card is given fragments of 4 KiB, and one 64 KiB packet takes 17 of the 1024 transmit descriptors that the driver of an RTL8127A card has for each queue, so the queue fills and the driver stops it. The driver, r8127 11.017.02, starts it again with `netif_start_subqueue`, which does not schedule the packets that wait in it, where `netif_wake_subqueue` does. A Connection whose packets all wait there has nothing more to send, and TCP does not send again what is still queued on the host, so it stood still for good. 3 of 6 runs with a build that sent from ordinary pages did so, with nothing in flight on the card, until one packet of another flow went to the same queue. With `netif_wake_subqueue` in the driver, none of 12 did.

**Copies end it.** The kernel copies the bytes after all when they go to a socket of the same host, and then a Zero-copy send only costs more. Its notification says so (`IORING_SEND_ZC_REPORT_USAGE`), and the Connection makes no more of them.

**Each send ends its packet.** `MSG_EOR` keeps the next send out of the last packet buffer of this one. The kernel links the notifications of sends that share a packet buffer and gives them together (`io_link_skb`), so on a busy Connection, where every send joins the one before, none came until the Connection fell idle, and every IoBuf was out by then. It costs one segment that may be short for each such PDU.

## Measured

A build of the same code, 119797fb, against 218f545, which has huge pages and copies every send, on 2026-12-27: a direct Raw File, one Session, queue depth 32, medians of six rounds. CPU is the Target thread's, and the host's as a whole (`docs/benchmarks/zero-copy-20261227-218f5459.md`):

| Job | Path | Target thread, copied | Zero-copy | Change | Host, copied | Zero-copy | Change |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| read-256k-qd32 | cable | 84.23 us | 29.70 us | -64.7% | 727.1 us | 684.2 us | -5.9% |
| read-64k-qd32 | cable | 37.26 us | 24.49 us | -34.3% | 219.3 us | 205.0 us | -6.5% |
| read-256k-qd32 | loopback | 96.44 us | 96.13 us | -0.3% | 322.5 us | 323.7 us | +0.4% |
| read-64k-qd32 | loopback | 33.47 us | 33.42 us | -0.2% | 99.8 us | 100.3 us | +0.5% |

This is one result, on RTL8127A cards at 10 Gb/s and MTU 1500, with the IOMMU translating (`DMA` domains) and fragments from 2 MiB pages. The Target thread's CPU on the 4 KiB jobs and on 256 KiB writes stayed within the spread. randread-4k-qd32 over the cable lost 0.5% of its IOPS, just beyond the spread, at the same CPU per command.

One round of read-64k-qd32 over the cable was slow, at 13 939 IOPS against a median of 17 868, with a 99th percentile of 13.3 ms against 2.5 ms. Why is not known. It did not happen again in 20 more rounds, where the 99th percentile was 2.59 ms, against 2.39 ms with copied sends.

## Considered options

- **`IORING_OP_SENDMSG_ZC` of the header and the data together.** Not built: the kernel would keep the header buffer as long as the IoBuf, and the header region has none to spare.
- **`SEND_ZC` from the registered region**, which takes no page references for each send. Not built: a retired region clears its slot, and a send that is retried would then fail, so `lun destroy` would wait on the initiator.
- **`MSG_ZEROCOPY` on the direct send.** Not built: its notifications come on the socket's error queue, which takes system calls of its own.
- **All spares when the Block Device binds.** Rejected: it locks 6 MiB for each Block Device whether or not it ever serves a large read.
- **No spares, and a copy whenever a command could need the IoBuf.** Rejected: at a full queue that is nearly every read.

## Consequences

- An initiator that stops acknowledging keeps the spares it holds until TCP gives up, even after its Connection has closed. Other Connections' large reads are then copied, and no command goes without an IoBuf.
- A Target whose IoBufs do not fill a huge page, for a short task queue or a small `max_burst_length`, copies every read.
- A huge page registered for spares stops the Target thread for about 0.13 ms.
- A Zero-copy send takes a Ring operation and a turn, as a PDU of ADR-0152 does not.
- `IORing::new` probes for `SEND_ZC` (ADR-0050).
