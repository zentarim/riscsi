# The Target thread sends a Send batch itself

The Target thread puts PDUs on a Connection's socket with a `sendmsg` of its own, `send_direct`, and not through its IORing. It never waits for room (`MSG_DONTWAIT`). The PDUs of one Connection that become ready while the thread works through what the ring has completed form its Send batch, and one call sends them all. A PDU used to be a Ring operation of its own, one at a time, which went because the kernel finished nearly every one inside the `io_uring_enter` that submitted it, and its completion then took a turn of the Target thread for itself, so at queue depth 32 each trip into the kernel served about one command. Receives and medium I/O stay on the ring.

**On the socket.** A PDU is on the socket, in the sense of ADR-0091, from the moment it joins the batch. It takes its StatSN, ExpCmdSN and MaxCmdSN there, and nothing goes ahead of it, holds it behind a Response Fence or drops it from then on. Its buffers stay out until its bytes are sent, and the IoBuf of a Zero-copy send until the initiator has acknowledged them (ADR-0154). Its task slot is free at once, as it was when a send started.

**When a batch goes.** `IORing::block_on_with` calls a hook when no Ring task is ready and no completion is left to hand out, just before the ring waits. The hook sends every batch. It is not a turn, and a Connection gets a turn after it only when something there waited for the send: the rest of a send run, the flush or format behind a status, a Logout, a held PDU or a fence. When the hook wakes a turn, the ring is entered without a wait, so a long send run does not keep completions from other Connections. A batch that is full goes at the end of the turn that filled it.

**When a batch is full.** It takes no further PDU once it holds 16, which fill the 32 ranges one `sendmsg` takes, or as many as the header region has buffers, or once it holds 64 KiB, the most that loopback puts in one segment. The PDU that reaches the bound goes whole. Two kinds of PDU also end their batch:

- One whose data segment is in a data-segment buffer. The region has one such buffer for a send (ADR-0041), so no memory is added.
- One with more of its command behind it, as another Data-In PDU of its send run, or a flush or format that follows its status. The next Data-In PDU needs the IoBuf this one holds (ADR-0087).

What becomes ready then waits in the Transmit queue, without numbers.

**A short send.** A socket with little room takes only the first bytes of a batch. The buffers that went whole go back at once. All that is left, from the byte where the call stopped, in a header or in a data segment, goes as one `SENDMSG` through the ring, which waits for room, and again if that is short too. Until it has gone no PDU joins a batch, so what becomes ready meanwhile can still be fenced or dropped. The next batch goes directly again, so a slow reader costs at most one direct call for each of the ring's completions.

**Errors and closes.** A direct send that fails closes the Connection with the cause a failed send of the ring has. A Connection that closes for any reason sends its batch once more, as far as the socket takes it, because those PDUs have their numbers.

## Measured

fio's libiscsi engine with direct I/O, 1afb559 against df1e803, which sent through the ring, on 2026-12-23: a Raw File, one Session, the initiator on loopback, medians of six rounds a side. CPU is the whole server's, user and kernel mode.

| Job | Ring IOPS | Send batch IOPS | Change | Ring CPU us/cmd | Send batch CPU us/cmd | Change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| randread-4k-qd1 | 10 896 | 10 811 | -0.8% | 22.98 | 22.37 | -2.7% |
| randread-4k-qd32 | 66 382 | 119 319 | +79.7% | 15.01 | 8.28 | -44.9% |
| randwrite-4k-qd1 | 13 909 | 14 604 | +5.0% | 27.35 | 25.65 | -6.2% |
| randwrite-4k-qd32 | 82 203 | 117 555 | +43.0% | 12.13 | 8.45 | -30.3% |
| read-256k-qd32 | 6 872 | 6 879 | +0.1% | 132.85 | 131.84 | -0.8% |
| write-256k-qd32 | 17 002 | 17 102 | +0.6% | 52.69 | 52.19 | -1.0% |

Only the two 4 KiB jobs at queue depth 32 have IOPS ranges that do not overlap.

The `cpu-benchmark` gate, buffered, between the same commits, found fewer user-mode instructions per command on all six jobs: 14.5 to 33.9% fewer on a Raw File and 2.8 to 30.8% on QCOW2. It stopped on the user-mode cycles of randwrite-4k-qd32 on QCOW2, which rose 6.6%, and 6.9% in its rerun. They rose 4.9% under `--direct` too. A later run of that job on both commits, buffered, found all of the rise in the `rep movsb` of libc's `memmove`: from 846 to 2 100 cycles per command on a Raw File and from 938 to 2 206 on QCOW2, while the cycles outside `memmove` fell by 29% and 25%. That copy is the one of a write's data from the Receive buffer into its IoBuf (ADR-0136), and it moves no more bytes than before: 2 745 per command against 2 788 on a Raw File, and 2 679 against 3 000 on QCOW2. Each byte costs more, because the Receive buffer is more often in the L2 cache than in L1 when the copy reads it: 73% of the sampled loads against 27% on a Raw File, and 63% against 33% on QCOW2. Why it is there is not known. A memory fence before the copy did not take the cost over, and a pause before it did not make the copy cheaper, so it is not a wait for the kernel's writes. The rise was accepted, because the job's CPU per command, kernel mode included, fell 30.3%.

The same two commits ran on 2026-12-26 with the Target thread pinned to a CPU of its own, on loopback and over a 10 Gb/s cable between two network ports of one host, medians of six rounds a side. CPU is the Target thread's:

| Job | Path | Ring IOPS | Send batch IOPS | Change | Ring CPU us/cmd | Send batch CPU us/cmd | Change |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| randread-4k-qd32 | loopback | 66 916 | 123 857 | +85.1% | 14.86 | 8.01 | -46.1% |
| randread-4k-qd32 | cable | 73 771 | 67 208 | -8.9% | 10.07 | 8.39 | -16.7% |
| randwrite-4k-qd32 | loopback | 81 824 | 108 581 | +32.7% | 12.17 | 9.12 | -25.1% |
| randwrite-4k-qd32 | cable | 86 260 | 96 218 | +11.5% | 9.02 | 8.14 | -9.8% |

Over the cable a send does not run the initiator's TCP receive on the Target thread, so sharing one send saves less, and the Target thread is not the bottleneck: it used 0.57 to 0.79 of a CPU. Reads there lost IOPS, and the ranges of the two builds do not overlap. The cause is not known. The network cards had PCIe errors, and data seems to have got stuck in the Target's port while another server ran, so the cards are a suspect. Only a run on other cards can tell. A direct send carried 4.48 PDUs on average for reads over the cable, against 7.72 on loopback, and 43% of those sends carried one. The socket took part of a batch once in 58 541 sends.

## Considered options

- **A Send batch through the ring**, in which the PDUs ready when the socket freed went as one `SENDMSG`. Built and taken out: one wakeup carries one completion, so 96 to 97% of 4 KiB PDUs still went alone at queue depth 32, and it cost instructions and gained no IOPS. A flush that took a turn of its own cost 10 to 20% more instructions on every job.
- **One direct `sendmsg` for each PDU.** Rejected: it saves the turn, but each PDU still runs TCP's send path by itself, and a prototype of it showed no reliable gain at queue depth 32.
- **`MSG_MORE` on each PDU and a flush before the wait.** Built as a prototype and rejected: it reached 99.8k IOPS on randread-4k-qd32 and 100.4k on randwrite-4k-qd32 in the same benchmark, but the flush is one more system call, which queue depth 1 pays for every command, and one that is missed holds bytes back for about 200 ms.
- **Wait for several completions at once** (`min_wait_usec`), with sends on the ring. Rejected: up to 4 completions for up to 50 us took direct randread-4k-qd32 from 55-56k to 38-42k IOPS.
- **`MSG_WAITALL` on the ring's send of the rest**, so that the kernel retries it. Rejected: a send that fails after some bytes still completes short, so the Target thread needs the resume anyway.
- **More data-segment buffers for each Connection.** Rejected: most answers have no data segment in one, since a read goes from its IoBuf, and the memory would be locked for every Connection.

## Consequences

- Every Data-In PDU of a run with a data digest, and every sense segment, ends its batch, since it is in a data-segment buffer. Such a run gains only the turn.
- Up to 16 IoBufs of finished reads can be out for each Connection, and on a Connection whose initiator reads slowly they stay out until it does. A command of another Session that finds none free gets TASK SET FULL, as it does when the task slots are taken (ADR-0048).
- The Target thread runs TCP's send path itself on every send. It did before too, inside `io_uring_enter`.
