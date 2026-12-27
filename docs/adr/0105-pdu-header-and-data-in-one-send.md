# A PDU's header and data segment go in one send

Every PDU that the Target thread sends with a data segment goes on the socket with that segment right behind its header, as two iovecs of one `sendmsg`, but for a large read, whose data goes in a Zero-copy send of its own (ADR-0154). The same call carries the other PDUs of its Send batch (ADR-0152). The data segment is in a Connection PDU buffer, or for a Data-In in the IoBuf of its read (ADR-0087). That covers a command's send run (a Data-In, or a SCSI Response with sense data) and the PDUs outside one that carry data (a NOP-In with ping data, a Text Response, a Reject). A PDU without a data segment, such as an R2T or a SCSI Response without sense data, is one iovec, its header. A PDU with a data segment used to go as a header write and then, after its completion, a data write, which went because under `TCP_NODELAY` each write left as a TCP segment of its own, so every PDU with data took two trips into the kernel's TCP send path and two completions.

The header and the data segment are in separate Buffer regions (ADR-0041), and one fixed-buffer operation reaches one region (ADR-0050), so the send reaches both by address. What a direct send leaves over goes through the ring as one `SENDMSG` (ADR-0152). That operation holds its buffers and gives them back with its result (ADR-0001). A Connection keeps its socket reads and these sends as one future type, `OpFut<Transferred>`, whose result carries the buffer of a read, or the ranges of a send. The `msghdr` and iovecs of a send live in a box that its pending slot keeps, and the `Vec` of its ranges is the one the Send batch had and gets back, so a warmed-up send allocates nothing. Both sends set `MSG_NOSIGNAL`, so a peer that has gone fails them with `EPIPE` rather than raising `SIGPIPE`.

## Measured

A scratch build with the same send, `a168125`, was measured against `5c020d3`, which wrote the header and then the data. Both are without this record's other code.

fio's libiscsi engine with direct I/O on 2026-11-21, 6 rounds, a 1 GiB Raw File on ext4 over dm-crypt on NVMe, initiator on loopback. The 1-minute load was 2.2 to 5.0. IOPS are medians. Spread is that of the joined send's rounds:

| Job | Header, then data | One send | Spread |
|---|---:|---:|---:|
| randread-4k-qd32 | 46 715 | 60 674 | 7.6% |
| randwrite-4k-qd32 | 73 757 | 66 142 | 19.9% |
| randread-4k-qd1 | 10 913 | 10 205 | 43.1% |
| randwrite-4k-qd1 | 14 208 | 12 407 | 19.1% |
| read-256k-qd32 | 6 769 | 6 781 | 1.6% |
| write-256k-qd32 | 17 028 | 16 720 | 71.7% |

- Reads at queue depth 32 gained 30%, beyond the spread. The Target thread, which runs at one CPU there, spent 16.4 us per read in place of 21.4 us.
- The other jobs moved within their spread.

`cpu_benchmark.py --image raw --direct on`, 8 passes, user-mode instructions per command:

| Job | Header, then data | One send | Change |
|---|---:|---:|---:|
| randread-4k-qd1 | 15 802 | 13 188 | -16.5% |
| randread-4k-qd32 | 17 665 | 14 838 | -16.0% |
| read-256k-qd32 | 24 451 | 20 154 | -17.6% |
| randwrite-4k-qd1 | 15 677 | 15 790 | +0.7% |
| randwrite-4k-qd32 | 16 252 | 16 335 | +0.5% |
| write-256k-qd32 | 17 526 | 17 561 | +0.2% |

A read answer is a PDU with data, so it loses a transmit completion and a turn of the Target thread. A write answer is a SCSI Response without sense data, whose send did not change.

## Considered options

- **`MSG_MORE` on the header write**, so that TCP holds the header until the data write. Rejected: a scratch build, `1779832`, reached 52k IOPS at randread-4k-qd32 against 61k for one send. The two writes still ran in series, each with its submission and its completion.
- **`TCP_CORK` around each PDU.** Rejected: it adds two socket option changes per PDU to the two writes, which still run in series.
- **`MSG_WAITALL`**, so that io_uring retries a short send itself. Rejected: a send that fails after it has put some bytes out still completes short, so the Target thread needs the resume anyway.
- **A fixed-buffer send of both regions.** Not built: vectored sends of registered buffers came after Linux 6.12, so they would raise the minimum kernel (ADR-0050).
- **A send bundle** (`IORING_RECVSEND_BUNDLE`, Linux 6.10): one `SEND` takes, in order, every buffer queued so far in a provided-buffer ring. Not built: it is a Ring operation, whose completion takes a turn of its own, and the Target thread sends without one (ADR-0152).
- **A zero-copy send** (`IORING_OP_SENDMSG_ZC`). Rejected for 4 KiB: each send completes twice, once when it is queued and again when the kernel lets go of its pages, so buffers stay out longer, and pinning pages costs more than copying 4 KiB. A Data-In PDU with at least 64 KiB of data does go in one, as `IORING_OP_SEND_ZC`, which cut the Target thread's CPU per 256 KiB read by 64.7% over a 10 Gb/s cable (ADR-0154).

## Consequences

- A PDU with data costs the Target thread no send of its own for its data segment.
- Every operation's future carries its pending submission, so the largest submission sets the size of every future. A send keeps its ranges in a `Vec`, so a read or write sets it. A `Buffer` keeps its length, and a `Transfer` its range, as `u32`s, which a region of at most 1 GiB allows, so that a future is 64 bytes and an `InflightPdu` 96. A send that held its two ranges in place, with 64-bit lengths, made them 112 and 144 bytes, and the Target thread, which then moved them out of the Connection's slot and back on every turn, ran about 9% more user-mode instructions per command on every job, in `memmove`. The Target thread moves the narrower fields one by one where it moved 64-bit ones in 16-byte chunks, which costs about 1% more user-mode instructions per command on the 4 KiB jobs. Tests in `uring` and `riscsi-server` hold the sizes.
- A socket transfer's result carries no lengths of its own. Each range of a send says where it lies in its buffer.
- The kernel reaches the two buffers through their user addresses on every send, where a fixed-buffer write uses the registration. A socket send copies its bytes either way, but for a Zero-copy send (ADR-0154).
- `IORing::new` probes for `SENDMSG` (ADR-0050).
