# riscsi and LIO over loopback

Runs of 2026-12-27 with fio and the Target on one host. riscsi is 809e82a, as
in the comparison over a cable (`lio-20261227-809e82aa-link.md`), which is older
than the published code. LIO is the kernel's own iSCSI target. Tables give
medians over rounds.

## Findings

- **Queue depth 32:** riscsi is ahead on all four jobs, from 1.21 to 2.1 times.
- **Queue depth 1:** LIO is 4% ahead on 4 KiB reads and 6% behind on 4 KiB
  writes, where the ranges overlap.
- **LIO nearly fills one CPU at queue depth 32.** It keeps both threads of a
  Connection on one CPU, see below.

## Setup

- Host: Core Ultra 7 255H, kernel 7.2.6-070206-generic, fio 3.41 with
  libiscsi.
- CPUs: riscsi's Target thread on CPU 5 and fio on CPUs 0-4. LIO's Connection
  threads were allowed CPUs 0-5.
- RPS on `lo` was off.
- Medium: 1 GiB Raw File on ext4 over dm-crypt on NVMe, direct I/O, filled
  before each turn's jobs. LIO kept one image for all rounds; riscsi got a new
  one each round.
- One Session with one Connection in every job.
- LIO: `fileio` backend with asynchronous direct I/O and without `O_DSYNC`, no
  authentication, other settings at the kernel's defaults. Among those is a
  `MaxRecvDataSegmentLength` of 8 KiB, so a PDU with write data carries at most
  8 KiB.
- 6 rounds. A third server also took turns in these rounds, and its results are
  not part of this report. The servers took turns within each round, and each of
  their six possible orders ran once. `sync` and `fstrim --all` ran before each
  turn.
- The 1-minute load before each turn was 1.5 to 3.4, much of it left over
  from the turn before.

## Results

Machine CPU is the whole machine's, less its idle use, and is taken from rounds
2 to 6. In round 1 the desktop was busy while the idle use before riscsi's turn
was measured, so too much was taken off. The other columns use all six rounds.

| Job | Server | IOPS | Range | Vs riscsi | Mean us | p99 us | Machine CPU us/cmd | of which fio |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| randread-4k-qd1 | riscsi | 12 970 | 12 898-13 080 | 1.00x | 77 | 107 | 35.8 | 12.8 |
| randread-4k-qd1 | lio | 13 426 | 13 362-13 451 | 1.04x | 74 | 95 | 33.9 | 15.3 |
| randread-4k-qd32 | riscsi | 122 842 | 122 383-123 536 | 1.00x | 245 | 344 | 18.6 | 5.7 |
| randread-4k-qd32 | lio | 67 329 | 65 307-67 895 | 0.55x | 445 | 676 | 30.5 | 9.4 |
| randwrite-4k-qd1 | riscsi | 18 549 | 17 199-19 271 | 1.00x | 53 | 101 | 42.6 | 16.9 |
| randwrite-4k-qd1 | lio | 17 476 | 15 943-17 907 | 0.94x | 57 | 181 | 44.2 | 18.7 |
| randwrite-4k-qd32 | riscsi | 109 365 | 98 848-111 125 | 1.00x | 192 | 346 | 27.0 | 9.0 |
| randwrite-4k-qd32 | lio | 90 535 | 88 592-93 323 | 0.83x | 289 | 446 | 29.0 | 10.0 |
| read-256k-qd32 | riscsi | 6 853 | 6 661-6 917 | 1.00x | 4 666 | 5 439 | 364.2 | 73.3 |
| read-256k-qd32 | lio | 3 264 | 3 255-3 275 | 0.48x | 9 800 | 12 059 | 704.4 | 207.4 |
| write-256k-qd32 | riscsi | 17 289 | 17 156-17 504 | 1.00x | 1 096 | 2 040 | 257.8 | 56.9 |
| write-256k-qd32 | lio | 10 027 | 9 978-10 074 | 0.58x | 2 958 | 5 079 | 391.6 | 84.1 |

- LIO's host sent 31 segments again in one of its 256 KiB read rounds. That
  round's IOPS were within the range of the others.

## CPU of the server's threads

Share of one CPU across the job:

| Job | riscsi, Target thread | LIO, both threads |
| --- | ---: | ---: |
| randread-4k-qd1 | 0.24 | 0.22 |
| randread-4k-qd32 | 0.99 | 0.90 |
| randwrite-4k-qd1 | 0.37 | 0.26 |
| randwrite-4k-qd32 | 0.98 | 0.89 |
| read-256k-qd32 | 0.88 | 0.98 |
| write-256k-qd32 | 0.97 | 0.95 |

Every sample found both of LIO's threads on CPU 0. The kernel gives the receive
and the transmit thread of a Connection the same single CPU
(`iscsit_thread_get_cpumask` in `drivers/target/iscsi/iscsi_target.c`), so with
one Connection they share it, here with fio, which may also run on CPU 0. The
table leaves out what LIO does in other kernel threads. Several Connections
would spread LIO over more CPUs, and were not measured.

## Data

`lio-20261227-809e82aa-loopback.json` holds every round of the two servers.
Scratch scripts ran the comparison.
