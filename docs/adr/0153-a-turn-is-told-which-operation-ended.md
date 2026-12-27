# A turn is not told which operation ended

A completion says only which Ring task to wake (ADR-0050). The turn that task runs polls its receive, its send and its medium transfers in order, and takes the first that has ended. The receive and the send stay in the Connection's slot while they are polled.

A tag on every Ring operation, which the ring handed back when the operation ended so that the turn polled only that one, was built and measured, and taken out again. It cost 2.3% to 4.8% more user-mode instructions per command on three of the four 4 KiB jobs, and saved at most 1.9% on the fourth.

**No Connection keeps another waiting.** A turn that has acted on one completion looks for the next without parking, so it may take several of its own in a row, in the order of its list and not in the order they ended. It finds only what the ring has harvested. The ring harvests more when no Ring task is ready, or when its submission queue is full, so what ends meanwhile normally waits until the other Connections have had their turn.

## Measured

User-mode instructions per command from the `cpu-benchmark` gate on 2026-12-23, buffered, 8 passes. The tag is 1e90cd1, and "before" is 8afd204, its parent:

| Job | Raw before | Raw with the tag | Change | QCOW2 before | QCOW2 with the tag | Change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| randread-4k-qd1 | 6 767 | 7 092 | +4.80% | 7 672 | 7 997 | +4.24% |
| randread-4k-qd32 | 5 806 | 5 740 | -1.14% | 6 740 | 6 614 | -1.87% |
| randwrite-4k-qd1 | 7 493 | 7 835 | +4.56% | 8 332 | 8 706 | +4.50% |
| randwrite-4k-qd32 | 6 975 | 7 156 | +2.60% | 7 715 | 7 895 | +2.33% |
| read-256k-qd32 | 7 308 | 6 619 | -9.43% | 14 050 | 12 358 | -12.04% |
| write-256k-qd32 | 8 976 | 8 890 | -0.95% | 13 782 | 13 629 | -1.11% |

The changes of randread-4k-qd32 on a Raw File and of write-256k-qd32 on both are within the noise. The gate stopped on both images. The tag was to stay only if a 4 KiB job fell by 3%.

The search is long only for reads at queue depth 32, where callgrind counted 10.2 polls of a Ring operation per command. It counted 4.0 for reads and 5.2 for writes at queue depth 1, and 2.0 for writes at queue depth 32. Asking the ring what ended cost 186 to 280 instructions per command in the turn (`next_operation`) on the three jobs that rose, and the polls it saved there were worth less.

The tag cut the user-mode cycles of randread-4k-qd32 by 4.3% on both images. The IOPS of read-256k-qd32 on QCOW2 fell from 15 742 to 10 970, and the ranges of the passes do not overlap. Why is not known. On a Raw File they did not change.

Leaving the receive and the send in the slot, where each turn used to move them out and back, saved 2.6% to 3.7% of the instructions on every 4 KiB job on both images (1acbcea to 8afd204).

## Considered options

- **No turns: the ring calls a handler for each completion.** Rejected: every rule on what one Connection does before another, what a kick resumes and what a close leaves running is written for turns (ADR-0074, ADR-0078, ADR-0099).
- **Submit a medium transfer where it is launched**, and not in its owner's turn. Rejected: another Connection's turn or the inbox may launch it, and the completion would then wake the wrong Ring task.
- **Act on every transfer that has ended in one turn.** Not built: at queue depth 32 a read took 1.1 turns, and their future was polled 1.2 times, so there was little left to join.
