# CPU benchmark

- Base: `ccc039d` (`ccc039dcf0d1`)
- Head: `ccc039d` (`ccc039dcf0d1`)
- Image: raw, 8 passes, order base head head base head base base head
- Direct I/O: off, image in `/tmp`
- Block device options: base none, head none
- Target options: base `--nopin-interval 0`, head `--nopin-interval 5`
- Host: Intel(R) Core(TM) Ultra 7 255H, kernel 7.2.6-070206-generic, `fio-3.41`
- Events: `cpu_core/instructions/u,cpu_core/cycles/u`
- Load before each pass: 3.86 3.61 3.25 2.87 2.55 2.05 2.22 2.45

Instructions per command decide the verdict. A change counts only with p <= 0.05 and a size above both the noise between passes of one build and 0.25%.

| Job | Instr/cmd base | Instr/cmd head | Change | Noise | p | Verdict |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| randread-4k-qd1 | 12 844 | 12 899 | +0.43% | 0.00% | 0.029 | regressed |
| randread-4k-qd32 | 13 994 | 14 031 | +0.26% | 3.02% | 0.971 | no clear change |
| randwrite-4k-qd1 | 15 121 | 15 192 | +0.47% | 0.00% | 0.029 | regressed |
| randwrite-4k-qd32 | 15 079 | 15 097 | +0.12% | 0.66% | 0.514 | no clear change |
| read-256k-qd32 | 14 648 | 15 066 | +2.86% | 7.24% | 0.257 | no clear change |
| write-256k-qd32 | 18 629 | 18 568 | -0.33% | 8.91% | 0.886 | no clear change |

## Cycles and IOPS

Cycles are judged on 4 KiB jobs only, by the same rule with a floor of 2.0%, and only when no pass started above load 2.0. A rise is rerun, and stops the gate only if the rerun repeats it. IOPS are shown, not judged.

| Job | Cycles/cmd base | Cycles/cmd head | Change | Noise | p | Verdict | IOPS base | IOPS head | Change | Noise |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: |
| randread-4k-qd1 | 7 614 | 7 801 | +2.47% | 5.68% | 0.286 | not judged, load | 26 168 | 25 129 | -3.97% | 22.54% |
| randread-4k-qd32 | 6 736 | 7 264 | +7.83% | 9.51% | 0.029 | not judged, load | 102 487 | 98 040 | -4.34% | 6.68% |
| randwrite-4k-qd1 | 10 642 | 10 721 | +0.74% | 2.96% | 0.343 | not judged, load | 23 831 | 23 412 | -1.76% | 21.36% |
| randwrite-4k-qd32 | 7 760 | 7 671 | -1.15% | 2.32% | 0.143 | not judged, load | 89 133 | 91 499 | +2.65% | 12.97% |
| read-256k-qd32 | 39 613 | 40 237 | +1.57% | 15.71% | 0.771 | shown only | 14 604 | 14 779 | +1.20% | 7.25% |
| write-256k-qd32 | 39 871 | 39 255 | -1.54% | 17.77% | 0.800 | shown only | 16 231 | 16 680 | +2.77% | 10.90% |

## Profile of randread-4k-qd1

Instructions per command by symbol, from one `perf record` pass per build, largest change first.

| Symbol | Instr/cmd base | Instr/cmd head | Change |
| --- | ---: | ---: | ---: |
| `<riscsi_server::target::thread::TargetThreadState>::apply_scsi` | 135 | 45 | -90 |
| `<riscsi_server::target::thread::TargetThreadState>::plan_arrival` | 303 | 379 | +76 |
| `riscsi_server::target::thread::poll_turn::<false>::{closure#0}` | 1 973 | 1 925 | -48 |
| `<riscsi_server::target::thread::TargetThreadState>::dispatch` | 346 | 391 | +45 |
| `<riscsi_server::target::thread::TargetThreadState>::sync_nop` | 69 | 108 | +39 |
| `<riscsi_server::target::thread::TargetThreadState>::take_scsi_into` | 828 | 863 | +35 |
| `<uring::runtime::IORing>::poll_task` | 401 | 435 | +34 |
| `<uring::runtime::task::Spawned<riscsi_server::target::thread::spawn_connections::{closure#1}> as core::future::future::Future>::poll` | 306 | 277 | -28 |
| `0xffffffffa6e00080` | 408 | 436 | +28 |
| `<riscsi_server::target::thread::TargetThreadState>::start_command` | 276 | 250 | -26 |
| `riscsi_server::target::ffp::medium` | 68 | 44 | -24 |
| `core::ptr::drop_glue::<<riscsi_server::target::thread::TargetThreadState>::launch_medium::{closure#0}>` | 0 | 22 | +22 |
| `<uring::runtime::IORing>::read_at` | 135 | 114 | -21 |
| `__rustc::__rdl_alloc` | 19 | 0 | -19 |
| `<riscsi_server::target::thread::TargetThreadState>::accept_pdu` | 99 | 80 | -19 |

## Profile of randwrite-4k-qd1

Instructions per command by symbol, from one `perf record` pass per build, largest change first.

| Symbol | Instr/cmd base | Instr/cmd head | Change |
| --- | ---: | ---: | ---: |
| `riscsi_server::target::thread::poll_turn::<false>::{closure#0}` | 2 602 | 2 665 | +62 |
| `malloc` | 141 | 187 | +46 |
| `<riscsi_server::target::thread::TargetThreadState>::deliver_pdu` | 596 | 555 | -41 |
| `uring::runtime::task::wake_clone` | 144 | 105 | -39 |
| `<uring::ring::RingCore>::take_result` | 628 | 589 | -38 |
| `core::ptr::drop_glue::<<riscsi_server::target::thread::TargetThreadState>::launch_medium::{closure#0}>` | 0 | 38 | +38 |
| `riscsi_scsi::cdb::parse_cdb` | 204 | 170 | -34 |
| `<riscsi_server::target::thread::TargetThreadState>::accept_pdu` | 178 | 147 | -31 |
| `__memmove_avx_unaligned_erms` | 614 | 644 | +30 |
| `<uring::runtime::op::OpCore>::poll_core` | 826 | 799 | -27 |
| `<riscsi_server::target::thread::TargetThreadState>::dispatch` | 516 | 491 | -25 |
| `__rustc::__rdl_alloc` | 0 | 24 | +24 |
| `<uring::runtime::task::Spawned<riscsi_server::target::thread::spawn_connections::{closure#1}> as core::future::future::Future>::poll` | 361 | 337 | -24 |
| `<riscsi_server::target::thread::TargetThreadState>::apply_scsi` | 130 | 108 | -22 |
| `<uring::ring::RingCore>::enter` | 175 | 197 | +22 |

User mode only. Kernel work, including io_uring, is not counted.

Load passed 2.0 before a pass, so cycles were not judged and IOPS may be noisier.

Gate: stop (randread-4k-qd1 instructions, randwrite-4k-qd1 instructions)
