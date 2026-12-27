# Virtual Disk Test Suite (adapted from SNIA PTS)

A test suite for a **data LUN** on a riscsi Target. The LUN is bound to one Block Device, a Raw File or a QCOW2 image. LUN 0 is the administrative LUN and is never that disk. The suite keeps the parts of the SNIA Solid State Storage Performance Test Specification (PTS 2.0.2) that remain meaningful when the medium is a Block Device behind the network, and drops the parts that only make sense for physical NAND flash.

> **This is an adaptation, not SNIA PTS.** Results from this suite must not be reported as "SNIA PTS compliant". The SNIA spec is the source of the test structure; changes are marked below. Authoritative spec: SNIA SSS PTS v2.0.2 (see References).

---

## 1. What this suite measures

A data LUN's performance is the product of the whole path:

```
fio (libiscsi) -> network -> riscsi-server Target -> IoBuf -> Raw File or QCOW2
```

The suite measures that **end-to-end path** as seen by fio. It cannot isolate the host file behind the Target, and it does not try to.

### 1.1 What was removed from SNIA PTS, and why

| Removed | Why it is meaningless for a virtual disk |
|---|---|
| **Purge** (ATA Secure Erase, Sanitize, NVMe Format) | These commands don't reach the host file through a data LUN. UNMAP may only change provisioning metadata, so there is no way to restore a "Fresh-Out-of-Box" state. |
| **Workload Independent Pre-conditioning as defined** (2x capacity sequential write after a purge) | Its goal is to drive flash garbage collection into a known state. Replaced here by a plain allocation fill (section 3.1). |
| **ActiveRange 75% vs 100%** and over-provisioning | LUN LBAs don't map to physical flash, so the range setting says nothing about the Block Device. |
| **Write cache enabled / disabled (WCE/WCD)** setting | riscsi rejects MODE SELECT changes, so a write-cache setting is not applied. The host page cache of the Raw File is part of the path and is documented (section 2.3). |
| **Host Idle Recovery (HIR)** | Measures whether a physical drive uses idle time for garbage collection. On riscsi, idle time mostly lets the host page cache flush, which this test was not designed to interpret. |
| **Cross Stimulus Recovery (XSR)** | A 22+ hour test of drive garbage-collection recovery between sequential and random writes. On riscsi, transitions mostly reflect the host page cache of the Raw File or the QCOW2 overlay. |

### 1.2 What was kept

| Kept (adapted) | Purpose here |
|---|---|
| IOPS matrix | End-to-end IOPS across transfer sizes and read/write mixes |
| Throughput | Sequential bandwidth, usually network-bound |
| Latency (one outstanding I/O) | Round-trip response time including network and the Target |
| Write Saturation, renamed **Sustained Write** | Exposes cache exhaustion, destaging and throttling under continuous writes |
| Composite Block Size Workload | Mixed transfer-size load through the full path |
| DIRTH | Finds where the path saturates and how response time degrades as fio jobs and outstanding I/O change |
| Steady-state detection | Still needed to separate warm-up from stable results |

---

## 2. Methodology

### 2.1 Test flow

1. **Record the environment** (section 2.2).
2. **Baseline the path** (section 3.0).
3. **Initialize** the disk: write the whole range once (section 3.1).
4. Run each test in rounds until steady state or a maximum of 25 rounds.
5. Compute the measurement window and report.

### 2.2 What to record

Because the LUN's medium is a Block Device, results are meaningless without knowing the path. Record:

- **Client:** OS and kernel, fio and libiscsi versions, CPU model and count, NIC speed and offloads, MTU. fio is the initiator. A Target has one Portal Group and TPGT `1`, so there is no target-side multipath to record.
- **Network:** link speed, topology, switch hops, MTU end to end, measured ICMP round-trip time and `iperf3` throughput.
- **riscsi-server:** version, Block Device kind (Raw File or QCOW2), and for QCOW2 whether a backing file is open. A backing file is not a Block Device.
- **LUN:** capacity, logical block size (default 512), and the login result: HeaderDigest `None`, DataDigest `None`, MaxConnections `1`, InitialR2T `Yes`, ImmediateData `No`, MaxBurstLength `262144`. Also record task queue length and Max TCP connections. Task queue length is not MaxConnections, and Max TCP connections is not MaxConnections.

The runner records the client with `baseline-host` (`uname`, `lscpu`, `fio --version`, the libiscsi package version, `ip`, and `ethtool` on the route to the portal). It records the login keys with `baseline-login` (`iscsi-inq -d 6`, which prints each target reply as `TargetLoginReply: Key=value`), then appends `daemon show` for task queue length and Max TCP connections. ICMP and `iperf3` stay on `baseline-ping`, `baseline-jumbo`, `baseline-iperf-c2s`, and `baseline-iperf-s2c`.

### 2.3 Caching and the IoBuf

fio's libiscsi engine has no client page cache, so these jobs omit `direct=1`. One command uses one IoBuf. That buffer is MaxBurstLength bytes (`262144`) at the default logical block size of 512, and a longer transfer is rejected. The Raw File is a host file, so the host page cache on riscsi-server is part of the path. Treat it as part of the LUN and:

- state that cache in the report;
- make the test range larger than any cache you know of, or document that it fits;
- be suspicious of read results far above what the network or the Raw File can deliver.

### 2.4 Data pattern

Use **random, incompressible data** for writes (SNIA PTS requires random data too). Compressible or repeating data can be shrunk or deduplicated by the host and distort results. In fio use `--refill_buffers` and leave `--buffer_compress_percentage` at 0.

### 2.5 Steady state (kept from SNIA)

Run in **rounds**. A round is one pass through the test matrix. Steady state is reached when, over a five-round measurement window (rounds x-4 to x), for each tracked variable:

- the **range** (max minus min) is within **20% of the window average**, and
- the **slope** of the best linear fit changes the value by no more than **10% of the average** across the window.

Stop at steady state or after **25 rounds**. If steady state is not reached, report the last five rounds and say so. On a virtual disk, failure to converge usually points to cache or throttling behavior worth investigating.

```python
import numpy as np

def steady_state(window):
    """window: 5 consecutive per-round values of the tracked variable."""
    y = np.asarray(window, dtype=float)
    avg = y.mean()
    range_ok = (y.max() - y.min()) <= 0.20 * avg
    x = np.arange(len(y))
    slope, _ = np.polyfit(x, y, 1)
    slope_ok = abs(slope) * (len(y) - 1) <= 0.10 * avg
    return range_ok and slope_ok
```

### 2.6 Jobs and outstanding I/O

Keep the fio job count and the outstanding I/O per job **constant within a test**, as SNIA requires of its thread count and per-thread outstanding I/O. Default starting point, from the PTS enterprise recommendation: **4 jobs × 32 outstanding I/Os**. MaxConnections is `1`, so each job is its own Normal Session: set Max TCP connections to the job count, and set task queue length to jobs × outstanding I/O. Both values are copied onto the Target at spawn. DIRTH (3.7) then explores other pairs. A remote LUN often needs more outstanding I/O than a local Raw File to hide round-trip time, so check that sweep before concluding the path is slow.

### 2.7 Units

Capacities and bandwidth in base-10 (KB, MB, GB, MB/s). Transfer sizes in base-2 (KiB, MiB). The logical block size is a separate SCSI length, default 512 bytes. fio's `k` and `m` suffixes are base-2 by default.

### 2.8 Required reporting

For each test: the environment record, parameters (transfer size, mix, jobs, outstanding I/O, task queue length, Max TCP connections, runtime, data pattern), per-round values, the measurement window, whether steady state was reached, and average plus percentile latencies where available.

---

## 3. Tests

Origin column key: **SNIA** = taken from PTS with the same structure; **SNIA (adapted)** = changed for virtual disks; **Added** = not in SNIA.

| # | Test | Origin | Measures |
|---|---|---|---|
| 3.0 | Path baseline | Added | Network and backend limits, so results can be interpreted |
| 3.1 | Initialization (allocation fill) | SNIA (adapted) | Forces allocation and gives a consistent starting state |
| 3.2 | IOPS matrix | SNIA (adapted) | Random I/O rate across transfer sizes and mixes |
| 3.3 | Throughput | SNIA (adapted) | Sequential bandwidth |
| 3.4 | Latency | SNIA (adapted) | Response time with one outstanding I/O |
| 3.5 | Sustained Write | SNIA (adapted from Write Saturation) | Behavior under long continuous writes |
| 3.6 | Composite Block Size Workload | SNIA | Mixed transfer-size load |
| 3.7 | DIRTH | SNIA | Saturation point and response-time degradation |

### 3.0 Path baseline (added, not from SNIA)

Establish the ceilings before interpreting any result.

1. **Network:** `iperf3` throughput in both directions, and ICMP `ping` round-trip time. For jumbo frames, verify end to end (for example `ping -M do -s 8972`). ICMP `ping` is not TEST UNIT READY.
2. **Raw File:** where possible, run the same fio jobs on the riscsi-server host against that file, with `libaio` or `io_uring` rather than libiscsi.
3. **Sanity check for a sparse Raw File or QCOW2:** read a never-written range on the data LUN and note the speed. Unusually fast reads of unwritten ranges mean the Target is returning zeros without reading the host file.

**Interpretation.** If results sit at the network ceiling, the network is the limit. If local Raw File results are far higher than data-LUN results, the loss is in iSCSI or the network, not the host file.

To compare the CPU cost of two commits, use `load-testing/cpu_benchmark.py` rather than this suite. It counts user-mode instructions per command, which show changes well below IOPS noise.

### 3.1 Initialization (allocation fill)

**Replaces:** SNIA Purge and Workload Independent Pre-conditioning.

**Purpose.** Make sure the entire test range is allocated and holds real data before measuring. Without this, reads on thin-provisioned or sparse disks can return instantly from metadata, and first writes may be slower than steady-state writes because of allocation.

**Procedure.** Write the whole data LUN **once** with sequential 128 KiB transfers of random data. 128 KiB fits in one IoBuf; 1 MiB does not. Use **two passes** when the Block Device is QCOW2 and the second pass should rewrite the overlay. The backing file is never written.

```bash
# Every ':' in the URL, including the IQN, is written '\:'.
# LUN 1 is the data LUN. LUN 0 is the administrative LUN and has no Block Device.
FILENAME='iscsi\://127.0.0.1\:3260/iqn.2026-01.com.example\:data/1'
fio --name=init --filename="$FILENAME" --ioengine=libiscsi \
    --rw=write --bs=128k --iodepth=32 --numjobs=1 --size=100% \
    --refill_buffers
```

(Destructive. Use a Raw File or QCOW2 image created for the test.)

### 3.2 IOPS matrix

**Origin.** SNIA IOPS test. Transfer sizes that do not fit in one IoBuf are omitted.

**Matrix.**

- **Read/write mix (outer loop):** 100/0, 95/5, 65/35, 50/50, 35/65, 5/95, 0/100
- **Transfer size (inner loop):** the sizes below that fit in one IoBuf

| Transfer size | In SNIA PTS | Used by the Phoronix fio profile | Fits in one IoBuf |
|---|:---:|:---:|:---:|
| 0.5 KiB | Yes | No | Yes |
| 4 KiB | Yes | **Yes (used by fio)** | Yes |
| 8 KiB | Yes | **Yes (used by fio)** | Yes |
| 16 KiB | Yes | **Yes (used by fio)** | Yes |
| 32 KiB | Yes | **Yes (used by fio)** | Yes |
| 64 KiB | Yes | **Yes (used by fio)** | Yes |
| 128 KiB | Yes | **Yes (used by fio)** | Yes |
| 512 KiB | No | **Yes (used by fio)** | No |
| 1 MiB (1024 KiB) | Yes | **Yes (used by fio)** | No |
| 2 MiB | No | **Yes (used by fio)** | No |
| 4 MiB | No | **Yes (used by fio)** | No |
| 8 MiB | No | **Yes (used by fio)** | No |

The Phoronix column lists the transfer sizes used by the fio test profile (`pts/fio`) on OpenBenchmarking.org. The profile offers no 256 KB option. Its labels are KB and MB; they are assumed to mean KiB and MiB (fio suffixes are base-2), which is worth confirming in the profile's run script.

One IoBuf is MaxBurstLength bytes (`262144`). A longer transfer is rejected. SNIA's 1024 KiB size, and every Phoronix size above 128 KiB, are not cells.

- **Runnable set (7 sizes):** 0.5, 4, 8, 16, 32, 64, 128 KiB, giving 49 cells and a 49-minute round at one minute per cell.

**Access.** Random. **Cell length:** 1 minute, plus a short ramp-up. Fixed jobs and outstanding I/O (section 2.6): 4 jobs × 32, so task queue length is 128 and Max TCP connections is 4.

**Steady-state tracking variables.**

- Random 4 KiB, 100% write (0/100)
- Random 64 KiB, 65/35 read/write
- Random 128 KiB, 100% read (100/0)

SNIA tracks a 1024 KiB read. That transfer does not fit in one IoBuf, so this suite tracks the 128 KiB read instead. All three must reach steady state.

```bash
#!/usr/bin/env bash
# Destructive for writes. FILENAME is the data LUN from section 3.1.
FILENAME='iscsi\://127.0.0.1\:3260/iqn.2026-01.com.example\:data/1'
SIZES="512 4k 8k 16k 32k 64k 128k"
MIXES="100 95 65 50 35 5 0"                                # percent reads, SNIA order
ROUND=${1:-1}

for mix in $MIXES; do
  for bs in $SIZES; do
    fio --name=iops_r${ROUND}_${mix}_${bs} --filename="$FILENAME" \
        --ioengine=libiscsi \
        --rw=randrw --rwmixread=$mix --bs=$bs \
        --iodepth=32 --numjobs=4 --group_reporting \
        --runtime=60 --time_based --ramp_time=5 \
        --refill_buffers \
        --output-format=json --output=iops_r${ROUND}_${mix}_${bs}.json
  done
done
```

**Reports.** For each cell, the average of the five-round window. Tables and 2D/3D plots of IOPS versus transfer size and mix.

**Interpretation.** Small-transfer IOPS are often capped by CPU per I/O, task queue length, or Max TCP connections rather than the Raw File. Large-transfer results are usually capped by the network.

### 3.3 Throughput

**Origin.** SNIA Throughput test.

**Matrix.** Sequential read (100/0) and sequential write (0/100) at **128 KiB**, one minute per round. SNIA also specifies 1024 KiB. That transfer does not fit in one IoBuf, so it is not a cell.

**Jobs.** SNIA fixes the thread count at **1** so the I/O stream stays sequential. Keep one fio job, and use 32 outstanding I/Os. Task queue length is 32 and Max TCP connections is 1. If the result is far below the network ceiling, rerun with more outstanding I/O and note it as a variant.

**Steady-state variable.** Average sequential write MB/s at 128 KiB.

```bash
FILENAME='iscsi\://127.0.0.1\:3260/iqn.2026-01.com.example\:data/1'
for rw in read write; do
  fio --name=tp_128k_${rw} --filename="$FILENAME" \
      --ioengine=libiscsi --rw=$rw --bs=128k \
      --iodepth=32 --numjobs=1 \
      --runtime=60 --time_based --ramp_time=5 --refill_buffers \
      --output-format=json --output=tp_128k_${rw}.json
done
```

**Interpretation.** On 1, 10 or 25 GbE the link or protocol often sets the limit. Report the result next to the `iperf3` baseline as a percentage of link capacity.

### 3.4 Latency

**Origin.** SNIA Latency test.

**Matrix.** Mix 100/0, 65/35, 0/100 by transfer size 8, 4, 0.5 KiB, at **one job and one outstanding I/O**. Task queue length is 1 and Max TCP connections is 1.

**Steady-state variable.** Average latency of random 4 KiB writes.

**Procedure.**

1. Loop the 9 cells at one minute each until steady state, recording average and maximum latency.
2. Run **random 4 KiB write for 20 minutes** and record average, 99.999% ("five nines") and maximum latency, plus IOPS. For more nines, ensure enough I/Os occur: nine nines needs at least a billion, and 1.5x that is recommended.

```bash
FILENAME='iscsi\://127.0.0.1\:3260/iqn.2026-01.com.example\:data/1'
fio --name=lat_4k_w --filename="$FILENAME" --ioengine=libiscsi \
    --rw=randwrite --bs=4k --iodepth=1 --numjobs=1 \
    --runtime=1200 --time_based --refill_buffers \
    --lat_percentiles=1 --percentile_list=50:90:99:99.9:99.99:99.999 \
    --output-format=json --output=lat_4k_w.json
```

**Interpretation.** Latency here equals network round trip, plus the Target, plus the Raw File. Subtract the measured ICMP RTT from section 3.0 to estimate the riscsi-server share. Tail percentiles (99.99% and above) usually reveal network jitter, retransmits, or stalls on the Target.

### 3.5 Sustained Write (adapted from Write Saturation)

**Origin.** SNIA Write Saturation test. The "Fresh-Out-of-Box" start, and drive-fill interpretation as flash garbage collection, are dropped. What remains is a long continuous write that exposes cache exhaustion, destaging, and throttling.

**Procedure.**

1. Initialize (3.1).
2. Apply continuous **random 4 KiB writes** (100% write) at 4 jobs × 32 outstanding I/Os. Task queue length is 128 and Max TCP connections is 4.
3. Run for **6 hours**, or 4x the LUN capacity written, or until a five-round steady state (one-minute samples spaced 30 minutes apart), whichever comes first. Shorten or lengthen to suit the Block Device, and state the choice.
4. Log IOPS, average latency and maximum latency at fixed intervals.
5. Optional workloads from SNIA: random 4 KiB read-intensive (100/0), random 8 KiB 65/35 (OLTP-like), sequential 128 KiB 90/10 (video on demand), sequential 0.5 KiB 50/50 (metadata).

```bash
FILENAME='iscsi\://127.0.0.1\:3260/iqn.2026-01.com.example\:data/1'
fio --name=sustained_w --filename="$FILENAME" --ioengine=libiscsi \
    --rw=randwrite --bs=4k --iodepth=32 --numjobs=4 --group_reporting \
    --runtime=21600 --time_based --refill_buffers --per_job_logs=0 \
    --write_iops_log=sustained --write_lat_log=sustained --log_avg_msec=60000
```

**Reports.** IOPS and latency versus time, and versus total GB written.

**Interpretation.** Look for an early high plateau followed by a drop. It is typically the host page cache of the Raw File filling, followed by sustained rates limited by that file. Periodic dips can indicate flushing. This does **not** reveal anything about flash garbage collection in the host file.

### 3.6 Composite Block Size Workload (CBW)

**Origin.** SNIA CBW (formerly Enterprise Composite Workload), derived from the JEDEC composite enterprise workload (JESD219).

> **Detail level.** The block-size rows below are the Table 13-1 weights already copied into the job files. Table 13-2's LBA bands are not applied: `bssplit` draws a size, and it does not couple that size to an address range.

**Purpose.** A single workload in which each I/O's transfer size is drawn from a defined distribution, giving a more realistic mixed-size stimulus than fixed-size tests. Every size in that distribution has to fit in one IoBuf.

**Structure (from the spec's outline).** Condition with the composite workload until steady state, then measure IOPS and response time at demand levels called MaxIOPS, MidIOPS and MinIOPS, with response-time histograms at each point.

**Block sizes.** The IOPS matrix omits 1 KiB, 1.5 KiB, 2 KiB, 2.5 KiB, 3 KiB, and 3.5 KiB. Each of those is a 1% Table 13-1 row and fits in one IoBuf, so the CBW jobs include them. Leaving them out was a 94% split; putting their own 1% back is not a redistribution of the other rows. 128 KiB has no Table 13-1 row, so it is not in the split. The weights sum to 100:

`512/4:1k/1:1536/1:2k/1:2560/1:3k/1:3584/1:4k/67:8k/10:16k/7:32k/3:64k/3`

`1536`, `2560`, and `3584` are 1.5 KiB, 2.5 KiB, and 3.5 KiB. The read/write mix is 40% read. Outstanding I/O is the DIRTH point for MaxIOPS, MidIOPS, or MinIOPS.

### 3.7 DIRTH

**Origin.** SNIA Demand Intensity / Response Time Histogram. PTS 2.0.2 also calls it the Thread Count / Queue Depth Sweep. In this suite the two axes are fio jobs and outstanding I/O per job. Their product is the task queue length, not an iSCSI login key.

> **Detail level.** The exact loop values and report requirements are in section 14 of the PTS 2.0.2 PDF and were not reviewed line by line. SNIA presentations describe sweeping from about 32 jobs × 32 outstanding I/Os down to 1 × 1, with an OLTP-style example workload of random 8 KiB at 65% read.

**Purpose.** Show how IOPS, bandwidth and response time change as outstanding I/O changes. This is the most informative test for a data LUN, because it reveals the **saturation knee** of the path: the point where more concurrency adds latency but no more throughput.

**Procedure.**

1. Initialize and condition with the chosen workload to steady state.
2. Sweep jobs and outstanding I/O per job from high to low, measuring each point. Before each point, set task queue length to jobs × outstanding I/O and Max TCP connections to the job count. Both are copied onto the Target at spawn.
3. Plot IOPS and response time against task queue length.
4. Identify the **MaxIOPS**, **MidIOPS** and **MinIOPS** points and capture latency histograms there. MinIOPS is one job and one outstanding I/O.

```bash
# Example sweep (values are illustrative; use the spec's loop values for PTS-style work).
# T is the fio job count. Q is outstanding I/O per job.
# task queue length is T*Q. Max TCP connections is T.
FILENAME='iscsi\://127.0.0.1\:3260/iqn.2026-01.com.example\:data/1'
for tq in "32 32" "16 32" "8 32" "4 32" "4 16" "4 8" "2 8" "2 4" "1 4" "1 2" "1 1"; do
  set -- $tq; T=$1; Q=$2
  fio --name=dirth_T${T}Q${Q} --filename="$FILENAME" --ioengine=libiscsi \
      --rw=randrw --rwmixread=65 --bs=8k --iodepth=$Q --numjobs=$T --group_reporting \
      --runtime=120 --time_based --ramp_time=10 --refill_buffers \
      --lat_percentiles=1 --percentile_list=50:99:99.9:99.99 \
      --output-format=json --output=dirth_T${T}Q${Q}.json
done
```

**Interpretation.** Find the smallest task queue length that reaches near-maximum IOPS. Beyond it, response time rises without a throughput gain, so that is the sensible operating point.

---

## 4. Suggested run order and time budget

| Step | Test | Approx. time |
|---|---|---|
| 0 | Record environment, path baseline (3.0) | 15 to 30 min |
| 1 | Initialization (3.1) | Depends on capacity and bandwidth |
| 2 | Latency (3.4) | About 10 min per round plus 20 min histogram |
| 3 | Throughput (3.3) | About 2 min per round |
| 4 | DIRTH (3.7) | 20 to 40 min |
| 5 | IOPS matrix (3.2) | 49 min per round, up to 25 rounds |
| 6 | CBW (3.6) | Per spec |
| 7 | Sustained Write (3.5) | Up to 6 hours |

Running Latency, Throughput, and DIRTH first gives a useful picture quickly. The IOPS matrix with steady-state tracking is the long pole, and a single round over a stable Target is often enough for a first look.

---

## 5. Interpreting results: what each number tells you

| Observation | Likely cause |
|---|---|
| Throughput pinned near link speed | Network-bound. The Raw File may be faster. |
| Small-transfer IOPS flat as task queue length rises | CPU, task queue length, or Max TCP connections |
| Latency far above ICMP RTT with one outstanding I/O | Time in the Target or the Raw File |
| Large tail latency, normal average | Network jitter, retransmits, or stalls on the Target |
| Fast reads of unwritten ranges | A sparse Raw File or QCOW2 returning zeros. Initialize first. |
| IOPS drops after a long write | Host page cache of the Raw File exhausted, or throttling |
| No steady state after 25 rounds | Cache or throttling that changes over time |
| Data-LUN result far below the local Raw File result | Loss is in iSCSI or the network |

---

## 6. Limitations

- Results describe one fio client, one network, one riscsi-server, and one data LUN.
- Other load on the host can show run-to-run variation. Repeat runs and report variance.
- A data LUN cannot be purged to a known state, so absolute reproducibility is lower than for a physical drive. Record the Block Device (Raw File or QCOW2, fill level, backing file, concurrent load).
- Nothing here measures data integrity or reliability. Add a verify pass (`--verify=crc32c`) if integrity matters.

---

## References

### Primary source

- **SNIA SSS Performance Test Specification v2.0.2** (SNIA Standard, Oct 1, 2020): https://www.snia.org/sites/default/files/2025-02/SNIA-SSS-PTS-2.0.2.pdf
- SNIA SSS PTS landing page: https://snia.org/tech_activities/standards/curr_standards/pts
- SNIA IOPS test overview (56-cell matrix, 56-minute round): https://www.snia.org/forums/sssi/pts/iops

### SNIA background material

- SNIA PTS testing service (list of tests): https://www.snia.org/forums/sssi/ptstest
- SSSI Tech Notes, PTS User Guide (2013): https://www.snia.org/sites/default/files/SNIASSSITechNotesPTSUserGuide2013.pdf
- Future Memory and Storage 2018, SNIA PTS tutorial (composite workload, JEDEC 219): https://files.futurememorystorage.com/proceedings/2018/20180806_TutorialG_Kim.pdf
- SNIA Persistent Memory Summit 2019, DIRTH loop and OLTP example: https://www.snia.org/sites/default/files/PM-Summit/2019/presentations/10-PMSummit19-Kim-Performance-Benchmarking-Comparison.pdf

### Phoronix fio transfer sizes (section 3.2)

- OpenBenchmarking.org `pts/fio` test page: https://openbenchmarking.org/test/pts/fio
- Public fio result showing size configurations: https://openbenchmarking.org/result/2201202-NE-MANTAFIO704
- fio documentation: https://fio.readthedocs.io/

### Notes on sources

- The Phoronix block-size list is from the OpenBenchmarking.org page, which showed profile revision 2.1.0 (December 2023) with usage data as of November 2024. The profile may have changed since, so check the page before relying on the list.
- The CBW and DIRTH sections are summarized from the spec's outline and SNIA presentations. Read sections 13 and 14 of the spec for exact parameters.
- Everything marked "Added" or "adapted" is this suite's own design, not SNIA's.
- SNIA permits use of the specification for personal and internal business use with attribution. This file paraphrases it and does not reproduce its text or tables.
