# riscsi

A userspace iSCSI target for Linux that exports Raw File and QCOW2 images, including QCOW2 images with backing files, and host block devices. Each Target runs on its own thread over io_uring.

[Benchmarks against LIO](#performance), the kernel's own iSCSI target, are further down this page.

## Foreword

This project grew out of several ambitions. The first was to create an iSCSI server that lives entirely in user space and serves QCOW2 images. The second was to make it easy to integrate into automated environments and to orchestrate. The third was for it to be thoroughly tested and benchmarked.

Last but not least, it was a means of self-education: an excuse to explore the inner workings of Linux, such as io_uring, huge pages and zero-copy techniques, and to try my hand at AI-driven development.

To my genuine surprise, the endeavour succeeded. The server took shape and achieved a level of performance that I had not expected. Fitting it into an existing environment proved surprisingly easy, too.

I am acutely aware that the age of iSCSI is already in decline, and that this project was outdated from the moment it was conceived. Nor do I expect it to find users other than myself, given that the code is largely AI-generated. Yet, I am quite happy with the result.

## Requirements

- Linux 6.12 or later on x86
- Rust, at the version pinned in `rust-toolchain.toml`
- Python 3.13 or later to run `riscsi-cmd`, and Python 3.14 to build and test it
- To build it: pip, setuptools and wheel (`python3-pip`, `python3-setuptools` and `python3-wheel` on Debian and Ubuntu)
- For `make test`: `iscsi-ls` and `iscsi-test-cu` (`libiscsi-bin`) and the libiscsi headers (`libiscsi-dev`), which it installs on Debian and Ubuntu when they are absent
- For `make unit-test`: valgrind, bash-completion and `qemu-img` (`qemu-utils` on Debian and Ubuntu)
- For `make root-test`, the tests that need root, which run in a virtme-ng guest rather than through sudo: virtme-ng, QEMU and access to `/dev/kvm`; open-iscsi, sg3-utils, e2fsprogs, nftables and iproute2 for `make kernel-initiator-test`; xfsprogs for `make filesystem-shutdown-test`; dmsetup for `make writeback-error-test`; and Docker for `ROOT_TEST_KERNEL=debian`, which runs them on Debian's 6.12 kernel
- For `make deb` and `make deb-test`: Docker with BuildKit

Registered buffers count against `RLIMIT_MEMLOCK`. If a Target fails to start, raise that limit or lower `task_queue_length`.

## Build and test

```bash
make            # format check, lint, unit tests under valgrind, live tests, release build
make unit-test  # unit tests: Rust under valgrind, Python in target/venv
make test       # unit and live tests
make root-test  # live tests that need root, in a virtme-ng guest
make wheel      # the riscsi-cmd wheel, in target/wheels
make man        # the riscsi-server(8), riscsi-cmd(8) and riscsi.toml(5) pages, in target/man
make deb        # the Debian 13 (trixie) package, in target/debian
make deb-test   # the same, then installs and purges it in a clean container
make format
```

Every push and pull request on GitHub runs `make format-check`, `make lint`, `make unit-test` and `make test` ([`checks.yml`](.github/workflows/checks.yml)). Once all of them pass, the run builds and tests the package with `make deb-test` and keeps it on its page for 14 days. Pushing a `v*` tag drafts a release with the package ([`release.yml`](.github/workflows/release.yml)). `make root-test` runs there only when started by hand, on Debian's 6.12 kernel ([`root-tests.yml`](.github/workflows/root-tests.yml)).

`make deb` builds in Docker and needs network access. The package installs `riscsi-server`, `riscsi-cmd` and its library, their man pages, and a `riscsi-server` systemd service, which it leaves disabled. The service runs as the `riscsi` user (see [Service](#service)) and merges the Config documents in `/etc/riscsi` when it starts (ADR-0108):

```bash
sudo apt install ./target/debian/riscsi_*_amd64.deb
sudo systemctl enable --now riscsi-server
```

Load testing is separate: see [`load-testing/virtual-disk-test-suite.md`](load-testing/virtual-disk-test-suite.md).

## Service

The `riscsi-server` service runs as the `riscsi` system user and group, which the package creates and never removes (ADR-0108). Only root can use its Control endpoint, so run `riscsi-cmd` through `sudo`. The server reaches only what the `riscsi` user may open, so grant it every image and device that a Config document in `/etc/riscsi` names.

**Images.** Give the `riscsi` group read and write access to each Raw File and QCOW2 image, read access to each Backing file and to the image of a read-only Block Device, and search access to every directory above them:

```bash
sudo chgrp riscsi /srv/images /srv/images/disk0.qcow2 /srv/images/base.qcow2
sudo chmod g+x /srv/images
sudo chmod g+rw /srv/images/disk0.qcow2
sudo chmod g+r /srv/images/base.qcow2
```

Where a file's group must stay as it is, grant the user with an ACL instead, through `setfacl` from the `acl` package: `sudo setfacl -m u:riscsi:rw /srv/images/disk0.qcow2`, and `u:riscsi:x` on each directory above it.

**Host block devices.** Give the `riscsi` group each device with a udev rule, which holds across reboots and hot-plug. A disk's serial also matches its partitions:

```bash
udevadm info --query=property --name=/dev/sdb | grep '^ID_SERIAL='
echo 'SUBSYSTEM=="block", ENV{ID_SERIAL}=="<serial>", GROUP="riscsi", MODE="0660"' |
    sudo tee /etc/udev/rules.d/60-riscsi.rules
sudo udevadm control --reload
sudo udevadm trigger --action=change /dev/sdb
```

To give the server every disk instead, add the `disk` group with `sudo systemctl edit riscsi-server`, under `[Service]`: `SupplementaryGroups=disk`. The `disk` group opens the host's own disks too; the exclusive claim refuses mounted ones (ADR-0098) but not reads of the others.

**io_uring.** If `kernel.io_uring_disabled` is 1, only root and members of the group named by `kernel.io_uring_group` may set up an io_uring, and no Target can start without one. Name the `riscsi` group:

```bash
echo "kernel.io_uring_group = $(getent group riscsi | cut -d: -f3)" |
    sudo tee /etc/sysctl.d/60-riscsi.conf
sudo sysctl --system
```

**Upgrade from a package whose service ran as root.** The running server keeps its Sessions. When it next starts, a Config merge that names an image or a device the `riscsi` user cannot open fails, and so does the start: grant access as above first.

## Quick start

`riscsi-server` starts with no portals and no Targets. Configure it over the control socket with `riscsi-cmd`:

```bash
riscsi-server --control-socket /tmp/riscsi.sock &

riscsi-cmd --control-socket /tmp/riscsi.sock block_device add --name disk0 --path /tmp/disk0.raw
riscsi-cmd --control-socket /tmp/riscsi.sock target add --name iqn.2026-01.example:storage
riscsi-cmd --control-socket /tmp/riscsi.sock lun add --target-name iqn.2026-01.example:storage --number 1 --block-device-name disk0
riscsi-cmd --control-socket /tmp/riscsi.sock portal add --address 127.0.0.1 --port 3260
```

Without `--control-socket`, both programs use `/var/run/riscsi/control.sock`.

The same setup as a Config document, which `daemon config merge` applies. It adds and changes only what the document names, and a second run sends nothing but the CHAP secrets the document holds, which no server reply shows to compare. `man riscsi.toml` describes every table and key:

```toml
[[block_device]]
name = "disk0"
path = "/tmp/disk0.raw"

[[target]]
name = "iqn.2026-01.example:storage"

[[lun]]
target_name = "iqn.2026-01.example:storage"
number = 1
block_device_name = "disk0"

[[portal]]
address = "127.0.0.1"
port = 3260
```

```bash
riscsi-cmd --control-socket /tmp/riscsi.sock --config riscsi.toml daemon config merge
```

To require CHAP from an initiator, list it in the Target's Initiator ACL and give it an Initiator credential. `riscsi-cmd` reads a secret from stdin, a prompt on a terminal, and never from its arguments; `chap secret` prints a new one of 128 random bits. A Target credential answers an initiator that authenticates the Target too (ADR-0130):

```bash
riscsi-cmd target set --name iqn.2026-01.example:storage --initiator-acl iqn.2026-01.example:host
(umask 077; riscsi-cmd chap secret > host.secret)
riscsi-cmd target initiator-credential set --name iqn.2026-01.example:storage \
    --initiator-name iqn.2026-01.example:host < host.secret
```

In a Config document, an entry of `initiator_acl` may be a table with `initiator_name`, `chap_secret` and an optional `chap_name`, and `target_credential` is a table with `chap_secret` and an optional `chap_name`. `riscsi-cmd` refuses a document that holds a secret and that group or others may read:

```toml
[[target]]
name = "iqn.2026-01.example:storage"
initiator_acl = [
    { initiator_name = "iqn.2026-01.example:host", chap_secret = "4tH0Ds2Yq1kSIvJ8wB3Zmg" },
]
```

Discovery logins have credentials of their own, since a Discovery Session is bound to no Target. An InitiatorName with a Discovery credential must use CHAP to list Targets, and a Discovery Target credential answers an initiator that authenticates the Target side too (ADR-0130):

```bash
riscsi-cmd discovery initiator-credential set --initiator-name iqn.2026-01.example:host < host-discovery.secret
riscsi-cmd discovery target-credential set --chap-name portal < portal.secret
```

```toml
[discovery]
initiator_credentials = [
    { initiator_name = "iqn.2026-01.example:host", chap_secret = "Q2m7Lx0pV9sTn4KcWb8Ezg" },
]
target_credential = { chap_name = "portal", chap_secret = "Rf5hJ1uYk3NaZo6MdXq2Pw" }
```

A Target is reached through every portal unless it names Portal Groups. Each group has a tag, 1 to 65535, and the portals that reach the Target. A login through another portal is refused as if the Target did not exist, SendTargets gives each address with the tag of its group, and a Session never spans two groups. `--portal-groups all` makes every portal reach the Target again (ADR-0138):

```bash
riscsi-cmd target set --name iqn.2026-01.example:storage \
    --initiator-acl iqn.2026-01.example:host \
    --portal-group 1=192.0.2.1:3260 --portal-group 2=198.51.100.1:3260
```

```toml
[[target]]
name = "iqn.2026-01.example:storage"
portal_groups = [
    { tag = 1, portals = ["192.0.2.1:3260"] },
    { tag = 2, portals = ["198.51.100.1:3260"] },
]
```

A Raw File or a Host Block Device may be bound on more than one LUN, on one Target or several, but only for short read-only use, such as copying a disk out while it is not written. riscsi coordinates commands per LU, so writes through two LUNs of one file or device are not ordered against each other, and a cluster lock built on COMPARE AND WRITE does not hold across them (ADR-0071). A QCOW2 Block Device binds one LUN only.

## riscsi-cmd

`riscsi-cmd` is a Python package, with the command above and a library for your own code. `make` builds the command as one executable file, at `target/release/riscsi-cmd`. To get both the command and the library, install the wheel from `make wheel`:

```bash
pip install target/wheels/riscsi_cmd-*.whl
```

The library is asyncio only:

```python
import asyncio

from riscsi_cmd import Refused
from riscsi_cmd import connect


async def main():
    async with connect("/tmp/riscsi.sock") as client:
        await client.block_device_add_raw_file("disk0", "/tmp/disk0.raw")
        print(await client.block_device_list())
        try:
            await client.block_device_show("absent")
        except Refused as error:
            print(error.code, error.message)


asyncio.run(main())
```

Every control command has a method. Each returns a NamedTuple record, such as `BlockDevice` or `Target`, or None when the reply is empty, and raises `ControlError` for a reply of another shape; `Refused` carries an error response. Three refusals have their own subclass of `Refused`: `AlreadyExists` for a target, LUN, portal or Block Device that already exists, `NotFound` for one that does not, and `Busy` for one still in use. `transact()` sends any `Command` and returns the whole `Response`. `load_config_paths()`, `parse_config_document()` and `stack_config_documents()` handle Config documents, and `gather_live()`, `plan_merge()` and `apply_merge()` merge them into a live server. A path given to `load_config_paths()` or `--config` may be a directory: its `.toml` files are read in name order, its subdirectories and dot-files are skipped, and each other entry it skips is logged as a warning on the `riscsi_cmd` logger. A timeout is `asyncio.timeout()`; a task cancelled during a command closes the connection.

[`riscsi-cmd/examples`](riscsi-cmd/examples) holds scripts that add and remove disks, each run with `--help` for its flags:

- `export_qcow2_image.py` opens a portal, adds a QCOW2 Block Device, optionally with `--direct`, and binds it as LUN 1 of a new Target.
- `add_disk_to_target.py` adds a Block Device of any backend to an existing Target at its first free LUN, and destroys the Block Device again if the server refuses the LUN.
- `add_disk_with_config.py` builds a `DesiredConfig` in code and merges it into the server, so a second run sends nothing; `--dry-run` prints the plan.
- `remove_disk.py` destroys every LUN, on every Target, that binds a Block Device, retrying one that is busy for `--wait` seconds, then destroys the Block Device. Commands still running on those LUNs end with an error, so have initiators stop using the disk first.
- `swap_medium.py` takes the Block Device out of a removable LUN with `lun remove_medium`, which keeps the LUN, optionally destroys it with `--destroy`, and inserts another with `--insert`.
- `remove_target.py` destroys a Target's LUNs, then the Target, which ends its Sessions, then the Block Devices its LUNs bound, keeping one another Target still binds.

## Performance

IOPS and CPU use of riscsi and LIO, the kernel's own iSCSI target, measured with fio's libiscsi engine on 2026-12-27. Each figure is the median of six rounds, and more IOPS are better. The job names give the block size and the queue depth. Every job uses one Session with one Connection, and a 1 GiB Raw File on NVMe opened for direct I/O.

Over two 10 Gb/s network cards joined by a cable:

| Job | riscsi | LIO |
| --- | ---: | ---: |
| randread-4k-qd1 | 5 362 | 4 838 |
| randread-4k-qd32 | 67 817 | 54 762 |
| randwrite-4k-qd1 | 4 477 | 5 690 |
| randwrite-4k-qd32 | 93 707 | 85 710 |
| read-256k-qd32 | 4 476 | 3 655 |
| write-256k-qd32 | 4 243 | 4 236 |

Over loopback:

| Job | riscsi | LIO |
| --- | ---: | ---: |
| randread-4k-qd1 | 12 970 | 13 426 |
| randread-4k-qd32 | 122 842 | 67 329 |
| randwrite-4k-qd1 | 18 549 | 17 476 |
| randwrite-4k-qd32 | 109 365 | 90 535 |
| read-256k-qd32 | 6 853 | 3 264 |
| write-256k-qd32 | 17 289 | 10 027 |

CPU time per command in microseconds, where lower is better. It is the whole host's, less its idle use, so it includes fio and the network and storage work of both ends. LIO does part of its work outside its own threads, so only the whole host's CPU compares the two fairly. The first round is left out, since the desktop was busier then:

| Job | riscsi, cable | LIO, cable | riscsi, loopback | LIO, loopback |
| --- | ---: | ---: | ---: | ---: |
| randread-4k-qd1 | 72.5 | 68.6 | 35.8 | 33.9 |
| randread-4k-qd32 | 34.1 | 35.6 | 18.6 | 30.5 |
| randwrite-4k-qd1 | 122.8 | 98.7 | 42.6 | 44.2 |
| randwrite-4k-qd32 | 34.3 | 33.9 | 27.0 | 29.0 |
| read-256k-qd32 | 758.9 | 869.2 | 364.2 | 704.4 |
| write-256k-qd32 | 773.6 | 800.3 | 257.8 | 391.6 |

- fio and the server share one host (Core Ultra 7 255H, Linux 7.2.6) in both setups, so a server with a host of its own may do better.
- Queue depth 1 varies most between rounds: over the cable, riscsi's 4 KiB writes ranged from 4 071 to 4 554 IOPS and LIO's from 5 482 to 6 277.
- The 256 KiB reads over the cable are close to the link's limit, at 1.1 GiB/s for riscsi.
- The cards ran the vendor's r8127 driver 11.017.02 with a fix for a transmit queue that could stop for good (ADR-0154).
- riscsi was at commit 809e82a, which is older than the published code. LIO used its `fileio` backend. It keeps both threads of a Connection on one CPU, which they nearly fill at queue depth 32 over loopback.

The reports hold the ranges, latency, CPU use and full setup: [cable](docs/benchmarks/lio-20261227-809e82aa-link.md) and [loopback](docs/benchmarks/lio-20261227-809e82aa-loopback.md). Later commits cut the CPU riscsi spends on [large reads](docs/benchmarks/zero-copy-20261227-218f5459.md) and are not in these tables. Commit hashes here, in the ADRs and in the reports name commits of the development repository, which is not public.

### QCOW2

riscsi with a QCOW2 image against riscsi with a Raw File, measured the same way on the same day. LIO's kernel backends do not open QCOW2 images. The image is 1 GiB, has no Backing file and is filled before the jobs, so the tables do not show the cost of first writes to a cluster.

IOPS, where more are better:

| Job | Raw File, cable | QCOW2, cable | Raw File, loopback | QCOW2, loopback |
| --- | ---: | ---: | ---: | ---: |
| randread-4k-qd1 | 5 089 | 5 075 | 12 651 | 12 624 |
| randread-4k-qd32 | 66 849 | 65 711 | 122 098 | 119 265 |
| randwrite-4k-qd1 | 4 272 | 4 189 | 17 507 | 17 457 |
| randwrite-4k-qd32 | 94 197 | 82 015 | 104 068 | 106 586 |
| read-256k-qd32 | 4 464 | 4 459 | 6 903 | 6 810 |
| write-256k-qd32 | 4 221 | 4 235 | 17 216 | 16 918 |

CPU time of the whole host per command in microseconds, where lower is better:

| Job | Raw File, cable | QCOW2, cable | Raw File, loopback | QCOW2, loopback |
| --- | ---: | ---: | ---: | ---: |
| randread-4k-qd1 | 77.7 | 72.6 | 37.8 | 40.0 |
| randread-4k-qd32 | 33.8 | 35.1 | 18.9 | 18.9 |
| randwrite-4k-qd1 | 126.5 | 128.7 | 46.4 | 45.2 |
| randwrite-4k-qd32 | 33.7 | 36.6 | 27.4 | 28.9 |
| read-256k-qd32 | 776.7 | 757.9 | 372.5 | 365.5 |
| write-256k-qd32 | 762.6 | 811.1 | 268.3 | 305.5 |

- QCOW2 is within 2.5% of the Raw File's IOPS, except on 4 KiB writes at queue depth 32 over the cable, where it is 13% slower. Most of that came from pages of the image that `qemu-img create` had left in the host's page cache, which slow direct writes to any file. With those pages dropped, QCOW2 was 2% slower than the Raw File, within the variation between rounds. riscsi now drops them itself when it opens an image with `--direct true`; these tables are from before that.
- 256 KiB writes cost more CPU with QCOW2: 14% more over loopback and 6% over the cable. riscsi sent them to the file one 64 KiB cluster at a time.
- The 256 KiB figures predate later commits. At one of them the Raw File reached 15 420 IOPS on read-256k-qd32 over loopback, more than twice its figure here; which change did that is not known. riscsi also moves clusters that are neighbours in the file with one operation now. With that, a QCOW2 image whose clusters are in order, as `qemu-img convert` writes them, reached 15 303. An image filled by parallel writes, like the one in these tables, has its clusters scattered and reached 11 463 in one run.
- The Raw File was measured again in the same rounds as QCOW2, so its figures differ a little from riscsi's above.

The [QCOW2 report](docs/benchmarks/qcow2-20261227-809e82aa.md) holds the ranges, latency and setup.

## Status

Working today:

- Discovery Sessions (SendTargets) and Normal Sessions, with CRC32C header and data digests
- Several Connections in one Normal Session, up to a negotiated `MaxConnections`, with Connection and Session reinstatement
- Session and Connection reinstatement of an Unnamed Discovery Session, tracked per initiator port and TargetAddress
- READ and WRITE (6/10/12/16), VERIFY and WRITE AND VERIFY (10/12/16), WRITE SAME (10/16), COMPARE AND WRITE, ORWRITE (16), PRE-FETCH (10/16), READ CAPACITY (10/16), GET LBA STATUS (16), INQUIRY, TEST UNIT READY, REPORT LUNS, REQUEST SENSE, MODE SENSE, MODE SELECT, SYNCHRONIZE CACHE, UNMAP, FORMAT UNIT, START STOP UNIT, PREVENT ALLOW MEDIUM REMOVAL, EXTENDED COPY, RECEIVE COPY RESULTS, PERSISTENT RESERVE IN and OUT for registrations and reservations, and REPORT SUPPORTED OPERATION CODES
- ABORT TASK, ABORT TASK SET, CLEAR TASK SET, LOGICAL UNIT RESET, TARGET WARM RESET and TARGET COLD RESET; CLEAR ACA and TASK REASSIGN are answered as not supported, since riscsi has no ACA (ADR-0107) and no task changes its Connection
- Tested with libiscsi's tools, and with the kernel's open-iscsi initiator through `make kernel-initiator-test`
- Raw File and QCOW2 backends, including backing chains, each `thin` or `full` with `block_device add --provisioning`, and opened for direct I/O with `--direct true`
- Host Block Device backend (`--backend host_block_device`) for disks, partitions and device-mapper volumes, held with an exclusive claim, `full` by default and `thin` on a device that writes zeroes, with optional `--direct true`
- Read-only Block Devices of any backend, whose files open for reading only and whose LUNs refuse with WRITE PROTECTED every command that would alter the medium (ADR-0119), with `block_device add --read_only true`
- QCOW2 metadata in bounded caches, sized with `block_device add --l2_cache_size` and `--refcount_cache_size` and defaulting as QEMU does
- Host space given back when an initiator unmaps blocks, by punching holes in the Raw File or QCOW2 file or releasing it on a Host Block Device, unless `block_device add --punch_holes false` keeps it (ADR-0150)
- A QCOW2 Backing format guessed from the Backing file's extension for a Layer that records none, with `block_device add --guess_backing_format true` (ADR-0145)
- The Physical block size in READ CAPACITY (16) and the rotation rate in the Block Device Characteristics VPD page, read from a Host Block Device's sysfs or named with `block_device add --physical_block_size` and `--rotation_rate` (ADR-0132, ADR-0133)
- `export add`, which opens an image under a random name and binds it to the lowest free LUN of a Target in one Control transaction, and `export destroy`, which takes both away unless an initiator uses the LUN (ADR-0149)
- `block_device rescan`, which serves the new capacity of a grown or shrunk Raw File or Host Block Device and raises CAPACITY DATA HAS CHANGED (ADR-0131)
- A per-Target Initiator ACL, and CHAP with MD5 for Normal logins, with target authentication, from credentials set with `target initiator-credential set` and `target target-credential set`, which read the secret from stdin (ADR-0130)
- CHAP for Discovery logins, from daemon-wide credentials set with `discovery initiator-credential set` and `discovery target-credential set` (ADR-0130)
- The control protocol and `riscsi-cmd`, including `daemon config show` and `daemon config merge`

### SCSI commands

An unknown CDB gets CHECK CONDITION, invalid command operation code. An unsupported service action of MAINTENANCE IN (`0xA3`) gets invalid field in CDB instead. LUN 0 runs only TEST UNIT READY, REQUEST SENSE, INQUIRY, REPORT LUNS and REPORT SUPPORTED OPERATION CODES, and answers every other command as an invalid command operation code (ADR-0017). An unsupported PDU on a Normal Session closes the Connection. An opcode written `0x9E/0x10` is the operation code and then the service action.

| Command | Opcode | Notes |
|---------|--------|-------|
| INQUIRY | `0x12` | Standard INQUIRY and VPD pages `0x00`, `0x80`, `0x83`, `0xB0`, `0xB1`, `0xB2` |
| TEST UNIT READY | `0x00` | LUN 0 and a bound data LUN are ready, unless the LU is stopped (`0x04/02`), formatting (`0x04/04`) or format corrupt (`0x31/00`, ADR-0069). An unbound data LUN is not ready, medium not present (`0x3A/00`). A LUN number not on the Target is not supported (`0x25/00`) |
| REPORT LUNS | `0xA0` | The LUNs of the I_T Nexus, in ascending order, on any LUN including one not on the Target |
| REPORT SUPPORTED OPERATION CODES | `0xA3/0x0C` | The commands the LU runs, with CDB usage data and `RCTD`, as SPC-4 6.35 has it (ADR-0120) |
| REQUEST SENSE | `0x03` | Stateless and always GOOD: not supported, medium not present, the condition of the LU, or NO SENSE. Sense from a command goes out with its CHECK CONDITION. Fixed format only |
| MODE SENSE (6/10) | `0x1A`, `0x5A` | Read-Write Error Recovery `0x01`, Caching `0x08` and Control `0x0A`, with a block descriptor on a bound LUN and WP on a write-protected one (ADR-0119). No saved values (ADR-0066) |
| MODE SELECT (6/10) | `0x15`, `0x55` | Compares the list with the current values: the same is GOOD, any change is refused (ADR-0066) |
| READ CAPACITY (10) | `0x25` | Block size and last LBA |
| READ CAPACITY (16) | `0x9E/0x10` | 64-bit last LBA, with `LBPME` and `LBPRZ` matching VPD `0xB2` |
| GET LBA STATUS (16) | `0x9E/0x12` | Mapped and deallocated extents from the Block Device's map: holes of a Raw File, the cluster map of QCOW2, unknown on a Host Block Device, and mapped on a fully provisioned LUN. Every SBC-4 REPORT TYPE (ADR-0114) |
| READ (6/10/12/16) | `0x08`, `0x28`, `0xA8`, `0x88` | One internal read after CDB parse (ADR-0056) |
| WRITE (6/10/12/16) | `0x0A`, `0x2A`, `0xAA`, `0x8A` | One internal write after CDB parse (ADR-0056). FUA flushes before status |
| VERIFY (10/12/16) | `0x2F`, `0xAF`, `0x8F` | Reads the range. `BYTCHK=01b` compares it with the Data-Out, and `11b` with one block, writing nothing (ADR-0101) |
| WRITE AND VERIFY (10/12/16) | `0x2E`, `0xAE`, `0x8E` | Write and flush. `BYTCHK=1` then reads back and compares (ADR-0070) |
| FORMAT UNIT | `0x04` | Deallocates every LBA, or writes zeros on a fully provisioned LUN. `FMTDATA=0`, or a header with no defect list. With `IMMED=1`, GOOD goes first and the format runs on with no Connection (ADR-0069, ADR-0099) |
| WRITE SAME (10/16) | `0x41`, `0x93` | Slot-sized writes, with `NDOB`. A thin LUN deallocates an all-zero block's whole clusters with `UNMAP=1` and writes the edges. `WSNZ=1` and a 1 GiB limit (ADR-0073) |
| COMPARE AND WRITE | `0x89` | An Uninterrupted sequence per LU, up to 255 blocks that fit one medium buffer twice (ADR-0071) |
| ORWRITE (16) | `0x8B` | An Uninterrupted sequence per LU. ORWRITE (32) needs an AHS, and its generation codes (ADR-0071) |
| PRE-FETCH (10/16) | `0x34`, `0x90` | Validates and returns GOOD with no I/O: riscsi has no cache of its own to fill |
| START STOP UNIT | `0x1B` | Start and stop, on the LU for every Session (ADR-0068). Eject and load on a removable LUN (ADR-0100). No power conditions |
| PREVENT ALLOW MEDIUM REMOVAL | `0x1E` | Per I_T_L, and refuses `lun destroy`, `lun remove_medium` and an eject (ADR-0100) |
| UNMAP | `0x42` | Deallocates ranges on a thin LUN (ADR-0061, ADR-0072). A fully provisioned LUN answers it as an invalid command operation code and leaves it out of REPORT SUPPORTED OPERATION CODES |
| SYNCHRONIZE CACHE (10/16) | `0x35`, `0x91` | Flushes the whole Block Device (ADR-0058). With `IMMED=1` GOOD goes out first and the flush after it (ADR-0116) |
| EXTENDED COPY | `0x83` | Block to block segments between the data LUs of one Target, named by their LU designator (ADR-0112, ADR-0113) |
| RECEIVE COPY RESULTS | `0x84` | COPY STATUS, OPERATING PARAMETERS and FAILED SEGMENT DETAILS (ADR-0113) |
| PERSISTENT RESERVE IN | `0x5E` | READ KEYS, READ RESERVATION, REPORT CAPABILITIES with all six reservation types, and READ FULL STATUS (ADR-0117, ADR-0118) |
| PERSISTENT RESERVE OUT | `0x5F` | REGISTER and REGISTER AND IGNORE EXISTING KEY, per Initiator port on the LUN and kept past its Sessions, with no APTPL or SPEC_I_PT (ADR-0117); RESERVE and RELEASE of the six types, held by Initiator port, with RESERVATION CONFLICT for the commands SPC-3 and SBC-3 fence, CLEAR, PREEMPT and PREEMPT AND ABORT (ADR-0118) |

## Documentation

- `man riscsi-server` and `man riscsi-cmd`, from the package or `make man`: every option and command
- `man riscsi.toml`: every table and key of a Config document
- [`GLOSSARY.md`](GLOSSARY.md): the project's vocabulary
- [`docs/adr/`](docs/adr/): architecture decisions
- [`docs/benchmarks/`](docs/benchmarks/): benchmark reports

## License

riscsi is free software under the GNU General Public License, version 3 or, at your option, any later version. See [`LICENSE`](LICENSE).
