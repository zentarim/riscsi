//! Live Normal Session test driven by `iscsi-test-cu` (ADR-0009).

use std::fs::File;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use riscsi_iscsi::{LoginStage, TextKeys};

mod raw;

const TARGET: &str = "iqn.2026-01.com.example:data";
const BLOCK_DEVICE: &str = "disk0";
const LOGICAL_BLOCK_SIZE: u64 = 512;
const BLOCK_COUNT: u64 = 256;
/// The LUN size for `Async` tests, which address 1000 commands of 8 blocks.
const ASYNC_LUN_BLOCKS: u64 = 8192;
/// The LUN size for `SCSI.CompareAndWrite`, whose `Unwritten` walks to LBA 256.
const COMPARE_AND_WRITE_LUN_BLOCKS: u64 = 512;
/// The LUN size for `SCSI.ExtendedCopy`, whose copies of 2048 blocks go from
/// LBA 0 to the last 2048 blocks.
const EXTENDED_COPY_LUN_BLOCKS: u64 = 4096;
/// The Target MaxBurstLength for `SCSI.ExtendedCopy.Simple`, which writes and
/// reads its 2048 blocks in one command: medium slots of 1 MiB, and so a
/// MAXIMUM TRANSFER LENGTH of 2048 blocks (ADR-0097).
const EXTENDED_COPY_MAX_BURST_LENGTH: &str = "1048576";
/// The task slots of every Target here, and so the Command window of each
/// of its Sessions.
const TASK_QUEUE_LENGTH: u32 = 4;
const READY_TIMEOUT: Duration = Duration::from_secs(10);
const CHILD_TIMEOUT: Duration = Duration::from_secs(30);
const LONG_RUN_TIMEOUT: Duration = Duration::from_secs(120);
const TEARDOWN_TIMEOUT: Duration = Duration::from_secs(5);

struct Server {
    child: Child,
    control_socket: PathBuf,
    cmd_bin: PathBuf,
    _dir: tempfile::TempDir,
}

impl Server {
    /// Send SIGTERM and wait for the exit. Unlike `Drop`, this fails when the
    /// server does not stop.
    fn terminate(&mut self, timeout: Duration) -> ExitStatus {
        let pid = self.child.id() as libc::pid_t;
        // SAFETY: `pid` is the child we spawned, and it has not been reaped.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        wait_timeout(&mut self.child, timeout)
            .expect("wait for riscsi-server")
            .unwrap_or_else(|| panic!("riscsi-server still running {timeout:?} after SIGTERM"))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // A reaped child's pid may already belong to another process.
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return;
        }
        let pid = self.child.id() as libc::pid_t;
        // SAFETY: `pid` is the child we spawned; ESRCH if it already exited.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        match wait_timeout(&mut self.child, TEARDOWN_TIMEOUT) {
            Ok(Some(_)) => {}
            _ => {
                let _ = self.child.kill();
                let _ = wait_timeout(&mut self.child, TEARDOWN_TIMEOUT);
            }
        }
    }
}

#[test]
fn read_and_write_simple() {
    require_iscsi_test_cu();

    let live = serve_one_raw_lun();
    let port = live.port;

    let url = format!("iscsi://127.0.0.1:{port}/{TARGET}/1");
    let mut test_cu = Command::new("iscsi-test-cu");
    test_cu.args([
        "--dataloss",
        "--fail",
        "--test=SCSI.Write10.Simple,SCSI.Read10.Simple,SCSI.Write16.Simple,SCSI.Read16.Simple",
        &url,
    ]);
    let output = run_timeout(test_cu, CHILD_TIMEOUT, "iscsi-test-cu");
    assert!(
        output.status.success(),
        "iscsi-test-cu failed status={:?} stdout={} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn read6_and_write6_on_raw_and_qcow2() {
    require_iscsi_test_cu();

    let image_dir = tempfile::tempdir().expect("image tempdir");
    let helper = compile_check(image_dir.path(), "write6_check");
    let live = serve_raw_and_qcow2(&image_dir);
    let port = live.port;

    for lun in ["1", "2"] {
        let url = format!("iscsi://127.0.0.1:{port}/{TARGET}/{lun}");
        // This helper keeps the URL's digest. iscsi-test-cu and the other
        // libiscsi tools here replace it with None,CRC32C, which selects None.
        for suffix in ["", "?header_digest=crc32c"] {
            let mut write6 = Command::new(&helper);
            write6.arg(format!("{url}{suffix}"));
            let write6_output = run_timeout(write6, LONG_RUN_TIMEOUT, "write6-check");
            assert!(
                write6_output.status.success(),
                "write6-check lun {lun}{suffix} failed status={:?} stdout={} stderr={}",
                write6_output.status.code(),
                String::from_utf8_lossy(&write6_output.stdout),
                String::from_utf8_lossy(&write6_output.stderr)
            );
        }
    }
    libiscsi_passes_within(port, &["1", "2"], "SCSI.Read6.*", LONG_RUN_TIMEOUT);
}

/// Run `tests` on every LUN URL and fail on any failed test.
fn libiscsi_passes(port: u16, luns: &[&str], tests: &str) {
    libiscsi_passes_within(port, luns, tests, CHILD_TIMEOUT);
}

fn libiscsi_passes_within(port: u16, luns: &[&str], tests: &str, timeout: Duration) {
    libiscsi_passes_accepting(port, luns, tests, timeout, &[]);
}

/// As `libiscsi_passes_within`, but a `[SKIPPED]` line that contains one of
/// `accepted` passes too.
fn libiscsi_passes_accepting(
    port: u16,
    luns: &[&str],
    tests: &str,
    timeout: Duration,
    accepted: &[&str],
) {
    for lun in luns {
        assert_all_ran(&test_cu_passes(port, lun, tests, timeout), 1, accepted);
    }
}

/// Run `tests` on one LUN URL, fail on any failed test, and return the output.
fn test_cu_passes(port: u16, lun: &str, tests: &str, timeout: Duration) -> String {
    let output = test_cu_run(port, lun, tests, timeout);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "{tests} lun {lun} failed status={:?} stdout={stdout} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

/// Run `tests` on one LUN URL and return the output, whatever the outcome.
fn test_cu_run(port: u16, lun: &str, tests: &str, timeout: Duration) -> Output {
    let url = format!("iscsi://127.0.0.1:{port}/{TARGET}/{lun}");
    let mut test_cu = Command::new("iscsi-test-cu");
    test_cu.args(["--dataloss", "--fail", &format!("--test={tests}"), &url]);
    run_timeout(test_cu, timeout, "iscsi-test-cu")
}

/// `SCSI.Inquiry.*` on `luns`, as [`libiscsi_passes_accepting`], and a
/// `[WARNING]` line fails the run too: one marks a version descriptor that
/// is not claimed or an ADDITIONAL LENGTH that does not match the data.
fn inquiry_suite_passes(port: u16, luns: &[&str], accepted: &[&str]) {
    for lun in luns {
        let stdout = test_cu_passes(port, lun, "SCSI.Inquiry.*", CHILD_TIMEOUT);
        assert_all_ran(&stdout, 7, accepted);
        let warnings: Vec<&str> = stdout
            .lines()
            .filter(|line| line.contains("[WARNING]"))
            .collect();
        assert!(warnings.is_empty(), "lun {lun} warnings: {warnings:?}");
    }
}

#[test]
fn read12_and_write12_on_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_raw_and_qcow2(&image_dir);
    libiscsi_passes(live.port, &["1", "2"], "SCSI.Read12.*,SCSI.Write12.*");
}

/// `Async` needs a LUN of 8000 blocks, so `read10_async_fills_the_command_window`
/// runs it.
#[test]
fn read10_on_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_raw_and_qcow2(&image_dir);
    libiscsi_passes_within(
        live.port,
        &["1", "2"],
        "SCSI.Read10.Simple,SCSI.Read10.BeyondEol,SCSI.Read10.ZeroBlocks,\
         SCSI.Read10.ReadProtect,SCSI.Read10.DpoFua",
        LONG_RUN_TIMEOUT,
    );
}

/// `Async` queues 1000 READ (10) of 8 blocks at once. The initiator holds
/// those past MaxCmdSN until the Command window moves (ADR-0094).
#[test]
fn read10_async_fills_the_command_window() {
    require_iscsi_test_cu();
    let live = serve_one_raw_lun_sized(ASYNC_LUN_BLOCKS, &[], &[]);
    libiscsi_passes_within(live.port, &["1"], "SCSI.Read10.Async", LONG_RUN_TIMEOUT);
}

/// `Async` needs a LUN of 8000 blocks, so `write10_async_fills_the_command_window`
/// runs it.
#[test]
fn write10_on_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_raw_and_qcow2(&image_dir);
    libiscsi_passes_within(
        live.port,
        &["1", "2"],
        "SCSI.Write10.Simple,SCSI.Write10.BeyondEol,SCSI.Write10.ZeroBlocks,\
         SCSI.Write10.WriteProtect,SCSI.Write10.DpoFua",
        LONG_RUN_TIMEOUT,
    );
}

/// `Async` queues 1000 WRITE (10) of 8 blocks at once. The initiator holds
/// those past MaxCmdSN until the Command window moves (ADR-0094).
#[test]
fn write10_async_fills_the_command_window() {
    require_iscsi_test_cu();
    let live = serve_one_raw_lun_sized(ASYNC_LUN_BLOCKS, &[], &[]);
    libiscsi_passes_within(live.port, &["1"], "SCSI.Write10.Async", LONG_RUN_TIMEOUT);
}

#[test]
fn read16_on_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_raw_and_qcow2(&image_dir);
    libiscsi_passes_within(live.port, &["1", "2"], "SCSI.Read16.*", LONG_RUN_TIMEOUT);
}

#[test]
fn write16_on_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_raw_and_qcow2(&image_dir);
    libiscsi_passes_within(live.port, &["1", "2"], "SCSI.Write16.*", LONG_RUN_TIMEOUT);
}

#[test]
fn write_and_verify_on_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_raw_and_qcow2(&image_dir);
    libiscsi_passes(
        live.port,
        &["1", "2"],
        "SCSI.WriteVerify10.*,SCSI.WriteVerify12.*,SCSI.WriteVerify16.*",
    );
}

/// `Dpo` logs REPORT SUPPORTED OPERATION CODES as not implemented, which
/// `assert_all_ran` accepts.
#[test]
fn verify_on_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_raw_and_qcow2(&image_dir);
    libiscsi_passes_within(
        live.port,
        &["1", "2"],
        "SCSI.Verify10.*,SCSI.Verify12.*,SCSI.Verify16.*",
        LONG_RUN_TIMEOUT,
    );
}

const WRITE_SAME_TESTS: &str = "SCSI.WriteSame10.*,SCSI.WriteSame16.*";

/// The skip a test that needs more than one logical block per physical block
/// logs: riscsi reports no physical block size, so `LBPPB` is 1.
const LBPPB_SKIP: &str = "LBPPB < 2";

/// The skips the whole WRITE SAME suites log on a thin LUN: `ZeroBlocks` at
/// `WSNZ=1` (ADR-0073), and `UnmapUnaligned` and `InvalidDataOutSize` at
/// `LBPPB=1`.
const WRITE_SAME_SKIPS: &[&str] = &[
    "WRITESAME10 does not support 0-blocks",
    "WRITESAME16 does not support 0-blocks",
    LBPPB_SKIP,
];

/// The WRITE SAME tests a thin Host Block Device runs. See
/// `host_block_device_passes_the_libiscsi_suites` for the one left out.
const HOST_BLOCK_DEVICE_WRITE_SAME_TESTS: &str = "SCSI.WriteSame10.Simple,\
    SCSI.WriteSame16.Simple,SCSI.WriteSame10.BeyondEol,SCSI.WriteSame16.BeyondEol,\
    SCSI.WriteSame10.WriteProtect,SCSI.WriteSame16.WriteProtect,SCSI.WriteSame10.Unmap,\
    SCSI.WriteSame10.UnmapUntilEnd,SCSI.WriteSame16.UnmapUntilEnd,\
    SCSI.WriteSame10.UnmapVPD,SCSI.WriteSame16.UnmapVPD,\
    SCSI.WriteSame10.Check,SCSI.WriteSame16.Check";

#[test]
fn write_same_and_pre_fetch_on_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_raw_and_qcow2(&image_dir);
    libiscsi_passes_accepting(
        live.port,
        &["1", "2"],
        WRITE_SAME_TESTS,
        CHILD_TIMEOUT,
        WRITE_SAME_SKIPS,
    );
    libiscsi_passes(
        live.port,
        &["1", "2"],
        "SCSI.Prefetch10.*,SCSI.Prefetch16.*",
    );
}

/// riscsi refuses WRITE ATOMIC (16), so every test logs that it is not
/// implemented, and `VPD` checks that the atomic Block Limits fields are zero.
#[test]
fn write_atomic16_is_refused_on_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_raw_and_qcow2(&image_dir);
    libiscsi_passes_accepting(
        live.port,
        &["1", "2"],
        "SCSI.WriteAtomic16.*",
        CHILD_TIMEOUT,
        &["WRITEATOMIC16 is not implemented"],
    );
}

/// riscsi refuses READ DEFECT DATA (10) and (12), since a virtual medium has
/// no defects to list, so every test logs that it is not implemented.
#[test]
fn read_defect_data_is_refused_on_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_raw_and_qcow2(&image_dir);
    for lun in ["1", "2"] {
        let stdout = test_cu_passes(
            live.port,
            lun,
            "SCSI.ReadDefectData10.*,SCSI.ReadDefectData12.*",
            CHILD_TIMEOUT,
        );
        assert_all_ran(
            &stdout,
            2,
            &[
                "READDEFECTDATA10 is not implemented",
                "READDEFECTDATA12 is not implemented",
            ],
        );
    }
}

/// Block Limits is the SBC-3 length, which libiscsi accepts only when
/// standard INQUIRY claims SBC-3 (ADR-0111). On the full LUNs `BlockLimits`
/// skips its UNMAP checks once it finds the LUN fully provisioned.
/// `iscsi-test-cu` stops at its READ CAPACITY (10)
/// on LUN 0, which refuses it (ADR-0017), so LUN 0 runs as raw PDUs.
#[test]
fn inquiry_suite_on_thin_and_full_luns() {
    require_iscsi_test_cu();
    let thin_dir = tempfile::tempdir().expect("image tempdir");
    let thin = serve_raw_and_qcow2(&thin_dir);
    inquiry_suite_passes(thin.port, &["1", "2"], &[]);
    let full_dir = tempfile::tempdir().expect("image tempdir");
    let full = serve_provisioned(&full_dir, "full");
    inquiry_suite_passes(
        full.port,
        &["1", "2"],
        &["Logical unit is fully provisioned"],
    );
}

/// The READ CAPACITY (16) and READ (16) steps run only because standard
/// INQUIRY claims SBC-3 (ADR-0111).
#[test]
fn mandatory_sbc_on_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_raw_and_qcow2(&image_dir);
    libiscsi_passes(live.port, &["1", "2"], "SCSI.Mandatory.MandatorySBC");
}

/// `Simple` expects GOOD from a ready LU. The not-ready answers run in the No
/// medium and Start Stop Unit suites and as raw PDUs.
#[test]
fn test_unit_ready_on_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_raw_and_qcow2(&image_dir);
    libiscsi_passes(live.port, &["1", "2"], "SCSI.TestUnitReady.*");
}

/// `OneCommand` asks for each command of the list alone, so a thin Raw File
/// and a fully provisioned QCOW2 image check both lists, which differ by
/// UNMAP (ADR-0120).
#[test]
fn report_supported_opcodes_on_thin_raw_and_full_qcow2() {
    require_iscsi_test_cu();
    let thin_dir = tempfile::tempdir().expect("image tempdir");
    let thin = serve_provisioned(&thin_dir, "thin");
    let full_dir = tempfile::tempdir().expect("image tempdir");
    let full = serve_provisioned(&full_dir, "full");
    for (port, lun) in [(thin.port, "1"), (full.port, "2")] {
        let stdout = test_cu_passes(port, lun, "SCSI.ReportSupportedOpcodes.*", CHILD_TIMEOUT);
        assert_all_ran(&stdout, 4, &[]);
    }
}

/// `Truncate`, `PrinReportCapabilities.Simple` and `ProutRegister.Simple`
/// register a key with REGISTER AND IGNORE EXISTING KEY and end it with
/// REGISTER, which need `--dataloss` (ADR-0117). `PrinReportCapabilities`
/// reserves and releases each of the six types the type mask reports, and
/// so does `ProutReserve.Simple`. The `Access` and `Ownership` tests log in
/// a second Session under `--initiator-name-2`, another Initiator port,
/// `ProutClear.Simple` reserves and clears, and
/// `ProutPreempt.RemoveRegistration` ends the first port's Registration
/// from the second with PREEMPT (ADR-0118).
#[test]
fn persistent_reservations_on_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_raw_and_qcow2(&image_dir);
    for lun in ["1", "2"] {
        let tests = "SCSI.PrinReadKeys.*,SCSI.PrinServiceactionRange.*,\
                     SCSI.PrinReportCapabilities.*,SCSI.ProutRegister.Simple,\
                     SCSI.ProutReserve.*,SCSI.ProutClear.Simple,\
                     SCSI.ProutPreempt.RemoveRegistration";
        let stdout = test_cu_passes(live.port, lun, tests, CHILD_TIMEOUT);
        assert_all_ran(&stdout, 20, &[]);
        assert!(
            !stdout.contains("not supported"),
            "REPORT CAPABILITIES reports every type: {stdout}"
        );
    }
}

/// With `--dataloss` the suite also runs the commands that write.
#[test]
fn no_media_on_removable_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_removable_raw_and_qcow2(&image_dir);
    libiscsi_passes(live.port, &["1", "2"], "SCSI.NoMedia.NoMediaSBC");
}

/// What each image of [`serve_read_only`] holds: every block of the Raw File
/// filled with its LBA's low byte.
fn read_only_raw_image() -> Vec<u8> {
    (0..BLOCK_COUNT)
        .flat_map(|lba| [lba as u8; LOGICAL_BLOCK_SIZE as usize])
        .collect()
}

/// A server with a read-only Raw File on LUN 1 and a read-only QCOW2 image
/// on LUN 2, each a thin LU on a file the server may not write, and a
/// writable Raw File on LUN 3 (ADR-0119). The read-only LUs are thin because
/// libiscsi's ReadOnly suite sends WRITE SAME with UNMAP, which a fully
/// provisioned LU refuses as an invalid field before write protection. Returns the paths and bytes of the two read-only
/// files.
fn serve_read_only(image_dir: &tempfile::TempDir) -> (LiveTargetPair, Vec<(PathBuf, Vec<u8>)>) {
    use std::os::unix::fs::PermissionsExt;

    let mut server = spawn_server();
    wait_until_ready(&mut server);
    let raw = image_dir.path().join("disk.raw");
    std::fs::write(&raw, read_only_raw_image()).expect("write raw image");
    let qcow = image_dir.path().join("disk.qcow2");
    let spec = riscsi_qcow2::ImageSpec::empty(BLOCK_COUNT * LOGICAL_BLOCK_SIZE);
    riscsi_qcow2::write_image(&qcow, &spec).expect("write qcow2 image");
    let writable = image_dir.path().join("writable.raw");
    std::fs::write(
        &writable,
        vec![0u8; (BLOCK_COUNT * LOGICAL_BLOCK_SIZE) as usize],
    )
    .expect("write writable image");
    let mut images = Vec::new();
    for path in [&raw, &qcow] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444))
            .expect("make the image read-only");
        images.push((path.clone(), std::fs::read(path).expect("read image")));
    }
    let devices = [
        ("disk0", &raw, "raw_file", "true", "thin"),
        ("disk1", &qcow, "qcow2", "true", "thin"),
        ("disk2", &writable, "raw_file", "false", "full"),
    ];
    for (name, path, backend, read_only, provisioning) in devices {
        cmd(
            &server,
            &[
                "block_device",
                "add",
                "--name",
                name,
                "--path",
                path.to_str().expect("image path is utf-8"),
                "--backend",
                backend,
                "--read_only",
                read_only,
                "--provisioning",
                provisioning,
            ],
            "block_device add",
        );
    }
    cmd(
        &server,
        &[
            "daemon",
            "set",
            "--task-queue-length",
            "4",
            "--max-tcp-connections",
            "4",
        ],
        "daemon set",
    );
    cmd(&server, &["target", "add", "--name", TARGET], "target add");
    for (number, name) in [("1", "disk0"), ("2", "disk1"), ("3", "disk2")] {
        cmd(
            &server,
            &[
                "lun",
                "add",
                "--target-name",
                TARGET,
                "--number",
                number,
                "--block-device-name",
                name,
            ],
            "lun add",
        );
    }
    let port = add_portal(&server);
    (LiveTargetPair { server, port }, images)
}

/// Each read-only file holds what it held before the server opened it.
fn assert_unchanged(images: &[(PathBuf, Vec<u8>)]) {
    for (path, before) in images {
        let after = std::fs::read(path).expect("read image");
        assert!(after == *before, "{} changed", path.display());
    }
}

const DATA_PROTECT: u8 = 0x07;
const WRITE_PROTECTED: (u8, u8, u8) = (DATA_PROTECT, 0x27, 0x00);

/// The suite finds the LUN read-only by the WP bit of MODE SENSE and expects
/// WRITE PROTECTED from every command that writes, `--dataloss` among its
/// conditions (ADR-0119).
#[test]
fn read_only_suite_on_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let (live, images) = serve_read_only(&image_dir);
    for lun in ["1", "2"] {
        read_only_suite_passes(live.port, lun);
    }
    assert_unchanged(&images);
}

/// `SCSI.ReadOnly.ReadOnlySBC` runs and passes every assertion. Among them
/// are WRITE SAME (10) and (16) with `UNMAP=1` and an Expected Data Transfer
/// Length of 0, which a write-protected LU refuses with WRITE PROTECTED
/// before it checks that length (ADR-0119).
fn read_only_suite_passes(port: u16, lun: &str) {
    let stdout = test_cu_passes(port, lun, "SCSI.ReadOnly.*", CHILD_TIMEOUT);
    assert_eq!(
        run_summary(&stdout, "tests")[..4],
        ["1", "1", "1", "0"],
        "{stdout}"
    );
    assert_eq!(run_summary(&stdout, "asserts")[3], "0", "{stdout}");
}

/// A Host Block Device added read-only runs the ReadOnly suite as a file
/// does. The server holds it exclusively, so the test waits its turn.
#[test]
fn a_read_only_host_block_device_runs_the_read_only_suite() {
    let Some((path, _turn)) = test_host_block_device() else {
        return;
    };
    require_iscsi_test_cu();
    let live = serve_host_block_device_with(&path, "thin", &["--read_only", "true"]);
    read_only_suite_passes(live.port, "1");
}

/// What libiscsi's ReadOnly suite does not send: WRITE (6), FORMAT UNIT, the
/// commands that ask to change no block, the refusals that come first, and
/// MODE SENSE (10). Each refusal comes as the SCSI Response, with no R2T.
#[test]
fn write_protection_on_the_wire() {
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let (live, images) = serve_read_only(&image_dir);
    let mut initiator = session(live.port);
    let block = [0x5Au8; 512];
    for lun in [1, 2] {
        let (status, header) = initiator.run(lun, 255, &[0x1A, 0, 0x3F, 0, 255, 0], &[]);
        assert_eq!((status, header[2]), (0, 0x90), "MODE SENSE (6): WP, DPOFUA");
        let mode_sense10 = [0x5A, 0, 0x3F, 0, 0, 0, 0, 0, 255, 0];
        let (status, header) = initiator.run(lun, 255, &mode_sense10, &[]);
        assert_eq!(
            (status, header[3]),
            (0, 0x90),
            "MODE SENSE (10): WP, DPOFUA"
        );
        let refused = [
            ("WRITE (6)", 512, vec![0x0A, 0, 0, 0, 1, 0], &block[..]),
            ("WRITE (10)", 512, WRITE_ONE.to_vec(), &block[..]),
            ("FORMAT UNIT", 0, FORMAT.to_vec(), &[][..]),
            (
                "WRITE SAME UNMAP",
                512,
                write_same10(0x08, 0, 1).to_vec(),
                &block[..],
            ),
        ];
        for (name, edtl, cdb, out) in refused {
            assert_eq!(
                initiator.refused_with(lun, edtl, &cdb, out),
                WRITE_PROTECTED,
                "{name} lun {lun}"
            );
        }
        let nothing = [
            (
                "WRITE (10) of no blocks",
                vec![0x2A, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ),
            ("UNMAP of no list", vec![0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            (
                "COMPARE AND WRITE of no blocks",
                compare_and_write(0, 0).to_vec(),
            ),
        ];
        for (name, cdb) in nothing {
            assert_eq!(initiator.run(lun, 0, &cdb, &[]).0, 0, "{name} lun {lun}");
        }
        let past_the_end = [0x2A, 0, 0, 0, 1, 0, 0, 0, 1, 0];
        assert_eq!(
            initiator.refused_with(lun, 512, &past_the_end, &block),
            (ILLEGAL_REQUEST, 0x21, 0x00),
            "LBA OUT OF RANGE first, lun {lun}"
        );
        initiator.good(lun, 0, &STOP, &[], "STOP");
        assert_eq!(
            initiator.refused_with(lun, 512, &WRITE_ONE, &block),
            (NOT_READY, 0x04, 0x02),
            "a stopped LU answers first, lun {lun}"
        );
        initiator.good(lun, 0, &[0x1B, 0, 0, 0, 1, 0], &[], "START");
    }
    let (status, header) = initiator.run(3, 255, &[0x1A, 0, 0x3F, 0, 255, 0], &[]);
    assert_eq!(
        (status, header[2]),
        (0, 0x10),
        "a writable LU reports no WP"
    );
    assert_unchanged(&images);
}

/// RESERVATION CONFLICT comes before WRITE PROTECTED (ADR-0118, ADR-0119).
#[test]
fn a_reservation_conflict_comes_before_write_protection() {
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let (live, _images) = serve_read_only(&image_dir);
    let holder_port = raw::InitiatorPort::fresh();
    let (client, response) =
        raw::try_login(live.port, &holder_port, &[("TargetName", TARGET)], 0, 0, 0);
    raw::accepted(&response);
    let mut holder = Initiator::past_power_on(client);
    let mut other = session(live.port);
    let register = persistent_reserve_out(0);
    holder.good(1, 24, &register, &register_list(0, 5, 0), "register");
    holder.reserve(1, 5, WRITE_EXCLUSIVE);
    assert_eq!(
        other.run(1, 512, &WRITE_ONE, &[0x5A; 512]),
        (STATUS_RESERVATION_CONFLICT, vec![])
    );
    assert_eq!(
        holder.refused_with(1, 512, &WRITE_ONE, &[0x5A; 512]),
        WRITE_PROTECTED,
        "the holder meets the protection"
    );
    holder.release(1, 5, WRITE_EXCLUSIVE);
}

/// A WRITE whose Immediate data covers it is refused all the same, and the
/// Session goes on: the block still holds what it held.
#[test]
fn a_write_protected_write_with_immediate_data_writes_nothing() {
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let (live, images) = serve_read_only(&image_dir);
    let (mut client, answer) = login_offering(live.port, &[("ImmediateData", "Yes")]);
    assert_eq!(answer.lookup("ImmediateData"), Some("Yes"));
    command_with_immediate(
        &mut client,
        0xA0,
        &WRITE10_ONE,
        (0x10, 0, 512),
        &[0x5A; 512],
    );
    assert_eq!(
        next_status(&mut client),
        (STATUS_CHECK_CONDITION, Some(WRITE_PROTECTED))
    );
    let mut initiator = Initiator::new(client, 1);
    let (status, block) = initiator.run(1, 512, &READ10_ONE, &[]);
    assert_eq!(status, 0, "READ");
    assert_eq!(block, [0u8; 512], "LBA 0 holds its own low byte");
    assert_unchanged(&images);
}

/// A copy into a write-protected LU ends with COPY ABORTED, THIRD PARTY
/// DEVICE FAILURE, which carries WRITE PROTECTED; a copy out of one moves
/// the blocks (ADR-0113, ADR-0119).
#[test]
fn a_copy_into_a_write_protected_lu_is_a_third_party_device_failure() {
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let (live, images) = serve_read_only(&image_dir);
    let mut initiator = session(live.port);
    let designators = [
        lu_designator(&mut initiator, 1),
        lu_designator(&mut initiator, 3),
    ];
    let into = extended_copy_list(1, &designators, &[(1, 0, 4, 0, 8)]);
    let (status, sense) = initiator.run(3, into.len() as u32, &extended_copy(into.len()), &into);
    assert_eq!(status, STATUS_CHECK_CONDITION, "EXTENDED COPY into LUN 1");
    assert_eq!(
        (sense[2] & 0x0F, sense[12], sense[13]),
        (0x0A, 0x0D, 0x01),
        "THIRD PARTY DEVICE FAILURE"
    );
    assert_eq!(
        sense[18], STATUS_CHECK_CONDITION,
        "the destination's status"
    );
    assert_eq!(
        (sense[19 + 2] & 0x0F, sense[19 + 12], sense[19 + 13]),
        WRITE_PROTECTED
    );
    let out = extended_copy_list(2, &designators, &[(0, 1, 4, 8, 0)]);
    let (status, sense) = initiator.run(1, out.len() as u32, &extended_copy(out.len()), &out);
    assert_eq!(status, 0, "EXTENDED COPY out of LUN 1: {sense:02x?}");
    let (status, copied) = initiator.run(3, 2048, &[0x28, 0, 0, 0, 0, 0, 0, 0, 4, 0], &[]);
    assert_eq!(status, 0, "READ");
    assert!(
        copied == read_only_raw_image()[8 * 512..12 * 512],
        "LUN 3 holds blocks 8 to 11 of LUN 1"
    );
    assert_unchanged(&images);
}

/// Every test but `Eject` passes. `Eject` fails at one assertion only, line
/// 62 of libiscsi 1.20.0, which loads the medium while a prevention is held
/// and expects MEDIUM REMOVAL PREVENTED. riscsi allows the load, because
/// SBC-4 4.4 restricts only demounting (ADR-0100).
#[test]
fn prevent_allow_on_removable_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_removable_raw_and_qcow2(&image_dir);
    let passing = [
        "Simple",
        "ITNexusLoss",
        "Logout",
        "WarmReset",
        "ColdReset",
        "LUNReset",
        "2ITNexuses",
    ]
    .map(|test| format!("SCSI.PreventAllow.{test}"))
    .join(",");
    for lun in ["1", "2"] {
        let stdout = test_cu_passes(live.port, lun, &passing, CHILD_TIMEOUT);
        assert_all_ran(&stdout, 7, &[]);

        let output = test_cu_run(live.port, lun, "SCSI.PreventAllow.Eject", CHILD_TIMEOUT);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!output.status.success(), "Eject lun {lun} passed: {stdout}");
        assert_eq!(
            run_summary(&stdout, "tests")[..4],
            ["1", "1", "0", "1"],
            "{stdout}"
        );
        assert_eq!(run_summary(&stdout, "asserts")[3], "1", "{stdout}");
        assert!(
            stdout.contains("test_preventallow_eject.c:62 "),
            "Eject lun {lun} failed elsewhere: {stdout}"
        );
    }
}

/// `Simple` passes. `PwrCnd` fails at line 43 of libiscsi 1.20.0 for each
/// POWER CONDITION from 1h to Fh, which riscsi refuses as unsupported, some
/// of them reserved by SBC-4 table 113 (ADR-0068). `NoLoej` fails at the TEST
/// UNIT READY after each of its four stops, lines 44, 60, 76 and 92, which
/// answers LOGICAL UNIT NOT READY, INITIALIZING COMMAND REQUIRED as SBC-4
/// 4.21.4 has a stopped LU do (ADR-0068).
#[test]
fn start_stop_unit_on_removable_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_removable_raw_and_qcow2(&image_dir);
    let failing: [(&str, &[u32]); 2] = [("PwrCnd", &[43; 15]), ("NoLoej", &[44, 60, 76, 92])];
    for lun in ["1", "2"] {
        let stdout = test_cu_passes(live.port, lun, "SCSI.StartStopUnit.Simple", CHILD_TIMEOUT);
        assert_all_ran(&stdout, 1, &[]);

        for (test, lines) in failing {
            let output = test_cu_run(
                live.port,
                lun,
                &format!("SCSI.StartStopUnit.{test}"),
                CHILD_TIMEOUT,
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                !output.status.success(),
                "{test} lun {lun} passed: {stdout}"
            );
            assert_eq!(
                run_summary(&stdout, "tests")[..4],
                ["1", "1", "0", "1"],
                "{stdout}"
            );
            assert_eq!(
                run_summary(&stdout, "asserts")[3],
                lines.len().to_string(),
                "{stdout}"
            );
            let source = format!("test_startstopunit_{}.c:", test.to_lowercase());
            let failed: Vec<u32> = stdout
                .lines()
                .filter_map(|line| line.split_once(&source))
                .map(|(_, rest)| {
                    let digits = rest
                        .split(|character: char| !character.is_ascii_digit())
                        .next();
                    digits.and_then(|number| number.parse().ok()).expect("line")
                })
                .collect();
            assert_eq!(failed, lines, "{test} lun {lun} failed elsewhere: {stdout}");
        }
    }
}

/// The counts of one row of the CUnit run summary: Total, Ran, Passed, Failed
/// and Inactive.
fn run_summary<'a>(stdout: &'a str, row: &str) -> Vec<&'a str> {
    stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix(row))
        .unwrap_or_else(|| panic!("run summary {row}: {stdout}"))
        .split_whitespace()
        .collect()
}

/// [`serve_raw_and_qcow2`] with LUNs 1 and 2 created again removable, since
/// the NoMedia and PreventAllow suites skip at RMB=0 (ADR-0100). A QCOW2 image
/// binds to one LUN only, so each LUN keeps its own Block Device.
fn serve_removable_raw_and_qcow2(image_dir: &tempfile::TempDir) -> LiveTargetPair {
    let live = serve_raw_and_qcow2(image_dir);
    for (number, block_device) in [("1", "disk0"), ("2", "disk1")] {
        cmd(
            &live.server,
            &[
                "lun",
                "destroy",
                "--target-name",
                TARGET,
                "--number",
                number,
            ],
            "lun destroy",
        );
        cmd(
            &live.server,
            &[
                "lun",
                "add",
                "--target-name",
                TARGET,
                "--number",
                number,
                "--block-device-name",
                block_device,
                "--removable",
                "true",
            ],
            "lun add removable",
        );
    }
    live
}

/// The eight version descriptors of standard INQUIRY data, bytes 58 to 73.
fn version_descriptors(initiator: &mut Initiator, lun: u8) -> Vec<u16> {
    let inquiry = [0x12, 0, 0, 0, 74, 0];
    let (status, data) = initiator.run(lun, 74, &inquiry, &[]);
    assert_eq!(status, 0, "GOOD");
    assert_eq!(data.len(), 74, "standard INQUIRY data");
    assert_eq!(data[4], 69, "ADDITIONAL LENGTH");
    data[58..74]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_be_bytes(*pair))
        .collect()
}

/// A data LUN claims SAM-3, iSCSI, SPC-3 and SBC-3, and LUN 0 and a LUN
/// number with no logical unit the first three (ADR-0111). The iSCSI version
/// descriptor is 0960h plus the `iSCSIProtocolLevel` the Session agreed
/// (RFC 7144 4.2): 1 when the initiator does not send the key, 0 when it
/// offers 0. A joining Connection sends no leading-only key, and reports its
/// Session's.
#[test]
fn standard_inquiry_claims_the_sessions_iscsi_protocol_level() {
    let live = serve_one_raw_lun_capped(&["--max-tcp-connections", "3"], &[]);
    let client = raw::login(live.port, &[("TargetName", TARGET)]);
    let mut unsent = Initiator::past_power_on(client);
    assert_eq!(
        version_descriptors(&mut unsent, 1),
        [0x0060, 0x0961, 0x0300, 0x04C0, 0, 0, 0, 0]
    );
    for lun in [0, 9] {
        assert_eq!(
            version_descriptors(&mut unsent, lun),
            [0x0060, 0x0961, 0x0300, 0, 0, 0, 0, 0],
            "lun {lun}"
        );
    }

    let initiator = raw::InitiatorPort::fresh();
    let (client, response) = raw::try_login(
        live.port,
        &initiator,
        &[
            ("TargetName", TARGET),
            ("MaxConnections", "2"),
            ("iSCSIProtocolLevel", "0"),
        ],
        0,
        0,
        0,
    );
    raw::accepted(&response);
    let answer = TextKeys::parse(&response.data_segment).expect("login keys");
    assert_eq!(answer.lookup("iSCSIProtocolLevel"), Some("0"));
    let tsih = response.tsih;
    let mut level0 = Initiator::past_power_on(client);
    assert_eq!(version_descriptors(&mut level0, 1)[1], 0x0960);

    let keys = [("TargetName", TARGET)];
    let (client, response) = raw::try_login(live.port, &initiator, &keys, tsih, 1, level0.cmd_sn);
    raw::accepted(&response);
    let mut joined = Initiator::new(client, level0.cmd_sn);
    assert_eq!(version_descriptors(&mut joined, 1)[1], 0x0960);
}

/// Both suites run whole on LUNs of [`COMPARE_AND_WRITE_LUN_BLOCKS`], because
/// `Unwritten` walks to LBA 256. `InvalidDataOutSize` skips at `LBPPB=1`, so
/// `compare_and_write_refuses_a_data_out_of_the_wrong_size` sends that Data-Out.
#[test]
fn compare_and_write_and_orwrite_on_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_provisioned_sized(&image_dir, "thin", COMPARE_AND_WRITE_LUN_BLOCKS);
    libiscsi_passes_accepting(
        live.port,
        &["1", "2"],
        "SCSI.CompareAndWrite.*,SCSI.OrWrite.*",
        LONG_RUN_TIMEOUT,
        &[LBPPB_SKIP],
    );
}

/// The suite runs on LUNs of [`COMPARE_AND_WRITE_LUN_BLOCKS`], because
/// `Simple` asks for LBA 256 and `UnmapSingle` writes 257 blocks from LBA 0.
/// libiscsi sends REPORT TYPE 00h only, so `get_lba_status_on_the_wire`
/// sends the others.
#[test]
fn get_lba_status_on_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_provisioned_sized(&image_dir, "thin", COMPARE_AND_WRITE_LUN_BLOCKS);
    libiscsi_passes_within(
        live.port,
        &["1", "2"],
        "SCSI.GetLBAStatus.*",
        LONG_RUN_TIMEOUT,
    );
}

/// The skip of `SCSI.GetLBAStatus.UnmapSingle` on a fully provisioned LU.
const FULLY_PROVISIONED_SKIP: &str = "Logical unit is fully provisioned";

#[test]
fn get_lba_status_on_fully_provisioned_luns() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_provisioned_sized(&image_dir, "full", COMPARE_AND_WRITE_LUN_BLOCKS);
    libiscsi_passes_accepting(
        live.port,
        &["1", "2"],
        "SCSI.GetLBAStatus.*",
        LONG_RUN_TIMEOUT,
        &[FULLY_PROVISIONED_SKIP],
    );
}

/// The tests of the Unmap suite: `Simple`, `VPD` and `ZeroBlocks`.
const UNMAP_SUITE_TESTS: u32 = 3;

/// `Simple` unmaps up to 256 blocks from LBA 0, and `ZeroBlocks` sends
/// descriptors of zero blocks, one of them at the capacity, and a list with
/// none.
#[test]
fn unmap_suite_on_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_raw_and_qcow2(&image_dir);
    for lun in ["1", "2"] {
        let stdout = test_cu_passes(live.port, lun, "SCSI.Unmap.*", CHILD_TIMEOUT);
        assert_all_ran(&stdout, UNMAP_SUITE_TESTS, &[]);
    }
}

/// LUN 3 of [`serve_raw_and_qcow2_with_large_clusters`]: a thin QCOW2 image
/// of `qemu-img`'s default 64 KiB clusters, 128 logical blocks each.
const LARGE_CLUSTER_LUN: &str = "3";
const LARGE_CLUSTER_BLOCKS: u32 = 128;

/// [`serve_raw_and_qcow2`], with LUN 3 a thin QCOW2 image of
/// [`BLOCK_COUNT`] blocks in clusters of [`LARGE_CLUSTER_BLOCKS`].
fn serve_raw_and_qcow2_with_large_clusters(image_dir: &tempfile::TempDir) -> LiveTargetPair {
    let live = serve_raw_and_qcow2(image_dir);
    let qcow = image_dir.path().join("large.qcow2");
    let spec = riscsi_qcow2::ImageSpec {
        cluster_bits: (u64::from(LARGE_CLUSTER_BLOCKS) * LOGICAL_BLOCK_SIZE).ilog2(),
        ..riscsi_qcow2::ImageSpec::empty(BLOCK_COUNT * LOGICAL_BLOCK_SIZE)
    };
    riscsi_qcow2::write_image(&qcow, &spec).expect("write large-cluster image");
    cmd(
        &live.server,
        &[
            "block_device",
            "add",
            "--name",
            "disk2",
            "--path",
            qcow.to_str().expect("qcow2 path is utf-8"),
            "--backend",
            "qcow2",
        ],
        "large-cluster block_device add",
    );
    cmd(
        &live.server,
        &[
            "lun",
            "add",
            "--target-name",
            TARGET,
            "--number",
            LARGE_CLUSTER_LUN,
            "--block-device-name",
            "disk2",
        ],
        "large-cluster lun add",
    );
    live
}

/// On clusters of several blocks, an UNMAP leaves a cluster it covers only in
/// part unchanged (ADR-0061). `Simple` expects each unmapped block to read
/// zero at LBPRZ=1, so it fails at its first check, line 67 of libiscsi
/// 1.20.0, after unmapping one block of LBA 0, and returns there.
#[test]
fn unmap_suite_on_qcow2_with_large_clusters() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_raw_and_qcow2_with_large_clusters(&image_dir);
    let output = test_cu_run(live.port, LARGE_CLUSTER_LUN, "SCSI.Unmap.*", CHILD_TIMEOUT);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!output.status.success(), "Unmap passed: {stdout}");
    assert_eq!(
        run_summary(&stdout, "tests")[..4],
        ["3", "3", "2", "1"],
        "{stdout}"
    );
    assert_eq!(run_summary(&stdout, "asserts")[3], "1", "{stdout}");
    assert!(
        stdout.contains("test_unmap_simple.c:67 "),
        "Simple failed elsewhere: {stdout}"
    );
}

/// A thin QCOW2 LU reports its cluster as OPTIMAL UNMAP GRANULARITY, from
/// LBA 0, and the thin Raw File reports none (ADR-0061).
#[test]
fn block_limits_report_the_qcow2_cluster_as_unmap_granularity() {
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_raw_and_qcow2_with_large_clusters(&image_dir);
    let mut initiator = session(live.port);
    for (lun, granularity, ugavalid) in [(1, 0, 0), (2, 1, 0x80), (3, LARGE_CLUSTER_BLOCKS, 0x80)] {
        let (status, limits) = initiator.run(lun, 64, &[0x12, 0x01, 0xB0, 0, 64, 0], &[]);
        assert_eq!(status, 0, "INQUIRY GOOD on LUN {lun}");
        assert_eq!(
            limits[28..32],
            granularity.to_be_bytes(),
            "OPTIMAL UNMAP GRANULARITY of LUN {lun}"
        );
        assert_eq!(limits[32], ugavalid, "UGAVALID of LUN {lun}");
        assert_eq!(
            limits[33..36],
            [0; 3],
            "UNMAP GRANULARITY ALIGNMENT of LUN {lun}"
        );
    }
}

/// `VPD` finds UNMAP refused and checks that LBPU is clear (ADR-0072), and
/// `Simple` and `ZeroBlocks` skip once they find the LU fully provisioned.
#[test]
fn unmap_suite_on_fully_provisioned_luns() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_provisioned(&image_dir, "full");
    for lun in ["1", "2"] {
        let stdout = test_cu_passes(live.port, lun, "SCSI.Unmap.*", CHILD_TIMEOUT);
        assert_all_ran(
            &stdout,
            UNMAP_SUITE_TESTS,
            &[FULLY_PROVISIONED_SKIP, "UNMAP is not implemented"],
        );
    }
}

/// Each path of the Multipath I/O suite is a Session through its own Network
/// Portal, on two loopback addresses, and the two Sessions are two Initiator
/// ports of one Target port. `Simple` reads on one path what the other wrote,
/// `Reset` sends LOGICAL UNIT RESET down each path and expects a unit
/// attention on both (ADR-0086), and the two COMPARE AND WRITE tests race
/// one block from both paths under the hold of ADR-0071.
#[test]
fn multipath_io_suite_on_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_raw_and_qcow2(&image_dir);
    let paths = ["127.0.1.1", "127.0.2.1"].map(|address| {
        let port = add_portal_on(&live.server, address);
        format!("{address}:{port}")
    });
    for lun in ["1", "2"] {
        let mut test_cu = Command::new("iscsi-test-cu");
        test_cu.args(["--dataloss", "--fail", "--test=SCSI.MultipathIO.*"]);
        test_cu.args(
            paths
                .iter()
                .map(|path| format!("iscsi://{path}/{TARGET}/{lun}")),
        );
        let output = run_timeout(test_cu, LONG_RUN_TIMEOUT, "iscsi-test-cu");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "lun {lun} failed status={:?} stdout={stdout} stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            stdout.contains("found matching LU device identifier for all (2) paths"),
            "both paths name one LU: {stdout}"
        );
        assert_all_ran(&stdout, 4, &[]);
    }
}

/// `TooHigh` and `TooLow` each send TEST UNIT READY one past MaxCmdSN or one
/// below ExpCmdSN, expect no answer within three seconds, and then GOOD at
/// ExpCmdSN (ADR-0093). The suite turns reconnect off only for the ignored
/// command, so it cannot see a closed Connection: the raw tests of the window
/// do.
#[test]
fn cmdsn_suite_ignores_commands_outside_the_window() {
    require_iscsi_test_cu();
    let live = serve_one_raw_lun();
    let stdout = test_cu_passes(live.port, "1", "iSCSI.iSCSIcmdsn.*", CHILD_TIMEOUT);
    assert_all_ran(&stdout, 2, &[]);
}

/// `iSCSIDataSnInvalid` answers the R2T of a WRITE (10) with DataSN 0 twice,
/// with 27, with 0xffffffff and with 1 before 0, and expects each WRITE to
/// fail. Each closes the Connection (ADR-0097). With reconnect off, the suite
/// cannot tell that from a refusal or no answer: the raw test can.
#[test]
fn datasn_suite_rejects_out_of_order_data_out() {
    require_iscsi_test_cu();
    let live = serve_one_raw_lun();
    let stdout = test_cu_passes(live.port, "1", "iSCSI.iSCSIdatasn.*", CHILD_TIMEOUT);
    assert_all_ran(&stdout, 1, &[]);
}

/// `Simple` sends two Initiator pings that are not immediate, one with the
/// 8 bytes of `nopping` and a zero and one with no data, and expects each
/// NOP-In response to echo the ping's data. Each takes a CmdSN, so a second
/// ping the first left behind ExpCmdSN would wait and time the run out.
#[test]
fn nop_suite_echoes_initiator_pings() {
    require_iscsi_test_cu();
    let live = serve_one_raw_lun();
    let stdout = test_cu_passes(live.port, "1", "iSCSI.iSCSINop.*", CHILD_TIMEOUT);
    assert_all_ran(&stdout, 1, &[]);
}

/// libiscsi's `iSCSI.iSCSIResiduals` on both LUNs of the six-byte server.
/// Each test sends READ, WRITE or WRITE AND VERIFY with an Expected Data
/// Transfer Length of 0, of a block more or less than the CDB, of 10000 and
/// of 200, and checks the status, the residual and which bytes changed
/// (ADR-0056). `Read10Invalid` also sends a READ (10) with the W bit and one
/// block of Data-Out and expects GOOD (ADR-0123).
#[test]
fn residuals_suite_on_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_raw_and_qcow2(&image_dir);
    for lun in ["1", "2"] {
        let stdout = test_cu_passes(live.port, lun, "iSCSI.iSCSIResiduals.*", CHILD_TIMEOUT);
        assert_all_ran(&stdout, 10, &[]);
    }
}

fn get_lba_status(lba: u64, allocation_length: u32, report_type: u8) -> [u8; 16] {
    let mut cdb = [0u8; 16];
    cdb[0] = 0x9E;
    cdb[1] = 0x12;
    cdb[2..10].copy_from_slice(&lba.to_be_bytes());
    cdb[10..14].copy_from_slice(&allocation_length.to_be_bytes());
    cdb[14] = report_type;
    cdb
}

/// The descriptors of GET LBA STATUS parameter data as LBA, block count and
/// PROVISIONING STATUS.
fn lba_status_descriptors(data: &[u8]) -> Vec<(u64, u32, u8)> {
    data[8..]
        .chunks(16)
        .map(|descriptor| {
            (
                u64::from_be_bytes(descriptor[..8].try_into().expect("an LBA")),
                u32::from_be_bytes(descriptor[8..12].try_into().expect("a block count")),
                descriptor[12],
            )
        })
        .collect()
}

/// Run GET LBA STATUS of `report_type` from `lba` with room for 16
/// descriptors, and return its descriptors.
fn lba_status_of(
    initiator: &mut Initiator,
    lun: u8,
    lba: u64,
    report_type: u8,
) -> Vec<(u64, u32, u8)> {
    let allocation_length = 8 + 16 * 16;
    let cdb = get_lba_status(lba, allocation_length, report_type);
    let (status, data) = initiator.run(lun, allocation_length, &cdb, &[]);
    assert_eq!(
        status, 0x00,
        "GET LBA STATUS {report_type:#04X} on LUN {lun}"
    );
    assert_eq!(data[7] & 0x01, 0x01, "RTP");
    lba_status_descriptors(&data)
}

const LBA_OUT_OF_RANGE: u8 = 0x21;

/// The report types and allocation lengths libiscsi never sends, on extents
/// that a write and an unmap leave on both a Raw File and a QCOW2 LUN.
#[test]
fn get_lba_status_on_the_wire() {
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_provisioned_sized(&image_dir, "thin", COMPARE_AND_WRITE_LUN_BLOCKS);
    let last = COMPARE_AND_WRITE_LUN_BLOCKS;
    let rest = (last - 16) as u32;
    for lun in [1, 2] {
        let mut initiator = session(live.port);
        let data = vec![0x5Au8; 4096];
        assert_eq!(
            initiator
                .run(lun, 4096, &[0x2A, 0, 0, 0, 0, 8, 0, 0, 8, 0], &data)
                .0,
            0,
            "WRITE"
        );
        assert_eq!(
            lba_status_of(&mut initiator, lun, 0, 0x00),
            vec![(0, 8, 0x1), (8, 8, 0x0), (16, rest, 0x1)],
            "LUN {lun}"
        );
        assert_eq!(
            lba_status_of(&mut initiator, lun, 0, 0x01),
            vec![(0, 8, 0x1), (8, 8, 0x3), (16, rest, 0x1)],
            "LUN {lun}"
        );
        assert_eq!(
            lba_status_of(&mut initiator, lun, 0, 0x02),
            vec![(8, 8, 0x3)],
            "LUN {lun}"
        );
        assert_eq!(
            lba_status_of(&mut initiator, lun, 10, 0x03),
            vec![(16, rest, 0x1)],
            "LUN {lun}: the first descriptor is the first deallocated LBA"
        );
        for report_type in [0x04, 0x10] {
            assert!(
                lba_status_of(&mut initiator, lun, 0, report_type).is_empty(),
                "LUN {lun} report type {report_type:#04X}"
            );
        }
        assert_eq!(
            initiator.refused(lun, 24, &get_lba_status(0, 24, 0x05), &[]),
            (ILLEGAL_REQUEST, INVALID_FIELD_IN_CDB),
            "a reserved report type"
        );
        assert_eq!(
            initiator.refused(lun, 24, &get_lba_status(last, 24, 0x00), &[]),
            (ILLEGAL_REQUEST, LBA_OUT_OF_RANGE),
            "a starting LBA at the capacity"
        );
        let (status, data) = initiator.run(lun, 0, &get_lba_status(0, 0, 0x00), &[]);
        assert_eq!((status, data.len()), (0x00, 0), "allocation length 0");
        let (status, data) = initiator.run(lun, 8, &get_lba_status(0, 8, 0x00), &[]);
        assert_eq!(status, 0x00);
        // One descriptor is reported and cut off; the allocation length
        // ended the command.
        assert_eq!(data, [0, 0, 0, 20, 0, 0, 0, 0x03], "allocation length 8");

        let unmap = [0x42, 0, 0, 0, 0, 0, 0, 0, 24, 0];
        let mut list = vec![0, 22, 0, 16, 0, 0, 0, 0];
        list.extend_from_slice(&8u64.to_be_bytes());
        list.extend_from_slice(&8u32.to_be_bytes());
        list.extend_from_slice(&[0; 4]);
        assert_eq!(initiator.run(lun, 24, &unmap, &list).0, 0, "UNMAP");
        assert_eq!(
            lba_status_of(&mut initiator, lun, 0, 0x00),
            vec![(0, last as u32, 0x1)],
            "LUN {lun} after UNMAP"
        );
    }
}

/// An Overlay that records no Backing format is refused unless the Block
/// Device guesses one from the Backing file's name, and then its LUN serves
/// the raw-format Backing file (ADR-0145).
#[test]
fn a_guessed_backing_format_serves_its_backing_file() {
    let image_dir = tempfile::tempdir().expect("image tempdir");
    std::fs::write(
        image_dir.path().join("base.img"),
        vec![0x22; 8 * LOGICAL_BLOCK_SIZE as usize],
    )
    .expect("backing file");
    let overlay = image_dir.path().join("overlay.qcow2");
    let mut spec = riscsi_qcow2::ImageSpec::empty(BLOCK_COUNT * LOGICAL_BLOCK_SIZE);
    spec.backing_name = Some("base.img".into());
    riscsi_qcow2::write_image(&overlay, &spec).expect("overlay image");
    let mut server = spawn_server();
    wait_until_ready(&mut server);
    let overlay = overlay.to_str().expect("overlay path is utf-8");
    let add = [
        "block_device",
        "add",
        "--name",
        BLOCK_DEVICE,
        "--path",
        overlay,
        "--backend",
        "qcow2",
    ];
    let (added, output) = cmd_status(&server, &add);
    assert!(!added, "{output}");
    assert!(output.contains("guess_backing_format"), "{output}");
    let guessing = [&add[..], &["--guess_backing_format", "true"]].concat();
    cmd(&server, &guessing, "block_device add guessing");
    cmd(&server, &["target", "add", "--name", TARGET], "target add");
    cmd(
        &server,
        &[
            "lun",
            "add",
            "--target-name",
            TARGET,
            "--number",
            "1",
            "--block-device-name",
            BLOCK_DEVICE,
        ],
        "lun add",
    );
    let port = add_portal(&server);
    let mut initiator = session(port);
    let read = initiator.good(1, 512, &read10_at(0), &[], "a read of the backing file");
    assert_eq!(read, vec![0x22; 512]);
}

/// A QCOW2 LUN over a raw-format Backing file maps the Backing file's LBAs,
/// and an unmapped cluster over it is a zero cluster, which is deallocated.
#[test]
fn get_lba_status_maps_a_qcow2_backing_file() {
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let backing = image_dir.path().join("base.raw");
    std::fs::write(&backing, vec![0x22; 8 * LOGICAL_BLOCK_SIZE as usize]).expect("backing file");
    let overlay = image_dir.path().join("overlay.qcow2");
    let mut spec = riscsi_qcow2::ImageSpec::empty(BLOCK_COUNT * LOGICAL_BLOCK_SIZE);
    spec.backing_name = Some(backing.to_str().expect("backing path is utf-8").into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Raw);
    riscsi_qcow2::write_image(&overlay, &spec).expect("overlay image");
    let mut server = spawn_server();
    wait_until_ready(&mut server);
    let overlay = overlay.to_str().expect("overlay path is utf-8");
    cmd(
        &server,
        &[
            "block_device",
            "add",
            "--name",
            BLOCK_DEVICE,
            "--path",
            overlay,
            "--backend",
            "qcow2",
        ],
        "block_device add",
    );
    cmd(&server, &["target", "add", "--name", TARGET], "target add");
    cmd(
        &server,
        &[
            "lun",
            "add",
            "--target-name",
            TARGET,
            "--number",
            "1",
            "--block-device-name",
            BLOCK_DEVICE,
        ],
        "lun add",
    );
    let port = add_portal(&server);
    let mut initiator = session(port);
    let rest = (BLOCK_COUNT - 8) as u32;
    assert_eq!(
        lba_status_of(&mut initiator, 1, 0, 0x00),
        vec![(0, 8, 0x0), (8, rest, 0x1)]
    );
    let unmap = [0x42, 0, 0, 0, 0, 0, 0, 0, 24, 0];
    let mut list = vec![0, 22, 0, 16, 0, 0, 0, 0];
    list.extend_from_slice(&2u64.to_be_bytes());
    list.extend_from_slice(&1u32.to_be_bytes());
    list.extend_from_slice(&[0; 4]);
    assert_eq!(initiator.run(1, 24, &unmap, &list).0, 0, "UNMAP");
    assert_eq!(
        lba_status_of(&mut initiator, 1, 0, 0x00),
        vec![(0, 2, 0x0), (2, 1, 0x1), (3, 5, 0x0), (8, rest, 0x1)]
    );
}

/// The skips of the copy suites: `Large` needs block to block segments with
/// byte offsets, and `CopyStatus` the Third-party Copy VPD page of SPC-4
/// (ADR-0113). The raw PDU tests below ask for copy results instead.
const EXTENDED_COPY_SKIPS: &[&str] = &[
    "BLK_TO_BLK_OFF_SEG_DESCR not supported",
    "Third-party Copy VPD page is not implemented",
];

#[test]
fn extended_copy_and_receive_copy_results_on_raw_and_qcow2() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_provisioned_target(
        &image_dir,
        "thin",
        EXTENDED_COPY_LUN_BLOCKS,
        &["--max-burst-length", EXTENDED_COPY_MAX_BURST_LENGTH],
    );
    libiscsi_passes_accepting(
        live.port,
        &["1", "2"],
        "SCSI.ExtendedCopy.*,SCSI.ReceiveCopyResults.*",
        LONG_RUN_TIMEOUT,
        EXTENDED_COPY_SKIPS,
    );
}

/// The LU designator of `lun` in its Device Identification page: binary,
/// logical unit, vendor specific (ADR-0112).
fn lu_designator(initiator: &mut Initiator, lun: u8) -> Vec<u8> {
    let (status, page) = initiator.run(lun, 255, &[0x12, 0x01, 0x83, 0x00, 0xFF, 0x00], &[]);
    assert_eq!(status, 0x00, "Device Identification page");
    let mut offset = 4;
    while offset + 4 <= page.len() {
        let len = usize::from(page[offset + 3]);
        if page[offset] & 0x0F == 0x01 && page[offset + 1] == 0x00 {
            return page[offset + 4..offset + 4 + len].to_vec();
        }
        offset += 4 + len;
    }
    panic!("no LU designator on LUN {lun}: {page:02x?}");
}

/// An EXTENDED COPY parameter list of list identifier `list_id`: one
/// identification target descriptor for each designator, then block to
/// block segments of (source, destination, blocks, source LBA, destination
/// LBA).
fn extended_copy_list(
    list_id: u8,
    designators: &[Vec<u8>],
    segments: &[(u16, u16, u16, u64, u64)],
) -> Vec<u8> {
    let mut list = vec![0u8; 16];
    list[0] = list_id;
    list[2..4].copy_from_slice(&(32 * designators.len() as u16).to_be_bytes());
    list[8..12].copy_from_slice(&(28 * segments.len() as u32).to_be_bytes());
    for designator in designators {
        let mut descriptor = [0u8; 32];
        descriptor[0] = 0xE4;
        descriptor[4] = 0x01;
        descriptor[7] = designator.len() as u8;
        descriptor[8..8 + designator.len()].copy_from_slice(designator);
        descriptor[29..32].copy_from_slice(&[0x00, 0x02, 0x00]);
        list.extend_from_slice(&descriptor);
    }
    for &(source, destination, blocks, source_lba, destination_lba) in segments {
        let mut descriptor = [0u8; 28];
        descriptor[0] = 0x02;
        descriptor[3] = 0x18;
        descriptor[4..6].copy_from_slice(&source.to_be_bytes());
        descriptor[6..8].copy_from_slice(&destination.to_be_bytes());
        descriptor[10..12].copy_from_slice(&blocks.to_be_bytes());
        descriptor[12..20].copy_from_slice(&source_lba.to_be_bytes());
        descriptor[20..28].copy_from_slice(&destination_lba.to_be_bytes());
        list.extend_from_slice(&descriptor);
    }
    list
}

fn extended_copy(list_len: usize) -> [u8; 16] {
    let mut cdb = [0u8; 16];
    cdb[0] = 0x83;
    cdb[10..14].copy_from_slice(&(list_len as u32).to_be_bytes());
    cdb
}

fn receive_copy_results(service_action: u8, list_id: u8, allocation_length: u32) -> [u8; 16] {
    let mut cdb = [0u8; 16];
    cdb[0] = 0x84;
    cdb[1] = service_action;
    cdb[2] = list_id;
    cdb[10..14].copy_from_slice(&allocation_length.to_be_bytes());
    cdb
}

const COPY_STATUS: u8 = 0x00;
const FAILED_SEGMENT_DETAILS: u8 = 0x04;

/// libiscsi copies within one LU only. Here a copy goes from the Raw File of
/// LUN 1 to the QCOW2 image of LUN 2 and back, and its COPY STATUS, which
/// `SCSI.ReceiveCopyResults.CopyStatus` skips, says it completed.
#[test]
fn a_copy_between_a_raw_file_and_a_qcow2_lun_moves_the_blocks() {
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_provisioned_sized(&image_dir, "thin", EXTENDED_COPY_LUN_BLOCKS);
    let mut initiator = session(live.port);
    let data: Vec<u8> = (0..8u8).flat_map(|block| [block + 1; 512]).collect();
    let write = [0x2A, 0, 0, 0, 0, 0, 0, 0, 8, 0];
    assert_eq!(initiator.run(1, 4096, &write, &data).0, 0x00, "WRITE");
    let designators = [
        lu_designator(&mut initiator, 1),
        lu_designator(&mut initiator, 2),
    ];
    assert_ne!(designators[0], designators[1]);
    let list = extended_copy_list(5, &designators, &[(0, 1, 8, 0, 100), (1, 0, 8, 100, 200)]);
    let (status, sense) = initiator.run(1, list.len() as u32, &extended_copy(list.len()), &list);
    assert_eq!(status, 0x00, "EXTENDED COPY: {sense:02x?}");
    for (lun, lba) in [(2, 100), (1, 200)] {
        let read = [0x28, 0, 0, 0, 0, lba, 0, 0, 8, 0];
        let (status, copied) = initiator.run(lun, 4096, &read, &[]);
        assert_eq!(status, 0x00, "READ");
        assert!(copied == data, "LUN {lun} LBA {lba} holds the copy");
    }
    let (status, copy_status) =
        initiator.run(2, 12, &receive_copy_results(COPY_STATUS, 5, 12), &[]);
    assert_eq!(
        (status, sense_key(&copy_status)),
        (0x02, Some(ILLEGAL_REQUEST)),
        "another LUN knows no copy 5"
    );
    let (status, copy_status) =
        initiator.run(1, 12, &receive_copy_results(COPY_STATUS, 5, 12), &[]);
    assert_eq!(status, 0x00, "COPY STATUS");
    assert_eq!(
        copy_status,
        [0, 0, 0, 8, 0x01, 0, 2, 0x00, 0, 0, 0x20, 0x00],
        "completed, two segments, 8192 bytes"
    );
}

/// A segment past the end of LUN 2 ends the copy with COPY ABORTED, and
/// FAILED SEGMENT DETAILS return that status and sense once.
#[test]
fn failed_segment_details_return_how_a_copy_ended() {
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_provisioned_sized(&image_dir, "thin", EXTENDED_COPY_LUN_BLOCKS);
    let mut initiator = session(live.port);
    let designators = [
        lu_designator(&mut initiator, 1),
        lu_designator(&mut initiator, 2),
    ];
    let past = EXTENDED_COPY_LUN_BLOCKS - 1;
    let list = extended_copy_list(9, &designators, &[(0, 1, 8, 0, 0), (0, 1, 2, 0, past)]);
    let (status, sense) = initiator.run(1, list.len() as u32, &extended_copy(list.len()), &list);
    assert_eq!(status, 0x02, "CHECK CONDITION");
    assert_eq!(
        (sense[2] & 0x0F, sense[12], sense[13]),
        (0x0A, 0x00, 0x00),
        "COPY ABORTED"
    );
    assert_eq!(sense[10..12], [0, 1], "segment 1");
    let (status, copy_status) =
        initiator.run(1, 12, &receive_copy_results(COPY_STATUS, 9, 12), &[]);
    assert_eq!(status, 0x00, "COPY STATUS");
    assert_eq!(
        copy_status,
        [0, 0, 0, 8, 0x02, 0, 2, 0x00, 0, 0, 0x10, 0x00],
        "completed with errors in segment 2, the first segment's 4096 bytes written"
    );
    let cdb = receive_copy_results(FAILED_SEGMENT_DETAILS, 9, 1024);
    let (status, details) = initiator.run(1, 1024, &cdb, &[]);
    assert_eq!(status, 0x00, "FAILED SEGMENT DETAILS");
    assert_eq!(details[56], 0x02, "the copy ended with CHECK CONDITION");
    assert_eq!(
        usize::from(u16::from_be_bytes([details[58], details[59]])),
        sense.len()
    );
    assert_eq!(details[60..], sense[..]);
    let (status, again) = initiator.run(1, 1024, &cdb, &[]);
    assert_eq!(
        (status, sense_key(&again)),
        (0x02, Some(ILLEGAL_REQUEST)),
        "read whole, the details are gone"
    );
}

/// The sense key of the sense bytes of a CHECK CONDITION.
fn sense_key(sense: &[u8]) -> Option<u8> {
    sense.get(2).map(|key| key & 0x0F)
}

#[test]
fn write_same_on_fully_provisioned_luns() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_provisioned(&image_dir, "full");
    libiscsi_passes(
        live.port,
        &["1", "2"],
        "SCSI.WriteSame10.Simple,SCSI.WriteSame16.Simple,\
         SCSI.WriteSame10.BeyondEol,SCSI.WriteSame16.BeyondEol,\
         SCSI.WriteSame10.Check,SCSI.WriteSame16.Check,\
         SCSI.WriteSame10.UnmapVPD,SCSI.WriteSame16.UnmapVPD",
    );
}

/// `Server::drop` kills a server that does not stop, so only this notices.
#[test]
fn sigterm_exits_after_io_on_two_block_devices() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("tempdir");
    let mut live = serve_raw_and_qcow2(&image_dir);
    libiscsi_passes(live.port, &["1", "2"], "SCSI.Write10.Simple");
    let status = live.server.terminate(TEARDOWN_TIMEOUT);
    assert!(status.success(), "riscsi-server exit: {status}");
}

/// An idle control client must not hold the server up after SIGTERM.
#[test]
fn sigterm_exits_with_idle_control_client() {
    let mut server = spawn_server();
    wait_until_ready(&mut server);
    let socket = server.control_socket.clone();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let _ = sender.send(std::os::unix::net::UnixStream::connect(&socket));
    });
    let _idle = match receiver.recv_timeout(Duration::from_secs(2)) {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => panic!("connect idle control client: {err}"),
        Err(RecvTimeoutError::Timeout) => panic!("connect idle control client timed out after 2s"),
        Err(RecvTimeoutError::Disconnected) => panic!("connect idle control client ended early"),
    };
    // Let Main accept the connection and start its control task.
    thread::sleep(Duration::from_millis(300));
    let status = server.terminate(TEARDOWN_TIMEOUT);
    assert!(status.success(), "riscsi-server exit: {status}");
}

/// `--control-socket -` with stdin held open must not hold the server up.
#[test]
fn sigterm_exits_with_open_stdio_control() {
    let dir = tempfile::tempdir().expect("tempdir");
    let server_bin = PathBuf::from(env!("CARGO_BIN_EXE_riscsi-server"));
    let mut child = Command::new(&server_bin)
        .args(["--control-socket", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap_or_else(|error| panic!("spawn riscsi-server: {error}"));
    let _stdin = child.stdin.take().expect("piped stdin");
    // No readiness signal exists on stdio, so give startup time to finish.
    thread::sleep(Duration::from_millis(500));
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "riscsi-server exited before SIGTERM"
    );
    let mut server = Server {
        child,
        control_socket: dir.path().join("unused.sock"),
        cmd_bin: server_bin,
        _dir: dir,
    };
    let status = server.terminate(TEARDOWN_TIMEOUT);
    assert!(status.success(), "riscsi-server exit: {status}");
}

#[test]
fn task_management_passes_libiscsi() {
    require_iscsi_test_cu();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_raw_and_qcow2(&image_dir);
    libiscsi_passes(
        live.port,
        &["1", "2"],
        "ALL.iSCSITMF.AbortTaskSimpleAsync,ALL.iSCSITMF.LUNResetSimpleAsync,ALL.iSCSITMF.LogoutDuringIOAsync",
    );
}

/// A real initiator with more queued than the Command window holds. It sends
/// what the window has room for, and the rest as places come free.
#[test]
fn libiscsi_queues_commands_on_raw_and_qcow2() {
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let helper = compile_check(image_dir.path(), "queue_depth_check");
    let live = serve_raw_and_qcow2(&image_dir);
    for lun in ["1", "2"] {
        let mut check = Command::new(&helper);
        check.arg(format!("iscsi://127.0.0.1:{}/{TARGET}/{lun}", live.port));
        let output = run_timeout(check, CHILD_TIMEOUT, "queue_depth_check");
        assert!(
            output.status.success(),
            "queue_depth_check lun {lun} failed status={:?} stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// Commands sent in one write reach the Target together, which takes each
/// from its Receive buffer in turn and answers it (ADR-0041).
#[test]
fn commands_sent_together_are_each_answered() {
    let live = serve_one_raw_lun();
    let mut client = raw_session(live.port);
    let commands: Vec<[u8; 48]> = (0..4u8)
        .map(|block| {
            let cdb = [0x28, 0, 0, 0, 0, block, 0, 0, 1, 0];
            scsi_command(0xC0, &cdb, 0x200 + u32::from(block), u32::from(block))
        })
        .collect();
    client.send_headers_together(&commands);
    let mut answered = Vec::new();
    while answered.len() < commands.len() {
        let (bhs, _) = client.read();
        let opcode = bhs[0] & 0x3F;
        let with_status = opcode == 0x21 || (opcode == 0x25 && bhs[1] & 0x01 != 0);
        if with_status {
            assert_eq!(bhs[3], 0, "GOOD");
            answered.push(u32::from_be_bytes(bhs[16..20].try_into().expect("ITT")));
        }
    }
    answered.sort_unstable();
    assert_eq!(answered, [0x200, 0x201, 0x202, 0x203]);
}

/// The read that sees a reset fails rather than returning zero. With one slot,
/// a Connection that survived that would keep everyone else out.
#[test]
fn a_reset_connection_gives_its_slot_back() {
    let live = serve_one_raw_lun_capped(&["--max-tcp-connections", "1"], &[]);
    let mut client = raw_session(live.port);
    let cdb = [0x2A, 0, 0, 0, 0, 0, 0, 0, 1, 0];
    client.send_raw(&scsi_command(0xA0, &cdb, 0x100, 0), &[], false);
    let (r2t, _) = client.read();
    assert_eq!(r2t[0] & 0x3F, 0x31, "R2T");
    client.reset();

    let url = format!("iscsi://127.0.0.1:{}/{TARGET}/1", live.port);
    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        let mut inquiry = Command::new("iscsi-inq");
        inquiry.arg(&url);
        if run_timeout(inquiry, CHILD_TIMEOUT, "iscsi-inq")
            .status
            .success()
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the slot did not come back in {READY_TIMEOUT:?}"
        );
        thread::sleep(Duration::from_millis(100));
    }
}

/// A second Connection joins the Session and shares its CmdSN, a login with
/// its CID reinstates it, and a third finds the Session full (RFC 7143 6.3.1,
/// 6.3.4).
#[test]
fn a_session_takes_a_second_connection_and_reinstates_it() {
    let live = serve_one_raw_lun_capped(&["--max-tcp-connections", "3"], &[]);
    let initiator = raw::InitiatorPort::fresh();
    let (client, response) = raw::try_login(
        live.port,
        &initiator,
        &[("TargetName", TARGET), ("MaxConnections", "2")],
        0,
        0,
        0,
    );
    raw::accepted(&response);
    let answer = TextKeys::parse(&response.data_segment).expect("login keys");
    assert_eq!(answer.lookup("MaxConnections"), Some("2"));
    let tsih = response.tsih;
    let mut first = Initiator::past_power_on(client);
    let block = vec![0x5Au8; LOGICAL_BLOCK_SIZE as usize];
    let write10 = [0x2A, 0, 0, 0, 0, 0, 0, 0, 1, 0];
    assert_eq!(first.run(1, 512, &write10, &block).0, 0, "GOOD");

    // MaxConnections is leading only, so the joining login leaves it out.
    let keys = [("TargetName", TARGET)];
    let (client, response) = raw::try_login(live.port, &initiator, &keys, tsih, 1, first.cmd_sn);
    raw::accepted(&response);
    assert_eq!(response.tsih, tsih);
    assert_eq!(response.exp_cmd_sn, first.cmd_sn, "the Session's ExpCmdSN");
    let mut second = Initiator::new(client, first.cmd_sn);
    assert_eq!(second.run(1, 512, &read10(0, 1), &[]), (0, block.clone()));
    first.cmd_sn = second.cmd_sn;
    assert_eq!(first.run(1, 0, &[0; 6], &[]).0, 0, "TEST UNIT READY");

    let (client, response) = raw::try_login(live.port, &initiator, &keys, tsih, 1, first.cmd_sn);
    raw::accepted(&response);
    assert!(second.client.at_end(), "the reinstated Connection closed");
    let mut second = Initiator::new(client, first.cmd_sn);
    assert_eq!(second.run(1, 512, &read10(0, 1), &[]), (0, block));

    let (_, response) = raw::try_login(live.port, &initiator, &keys, tsih, 2, second.cmd_sn);
    assert_eq!(
        (response.status_class, response.status_detail),
        (0x02, 0x06),
        "too many connections"
    );
}

/// A login with TSIH 0 and the InitiatorName and ISID of a live Session ends
/// that Session, with both its Connections and a WRITE that waits for its
/// Data-Out, and opens a new one (RFC 7143 6.3.1, 6.3.5), which starts with
/// POWER ON OCCURRED (ADR-0128).
#[test]
fn a_login_with_a_live_isid_reinstates_the_session() {
    let live = serve_one_raw_lun_capped(&["--max-tcp-connections", "3"], &[]);
    let initiator = raw::InitiatorPort::fresh();
    let (client, response) = raw::try_login(
        live.port,
        &initiator,
        &[("TargetName", TARGET), ("MaxConnections", "2")],
        0,
        0,
        0,
    );
    raw::accepted(&response);
    let old_tsih = response.tsih;
    let mut first = Initiator::past_power_on(client);
    let block = vec![0x5Au8; LOGICAL_BLOCK_SIZE as usize];
    let write10 = [0x2A, 0, 0, 0, 0, 0, 0, 0, 1, 0];
    assert_eq!(first.run(1, 512, &write10, &block).0, 0, "GOOD");

    let keys = [("TargetName", TARGET)];
    let (mut second, response) =
        raw::try_login(live.port, &initiator, &keys, old_tsih, 1, first.cmd_sn);
    raw::accepted(&response);
    // The WRITE has its R2T, and its Data-Out never comes.
    second.send_raw(
        &scsi_command(0xA0, &write10, 0x77, first.cmd_sn),
        &[],
        false,
    );
    let (r2t, _) = second.read();
    assert_eq!(r2t[0] & 0x3F, 0x31, "R2T");

    let (client, response) = raw::try_login(live.port, &initiator, &keys, 0, 0, 0);
    raw::accepted(&response);
    assert_ne!(response.tsih, old_tsih, "a new Session");
    assert_eq!(
        (response.exp_cmd_sn, response.max_cmd_sn),
        (0, TASK_QUEUE_LENGTH - 1),
        "a window of its own, with every place free"
    );
    assert!(first.client.at_end(), "the old leading Connection closed");
    assert!(second.at_end(), "the old second Connection closed");

    // A new I_T nexus with no past (SAM-3 6.3.4, ADR-0128).
    let mut reinstated = Initiator::new(client, 0);
    reinstated.expect_power_on(1);
    assert_eq!(
        reinstated.run(1, 512, &read10(0, 1), &[]),
        (0, block),
        "the WRITE of the old Session wrote nothing"
    );
    assert_eq!(reinstated.run(1, 0, &[0; 6], &[]).0, 0, "TEST UNIT READY");

    // The old TSIH names no Session any more.
    let (_, response) = raw::try_login(live.port, &initiator, &keys, old_tsih, 1, 2);
    assert_eq!(
        (response.status_class, response.status_detail),
        (0x02, 0x0a),
        "session does not exist"
    );
}

/// The InitiatorName and the ISID together name the initiator port, so the
/// same ISID under another InitiatorName is another Session (RFC 7143 4.4.3).
#[test]
fn the_same_isid_under_another_initiator_name_is_another_session() {
    let live = serve_one_raw_lun();
    let initiator = raw::InitiatorPort::fresh();
    let other = raw::InitiatorPort {
        name: "iqn.2026-01.com.example:other".into(),
        isid: initiator.isid,
    };
    let keys = [("TargetName", TARGET)];
    let (client, response) = raw::try_login(live.port, &initiator, &keys, 0, 0, 0);
    raw::accepted(&response);
    let first_tsih = response.tsih;
    let mut first = Initiator::past_power_on(client);
    assert_eq!(first.run(1, 0, &[0; 6], &[]).0, 0, "TEST UNIT READY");

    let (client, response) = raw::try_login(live.port, &other, &keys, 0, 0, 0);
    raw::accepted(&response);
    assert_ne!(response.tsih, first_tsih);
    let mut second = Initiator::past_power_on(client);
    assert_eq!(second.run(1, 0, &[0; 6], &[]).0, 0, "TEST UNIT READY");
    assert_eq!(
        first.run(1, 0, &[0; 6], &[]).0,
        0,
        "the first Session is still served"
    );
}

/// The Initiator ACL gates logins: an InitiatorName it does not name gets
/// 0202, and `target set` ends no live Session but refuses each later login
/// of its initiator, a new Connection and a reinstatement alike (ADR-0006).
#[test]
fn the_initiator_acl_refuses_logins_and_leaves_live_sessions() {
    let initiator = raw::InitiatorPort::fresh();
    let live = serve_one_raw_lun_with(&["--initiator-acl", initiator.name.as_str()]);
    let keys = [("TargetName", TARGET)];
    let other = raw::InitiatorPort {
        name: "iqn.2026-01.com.example:other".into(),
        isid: initiator.isid,
    };
    let (_client, response) = raw::try_login(live.port, &other, &keys, 0, 0, 0);
    assert_eq!(
        (response.status_class, response.status_detail),
        (0x02, 0x02),
        "authorization failure"
    );

    let (client, response) = raw::try_login(live.port, &initiator, &keys, 0, 0, 0);
    raw::accepted(&response);
    let tsih = response.tsih;
    let mut first = Initiator::past_power_on(client);
    assert_eq!(first.run(1, 0, &[0; 6], &[]).0, 0, "TEST UNIT READY");

    cmd(
        &live.server,
        &["target", "set", "--name", TARGET, "--initiator-acl", "none"],
        "target set",
    );
    assert_eq!(
        first.run(1, 0, &[0; 6], &[]).0,
        0,
        "the live Session is still served"
    );
    for (tsih, cid) in [(tsih, 1), (0, 0)] {
        let (_client, response) = raw::try_login(live.port, &initiator, &keys, tsih, cid, 1);
        assert_eq!(
            (response.status_class, response.status_detail),
            (0x02, 0x02),
            "a login on TSIH {tsih} is refused"
        );
    }
    assert_eq!(
        first.run(1, 0, &[0; 6], &[]).0,
        0,
        "a refused reinstatement leaves the Session"
    );
}

/// A login to an unknown TargetName, a login the initiator leaves and one
/// that times out each warn once, naming the initiator, its address and the
/// portal; a connection that sends no byte does not. A newline in the
/// TargetName prints escaped, so it cannot forge a line (ADR-0143).
#[test]
fn refused_and_unfinished_logins_warn() {
    let log_dir = tempfile::tempdir().expect("tempdir");
    let log_path = log_dir.path().join("server.log");
    let log = File::create(&log_path).expect("server log");
    let mut server = spawn_server_with(Stdio::from(log), &[("RUST_LOG", "warn")]);
    wait_until_ready(&mut server);
    cmd(&server, &["target", "add", "--name", TARGET], "target add");
    let port = add_portal(&server);

    let probe = std::net::TcpStream::connect(("127.0.0.1", port)).expect("probe");
    drop(probe);

    let missing = "iqn.2026-12.com.example:missing";
    let initiator = raw::InitiatorPort::fresh();
    let (_client, response) = raw::try_login(port, &initiator, &[("TargetName", missing)], 0, 0, 0);
    assert_eq!(
        (response.status_class, response.status_detail),
        (0x02, 0x03),
        "not found"
    );
    let forged = "iqn.2026-12.com.example:x\n2026-12-08T00:00:00Z WARN forged";
    let (_client, response) = raw::try_login(port, &initiator, &[("TargetName", forged)], 0, 0, 0);
    assert_eq!(
        (response.status_class, response.status_detail),
        (0x02, 0x03),
        "a forged name is not found"
    );

    let keys = [
        ("InitiatorName", initiator.name.as_str()),
        ("TargetName", TARGET),
    ];
    let (left, response) = raw::unfinished_login(port, &initiator, &keys);
    assert_eq!(
        (response.status_class, response.status_detail),
        (0, 0),
        "the login goes on"
    );
    drop(left);

    cmd(
        &server,
        &["daemon", "set", "--login-timeout", "1"],
        "daemon set",
    );
    let (mut stalled, _) = raw::unfinished_login(port, &initiator, &keys);
    assert!(stalled.at_end(), "the Target closes the stalled login");
    server.terminate(TEARDOWN_TIMEOUT);

    let log = std::fs::read_to_string(&log_path).expect("server log");
    let warnings: Vec<&str> = log
        .lines()
        .filter(|line| line.contains(" login to "))
        .collect();
    assert_eq!(warnings.len(), 4, "{log}");
    assert!(
        !log.lines()
            .any(|line| line.starts_with("2026-12-08T00:00:00Z")),
        "the newline forged a line: {log}"
    );
    let origin = format!("on portal 127.0.0.1:{port}");
    let outcomes = [
        format!("login to {missing} refused: no such target"),
        format!(
            "login to {} refused: no such target",
            forged.replace('\n', "\\n")
        ),
        format!("login to {TARGET} closed by the initiator"),
        format!("login to {TARGET} timed out after 1 s"),
    ];
    for outcome in outcomes {
        let line = warnings
            .iter()
            .find(|line| line.contains(&outcome))
            .unwrap_or_else(|| panic!("no warning {outcome:?}: {log}"));
        assert!(line.contains(" WARN "), "{line}");
        assert!(
            line.contains(&format!("initiator {} from 127.0.0.1:", initiator.name)),
            "{line}"
        );
        assert!(line.ends_with(&origin), "{line}");
    }
}

/// A login the state machine refuses warns with its cause, and so does one
/// it closes without a response; a value the initiator sent prints escaped
/// (ADR-0143).
#[test]
fn login_refusals_and_closes_warn_with_their_cause() {
    let log_dir = tempfile::tempdir().expect("tempdir");
    let log_path = log_dir.path().join("server.log");
    let log = File::create(&log_path).expect("server log");
    let mut server = spawn_server_with(Stdio::from(log), &[("RUST_LOG", "warn")]);
    wait_until_ready(&mut server);
    cmd(&server, &["target", "add", "--name", TARGET], "target add");
    let port = add_portal(&server);
    let initiator = raw::InitiatorPort::fresh();
    let named = format!("initiator {} from 127.0.0.1:", initiator.name);
    let unnamed = "initiator (none) from 127.0.0.1:".to_owned();

    let twice = [
        ("TargetName", TARGET),
        ("MaxBurstLength", "262144"),
        ("MaxBurstLength", "262144"),
    ];
    let (_client, response) = raw::try_login(port, &initiator, &twice, 0, 0, 0);
    assert_eq!(
        (response.status_class, response.status_detail),
        (0x02, 0x00),
        "a key declared twice"
    );

    let keys = [
        ("InitiatorName", initiator.name.as_str()),
        ("TargetName", TARGET),
    ];
    let mut request = raw::login_request(&initiator, &keys, (0, 0, 0), true);
    request.version_min = riscsi_iscsi::ISCSI_VERSION + 1;
    request.version_max = request.version_min;
    let response = raw::connect_and_login(port, &request).expect("a Login Response");
    assert_eq!(
        (response.status_class, response.status_detail),
        (0x02, 0x05),
        "an unsupported version"
    );

    let (_client, response) = raw::try_login(port, &initiator, &[("TargetName", TARGET)], 5, 0, 0);
    assert_eq!(
        (response.status_class, response.status_detail),
        (0x02, 0x0a),
        "a TSIH that names no Session"
    );

    let forged = "20\n2026-12-08T00:00:00Z WARN forged";
    let retain = [("TargetName", TARGET), ("DefaultTime2Retain", forged)];
    let (_client, response) = raw::try_login(port, &initiator, &retain, 0, 0, 0);
    assert_eq!(
        (response.status_class, response.status_detail),
        (0x02, 0x00),
        "an inadmissible DefaultTime2Retain"
    );

    let mut request = raw::login_request(&initiator, &keys, (0, 0, 0), true);
    request.continue_login = true;
    assert!(
        raw::connect_and_login(port, &request).is_none(),
        "T and C both set close the Connection"
    );
    server.terminate(TEARDOWN_TIMEOUT);

    let log = std::fs::read_to_string(&log_path).expect("server log");
    let warnings: Vec<&str> = log
        .lines()
        .filter(|line| line.contains(" login to "))
        .collect();
    assert_eq!(warnings.len(), 5, "{log}");
    assert!(
        !log.lines()
            .any(|line| line.starts_with("2026-12-08T00:00:00Z")),
        "the newline forged a line: {log}"
    );
    let origin = format!("on portal 127.0.0.1:{port}");
    let outcomes = [
        (
            format!("login to {TARGET} refused: key MaxBurstLength declared twice"),
            &named,
        ),
        (
            "login to (none) refused: version 1 unsupported".to_owned(),
            &unnamed,
        ),
        (
            format!("login to {TARGET} refused: no Session with TSIH 0x0005"),
            &named,
        ),
        (
            format!(
                "login to {TARGET} refused: DefaultTime2Retain value \"{}\" not admissible",
                forged.replace('\n', "\\n")
            ),
            &named,
        ),
        (
            "login to (none) closed: invalid PDU: login T and C bits must not both be set"
                .to_owned(),
            &unnamed,
        ),
    ];
    for (outcome, initiator) in outcomes {
        let line = warnings
            .iter()
            .find(|line| line.contains(&outcome))
            .unwrap_or_else(|| panic!("no warning {outcome:?}: {log}"));
        assert!(line.contains(" WARN "), "{line}");
        assert!(line.contains(initiator.as_str()), "{line}");
        assert!(line.ends_with(&origin), "{line}");
    }
}

/// A login goes on past a key it answers `Reject` or `NotUnderstood`, and
/// each such key warns with the value sent, but an obsolete marker key logs
/// at debug only (ADR-0143).
#[test]
fn login_keys_answered_reject_or_not_understood_warn() {
    let log_dir = tempfile::tempdir().expect("tempdir");
    let log_path = log_dir.path().join("server.log");
    let log = File::create(&log_path).expect("server log");
    let mut server = spawn_server_with(Stdio::from(log), &[("RUST_LOG", "debug")]);
    wait_until_ready(&mut server);
    cmd(&server, &["target", "add", "--name", TARGET], "target add");
    let port = add_portal(&server);
    let initiator = raw::InitiatorPort::fresh();
    let offered = [
        ("TargetName", TARGET),
        ("MaxConnections", "0"),
        ("IFMarker", "No"),
        ("X-com.example.Foo", "1"),
    ];
    let (_client, response) = raw::try_login(port, &initiator, &offered, 0, 0, 0);
    raw::accepted(&response);
    let text = TextKeys::parse(&response.data_segment).expect("text");
    assert_eq!(text.lookup("MaxConnections"), Some("Reject"));
    assert_eq!(text.lookup("IFMarker"), Some("Reject"));
    assert_eq!(text.lookup("X-com.example.Foo"), Some("NotUnderstood"));
    server.terminate(TEARDOWN_TIMEOUT);

    let log = std::fs::read_to_string(&log_path).expect("server log");
    let tail = format!(", initiator {} from 127.0.0.1:", initiator.name);
    let origin = format!("on portal 127.0.0.1:{port}");
    for (outcome, level) in [
        (
            "answered Reject: MaxConnections value \"0\" not admissible",
            " WARN ",
        ),
        (
            "answered NotUnderstood: key \"X-com.example.Foo\" value \"1\"",
            " WARN ",
        ),
        (
            "answered Reject: obsolete key IFMarker value \"No\"",
            " DEBUG ",
        ),
    ] {
        let start = format!("login to {TARGET} {outcome}{tail}");
        let lines: Vec<&str> = log.lines().filter(|line| line.contains(&start)).collect();
        assert_eq!(lines.len(), 1, "{outcome}: {log}");
        assert!(lines[0].contains(level), "{}", lines[0]);
        assert!(lines[0].ends_with(&origin), "{}", lines[0]);
    }
}

/// A Text Request key answered `Reject` or `NotUnderstood` in Full Feature
/// Phase warns with the value sent, naming the Connection as a close warning
/// does (ADR-0143).
#[test]
fn text_keys_answered_reject_or_not_understood_warn() {
    let log_dir = tempfile::tempdir().expect("tempdir");
    let log_path = log_dir.path().join("server.log");
    let log = File::create(&log_path).expect("server log");
    let mut server = spawn_server_with(Stdio::from(log), &[("RUST_LOG", "warn")]);
    wait_until_ready(&mut server);
    cmd(&server, &["target", "add", "--name", TARGET], "target add");
    let port = add_portal(&server);
    let mut initiator = Initiator::new(raw::login(port, &[("TargetName", TARGET)]), 0);
    assert_eq!(
        initiator.text("MaxBurstLength=262144\0X-com.example.Foo=1"),
        ["MaxBurstLength=Reject", "X-com.example.Foo=NotUnderstood"]
    );
    drop(initiator);
    server.terminate(TEARDOWN_TIMEOUT);

    let log = std::fs::read_to_string(&log_path).expect("server log");
    let tail = ", initiator iqn.2026-01.com.example:raw tsih ";
    let origin = format!("on portal 127.0.0.1:{port}");
    for outcome in [
        "answered Reject: MaxBurstLength value \"262144\" not negotiable in Full Feature Phase",
        "answered NotUnderstood: key \"X-com.example.Foo\" value \"1\"",
    ] {
        let start = format!("target {TARGET}: text key {outcome}{tail}");
        let lines: Vec<&str> = log.lines().filter(|line| line.contains(&start)).collect();
        assert_eq!(lines.len(), 1, "{outcome}: {log}");
        assert!(lines[0].contains(" WARN "), "{}", lines[0]);
        assert!(lines[0].contains(" from 127.0.0.1:"), "{}", lines[0]);
        assert!(lines[0].ends_with(&origin), "{}", lines[0]);
    }
}

/// A key declared twice in a Text Request gets a Reject with reason Protocol
/// Error and no Text Response (RFC 7143 6.4). Its CmdSN is not taken, the
/// Connection goes on, and the Reject warns, naming the key and the
/// Connection (ADR-0143).
#[test]
fn a_text_key_declared_twice_is_rejected_and_warns() {
    let log_dir = tempfile::tempdir().expect("tempdir");
    let log_path = log_dir.path().join("server.log");
    let log = File::create(&log_path).expect("server log");
    let mut server = spawn_server_with(Stdio::from(log), &[("RUST_LOG", "warn")]);
    wait_until_ready(&mut server);
    cmd(&server, &["target", "add", "--name", TARGET], "target add");
    let port = add_portal(&server);
    let mut initiator = Initiator::new(raw::login(port, &[("TargetName", TARGET)]), 0);
    let text = "MaxRecvDataSegmentLength=512\0X-com.example.Foo=1\0MaxRecvDataSegmentLength=1024\0";
    let request = text_bhs(0x80, 0xFFFF_FFFF, initiator.cmd_sn, text.len());
    initiator.client.send_raw(&request, text.as_bytes(), false);
    let (bhs, data) = initiator.client.read();
    assert_eq!(bhs[0] & 0x3F, 0x3F, "Reject");
    assert_eq!(bhs[2], 0x04, "Protocol Error");
    let exp_cmd_sn = u32::from_be_bytes(bhs[28..32].try_into().unwrap());
    assert_eq!(exp_cmd_sn, initiator.cmd_sn, "the CmdSN is not taken");
    assert_eq!(data[..48], request, "the rejected header");
    assert_eq!(
        initiator.text("SendTargets="),
        [
            format!("TargetName={TARGET}"),
            format!("TargetAddress=127.0.0.1:{port},1")
        ]
    );
    drop(initiator);
    server.terminate(TEARDOWN_TIMEOUT);

    let log = std::fs::read_to_string(&log_path).expect("server log");
    let start = format!(
        "target {TARGET}: text request rejected: key MaxRecvDataSegmentLength declared twice, \
         initiator iqn.2026-01.com.example:raw tsih "
    );
    let lines: Vec<&str> = log.lines().filter(|line| line.contains(&start)).collect();
    assert_eq!(lines.len(), 1, "{log}");
    assert!(lines[0].contains(" WARN "), "{}", lines[0]);
    assert!(lines[0].contains(" from 127.0.0.1:"), "{}", lines[0]);
    assert!(
        lines[0].ends_with(&format!("on portal 127.0.0.1:{port}")),
        "{}",
        lines[0]
    );
    assert!(!log.contains("text key answered"), "{log}");
}

/// A PDU whose opcode riscsi does not serve gets a Reject that carries its
/// header and warns, its data segment is read and dropped, and the
/// Connection goes on: a ping after it is answered (ADR-0151).
#[test]
fn an_unserved_opcode_is_rejected_and_the_connection_stays() {
    let log_dir = tempfile::tempdir().expect("tempdir");
    let log_path = log_dir.path().join("server.log");
    let log = File::create(&log_path).expect("server log");
    let mut server = spawn_server_with(Stdio::from(log), &[("RUST_LOG", "warn")]);
    wait_until_ready(&mut server);
    cmd(&server, &["target", "add", "--name", TARGET], "target add");
    let port = add_portal(&server);
    let mut client = raw::login(port, &[("TargetName", TARGET)]);
    let cases = [
        (
            0x10,
            &[][..],
            0x05,
            "opcode 0x10 (SNACK Request) not supported",
        ),
        (
            0x21,
            &[][..],
            0x04,
            "opcode 0x21 (SCSI Response) is a target opcode",
        ),
        (
            0x1c,
            &[0x11; 5][..],
            0x05,
            "opcode 0x1c (vendor-specific) not supported",
        ),
    ];
    // The Login Response took StatSN 0.
    for (stat_sn, (opcode, data, reason, cause)) in (1_u32..).zip(cases) {
        let mut bhs = [0u8; 48];
        bhs[0] = opcode;
        bhs[1] = 0x80;
        bhs[5..8].copy_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes()[1..]);
        bhs[16..20].copy_from_slice(&0x5555_6666_u32.to_be_bytes());
        bhs[40] = 0xAB;
        client.send_raw(&bhs, data, false);
        let (reject, header) = client.read();
        assert_eq!(reject[0] & 0x3F, 0x3F, "{cause}: Reject");
        assert_eq!(reject[2], reason, "{cause}: reason");
        assert_eq!(reject[24..28], stat_sn.to_be_bytes(), "{cause}: StatSN");
        assert_eq!(header, bhs, "{cause}: the rejected header");
    }
    let nop_in = ping(&mut client, 0);
    assert_eq!(
        nop_in[24..28],
        4_u32.to_be_bytes(),
        "each Reject took a StatSN"
    );
    drop(client);
    server.terminate(TEARDOWN_TIMEOUT);

    let log = std::fs::read_to_string(&log_path).expect("server log");
    for (_, _, _, cause) in cases {
        let start = format!(
            "target {TARGET}: pdu rejected: {cause}, initiator iqn.2026-01.com.example:raw tsih "
        );
        let lines: Vec<&str> = log.lines().filter(|line| line.contains(&start)).collect();
        assert_eq!(lines.len(), 1, "{cause}: {log}");
        assert!(lines[0].contains(" WARN "), "{}", lines[0]);
        assert!(
            lines[0].ends_with(&format!("on portal 127.0.0.1:{port}")),
            "{}",
            lines[0]
        );
    }
    assert!(!log.contains("connection closed"), "{log}");
}

/// The first command a Session sends to a Missing LUN warns, INQUIRY
/// included, and later ones to that LUN do not; REPORT LUNS does not, and a
/// new Session warns again (ADR-0143).
#[test]
fn a_missing_lun_warns_once_per_session() {
    let log_dir = tempfile::tempdir().expect("tempdir");
    let log_path = log_dir.path().join("server.log");
    let log = File::create(&log_path).expect("server log");
    let mut server = spawn_server_with(Stdio::from(log), &[("RUST_LOG", "warn")]);
    wait_until_ready(&mut server);
    cmd(&server, &["target", "add", "--name", TARGET], "target add");
    let port = add_portal(&server);
    let test_unit_ready = [0u8; 6];
    let inquiry = [0x12, 0, 0, 0, 36, 0];
    let report_luns = [0xA0, 0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0];

    let mut first = Initiator::new(raw::login(port, &[("TargetName", TARGET)]), 0);
    assert_eq!(
        first.run(5, 0, &test_unit_ready, &[]).0,
        0x02,
        "CHECK CONDITION"
    );
    assert_eq!(
        first.run(5, 0, &test_unit_ready, &[]).0,
        0x02,
        "CHECK CONDITION"
    );
    assert_eq!(first.run(5, 36, &inquiry, &[]).0, 0, "GOOD");
    assert_eq!(first.run(6, 36, &inquiry, &[]).0, 0, "GOOD");
    assert_eq!(first.run(7, 16, &report_luns, &[]).0, 0, "GOOD");
    let mut second = Initiator::new(raw::login(port, &[("TargetName", TARGET)]), 0);
    assert_eq!(
        second.run(5, 0, &test_unit_ready, &[]).0,
        0x02,
        "CHECK CONDITION"
    );
    drop(first);
    drop(second);
    server.terminate(TEARDOWN_TIMEOUT);

    let log = std::fs::read_to_string(&log_path).expect("server log");
    let warnings: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("addressed missing"))
        .collect();
    let named: Vec<bool> = warnings
        .iter()
        .map(|line| line.contains(" LUN 5 "))
        .collect();
    assert_eq!(named, [true, false, true], "{log}");
    assert!(warnings[1].contains(" LUN 6 "), "{log}");
    let origin = format!("on portal 127.0.0.1:{port}");
    for line in warnings {
        assert!(line.contains(" WARN "), "{line}");
        assert!(
            line.contains(&format!(
                "target {TARGET}: initiator iqn.2026-01.com.example:raw addressed missing LUN"
            )),
            "{line}"
        );
        assert!(line.contains(" from 127.0.0.1:"), "{line}");
        assert!(line.ends_with(&origin), "{line}");
    }
}

/// Log in a new Session past the POWER ON OCCURRED that LUN 1 starts with
/// (ADR-0128), for a test that numbers its commands from CmdSN 0. See
/// [`login_past_power_on`].
fn raw_session(port: u16) -> raw::DigestClient {
    login_past_power_on(port, &[("TargetName", TARGET)], &[1])
}

/// Log in a new Session as [`raw::login`] does, and send a TEST UNIT READY
/// to each of `luns`, which hears of the POWER ON OCCURRED its I_T_L starts
/// with. The login carries a CmdSN one below 0 for each, so the test's first
/// command is still CmdSN 0. Each took a StatSN, so the first status the
/// test sees comes `luns.len()` later than it would have. A NOP-Out that
/// wants no answer acknowledges them, so no Task Management Function waits
/// for them (ADR-0090).
fn login_past_power_on(port: u16, session_keys: &[(&str, &str)], luns: &[u8]) -> raw::DigestClient {
    login_as_past_power_on(port, &raw::InitiatorPort::fresh(), session_keys, luns).0
}

/// As [`login_past_power_on`], for `initiator`, returning the Login
/// Response as well.
fn login_as_past_power_on(
    port: u16,
    initiator: &raw::InitiatorPort,
    session_keys: &[(&str, &str)],
    luns: &[u8],
) -> (raw::DigestClient, riscsi_iscsi::LoginResponse) {
    let count = u32::try_from(luns.len()).expect("LUN count");
    let first = 0u32.wrapping_sub(count);
    let (mut client, response) = raw::try_login(port, initiator, session_keys, 0, 0, first);
    raw::accepted(&response);
    for (offset, lun) in (0u32..).zip(luns) {
        hear_power_on(&mut client, *lun, first.wrapping_add(offset));
    }
    let mut acknowledge = [0u8; 48];
    acknowledge[0] = 0x40;
    acknowledge[1] = 0x80;
    acknowledge[16..24].copy_from_slice(&[0xFF; 8]);
    let next_stat_sn = response.stat_sn.wrapping_add(1).wrapping_add(count);
    acknowledge[28..32].copy_from_slice(&next_stat_sn.to_be_bytes());
    client.send_raw(&acknowledge, &[], false);
    (client, response)
}

/// A TEST UNIT READY to `lun` that hears of the POWER ON OCCURRED its I_T_L
/// starts with (ADR-0128).
fn hear_power_on(client: &mut raw::DigestClient, lun: u8, cmd_sn: u32) {
    let mut bhs = scsi_command(0x80, &[0; 6], 0x0F00 + u32::from(lun), cmd_sn);
    bhs[9] = lun;
    bhs[20..24].copy_from_slice(&0u32.to_be_bytes());
    client.send_raw(&bhs, &[], false);
    let (status, data) = client.read();
    assert_eq!(status[0] & 0x3F, 0x21, "SCSI Response on LUN {lun}");
    assert_eq!(status[3], STATUS_CHECK_CONDITION, "LUN {lun}");
    assert_eq!(
        (data[2 + 2] & 0x0F, data[2 + 12], data[2 + 13]),
        (UNIT_ATTENTION, 0x29, 0x01),
        "POWER ON OCCURRED on LUN {lun}"
    );
}

fn scsi_command(flags: u8, cdb: &[u8], itt: u32, cmd_sn: u32) -> [u8; 48] {
    let mut bhs = [0u8; 48];
    bhs[0] = 0x01;
    bhs[1] = flags;
    bhs[9] = 1;
    bhs[16..20].copy_from_slice(&itt.to_be_bytes());
    bhs[20..24].copy_from_slice(&(LOGICAL_BLOCK_SIZE as u32).to_be_bytes());
    bhs[24..28].copy_from_slice(&cmd_sn.to_be_bytes());
    bhs[32..32 + cdb.len()].copy_from_slice(cdb);
    bhs
}

fn write_one_block(client: &mut raw::DigestClient, cmd_sn: u32, block: &[u8], spoil: bool) {
    let cdb = [0x2A, 0, 0, 0, 0, 0, 0, 0, 1, 0];
    let itt = 0x100 + cmd_sn;
    client.send_raw(&scsi_command(0xA0, &cdb, itt, cmd_sn), &[], false);
    answer_r2t(client, itt, 1, block, spoil);
}

fn answer_r2t(client: &mut raw::DigestClient, itt: u32, lun: u8, data: &[u8], spoil: bool) {
    let (r2t, _) = client.read();
    assert_eq!(r2t[0] & 0x3F, 0x31, "R2T");
    send_data_out(client, &r2t, itt, lun, data, spoil);
}

fn send_data_out(
    client: &mut raw::DigestClient,
    r2t: &[u8; 48],
    itt: u32,
    lun: u8,
    data: &[u8],
    spoil: bool,
) {
    let mut data_out = [0u8; 48];
    data_out[0] = 0x05;
    data_out[1] = 0x80;
    data_out[6] = (data.len() >> 8) as u8;
    data_out[7] = data.len() as u8;
    data_out[9] = lun;
    data_out[16..20].copy_from_slice(&itt.to_be_bytes());
    data_out[20..24].copy_from_slice(&r2t[20..24]);
    client.send_raw(&data_out, data, spoil);
}

/// A SCSI Command with `edtl` and `immediate` as its Immediate data, on LUN 1.
fn command_with_immediate(
    client: &mut raw::DigestClient,
    flags: u8,
    cdb: &[u8],
    (itt, cmd_sn, edtl): (u32, u32, u32),
    immediate: &[u8],
) {
    let mut bhs = scsi_command(flags, cdb, itt, cmd_sn);
    bhs[20..24].copy_from_slice(&edtl.to_be_bytes());
    let dsl = u32::try_from(immediate.len()).expect("dsl");
    bhs[5..8].copy_from_slice(&dsl.to_be_bytes()[1..4]);
    client.send_raw(&bhs, immediate, false);
}

/// Log in to the one LUN offering `keys`, and return the client and the
/// answers.
fn login_offering(port: u16, keys: &[(&str, &str)]) -> (raw::DigestClient, TextKeys) {
    let mut offered = vec![("TargetName", TARGET)];
    offered.extend_from_slice(keys);
    let (client, response) =
        login_as_past_power_on(port, &raw::InitiatorPort::fresh(), &offered, &[1]);
    let answer = TextKeys::parse(&response.data_segment).expect("login keys");
    (client, answer)
}

/// The SCSI Response the next PDU must be: its status, and the sense key, ASC
/// and ASCQ of a CHECK CONDITION.
fn next_status(client: &mut raw::DigestClient) -> (u8, Option<(u8, u8, u8)>) {
    let (bhs, sense) = client.read();
    assert_eq!(bhs[0] & 0x3F, 0x21, "SCSI Response, not R2T");
    let fields = (bhs[3] == STATUS_CHECK_CONDITION)
        .then(|| (sense[2 + 2] & 0x0F, sense[2 + 12], sense[2 + 13]));
    (bhs[3], fields)
}

const WRITE10_ONE: [u8; 10] = [0x2A, 0, 0, 0, 0, 0, 0, 0, 1, 0];
const WRITE10_TWO: [u8; 10] = [0x2A, 0, 0, 0, 0, 0, 0, 0, 2, 0];
const READ10_ONE: [u8; 10] = [0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0];
const ABORTED_COMMAND: u8 = 0x0B;

/// Login answers ImmediateData=Yes to an offer of Yes. A write its
/// Immediate data covers completes with no R2T, and a longer one takes the
/// rest by R2T from where the Immediate data ended (RFC 7143 4.2.5.2, 11.3.4,
/// ADR-0103).
#[test]
fn immediate_data_writes_with_and_without_an_r2t() {
    let live = serve_one_raw_lun();
    let (mut client, answer) = login_offering(live.port, &[("ImmediateData", "Yes")]);
    assert_eq!(answer.lookup("ImmediateData"), Some("Yes"));
    assert_eq!(answer.lookup("InitialR2T"), None, "not offered");

    let first = vec![0x5Au8; 512];
    command_with_immediate(&mut client, 0xA0, &WRITE10_ONE, (0x10, 0, 512), &first);
    assert_eq!(next_status(&mut client), (0, None));

    let both: Vec<u8> = (0..1024).map(|byte| (byte / 512 + 1) as u8).collect();
    command_with_immediate(
        &mut client,
        0xA0,
        &WRITE10_TWO,
        (0x11, 1, 1024),
        &both[..512],
    );
    let (r2t, _) = client.read();
    assert_eq!(r2t[0] & 0x3F, 0x31, "R2T");
    assert_eq!(
        u32::from_be_bytes(r2t[36..40].try_into().unwrap()),
        0,
        "R2TSN"
    );
    assert_eq!(u32::from_be_bytes(r2t[40..44].try_into().unwrap()), 512);
    assert_eq!(u32::from_be_bytes(r2t[44..48].try_into().unwrap()), 512);
    let mut data_out = [0u8; 48];
    data_out[0] = 0x05;
    data_out[1] = 0x80;
    data_out[6] = 0x02;
    data_out[9] = 1;
    data_out[16..20].copy_from_slice(&0x11u32.to_be_bytes());
    data_out[20..24].copy_from_slice(&r2t[20..24]);
    data_out[40..44].copy_from_slice(&512u32.to_be_bytes());
    client.send_raw(&data_out, &both[512..], false);
    assert_eq!(next_status(&mut client), (0, None));
    assert_eq!(
        std::fs::read(&live.image).expect("read image")[..1024],
        both[..]
    );

    // Past the CDB's one block, within the Expected Data Transfer Length:
    // the block is written and the rest reported as an underflow (ADR-0056).
    let long = vec![0xC3u8; 1024];
    command_with_immediate(&mut client, 0xA0, &WRITE10_ONE, (0x12, 2, 1024), &long);
    let (status, _) = client.read();
    assert_eq!((status[0] & 0x3F, status[3]), (0x21, 0), "GOOD");
    assert_eq!(status[1] & 0x02, 0x02, "underflow");
    assert_eq!(u32::from_be_bytes(status[44..48].try_into().unwrap()), 512);
    let image = std::fs::read(&live.image).expect("read image");
    assert_eq!(image[..512], long[..512]);
    assert_eq!(image[512..1024], both[512..]);
}

/// A write takes Data-Outs with no data in the middle of its Burst and at its
/// end, where one carries the F bit, and completes with the bytes of the
/// others (RFC 7143 11.7.1, 11.7.7, ADR-0097).
#[test]
fn a_write_completes_with_empty_data_outs_in_its_burst() {
    let live = serve_one_raw_lun();
    let (mut client, _) = login_offering(live.port, &[]);
    let both: Vec<u8> = (0..1024).map(|byte| (byte / 512 + 1) as u8).collect();
    let mut command = scsi_command(0xA0, &WRITE10_TWO, 0x10, 0);
    command[20..24].copy_from_slice(&1024u32.to_be_bytes());
    client.send_raw(&command, &[], false);
    let (r2t, _) = client.read();
    assert_eq!(r2t[0] & 0x3F, 0x31, "R2T");
    let data_outs = [
        (0, &both[..512], false),
        (512, &[][..], false),
        (512, &both[512..], false),
        (1024, &[][..], true),
    ];
    for (data_sn, (offset, data, last)) in (0u32..).zip(data_outs) {
        let mut data_out = [0u8; 48];
        data_out[0] = 0x05;
        data_out[1] = if last { 0x80 } else { 0 };
        let dsl = u32::try_from(data.len()).expect("dsl");
        data_out[5..8].copy_from_slice(&dsl.to_be_bytes()[1..4]);
        data_out[9] = 1;
        data_out[16..20].copy_from_slice(&0x10u32.to_be_bytes());
        data_out[20..24].copy_from_slice(&r2t[20..24]);
        data_out[36..40].copy_from_slice(&data_sn.to_be_bytes());
        data_out[40..44].copy_from_slice(&u32::to_be_bytes(offset));
        client.send_raw(&data_out, data, false);
    }
    assert_eq!(next_status(&mut client), (0, None));
    assert_eq!(
        std::fs::read(&live.image).expect("read image")[..1024],
        both[..]
    );
}

/// More Immediate data than FirstBurstLength or the Expected Data Transfer
/// Length is an incorrect amount, and Immediate data on a read is unexpected
/// unsolicited data. Each ends its command with ABORTED COMMAND, and the
/// Connection goes on (RFC 7143 11.4.7.2, ADR-0103).
#[test]
fn too_much_immediate_data_or_on_a_read_ends_only_its_command() {
    let live = serve_one_raw_lun();
    let (mut client, answer) = login_offering(
        live.port,
        &[("ImmediateData", "Yes"), ("FirstBurstLength", "512")],
    );
    assert_eq!(answer.lookup("FirstBurstLength"), Some("512"));
    let data = vec![0x5Au8; 1024];
    let cases: [(&[u8], u8, u32, usize, u8); 3] = [
        (&WRITE10_TWO, 0xA0, 1024, 1024, 0x0D),
        (&WRITE10_ONE, 0xA0, 256, 512, 0x0D),
        (&READ10_ONE, 0xC0, 512, 512, 0x0C),
    ];
    for (cmd_sn, (cdb, flags, edtl, immediate, ascq)) in (0u32..).zip(cases) {
        let itt = 0x20 + cmd_sn;
        command_with_immediate(
            &mut client,
            flags,
            cdb,
            (itt, cmd_sn, edtl),
            &data[..immediate],
        );
        assert_eq!(
            next_status(&mut client),
            (STATUS_CHECK_CONDITION, Some((ABORTED_COMMAND, 0x0C, ascq))),
            "case {cmd_sn}"
        );
    }
    assert!(
        std::fs::read(&live.image).expect("read image")[..1024]
            .iter()
            .all(|&byte| byte == 0),
        "nothing was written"
    );
    command_with_immediate(
        &mut client,
        0xA0,
        &WRITE10_ONE,
        (0x30, 3, 512),
        &data[..512],
    );
    assert_eq!(
        next_status(&mut client),
        (0, None),
        "the Connection goes on"
    );
}

/// A Session that agreed ImmediateData=No refuses Immediate data as
/// unexpected unsolicited data, and goes on (ADR-0103).
#[test]
fn immediate_data_on_a_session_that_agreed_no_ends_only_its_command() {
    let live = serve_one_raw_lun();
    let (mut client, answer) = login_offering(live.port, &[("ImmediateData", "No")]);
    assert_eq!(answer.lookup("ImmediateData"), Some("No"));
    let block = vec![0x5Au8; 512];
    command_with_immediate(&mut client, 0xA0, &WRITE10_ONE, (0x40, 0, 512), &block);
    assert_eq!(
        next_status(&mut client),
        (STATUS_CHECK_CONDITION, Some((ABORTED_COMMAND, 0x0C, 0x0C)))
    );
    write_one_block(&mut client, 1, &block, false);
    assert_eq!(
        next_status(&mut client),
        (0, None),
        "the Connection goes on"
    );
}

/// A leading login that leaves out both Time2 keys and ImmediateData, to a
/// Target added with `--immediate-data false`, gets a Target offer of all
/// three with the T bit at 0. Once the initiator answers the Time2 keys the
/// login goes to Full Feature Phase, and the Session refuses Immediate data
/// (ADR-0126).
#[test]
fn a_login_that_omits_keys_answers_the_target_offer() {
    let live = serve_one_raw_lun_with(&["--immediate-data", "false"]);
    let initiator = raw::InitiatorPort::fresh();
    let (mut client, offer) = raw::begin_login(
        live.port,
        &initiator,
        &[
            ("InitiatorName", initiator.name.as_str()),
            ("TargetName", TARGET),
            ("HeaderDigest", "CRC32C"),
            ("DataDigest", "CRC32C"),
        ],
    );
    assert_eq!((offer.status_class, offer.status_detail), (0, 0));
    assert!(!offer.transit, "a Target offer holds the T bit at 0");
    let text = TextKeys::parse(&offer.data_segment).expect("login keys");
    assert_eq!(text.lookup("HeaderDigest"), Some("CRC32C"));
    assert_eq!(text.lookup("DataDigest"), Some("CRC32C"));
    assert_eq!(text.lookup("DefaultTime2Wait"), Some("2"));
    assert_eq!(text.lookup("DefaultTime2Retain"), Some("0"));
    assert_eq!(text.lookup("ImmediateData"), Some("No"));

    let last = client.continue_login(&initiator, &raw::LEADING_TIME2);
    assert_eq!((last.status_class, last.status_detail), (0, 0));
    assert!(last.transit);
    assert_eq!(last.next_stage, LoginStage::FullFeaturePhase);
    assert_ne!(last.tsih, 0);

    hear_power_on(&mut client, 1, 0);
    let block = vec![0x5Au8; 512];
    command_with_immediate(&mut client, 0xA0, &WRITE10_ONE, (0x60, 1, 512), &block);
    assert_eq!(
        next_status(&mut client),
        (STATUS_CHECK_CONDITION, Some((ABORTED_COMMAND, 0x0C, 0x0C)))
    );
    write_one_block(&mut client, 2, &block, false);
    assert_eq!(next_status(&mut client), (0, None));
}

/// `target add --max-io-workers` sets the Target's cap on I/O workers and
/// `target set` changes it on the running Target; `target show` reports it
/// (ADR-0104).
#[test]
fn a_target_takes_its_io_worker_cap_from_add_and_set() {
    let live = serve_one_raw_lun_with(&["--max-io-workers", "9"]);
    let shown_cap = |label: &str| {
        let shown = cmd(
            &live.server,
            &["-O", "json-line", "target", "show", "--name", TARGET],
            label,
        );
        let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).expect("show json");
        shown["ok"]["max_io_workers"].clone()
    };
    assert_eq!(shown_cap("show after add"), 9);
    cmd(
        &live.server,
        &["target", "set", "--name", TARGET, "--max-io-workers", "2"],
        "target set",
    );
    assert_eq!(shown_cap("show after set"), 2);
}

/// A Target added with `--immediate-data false` answers ImmediateData=No to
/// an offer of Yes, and `target set` lets later logins agree Yes (ADR-0103).
#[test]
fn a_target_without_immediate_data_answers_no() {
    let live = serve_one_raw_lun_with(&["--immediate-data", "false"]);
    let (mut client, answer) = login_offering(live.port, &[("ImmediateData", "Yes")]);
    assert_eq!(answer.lookup("ImmediateData"), Some("No"));
    let block = vec![0x5Au8; 512];
    command_with_immediate(&mut client, 0xA0, &WRITE10_ONE, (0x50, 0, 512), &block);
    assert_eq!(
        next_status(&mut client),
        (STATUS_CHECK_CONDITION, Some((ABORTED_COMMAND, 0x0C, 0x0C)))
    );

    cmd(
        &live.server,
        &[
            "target",
            "set",
            "--name",
            TARGET,
            "--immediate-data",
            "true",
        ],
        "target set",
    );
    let (mut later, answer) = login_offering(live.port, &[("ImmediateData", "Yes")]);
    assert_eq!(answer.lookup("ImmediateData"), Some("Yes"));
    command_with_immediate(&mut later, 0xA0, &WRITE10_ONE, (0x51, 0, 512), &block);
    assert_eq!(next_status(&mut later), (0, None));
    command_with_immediate(&mut client, 0xA0, &WRITE10_ONE, (0x52, 1, 512), &block);
    assert_eq!(
        next_status(&mut client),
        (STATUS_CHECK_CONDITION, Some((ABORTED_COMMAND, 0x0C, 0x0C))),
        "the first Session keeps the No it agreed"
    );
}

#[test]
fn write_and_read_with_both_digests() {
    let live = serve_one_raw_lun();

    let mut client = raw_session(live.port);
    let block = vec![0x5Au8; LOGICAL_BLOCK_SIZE as usize];
    write_one_block(&mut client, 0, &block, false);
    let (status, _) = client.read();
    assert_eq!(status[0] & 0x3F, 0x21, "SCSI Response");
    assert_eq!(status[3], 0, "GOOD");

    let cdb = [0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0];
    client.send_raw(&scsi_command(0xC0, &cdb, 0x200, 1), &[], false);
    let mut payload = Vec::new();
    loop {
        let (bhs, data) = client.read();
        match bhs[0] & 0x3F {
            0x25 => {
                payload.extend_from_slice(&data);
                if bhs[1] & 0x01 != 0 {
                    assert_eq!(bhs[3], 0, "GOOD");
                    break;
                }
            }
            0x21 => {
                assert_eq!(bhs[3], 0, "GOOD");
                break;
            }
            other => panic!("unexpected opcode {other:#x}"),
        }
    }
    assert_eq!(payload, block);

    let spoiled = vec![0xA5u8; LOGICAL_BLOCK_SIZE as usize];
    write_one_block(&mut client, 2, &spoiled, true);
    let (reject, bad_header) = client.read();
    assert_eq!(reject[0] & 0x3F, 0x3F, "Reject");
    assert_eq!(reject[2], 0x02, "Data-Digest error");
    assert_eq!(bad_header.len(), 48);
    let (status, sense) = client.read();
    assert_eq!(status[0] & 0x3F, 0x21, "SCSI Response");
    assert_eq!(status[3], 0x02, "CHECK CONDITION");
    assert_eq!(sense[2 + 2] & 0x0F, 0x0B, "ABORTED COMMAND");
    assert_eq!((sense[2 + 12], sense[2 + 13]), (0x47, 0x05), "ASC and ASCQ");
    assert_eq!(
        std::fs::read(&live.image).expect("read image")[..512],
        block[..]
    );
}

/// VERIFY (10) with `BYTCHK=01b` whose Expected Data Transfer Length holds
/// one of its two blocks, which libiscsi never sends: the block that arrives
/// is compared, and the other is the residual.
#[test]
fn verify_with_bytchk_compares_a_short_data_out() {
    let live = serve_one_raw_lun();
    let mut client = raw_session(live.port);
    let cdb = [0x2F, 0x02, 0, 0, 0, 0, 0, 0, 2, 0];
    let mut block = vec![0u8; LOGICAL_BLOCK_SIZE as usize];
    for (cmd_sn, expected) in [(0, 0x00), (1, STATUS_CHECK_CONDITION)] {
        let itt = 0x300 + cmd_sn;
        client.send_raw(&scsi_command(0xA0, &cdb, itt, cmd_sn), &[], false);
        answer_r2t(&mut client, itt, 1, &block, false);
        let (status, sense) = client.read();
        assert_eq!(status[0] & 0x3F, 0x21, "SCSI Response");
        assert_eq!(status[3], expected, "status of CmdSN {cmd_sn}");
        if expected == 0 {
            assert_eq!(status[1] & 0x04, 0x04, "residual overflow");
            assert_eq!(
                u32::from_be_bytes(status[44..48].try_into().unwrap()),
                LOGICAL_BLOCK_SIZE as u32
            );
        } else {
            assert_eq!((sense[2 + 2] & 0x0F, sense[2 + 12]), (MISCOMPARE, 0x1D));
        }
        block[100] = 0xFF;
    }
}

/// A WRITE (10) and a VERIFY (10) with `BYTCHK=01b` whose Expected Data
/// Transfer Length ends mid-block, with immediate data off, which libiscsi
/// never sends: each is refused before any R2T with INVALID FIELD IN COMMAND
/// INFORMATION UNIT and the overflow of the CDB's length, and the block is
/// left as it was (ADR-0056).
#[test]
fn a_write_cut_mid_block_is_refused_before_r2t() {
    let live = serve_one_raw_lun();
    let mut client = raw_session(live.port);
    let before = std::fs::read(&live.image).expect("read image");
    let commands = [
        ("WRITE (10)", [0x2A, 0, 0, 0, 0, 0, 0, 0, 1, 0], 200, 312),
        (
            "VERIFY (10)",
            [0x2F, 0x02, 0, 0, 0, 0, 0, 0, 2, 0],
            700,
            324,
        ),
    ];
    for (cmd_sn, (name, cdb, edtl, overflow)) in (0u32..).zip(commands) {
        let mut bhs = scsi_command(0xA0, &cdb, 0x400 + cmd_sn, cmd_sn);
        bhs[20..24].copy_from_slice(&u32::to_be_bytes(edtl));
        client.send_raw(&bhs, &[], false);
        let (status, data) = client.read();
        assert_eq!(status[0] & 0x3F, 0x21, "{name}: SCSI Response, not R2T");
        assert_eq!(status[3], STATUS_CHECK_CONDITION, "{name}");
        let sense = &data[2..];
        assert_eq!(
            (sense[2] & 0x0F, sense[12], sense[13]),
            (ILLEGAL_REQUEST, 0x0E, 0x03),
            "{name}: INVALID FIELD IN COMMAND INFORMATION UNIT"
        );
        assert_eq!(status[1] & 0x06, 0x04, "{name}: residual overflow");
        assert_eq!(
            u32::from_be_bytes(status[44..48].try_into().unwrap()),
            overflow,
            "{name}"
        );
    }
    assert_eq!(std::fs::read(&live.image).expect("read image"), before);
}

/// The next PDU is a SCSI Response with GOOD and a residual: `flag` is the O
/// (0x04) or U (0x02) bit, and `count` the Residual Count.
fn expect_good_residual(client: &mut raw::DigestClient, name: &str, flag: u8, count: u32) {
    let (status, _) = client.read();
    assert_eq!(status[0] & 0x3F, 0x21, "{name}: SCSI Response, not R2T");
    assert_eq!(status[3], 0, "{name}: GOOD");
    assert_eq!(status[1] & 0x06, flag, "{name}: residual flag");
    assert_eq!(
        u32::from_be_bytes(status[44..48].try_into().unwrap()),
        count,
        "{name}: Residual Count"
    );
}

/// One R or W bit against the CDB's direction leaves that direction no
/// buffer: the command runs as with an Expected Data Transfer Length of zero,
/// asks for no R2T and discards its Immediate data. A command that moves no
/// data runs and underflows the whole length. The Connection goes on
/// (ADR-0123).
#[test]
fn one_bit_against_the_cdb_runs_with_no_buffer() {
    let live = serve_one_raw_lun();
    let before = std::fs::read(&live.image).expect("read image");
    let (mut client, answer) = login_offering(live.port, &[("ImmediateData", "Yes")]);
    assert_eq!(answer.lookup("ImmediateData"), Some("Yes"));
    let block = vec![0xA6u8; 512];

    client.send_raw(&scsi_command(0xC0, &WRITE10_ONE, 0x500, 0), &[], false);
    expect_good_residual(&mut client, "WRITE (10) with only R", 0x04, 512);

    command_with_immediate(&mut client, 0xA0, &READ10_ONE, (0x501, 1, 512), &block);
    expect_good_residual(&mut client, "READ (10) with only W", 0x04, 512);

    command_with_immediate(&mut client, 0xA0, &TEST_UNIT_READY, (0x502, 2, 512), &block);
    expect_good_residual(&mut client, "TEST UNIT READY with W", 0x02, 512);

    client.send_raw(&scsi_command(0xC0, &TEST_UNIT_READY, 0x503, 3), &[], false);
    expect_good_residual(&mut client, "TEST UNIT READY with R", 0x02, 512);

    write_one_block(&mut client, 4, &block, false);
    assert_eq!(
        next_status(&mut client),
        (0, None),
        "the Connection goes on"
    );
    let image = std::fs::read(&live.image).expect("read image");
    assert_eq!(image[..512], block[..], "the last WRITE (10) wrote");
    assert_eq!(image[512..], before[512..]);
}

/// A READ (10) with only the W bit on a Session that agreed ImmediateData=No
/// asks for no R2T either: it answers at once (ADR-0123).
#[test]
fn a_read_with_only_the_w_bit_asks_for_no_r2t() {
    let live = serve_one_raw_lun();
    let (mut client, answer) = login_offering(live.port, &[("ImmediateData", "No")]);
    assert_eq!(answer.lookup("ImmediateData"), Some("No"));
    client.send_raw(&scsi_command(0xA0, &READ10_ONE, 0x510, 0), &[], false);
    expect_good_residual(&mut client, "READ (10) with only W", 0x04, 512);
}

/// RFC 7143 11.3.1 forbids both R and W with no Bidirectional Read Expected
/// Data Transfer Length AHS, and neither of them with an Expected Data
/// Transfer Length that is not zero: each closes the Connection (ADR-0123).
#[test]
fn both_bits_or_neither_closes_the_connection() {
    let live = serve_one_raw_lun();
    for (name, flags, cdb) in [
        ("READ (10) with R and W", 0xE0, &READ10_ONE[..]),
        ("WRITE (10) with neither bit", 0x80, &WRITE10_ONE[..]),
        (
            "TEST UNIT READY with neither bit",
            0x80,
            &TEST_UNIT_READY[..],
        ),
    ] {
        let mut client = raw::login(live.port, &[("TargetName", TARGET)]);
        client.send_raw(&scsi_command(flags, cdb, 0x520, 0), &[], false);
        assert!(client.at_end(), "{name}: the Connection closed");
    }
}

/// VERIFY (10) with `BYTCHK=11b`, which libiscsi never sends: one block of
/// Data-Out is compared with every block of the range, and no other length
/// is collected.
#[test]
fn verify_with_a_one_block_check_compares_every_block() {
    let live = serve_one_raw_lun();
    let mut initiator = session(live.port);
    let block = LOGICAL_BLOCK_SIZE as u32;
    let zeros = vec![0u8; LOGICAL_BLOCK_SIZE as usize];
    let pattern = vec![0x5Au8; LOGICAL_BLOCK_SIZE as usize];
    let verify = |lba: u8, blocks: u8| [0x2F, 0x06, 0, 0, 0, lba, 0, 0, blocks, 0];
    assert_eq!(initiator.run(1, block, &verify(0, 8), &zeros).0, 0, "GOOD");
    let write10 = [0x2A, 0, 0, 0, 0, 3, 0, 0, 1, 0];
    assert_eq!(initiator.run(1, block, &write10, &pattern).0, 0, "GOOD");
    assert_eq!(
        initiator.refused(1, block, &verify(0, 8), &zeros),
        (MISCOMPARE, 0x1D)
    );
    assert_eq!(initiator.run(1, block, &verify(0, 3), &zeros).0, 0, "GOOD");
    assert_eq!(
        initiator.run(1, block, &verify(3, 1), &pattern).0,
        0,
        "GOOD"
    );
    for edtl in [0, 2 * block] {
        assert_eq!(
            initiator.refused_before_r2t(1, edtl, &verify(0, 2)),
            (ILLEGAL_REQUEST, INVALID_FIELD_IN_CDB),
            "Expected Data Transfer Length {edtl}"
        );
    }
}

/// libiscsi's own checks of the discovery commands.
#[test]
fn discovery_commands_pass_libiscsi() {
    require_iscsi_test_cu();
    let live = serve_one_raw_lun();
    let url = format!("iscsi://127.0.0.1:{}/{TARGET}/1", live.port);
    let mut test_cu = Command::new("iscsi-test-cu");
    test_cu.args([
        "--dataloss",
        "--fail",
        "--test=SCSI.ReportLUNs.*,SCSI.ReadCapacity10.*,SCSI.ReadCapacity16.*,\
         SCSI.ModeSense6.*",
        &url,
    ]);
    let output = run_timeout(test_cu, CHILD_TIMEOUT, "iscsi-test-cu");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "iscsi-test-cu failed status={:?} stdout={stdout} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_all_ran(&stdout, 11, &[]);
}

/// A test that skips itself still counts as passed, so the summary alone
/// would prove nothing. A `[SKIPPED]` line fails the run unless it contains one
/// of `accepted`.
fn assert_all_ran(stdout: &str, at_least: u32, accepted: &[&str]) {
    let summary: Vec<u32> = run_summary(stdout, "tests")[..4]
        .iter()
        .map(|count| count.parse().expect("test count"))
        .collect();
    let (ran, passed) = (summary[1], summary[2]);
    assert!(
        ran >= at_least && ran == passed,
        "summary {summary:?}: {stdout}"
    );
    let skipped: Vec<&str> = stdout
        .lines()
        .filter(|line| line.contains("[SKIPPED]"))
        .filter(|line| !accepted.iter().any(|text| line.contains(text)))
        .collect();
    assert!(skipped.is_empty(), "skipped: {skipped:?}");
}

/// One Session answering commands, each with its own CmdSN and tag. Each
/// command acknowledges every status read so far, as an initiator does, so a
/// Response Fence clears without a solicit.
struct Initiator {
    client: raw::DigestClient,
    cmd_sn: u32,
    exp_stat_sn: u32,
}

impl Initiator {
    const fn new(client: raw::DigestClient, cmd_sn: u32) -> Self {
        Self {
            client,
            cmd_sn,
            exp_stat_sn: 0,
        }
    }

    /// Run one command. Returns its status and its Data-In or sense bytes.
    fn run(&mut self, lun: u8, edtl: u32, cdb: &[u8], out: &[u8]) -> (u8, Vec<u8>) {
        let flags = match (out.is_empty(), edtl) {
            (false, _) => 0xA0,
            (true, 0) => 0x80,
            (true, _) => 0xC0,
        };
        let itt = 0x1000 + self.cmd_sn;
        let mut bhs = scsi_command(flags, cdb, itt, self.cmd_sn);
        bhs[9] = lun;
        bhs[20..24].copy_from_slice(&edtl.to_be_bytes());
        bhs[28..32].copy_from_slice(&self.exp_stat_sn.to_be_bytes());
        self.cmd_sn += 1;
        self.client.send_raw(&bhs, &[], false);
        if !out.is_empty() {
            let (first, data) = self.client.read();
            if first[0] & 0x3F == 0x21 {
                self.exp_stat_sn = stat_sn_of(&first).wrapping_add(1);
                return (first[3], data.get(2..).unwrap_or_default().to_vec());
            }
            assert_eq!(first[0] & 0x3F, 0x31, "R2T");
            send_data_out(&mut self.client, &first, itt, lun, out, false);
        }
        let mut payload = Vec::new();
        loop {
            let (bhs, data) = self.client.read();
            match bhs[0] & 0x3F {
                0x25 => {
                    payload.extend_from_slice(&data);
                    if bhs[1] & 0x01 != 0 {
                        self.exp_stat_sn = stat_sn_of(&bhs).wrapping_add(1);
                        return (bhs[3], payload);
                    }
                }
                0x21 => {
                    self.exp_stat_sn = stat_sn_of(&bhs).wrapping_add(1);
                    let sense = data.get(2..).unwrap_or_default().to_vec();
                    return (bhs[3], sense);
                }
                other => panic!("unexpected opcode {other:#x}"),
            }
        }
    }

    /// Run one command that must end in CHECK CONDITION, returning sense key and ASC.
    fn refused(&mut self, lun: u8, edtl: u32, cdb: &[u8], out: &[u8]) -> (u8, u8) {
        let (status, sense) = self.run(lun, edtl, cdb, out);
        assert_eq!(status, 0x02, "CHECK CONDITION");
        (sense[2] & 0x0F, sense[12])
    }

    /// As [`Self::refused`], for a command that expects Data-Out and must be
    /// refused before any R2T.
    fn refused_before_r2t(&mut self, lun: u8, edtl: u32, cdb: &[u8]) -> (u8, u8) {
        let itt = 0x1000 + self.cmd_sn;
        let mut bhs = scsi_command(0xA0, cdb, itt, self.cmd_sn);
        bhs[9] = lun;
        bhs[20..24].copy_from_slice(&edtl.to_be_bytes());
        self.cmd_sn += 1;
        self.client.send_raw(&bhs, &[], false);
        let (bhs, data) = self.client.read();
        assert_eq!(bhs[0] & 0x3F, 0x21, "SCSI Response, not R2T");
        assert_eq!(bhs[3], 0x02, "CHECK CONDITION");
        let sense = &data[2..];
        (sense[2] & 0x0F, sense[12])
    }
}

const ILLEGAL_REQUEST: u8 = 0x05;
const NOT_READY: u8 = 0x02;
const UNIT_ATTENTION: u8 = 0x06;
const MEDIUM_NOT_PRESENT: u8 = 0x3A;
const MISCOMPARE: u8 = 0x0E;
const INVALID_OPCODE: u8 = 0x20;
const INVALID_FIELD_IN_CDB: u8 = 0x24;
const STATUS_CHECK_CONDITION: u8 = 0x02;
const STATUS_TASK_SET_FULL: u8 = 0x28;

/// A Session past the POWER ON OCCURRED each of its I_T_Ls starts with
/// (ADR-0128), as an initiator is once it has asked each LUN.
fn session(port: u16) -> Initiator {
    Initiator::past_power_on(raw::login(port, &[("TargetName", TARGET)]))
}

/// A Session that has sent nothing since its login.
fn session_with_power_on(port: u16) -> Initiator {
    let client = raw::login(port, &[("TargetName", TARGET)]);
    Initiator::new(client, 0)
}

impl Initiator {
    /// The new Session of `client`, past the POWER ON OCCURRED each of its
    /// I_T_Ls starts with.
    fn past_power_on(client: raw::DigestClient) -> Self {
        let mut initiator = Self::new(client, 0);
        initiator.hear_every_unit_attention();
        initiator
    }

    /// Send TEST UNIT READY to each LUN of the Target until it reports no
    /// unit attention, as libiscsi does after its login. REPORT LUNS reports
    /// none, so it finds the LUNs first.
    fn hear_every_unit_attention(&mut self) {
        for lun in self.report_luns(0) {
            let mut heard = 0;
            loop {
                let (status, sense) = self.run(lun, 0, &TEST_UNIT_READY, &[]);
                if status != STATUS_CHECK_CONDITION || sense[2] & 0x0F != UNIT_ATTENTION {
                    break;
                }
                heard += 1;
                assert!(heard < 10, "LUN {lun} reports unit attentions without end");
            }
        }
    }
}

fn write_same10(flags: u8, lba: u32, blocks: u16) -> [u8; 10] {
    let [lba0, lba1, lba2, lba3] = lba.to_be_bytes();
    let [blocks0, blocks1] = blocks.to_be_bytes();
    [0x41, flags, lba0, lba1, lba2, lba3, 0, blocks0, blocks1, 0]
}

fn compare_and_write(lba: u8, blocks: u8) -> [u8; 16] {
    let mut cdb = [0u8; 16];
    cdb[0] = 0x89;
    cdb[9] = lba;
    cdb[13] = blocks;
    cdb
}

fn read10(lba: u8, blocks: u8) -> [u8; 10] {
    [0x28, 0, 0, 0, 0, lba, 0, 0, blocks, 0]
}

/// libiscsi skips these, because the LUNs report `LBPPB=1` and `WSNZ=1`.
#[test]
fn write_same_on_the_wire() {
    let live = serve_one_raw_lun();
    let mut initiator = session(live.port);
    let block = vec![0x5Au8; 512];

    assert_eq!(initiator.run(1, 512, &write_same10(0, 2, 3), &block).0, 0);
    let (_, read) = initiator.run(1, 3072, &read10(0, 6), &[]);
    assert_eq!(read[..1024], [0u8; 1024]);
    assert_eq!(read[1024..2560], [0x5Au8; 1536]);
    assert_eq!(read[2560..], [0u8; 512]);

    let zero_blocks = (ILLEGAL_REQUEST, INVALID_FIELD_IN_CDB);
    assert_eq!(
        initiator.refused_before_r2t(1, 512, &write_same10(0, 0, 0)),
        zero_blocks,
        "WSNZ=1"
    );
    for edtl in [256, 1024] {
        assert_eq!(
            initiator.refused_before_r2t(1, edtl, &write_same10(0, 0, 1)),
            zero_blocks,
            "a Data-Out of {edtl} bytes"
        );
    }

    let mut ndob = [0u8; 16];
    ndob[0] = 0x93;
    ndob[1] = 0x01;
    ndob[9] = 3;
    ndob[13] = 1;
    assert_eq!(initiator.run(1, 0, &ndob, &[]).0, 0);
    let (_, read) = initiator.run(1, 512, &read10(3, 1), &[]);
    assert_eq!(read, [0u8; 512], "NDOB wrote zeros");
}

#[test]
fn compare_and_write_refuses_a_data_out_of_the_wrong_size() {
    let live = serve_one_raw_lun();
    let mut initiator = session(live.port);
    for edtl in [512, 1536] {
        assert_eq!(
            initiator.refused_before_r2t(1, edtl, &compare_and_write(0, 1)),
            (ILLEGAL_REQUEST, INVALID_FIELD_IN_CDB),
            "a Data-Out of {edtl} bytes"
        );
    }
}

/// READ CAPACITY (16) parameter data of LUN 1.
fn read_capacity16_of(initiator: &mut Initiator) -> Vec<u8> {
    let mut capacity = [0u8; 16];
    capacity[0] = 0x9E;
    capacity[1] = 0x10;
    capacity[13] = 32;
    let (status, data) = initiator.run(1, 32, &capacity, &[]);
    assert_eq!(status, 0);
    data
}

/// A Raw File of 512-byte logical blocks named with a 4096-byte Physical
/// block size reports eight logical blocks per physical block, aligned at
/// LBA 0, and `block_device show` reports the size (ADR-0132).
#[test]
fn a_raw_file_reports_its_physical_block_size() {
    let live = serve_one_raw_lun_of(BLOCK_COUNT, &["--physical_block_size", "4096"], &[], &[]);
    let data = read_capacity16_of(&mut session(live.port));
    assert_eq!(
        data[13] & 0x0F,
        3,
        "LOGICAL BLOCKS PER PHYSICAL BLOCK EXPONENT"
    );
    assert_eq!(data[14] & 0x3F, 0, "LOWEST ALIGNED LOGICAL BLOCK ADDRESS");
    assert_eq!(data[15], 0, "LOWEST ALIGNED LOGICAL BLOCK ADDRESS");
    let shown = cmd(
        &live.server,
        &[
            "-O",
            "json-line",
            "block_device",
            "show",
            "--name",
            BLOCK_DEVICE,
        ],
        "block_device show",
    );
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).expect("show json");
    assert_eq!(shown["ok"]["physical_block_size"], 4096);
}

/// A Raw File that names no Physical block size reports its logical block
/// size, whatever the file system under it (ADR-0132).
#[test]
fn a_raw_file_reports_a_physical_block_of_one_logical_block_by_default() {
    let live = serve_one_raw_lun_with(&[]);
    let data = read_capacity16_of(&mut session(live.port));
    assert_eq!(data[13] & 0x0F, 0);
}

/// A Raw File named non-rotating says so in the Block Device
/// Characteristics VPD page, which a Linux initiator reads to treat the disk
/// as non-rotational, and `block_device show` reports it (ADR-0133).
#[test]
fn a_raw_file_reports_its_rotation_rate() {
    let live = serve_one_raw_lun_of(BLOCK_COUNT, &["--rotation_rate", "1"], &[], &[]);
    let characteristics = [0x12, 0x01, 0xB1, 0, 64, 0];
    let (status, page) = session(live.port).run(1, 64, &characteristics, &[]);
    assert_eq!(status, 0);
    assert_eq!(page[1], 0xB1);
    assert_eq!(page[4..6], [0, 1], "MEDIUM ROTATION RATE");
    let shown = cmd(
        &live.server,
        &[
            "-O",
            "json-line",
            "block_device",
            "show",
            "--name",
            BLOCK_DEVICE,
        ],
        "block_device show",
    );
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).expect("show json");
    assert_eq!(shown["ok"]["rotation_rate"], 1);
}

#[test]
fn a_fully_provisioned_lun_refuses_to_deallocate() {
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_provisioned(&image_dir, "full");
    for lun in [1, 2] {
        let mut initiator = session(live.port);
        let mut capacity = [0u8; 16];
        capacity[0] = 0x9E;
        capacity[1] = 0x10;
        capacity[13] = 32;
        let (status, data) = initiator.run(lun, 32, &capacity, &[]);
        assert_eq!(status, 0);
        assert_eq!(data[14] & 0xC0, 0, "LBPME and LBPRZ are clear");

        let unmap = [0x42, 0, 0, 0, 0, 0, 0, 0, 24, 0];
        assert_eq!(
            initiator.refused(lun, 0, &unmap, &[]),
            (ILLEGAL_REQUEST, INVALID_OPCODE)
        );
        assert_eq!(
            initiator.refused_before_r2t(lun, 512, &write_same10(0x08, 0, 1)),
            (ILLEGAL_REQUEST, INVALID_FIELD_IN_CDB)
        );
    }
}

#[test]
fn format_unit_of_a_fully_provisioned_lun_reads_as_zeros() {
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_provisioned(&image_dir, "full");
    for lun in [1, 2] {
        let mut initiator = session(live.port);
        let block = vec![0x5Au8; 512];
        assert_eq!(initiator.run(lun, 512, &write_same10(0, 0, 8), &block).0, 0);
        assert_eq!(initiator.run(lun, 0, &[0x04, 0, 0, 0, 0, 0], &[]).0, 0);
        let (status, read) = initiator.run(lun, 4096, &read10(0, 8), &[]);
        assert_eq!(status, 0);
        assert_eq!(read, [0u8; 4096]);
    }
}

/// Held by the live test that has the test device: its server claims it
/// exclusively, so a second server would be refused `block_device add`.
static HOST_BLOCK_DEVICE_TURN: Mutex<()> = Mutex::new(());

/// How long a live test waits for another to finish with the test device,
/// longer than the libiscsi suites hold it.
const HOST_BLOCK_DEVICE_TURN_LIMIT: Duration = Duration::from_secs(600);

/// The block device a live test may overwrite, from
/// `RISCSI_TEST_HOST_BLOCK_DEVICE` (ADR-0098), and the turn to serve it. The
/// test binds the turn before any server, so it drops after the server exits.
/// Tests that need one pass when it is unset; `make host-block-device-test`
/// requires it.
fn test_host_block_device() -> Option<(String, MutexGuard<'static, ()>)> {
    let path = std::env::var("RISCSI_TEST_HOST_BLOCK_DEVICE").ok()?;
    let deadline = Instant::now() + HOST_BLOCK_DEVICE_TURN_LIMIT;
    loop {
        match HOST_BLOCK_DEVICE_TURN.try_lock() {
            Ok(turn) => return Some((path, turn)),
            Err(TryLockError::Poisoned(poisoned)) => return Some((path, poisoned.into_inner())),
            Err(TryLockError::WouldBlock) => {}
        }
        assert!(
            Instant::now() < deadline,
            "the test device's turn did not come within {HOST_BLOCK_DEVICE_TURN_LIMIT:?}"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

/// A running server with the device at `path` on LUN 1 as a Host Block
/// Device, and one portal.
fn serve_host_block_device(path: &str, provisioning: &str) -> LiveTargetPair {
    serve_host_block_device_with(path, provisioning, &[])
}

/// As [`serve_host_block_device`], with `options` for `block_device add`.
fn serve_host_block_device_with(
    path: &str,
    provisioning: &str,
    options: &[&str],
) -> LiveTargetPair {
    let mut server = spawn_server();
    wait_until_ready(&mut server);
    let mut add = vec![
        "block_device",
        "add",
        "--name",
        "host0",
        "--path",
        path,
        "--backend",
        "host_block_device",
        "--provisioning",
        provisioning,
    ];
    add.extend_from_slice(options);
    cmd(&server, &add, "host block_device add");
    cmd(
        &server,
        &["daemon", "set", "--task-queue-length", "4"],
        "daemon set",
    );
    cmd(&server, &["target", "add", "--name", TARGET], "target add");
    cmd(
        &server,
        &[
            "lun",
            "add",
            "--target-name",
            TARGET,
            "--number",
            "1",
            "--block-device-name",
            "host0",
        ],
        "host lun add",
    );
    let port = add_portal(&server);
    LiveTargetPair { server, port }
}

/// A thin Host Block Device passes the suites a Raw File passes, unmaps, and
/// formats to zeros; a full one refuses to deallocate. Both report every LBA
/// mapped or unknown to GET LBA STATUS (ADR-0114). Each server exits
/// before the next adds the device, which it claims exclusively.
/// `SCSI.WriteSame16.Unmap` is left out: on a LUN of 65 536 blocks or more it
/// sends one WRITE (16) of 65 536 blocks without reading MAXIMUM TRANSFER
/// LENGTH, more than any medium slot holds.
#[test]
fn host_block_device_passes_the_libiscsi_suites() {
    let Some((path, _turn)) = test_host_block_device() else {
        return;
    };
    require_iscsi_test_cu();
    {
        let live = serve_host_block_device(&path, "thin");
        libiscsi_passes(
            live.port,
            &["1"],
            "SCSI.Read10.Simple,SCSI.Write10.Simple,SCSI.Read16.Simple,SCSI.Write16.Simple",
        );
        libiscsi_passes(live.port, &["1"], HOST_BLOCK_DEVICE_WRITE_SAME_TESTS);
        libiscsi_passes_within(
            live.port,
            &["1"],
            "SCSI.CompareAndWrite.Simple,SCSI.CompareAndWrite.DpoFua,\
             SCSI.CompareAndWrite.Miscompare,SCSI.CompareAndWrite.MiscompareSense,SCSI.OrWrite.*",
            LONG_RUN_TIMEOUT,
        );
        libiscsi_passes(live.port, &["1"], "SCSI.Unmap.*");
        libiscsi_passes(live.port, &["1"], "SCSI.GetLBAStatus.*");
        let mut initiator = session(live.port);
        let block = vec![0x5Au8; 512];
        assert_eq!(initiator.run(1, 512, &write_same10(0, 0, 8), &block).0, 0);
        assert_eq!(initiator.run(1, 0, &FORMAT, &[]).0, 0, "thin FORMAT UNIT");
        let (status, read) = initiator.run(1, 4096, &read10(0, 8), &[]);
        assert_eq!(status, 0);
        assert_eq!(read, [0u8; 4096], "a thin format reads zeros");
    }
    let live = serve_host_block_device(&path, "full");
    libiscsi_passes(
        live.port,
        &["1"],
        "SCSI.WriteSame10.Simple,SCSI.WriteSame16.Simple,\
         SCSI.WriteSame10.BeyondEol,SCSI.WriteSame16.BeyondEol,\
         SCSI.WriteSame10.Check,SCSI.WriteSame16.Check,\
         SCSI.WriteSame10.UnmapVPD,SCSI.WriteSame16.UnmapVPD",
    );
    libiscsi_passes_accepting(
        live.port,
        &["1"],
        "SCSI.GetLBAStatus.*",
        CHILD_TIMEOUT,
        &[FULLY_PROVISIONED_SKIP],
    );
}

/// Whether a live test may load `scsi_debug` and delete its disk, which
/// needs root: `RISCSI_TEST_SCSI_DEBUG=1`. Tests that need it pass when it is
/// unset; `make host-block-device-removal-test` sets it.
fn scsi_debug_enabled() -> bool {
    std::env::var("RISCSI_TEST_SCSI_DEBUG").is_ok_and(|value| value == "1")
}

const SCSI_DEBUG_DRIVER: &str = "/sys/bus/pseudo/drivers/scsi_debug";
const SCSI_DEBUG_TIMEOUT: Duration = Duration::from_secs(20);

/// The disk of a `scsi_debug` module this test loaded. Dropping it unloads
/// the module, which needs every user of the disk gone first.
struct ScsiDebugDisk {
    /// Kernel name, such as `sdb`.
    name: String,
}

impl ScsiDebugDisk {
    fn load() -> Self {
        assert!(
            !std::path::Path::new(SCSI_DEBUG_DRIVER).exists(),
            "scsi_debug is loaded already; unload it first"
        );
        let mut modprobe = Command::new("modprobe");
        modprobe.args(["scsi_debug", "dev_size_mb=16", "num_tgts=1", "max_luns=1"]);
        succeeds(
            run_timeout(modprobe, CHILD_TIMEOUT, "modprobe scsi_debug"),
            "modprobe scsi_debug",
        );
        let name = wait_for(scsi_debug_disk_name, "the scsi_debug disk");
        let disk = Self { name };
        let node = disk.node();
        wait_for(
            || std::path::Path::new(&node).exists().then_some(()),
            "the scsi_debug device node",
        );
        disk
    }

    fn node(&self) -> String {
        format!("/dev/{}", self.name)
    }

    /// Hot-remove the disk, as an unplug does, and wait until it is gone.
    fn delete(&self) {
        let sysfs = format!("/sys/block/{}", self.name);
        std::fs::write(format!("{sysfs}/device/delete"), "1")
            .unwrap_or_else(|error| panic!("delete {}: {error}", self.name));
        wait_for(
            || (!std::path::Path::new(&sysfs).exists()).then_some(()),
            "the deleted disk to leave sysfs",
        );
    }
}

impl Drop for ScsiDebugDisk {
    fn drop(&mut self) {
        let mut modprobe = Command::new("modprobe");
        modprobe.args(["-r", "scsi_debug"]);
        let _ = run_timeout(modprobe, CHILD_TIMEOUT, "modprobe -r scsi_debug");
    }
}

/// The block device name of the one `scsi_debug` disk, once it shows.
fn scsi_debug_disk_name() -> Option<String> {
    let adapter = std::fs::read_dir(SCSI_DEBUG_DRIVER)
        .ok()?
        .flatten()
        .find(|entry| entry.file_name().to_string_lossy().starts_with("adapter"))?;
    let mut dirs = vec![adapter.path()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).ok()?.flatten() {
            let path = entry.path();
            if entry.file_name() == "block" {
                return std::fs::read_dir(&path)
                    .ok()?
                    .flatten()
                    .next()
                    .map(|disk| disk.file_name().to_string_lossy().into_owned());
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if (name.starts_with("host") || name.starts_with("target") || name.contains(':'))
                && path.is_dir()
                && !path.is_symlink()
            {
                dirs.push(path);
            }
        }
    }
    None
}

/// Poll `found` until it gives a value, for up to [`SCSI_DEBUG_TIMEOUT`].
fn wait_for<T>(mut found: impl FnMut() -> Option<T>, what: &str) -> T {
    let deadline = Instant::now() + SCSI_DEBUG_TIMEOUT;
    loop {
        if let Some(value) = found() {
            return value;
        }
        assert!(
            Instant::now() < deadline,
            "{what} after {SCSI_DEBUG_TIMEOUT:?}"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

fn read_capacity10_cdb() -> [u8; 10] {
    [0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}

/// READ (10) of one block at `lba`.
fn read10_at(lba: u32) -> [u8; 10] {
    let [lba0, lba1, lba2, lba3] = lba.to_be_bytes();
    [0x28, 0, lba0, lba1, lba2, lba3, 0, 0, 1, 0]
}

/// A disk removed under two live Sessions turns into a lost medium on both
/// LUNs that bind it: MEDIUM NOT PRESENT for every command that needs the
/// medium, one unit attention on every I_T_L Nexus, one log line, `lost` in
/// `block_device show` and `lun show`, and a cleanup that a prevention does
/// not hold off (ADR-0109).
#[test]
fn a_removed_host_block_device_is_a_lost_medium() {
    if !scsi_debug_enabled() {
        return;
    }
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    assert_eq!(euid, 0, "the scsi_debug test runs as root");
    let disk = ScsiDebugDisk::load();
    let node = disk.node();
    let log_dir = tempfile::tempdir().expect("tempdir");
    let log_path = log_dir.path().join("server.log");
    let log = File::create(&log_path).expect("server log");
    let mut server = spawn_server_with(Stdio::from(log), &[("RUST_LOG", "warn")]);
    wait_until_ready(&mut server);
    cmd(
        &server,
        &[
            "block_device",
            "add",
            "--name",
            "host0",
            "--path",
            &node,
            "--backend",
            "host_block_device",
        ],
        "host block_device add",
    );
    cmd(&server, &["target", "add", "--name", TARGET], "target add");
    for number in ["1", "2"] {
        cmd(
            &server,
            &[
                "lun",
                "add",
                "--target-name",
                TARGET,
                "--number",
                number,
                "--block-device-name",
                "host0",
            ],
            "host lun add",
        );
    }
    let port = add_portal(&server);
    let mut first = session(port);
    let mut second = session(port);
    first.good(1, 512, &read10_at(0), &[], "a read before the removal");
    second.good(
        1,
        0,
        &TEST_UNIT_READY,
        &[],
        "the second Session meets LUN 1",
    );
    second.good(
        2,
        0,
        &TEST_UNIT_READY,
        &[],
        "the second Session meets LUN 2",
    );

    disk.delete();

    // A block far from the one read, so no page cache answers it.
    let lost = (NOT_READY, MEDIUM_NOT_PRESENT);
    let attention = (UNIT_ATTENTION, MEDIUM_NOT_PRESENT);
    assert_eq!(
        first.refused(1, 512, &read10_at(20_000), &[]),
        lost,
        "the READ"
    );
    assert_eq!(first.refused(1, 0, &TEST_UNIT_READY, &[]), attention);
    assert_eq!(first.refused(1, 0, &TEST_UNIT_READY, &[]), lost);
    assert_eq!(second.refused(1, 0, &TEST_UNIT_READY, &[]), attention);
    assert_eq!(second.refused(1, 8, &read_capacity10_cdb(), &[]), lost);
    // LUN 2 learns of the loss from the first command that needs the medium.
    assert_eq!(second.refused(2, 0, &TEST_UNIT_READY, &[]), lost, "LUN 2");
    assert_eq!(second.refused(2, 0, &TEST_UNIT_READY, &[]), attention);
    assert_eq!(first.refused(2, 0, &TEST_UNIT_READY, &[]), attention);
    assert_eq!(first.refused(2, 512, &read10_at(0), &[]), lost);
    first.good(1, 36, &INQUIRY, &[], "INQUIRY still answers");

    let json = |args: &[&str], label: &str| -> serde_json::Value {
        let mut all = vec!["-O", "json-line"];
        all.extend_from_slice(args);
        let output = cmd(&server, &all, label);
        serde_json::from_slice(&output.stdout).expect("show json")
    };
    let shown = json(
        &["block_device", "show", "--name", "host0"],
        "block_device show",
    );
    assert_eq!(shown["ok"]["lost"], true, "{shown}");
    let shown = json(
        &["lun", "show", "--target-name", TARGET, "--number", "1"],
        "lun show",
    );
    assert_eq!(shown["ok"]["medium"], "lost", "{shown}");

    first.good(1, 0, &PREVENT, &[], "a prevention on a lost medium");
    for number in ["1", "2"] {
        cmd(
            &server,
            &[
                "lun",
                "destroy",
                "--target-name",
                TARGET,
                "--number",
                number,
            ],
            "lun destroy of a lost medium",
        );
    }
    cmd(
        &server,
        &["block_device", "destroy", "--name", "host0"],
        "block_device destroy",
    );
    drop(first);
    drop(second);
    server.terminate(TEARDOWN_TIMEOUT);

    let log = std::fs::read_to_string(&log_path).expect("server log");
    let losses: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("Block Device lost"))
        .collect();
    assert_eq!(losses.len(), 1, "{log}");
    assert!(losses[0].contains("block_device=host0"), "{log}");
    // The errno the kernel gives on the removed disk, for ADR-0109.
    for line in log
        .lines()
        .filter(|line| line.contains("medium transfer failed"))
    {
        eprintln!("{line}");
    }
    drop(disk);
}

/// Whether a live test may mount XFS on a loop device and shut it down, which
/// needs root: `RISCSI_TEST_FS_SHUTDOWN=1`. Tests that need it pass when it is
/// unset; `make filesystem-shutdown-test` sets it.
fn fs_shutdown_enabled() -> bool {
    std::env::var("RISCSI_TEST_FS_SHUTDOWN").is_ok_and(|value| value == "1")
}

/// The smallest XFS that `mkfs.xfs` makes is 300 MiB; the image is sparse.
const XFS_IMAGE_BYTES: u64 = 320 << 20;

/// An XFS on a loop device over a sparse image, mounted in a temporary
/// directory. Dropping it unmounts it and detaches the loop device, which
/// needs every descriptor on it closed first.
struct XfsMount {
    dir: tempfile::TempDir,
    loop_device: String,
}

impl XfsMount {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let image = dir.path().join("xfs.img");
        File::create(&image)
            .and_then(|file| file.set_len(XFS_IMAGE_BYTES))
            .expect("sparse XFS image");
        let image = image.to_str().expect("image path is utf-8");
        let mut mkfs = Command::new("mkfs.xfs");
        mkfs.args(["-f", "-q", image]);
        succeeds(run_timeout(mkfs, CHILD_TIMEOUT, "mkfs.xfs"), "mkfs.xfs");
        let mut losetup = Command::new("losetup");
        losetup.args(["--find", "--show", image]);
        let attached = run_timeout(losetup, CHILD_TIMEOUT, "losetup");
        succeeds(attached.clone(), "losetup");
        let loop_device = String::from_utf8_lossy(&attached.stdout).trim().to_owned();
        let mount = Self { dir, loop_device };
        std::fs::create_dir(mount.mountpoint()).expect("mountpoint");
        let mut command = Command::new("mount");
        command.arg(&mount.loop_device).arg(mount.mountpoint());
        succeeds(run_timeout(command, CHILD_TIMEOUT, "mount"), "mount");
        mount
    }

    fn mountpoint(&self) -> PathBuf {
        self.dir.path().join("mnt")
    }

    /// The path of `name` on the mounted filesystem.
    fn file(&self, name: &str) -> PathBuf {
        self.mountpoint().join(name)
    }

    /// Shut the filesystem down, as the kernel does when its disk goes.
    fn shutdown(&self) {
        let mut xfs_io = Command::new("xfs_io");
        xfs_io.args(["-x", "-c", "shutdown"]).arg(self.mountpoint());
        succeeds(
            run_timeout(xfs_io, CHILD_TIMEOUT, "xfs_io shutdown"),
            "xfs_io shutdown",
        );
    }
}

impl Drop for XfsMount {
    fn drop(&mut self) {
        let mut umount = Command::new("umount");
        umount.arg(self.mountpoint());
        let _ = run_timeout(umount, CHILD_TIMEOUT, "umount");
        let mut losetup = Command::new("losetup");
        losetup.args(["-d", &self.loop_device]);
        let _ = run_timeout(losetup, CHILD_TIMEOUT, "losetup -d");
    }
}

/// WRITE (10) of one block at `lba`.
fn write10_at(lba: u32) -> [u8; 10] {
    let [lba0, lba1, lba2, lba3] = lba.to_be_bytes();
    [0x2A, 0, lba0, lba1, lba2, lba3, 0, 0, 1, 0]
}

/// Bytes of each image in the filesystem shutdown test.
const SHUTDOWN_IMAGE_BYTES: u64 = BLOCK_COUNT * LOGICAL_BLOCK_SIZE;

/// The filesystem under a Raw File and a QCOW2 Overlay shuts down under two
/// live Sessions, and so, later, does the one under the Backing file of a
/// QCOW2 image whose Overlay is on a healthy filesystem. Each Block Device
/// becomes a lost medium once a probe finds it, as ADR-0109 says for a removed
/// disk; a read that the in-memory map answers is GOOD until then. A lost
/// Overlay fails its last flush, and a lost Backing file does not (ADR-0109).
#[test]
fn a_file_on_a_shut_down_filesystem_is_a_lost_medium() {
    if !fs_shutdown_enabled() {
        return;
    }
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    assert_eq!(euid, 0, "the filesystem shutdown test runs as root");
    let data = XfsMount::new();
    let base = XfsMount::new();
    let healthy = tempfile::tempdir().expect("tempdir");

    let raw = data.file("disk.raw");
    File::create(&raw)
        .and_then(|file| file.set_len(SHUTDOWN_IMAGE_BYTES))
        .expect("raw image");
    let overlay = data.file("overlay.qcow2");
    riscsi_qcow2::write_image(
        &overlay,
        &riscsi_qcow2::ImageSpec::empty(SHUTDOWN_IMAGE_BYTES),
    )
    .expect("overlay image");
    let backing = base.file("base.raw");
    std::fs::write(&backing, vec![0x22; SHUTDOWN_IMAGE_BYTES as usize]).expect("backing file");
    let child = healthy.path().join("child.qcow2");
    let mut spec = riscsi_qcow2::ImageSpec::empty(SHUTDOWN_IMAGE_BYTES);
    spec.backing_name = Some(backing.to_str().expect("backing path is utf-8").into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Raw);
    riscsi_qcow2::write_image(&child, &spec).expect("child image");

    let log_dir = tempfile::tempdir().expect("tempdir");
    let log_path = log_dir.path().join("server.log");
    let log = File::create(&log_path).expect("server log");
    let mut server = spawn_server_with(Stdio::from(log), &[("RUST_LOG", "warn")]);
    wait_until_ready(&mut server);
    for (name, path, backend) in [
        ("disk0", &raw, "raw_file"),
        ("disk1", &overlay, "qcow2"),
        ("disk2", &child, "qcow2"),
    ] {
        let path = path.to_str().expect("image path is utf-8");
        cmd(
            &server,
            &[
                "block_device",
                "add",
                "--name",
                name,
                "--path",
                path,
                "--backend",
                backend,
            ],
            "block_device add",
        );
    }
    cmd(&server, &["target", "add", "--name", TARGET], "target add");
    for (number, name) in [("1", "disk0"), ("2", "disk1"), ("3", "disk2")] {
        cmd(
            &server,
            &[
                "lun",
                "add",
                "--target-name",
                TARGET,
                "--number",
                number,
                "--block-device-name",
                name,
            ],
            "lun add",
        );
    }
    let port = add_portal(&server);
    let mut first = session(port);
    let mut second = session(port);
    let block = vec![0x5A_u8; 512];
    first.good(1, 512, &write10_at(0), &block, "a Raw File write");
    // Allocates a cluster, so the Overlay holds metadata only a flush writes.
    first.good(2, 512, &write10_at(0), &block, "an Overlay write");
    first.good(
        3,
        512,
        &write10_at(1),
        &block,
        "a write over a Backing file",
    );
    for lun in 1..=3 {
        second.good(
            lun,
            0,
            &TEST_UNIT_READY,
            &[],
            "the second Session meets the LUN",
        );
    }

    data.shutdown();

    let lost = (NOT_READY, MEDIUM_NOT_PRESENT);
    let attention = (UNIT_ATTENTION, MEDIUM_NOT_PRESENT);
    // A hole whose L2 table is cached needs no I/O, so nothing finds the loss.
    let hole = first.good(2, 512, &read10_at(10), &[], "a hole before any probe");
    assert_eq!(hole, [0; 512], "a hole reads zeros");
    assert_eq!(
        first.refused(2, 0, &TEST_UNIT_READY, &[]),
        lost,
        "the probe"
    );
    assert_eq!(first.refused(2, 0, &TEST_UNIT_READY, &[]), attention);
    assert_eq!(first.refused(2, 512, &read10_at(10), &[]), lost, "the hole");
    assert_eq!(second.refused(2, 0, &TEST_UNIT_READY, &[]), attention);
    // The Raw File is another Block Device: its failed read finds its loss.
    assert_eq!(
        first.refused(1, 512, &read10_at(0), &[]),
        lost,
        "the Raw File"
    );
    assert_eq!(first.refused(1, 0, &TEST_UNIT_READY, &[]), attention);
    assert_eq!(second.refused(1, 0, &TEST_UNIT_READY, &[]), attention);
    assert_eq!(second.refused(1, 8, &read_capacity10_cdb(), &[]), lost);
    first.good(1, 36, &INQUIRY, &[], "INQUIRY still answers");
    second.good(3, 0, &TEST_UNIT_READY, &[], "LUN 3 is on other filesystems");

    base.shutdown();

    let overlay_block = first.good(3, 512, &read10_at(1), &[], "an Overlay cluster");
    assert_eq!(overlay_block, block, "the Overlay is still read");
    assert_eq!(
        first.refused(3, 512, &read10_at(5), &[]),
        lost,
        "a read that falls through to the Backing file"
    );
    assert_eq!(first.refused(3, 0, &TEST_UNIT_READY, &[]), attention);
    assert_eq!(second.refused(3, 0, &TEST_UNIT_READY, &[]), attention);

    let json = |args: &[&str], label: &str| -> serde_json::Value {
        let mut all = vec!["-O", "json-line"];
        all.extend_from_slice(args);
        let output = cmd(&server, &all, label);
        serde_json::from_slice(&output.stdout).expect("show json")
    };
    for name in ["disk0", "disk1", "disk2"] {
        let shown = json(
            &["block_device", "show", "--name", name],
            "block_device show",
        );
        assert_eq!(shown["ok"]["lost"], true, "{name}: {shown}");
    }
    let shown = json(
        &["lun", "show", "--target-name", TARGET, "--number", "2"],
        "lun show",
    );
    assert_eq!(shown["ok"]["medium"], "lost", "{shown}");

    cmd(
        &server,
        &["lun", "destroy", "--target-name", TARGET, "--number", "1"],
        "lun destroy of a lost Raw File",
    );
    let (destroyed, output) = cmd_status(
        &server,
        &["lun", "destroy", "--target-name", TARGET, "--number", "2"],
    );
    assert!(
        !destroyed,
        "the last flush of a lost Overlay fails: {output}"
    );
    cmd(
        &server,
        &["lun", "destroy", "--target-name", TARGET, "--number", "3"],
        "lun destroy flushes the healthy Overlay over a lost Backing file",
    );
    let listed = json(&["lun", "list", "--target-name", TARGET], "lun list");
    let numbers: Vec<u64> = listed["ok"]["luns"]
        .as_array()
        .unwrap_or_else(|| panic!("lun list: {listed}"))
        .iter()
        .filter_map(|lun| lun["number"].as_u64())
        .collect();
    assert_eq!(numbers, [0], "only LUN 0 is left: {listed}");
    for name in ["disk0", "disk1", "disk2"] {
        cmd(
            &server,
            &["block_device", "destroy", "--name", name],
            "block_device destroy",
        );
    }
    drop(first);
    drop(second);
    server.terminate(TEARDOWN_TIMEOUT);

    let log = std::fs::read_to_string(&log_path).expect("server log");
    let losses: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("Block Device lost"))
        .collect();
    assert_eq!(losses.len(), 3, "{log}");
    for (name, path) in [("disk0", &raw), ("disk1", &overlay), ("disk2", &backing)] {
        let named = format!("block_device={name} path={}", path.display());
        assert!(
            losses.iter().any(|line| line.contains(&named)),
            "{named}: {log}"
        );
    }
    drop(data);
    drop(base);
}

/// Whether a live test may put device-mapper on a loop device and make its
/// writes fail, which needs root: `RISCSI_TEST_WRITEBACK_ERROR=1`. Tests that
/// need it pass when it is unset; `make writeback-error-test` sets it.
fn writeback_error_enabled() -> bool {
    std::env::var("RISCSI_TEST_WRITEBACK_ERROR").is_ok_and(|value| value == "1")
}

/// Sectors of the loop device under the device-mapper volume.
const FLAKEY_SECTORS: u64 = 32_768;

/// A device-mapper volume over a loop device over a sparse image, whose
/// table can be swapped between `linear` and `flakey` with `error_writes`.
/// A reload keeps the disk sequence number, so the volume is never a lost
/// medium (ADR-0109). Dropping it removes the volume and detaches the loop
/// device, which needs every descriptor on it closed first.
struct FlakeyVolume {
    _dir: tempfile::TempDir,
    loop_device: String,
    name: String,
}

impl FlakeyVolume {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let image = dir.path().join("volume.img");
        File::create(&image)
            .and_then(|file| file.set_len(FLAKEY_SECTORS * 512))
            .expect("sparse image");
        let mut losetup = Command::new("losetup");
        losetup.args(["--find", "--show"]).arg(&image);
        let attached = run_timeout(losetup, CHILD_TIMEOUT, "losetup");
        succeeds(attached.clone(), "losetup");
        let loop_device = String::from_utf8_lossy(&attached.stdout).trim().to_owned();
        let volume = Self {
            _dir: dir,
            loop_device,
            name: format!("riscsi-writeback-{}", std::process::id()),
        };
        let mut create = Command::new("dmsetup");
        create
            .args(["create", &volume.name, "--table"])
            .arg(volume.table(false));
        succeeds(
            run_timeout(create, CHILD_TIMEOUT, "dmsetup create"),
            "dmsetup create",
        );
        let link = format!("/dev/mapper/{}", volume.name);
        wait_for(
            || std::path::Path::new(&link).exists().then_some(()),
            "the device-mapper node",
        );
        volume
    }

    fn table(&self, failing: bool) -> String {
        if failing {
            // Up for 0 seconds and down for an hour: every write fails.
            format!(
                "0 {FLAKEY_SECTORS} flakey {} 0 0 3600 1 error_writes",
                self.loop_device
            )
        } else {
            format!("0 {FLAKEY_SECTORS} linear {} 0", self.loop_device)
        }
    }

    /// The block device node the volume's `/dev/mapper` link points to.
    fn node(&self) -> String {
        std::fs::canonicalize(format!("/dev/mapper/{}", self.name))
            .expect("device-mapper node")
            .to_str()
            .expect("node path is utf-8")
            .to_owned()
    }

    /// Make every write, flushes included, fail with EIO, or work again.
    /// The suspend skips the freeze, which would write back dirty pages
    /// under the old table.
    fn fail_writes(&self, failing: bool) {
        let table = self.table(failing);
        for args in [
            vec!["suspend", "--nolockfs", &self.name],
            vec!["reload", &self.name, "--table", &table],
            vec!["resume", &self.name],
        ] {
            let mut dmsetup = Command::new("dmsetup");
            dmsetup.args(&args);
            succeeds(run_timeout(dmsetup, CHILD_TIMEOUT, "dmsetup"), args[0]);
        }
    }
}

impl Drop for FlakeyVolume {
    fn drop(&mut self) {
        let mut remove = Command::new("dmsetup");
        remove.args(["remove", &self.name]);
        let _ = run_timeout(remove, CHILD_TIMEOUT, "dmsetup remove");
        let mut losetup = Command::new("losetup");
        losetup.args(["-d", &self.loop_device]);
        let _ = run_timeout(losetup, CHILD_TIMEOUT, "losetup -d");
    }
}

/// SYNCHRONIZE CACHE (10) of the whole medium.
const SYNCHRONIZE_CACHE: [u8; 10] = [0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const MEDIUM_ERROR: u8 = 0x03;
const UNRECOVERED_READ_ERROR: u8 = 0x11;

/// The kernel reports a writeback error to one fsync of a Block Device's
/// open file, which every Target shares (ADR-0081). A buffered Host Block
/// Device bound on two Targets loses a write, and the flush that takes the
/// error answers MEDIUM ERROR. So does the next flush of every other I_T_L
/// Nexus that began before the failure, on the same Target or the other,
/// even one that never wrote, and each only once (ADR-0124).
#[test]
fn a_writeback_error_reaches_every_itl_nexus() {
    if !writeback_error_enabled() {
        return;
    }
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    assert_eq!(euid, 0, "the writeback error test runs as root");
    let volume = FlakeyVolume::new();
    let node = volume.node();
    let mut server = spawn_server();
    wait_until_ready(&mut server);
    cmd(
        &server,
        &[
            "block_device",
            "add",
            "--name",
            "host0",
            "--path",
            &node,
            "--backend",
            "host_block_device",
        ],
        "host block_device add",
    );
    for target in [TARGET, OTHER_TARGET] {
        cmd(&server, &["target", "add", "--name", target], "target add");
        cmd(
            &server,
            &[
                "lun",
                "add",
                "--target-name",
                target,
                "--number",
                "1",
                "--block-device-name",
                "host0",
            ],
            "host lun add",
        );
    }
    let port = add_portal(&server);
    let mut writer = session(port);
    let mut reader = session(port);
    let client = raw::login(port, &[("TargetName", OTHER_TARGET)]);
    let mut other = Initiator::past_power_on(client);
    for initiator in [&mut writer, &mut reader, &mut other] {
        initiator.good(1, 0, &TEST_UNIT_READY, &[], "an I_T_L before the failure");
    }

    volume.fail_writes(true);
    let block = vec![0x5A_u8; 512];
    writer.good(1, 512, &write10_at(0), &block, "a write the cache takes");
    let failed = (MEDIUM_ERROR, UNRECOVERED_READ_ERROR);
    assert_eq!(
        writer.refused(1, 0, &SYNCHRONIZE_CACHE, &[]),
        failed,
        "the flush that takes the error"
    );
    volume.fail_writes(false);

    writer.good(1, 0, &SYNCHRONIZE_CACHE, &[], "the writer was told");
    for (initiator, what) in [
        (&mut reader, "the reader on the same Target"),
        (&mut other, "the I_T_L on the other Target"),
    ] {
        assert_eq!(
            initiator.refused(1, 0, &SYNCHRONIZE_CACHE, &[]),
            failed,
            "{what} is told"
        );
        initiator.good(1, 0, &SYNCHRONIZE_CACHE, &[], what);
    }

    drop(writer);
    drop(reader);
    drop(other);
    server.terminate(TEARDOWN_TIMEOUT);
    drop(volume);
}

/// Whether a live test may log the kernel's open-iscsi initiator in, which
/// needs root: `RISCSI_TEST_KERNEL_INITIATOR=1`. Tests that need it pass when
/// it is unset; `make kernel-initiator-test` sets it.
fn kernel_initiator_enabled() -> bool {
    std::env::var("RISCSI_TEST_KERNEL_INITIATOR").is_ok_and(|value| value == "1")
}

/// [`kernel_initiator_enabled`], and when it is, check that this runs as root
/// with iscsid running.
fn kernel_initiator_ready() -> bool {
    if !kernel_initiator_enabled() {
        return false;
    }
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    assert_eq!(euid, 0, "the kernel initiator test runs as root");
    let mut iscsid = Command::new("pgrep");
    iscsid.args(["-x", "iscsid"]);
    assert!(
        run_timeout(iscsid, CHILD_TIMEOUT, "pgrep iscsid")
            .status
            .success(),
        "iscsid is not running: run this through make kernel-initiator-test"
    );
    true
}

/// Blocks of the LUN the kernel initiator formats: 16 MiB.
const KERNEL_LUN_BLOCKS: u64 = 32_768;
const KERNEL_DEVICE_TIMEOUT: Duration = Duration::from_secs(20);
const SG_FORMAT_TIMEOUT: Duration = Duration::from_secs(300);

/// open-iscsi logs in to a thin Raw File LUN, and `sg_format` formats it
/// through its SCSI generic device: a pattern written first reads back as
/// zeros (ADR-0069). The pattern is one `O_DIRECT` transfer of four default
/// medium slots, which Linux splits at the MAXIMUM TRANSFER LENGTH that
/// Block Limits reports (ADR-0056).
#[test]
fn kernel_initiator_formats_with_sg_format() {
    if !kernel_initiator_ready() {
        return;
    }

    let live = serve_one_raw_lun_sized(KERNEL_LUN_BLOCKS, &[], &[]);
    let login = KernelLogin::new(live.port);
    let (disk, generic) = login.lun_devices(1);

    write_direct(&disk, 0xA5);
    assert!(
        read_direct(&disk).iter().all(|&byte| byte == 0xA5),
        "the pattern reads back before the format"
    );

    let mut format = Command::new("sg_format");
    // No `--wait`: sg_format sends `IMMED=1` and polls with TEST UNIT READY
    // every 60 seconds until the format ends (ADR-0099).
    format.args(["--format", "--quick", &generic]);
    succeeds(
        run_timeout(format, SG_FORMAT_TIMEOUT, "sg_format"),
        "sg_format",
    );
    assert!(
        read_direct(&disk).iter().all(|&byte| byte == 0),
        "a format reads zeros"
    );
}

/// Bytes of the pattern: 1 MiB, four times the default medium slot.
const DIRECT_BYTES: usize = 1 << 20;
/// Alignment `O_DIRECT` needs on any block device.
const DIRECT_ALIGN: usize = 4096;

/// A buffer of `DIRECT_BYTES` filled with `byte`, and where its aligned part
/// starts.
fn direct_buffer(byte: u8) -> (Vec<u8>, usize) {
    let buffer = vec![byte; DIRECT_BYTES + DIRECT_ALIGN];
    let start = buffer.as_ptr().align_offset(DIRECT_ALIGN);
    (buffer, start)
}

/// `disk` opened with `O_DIRECT`, past the page cache: a format through the
/// SCSI generic device leaves that cache stale.
fn open_direct(disk: &str, write: bool) -> File {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(libc::O_DIRECT)
        .open(disk)
        .unwrap_or_else(|error| panic!("open {disk} with O_DIRECT: {error}"))
}

/// Fill the first 1 MiB of `disk` with `byte` in one write, and make it
/// durable.
fn write_direct(disk: &str, byte: u8) {
    use std::os::unix::fs::FileExt;
    let (buffer, start) = direct_buffer(byte);
    let file = open_direct(disk, true);
    file.write_all_at(&buffer[start..start + DIRECT_BYTES], 0)
        .unwrap_or_else(|error| panic!("write {disk}: {error}"));
    file.sync_all()
        .unwrap_or_else(|error| panic!("sync {disk}: {error}"));
}

/// The first 1 MiB of `disk`, read in one go.
fn read_direct(disk: &str) -> Vec<u8> {
    use std::os::unix::fs::FileExt;
    let (mut buffer, start) = direct_buffer(0);
    open_direct(disk, false)
        .read_exact_at(&mut buffer[start..start + DIRECT_BYTES], 0)
        .unwrap_or_else(|error| panic!("read {disk}: {error}"));
    buffer[start..start + DIRECT_BYTES].to_vec()
}

fn succeeds(output: Output, name: &str) {
    assert!(
        output.status.success(),
        "{name} failed status={:?} stdout={} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn iscsiadm(args: &[&str]) -> Output {
    let mut command = Command::new("iscsiadm");
    command.args(args);
    run_timeout(command, CHILD_TIMEOUT, "iscsiadm")
}

/// A kernel Session to [`TARGET`] through one portal. Dropping it logs out
/// and deletes the node and discovery records it created.
struct KernelLogin {
    portal: String,
}

impl KernelLogin {
    fn new(port: u16) -> Self {
        Self::with_settings(port, &[])
    }

    /// As [`Self::new`], with each node record setting in `settings` set
    /// before the login, so that `iscsid.conf` does not decide it.
    fn with_settings(port: u16, settings: &[(&str, &str)]) -> Self {
        let login = Self {
            portal: format!("127.0.0.1:{port}"),
        };
        succeeds(
            iscsiadm(&["-m", "discovery", "-t", "sendtargets", "-p", &login.portal]),
            "iscsiadm discovery",
        );
        for (name, value) in settings {
            succeeds(
                iscsiadm(&[
                    "-m",
                    "node",
                    "-T",
                    TARGET,
                    "-p",
                    &login.portal,
                    "-o",
                    "update",
                    "-n",
                    name,
                    "-v",
                    value,
                ]),
                "iscsiadm node update",
            );
        }
        login.login();
        login
    }

    fn login(&self) {
        succeeds(
            iscsiadm(&["-m", "node", "-T", TARGET, "-p", &self.portal, "--login"]),
            "iscsiadm login",
        );
    }

    /// Log the Session out, keeping the node record for [`Self::login`].
    fn logout(&self) {
        succeeds(
            iscsiadm(&["-m", "node", "-T", TARGET, "-p", &self.portal, "--logout"]),
            "iscsiadm logout",
        );
    }

    /// The block device and SCSI generic device of LUN `lun` in this
    /// Session, once the kernel has created both.
    fn lun_devices(&self, lun: u32) -> (String, String) {
        let deadline = Instant::now() + KERNEL_DEVICE_TIMEOUT;
        loop {
            if let Some(found) = self.find_lun_devices(lun) {
                return found;
            }
            assert!(
                Instant::now() < deadline,
                "LUN {lun} of {TARGET} at {} has no /dev/sd* and /dev/sg* after \
                 {KERNEL_DEVICE_TIMEOUT:?}",
                self.portal
            );
            thread::sleep(Duration::from_millis(100));
        }
    }

    fn find_lun_devices(&self, lun: u32) -> Option<(String, String)> {
        for session in std::fs::read_dir("/sys/class/iscsi_session")
            .ok()?
            .flatten()
        {
            let path = session.path();
            let name = std::fs::read_to_string(path.join("targetname")).unwrap_or_default();
            if name.trim() != TARGET || !self.is_on_this_portal(&path.join("device")) {
                continue;
            }
            for target in std::fs::read_dir(path.join("device")).ok()?.flatten() {
                if !target.file_name().to_string_lossy().starts_with("target") {
                    continue;
                }
                for unit in std::fs::read_dir(target.path()).ok()?.flatten() {
                    let unit_name = unit.file_name().to_string_lossy().into_owned();
                    if unit_name.rsplit(':').next() != Some(lun.to_string().as_str()) {
                        continue;
                    }
                    let disk = format!("/dev/{}", only_entry(&unit.path().join("block"))?);
                    let generic =
                        format!("/dev/{}", only_entry(&unit.path().join("scsi_generic"))?);
                    if PathBuf::from(&disk).exists() && PathBuf::from(&generic).exists() {
                        return Some((disk, generic));
                    }
                }
            }
        }
        None
    }

    /// Whether the Session whose `device` directory this is connects to this
    /// portal, so that a Session of another test or tool is left alone.
    fn is_on_this_portal(&self, device: &std::path::Path) -> bool {
        let Some(connection) = only_entry_starting(device, "connection") else {
            return false;
        };
        let Some(attributes) = only_entry(&device.join(&connection).join("iscsi_connection"))
        else {
            return false;
        };
        let attributes = device
            .join(connection)
            .join("iscsi_connection")
            .join(attributes);
        let read = |name: &str| {
            std::fs::read_to_string(attributes.join(name))
                .unwrap_or_default()
                .trim()
                .to_owned()
        };
        format!("{}:{}", read("persistent_address"), read("persistent_port")) == self.portal
    }
}

impl Drop for KernelLogin {
    fn drop(&mut self) {
        let _ = iscsiadm(&["-m", "node", "-T", TARGET, "-p", &self.portal, "--logout"]);
        let _ = iscsiadm(&[
            "-m",
            "node",
            "-T",
            TARGET,
            "-p",
            &self.portal,
            "-o",
            "delete",
        ]);
        let _ = iscsiadm(&[
            "-m",
            "discoverydb",
            "-t",
            "sendtargets",
            "-p",
            &self.portal,
            "-o",
            "delete",
        ]);
    }
}

/// The name of the first entry in `dir`, such as `sdb` under a unit's `block`.
fn only_entry(dir: &std::path::Path) -> Option<String> {
    let entry = std::fs::read_dir(dir).ok()?.flatten().next()?;
    Some(entry.file_name().to_string_lossy().into_owned())
}

/// The name of the first entry in `dir` that starts with `prefix`.
fn only_entry_starting(dir: &std::path::Path, prefix: &str) -> Option<String> {
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .find(|name| name.starts_with(prefix))
}

/// The LUNs of [`serve_kernel_file_systems`]: a Raw File and a QCOW2 image.
const KERNEL_FS_LUNS: [u32; 2] = [1, 2];
/// Blocks of each LUN that carries a file system: 64 MiB.
const KERNEL_FS_LUN_BLOCKS: u64 = 131_072;
/// Clusters of the QCOW2 LUN under a file system: `qemu-img`'s default
/// 64 KiB.
const KERNEL_FS_CLUSTER_BITS: u32 = 16;
const SMALL_FILE_BYTES: usize = 1 << 20;
const SMALL_FILES: u64 = 32;
const LARGE_FILE_BYTES: usize = 16 << 20;
/// Added to a file's seed each time a test overwrites it.
const SEED_GENERATION: u64 = 1 << 32;
/// How long writes may stall through a reset or a lost Connection: past the
/// `replacement_timeout` of [`KERNEL_RECOVERY_SETTINGS`].
const KERNEL_RECOVERY_TIMEOUT: Duration = Duration::from_secs(180);
/// Node settings of the recovery test, whatever `iscsid.conf` says:
/// open-iscsi gives up on a silent Connection after a NOP-Out interval and
/// timeout of 5 seconds each, and holds the Session's I/O for 120 seconds
/// while it logs in again.
const KERNEL_RECOVERY_SETTINGS: &[(&str, &str)] = &[
    ("node.conn[0].timeo.noop_out_interval", "5"),
    ("node.conn[0].timeo.noop_out_timeout", "5"),
    ("node.session.timeo.replacement_timeout", "120"),
];
/// Files each [`Writer`] rewrites in turn.
const WRITER_FILES: u64 = 8;
/// The nftables table that cuts a Connection in the recovery test.
const NFT_TABLE: &str = "riscsi_kernel_test";

/// open-iscsi logs in to a thin Raw File and a thin QCOW2 LUN, and an ext4
/// file system on each keeps its files through an unmount, a Logout and a new
/// login, and through an overwrite of half of them after it: `e2fsck` finds
/// each clean, and every file reads back.
#[test]
fn kernel_initiator_file_system_survives_a_new_login() {
    if !kernel_initiator_ready() {
        return;
    }
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_kernel_file_systems(&image_dir);
    let login = KernelLogin::new(live.port);

    let mut trees = Vec::new();
    for lun in KERNEL_FS_LUNS {
        let (disk, _) = login.lun_devices(lun);
        run_ok("mkfs.ext4", &["-q", "-F", &disk]);
        let mount = Ext4Mount::new(&disk);
        let tree = file_tree(lun);
        for file in &tree {
            file.write(mount.path())
                .unwrap_or_else(|error| panic!("write {} on {disk}: {error}", file.name));
        }
        mount.unmount();
        trees.push(tree);
    }

    login.logout();
    login.login();

    for (lun, tree) in KERNEL_FS_LUNS.into_iter().zip(&mut trees) {
        let (disk, _) = login.lun_devices(lun);
        check_file_system(&disk);
        let mount = Ext4Mount::new(&disk);
        check_tree(mount.path(), tree, "after a new login");
        for file in tree.iter_mut().step_by(2) {
            file.seed += SEED_GENERATION;
            file.write(mount.path())
                .unwrap_or_else(|error| panic!("overwrite {} on {disk}: {error}", file.name));
        }
        mount.unmount();
        check_file_system(&disk);
        let mount = Ext4Mount::new(&disk);
        check_tree(mount.path(), tree, "after overwriting half");
        mount.unmount();
    }
}

/// open-iscsi keeps a mounted ext4 file system on each of a thin Raw File and
/// a thin QCOW2 LUN through the recovery it relies on, while a thread per LUN
/// writes and syncs files: LOGICAL UNIT RESET of each LUN (ADR-0086), TARGET
/// WARM RESET (ADR-0095), and a Session reinstatement (ADR-0047) once the
/// Connection goes silent. No write or sync fails, `e2fsck` finds each file
/// system clean, and every file reads back as last written.
#[test]
fn kernel_initiator_recovers_a_mounted_file_system() {
    if !kernel_initiator_ready() {
        return;
    }
    let image_dir = tempfile::tempdir().expect("image tempdir");
    // A response timeout past the test's own, so that riscsi cannot close the
    // silent Connection itself (ADR-0075), and only the reinstating login
    // ends it. `nop_idle_interval` stays 0, so riscsi sends no pings.
    let live = serve_kernel_file_systems(&image_dir);
    set_portal(&live.server, live.port, &["--nop-response-timeout", "600"]);
    let login = KernelLogin::with_settings(live.port, KERNEL_RECOVERY_SETTINGS);
    let devices = KERNEL_FS_LUNS.map(|lun| login.lun_devices(lun));
    let mounts = devices.each_ref().map(|(disk, _)| {
        run_ok("mkfs.ext4", &["-q", "-F", disk]);
        Ext4Mount::new(disk)
    });
    let mut writers: Vec<Writer> = KERNEL_FS_LUNS
        .into_iter()
        .zip(&mounts)
        .map(|(lun, mount)| Writer::start(mount.path().to_owned(), lun))
        .collect();
    wait_for_writes(&mut writers, "before any recovery");

    for (_, generic) in &devices {
        run_ok("sg_reset", &["--device", generic]);
        wait_for_writes(
            &mut writers,
            &format!("after LOGICAL UNIT RESET of {generic}"),
        );
    }
    run_ok("sg_reset", &["--target", &devices[0].1]);
    wait_for_writes(&mut writers, "after TARGET WARM RESET");
    cut_until_reinstated(live.port);
    wait_for_writes(&mut writers, "after the Session reinstatement");

    let trees: Vec<_> = writers.into_iter().map(Writer::finish).collect();
    for ((mount, (disk, _)), tree) in mounts.into_iter().zip(&devices).zip(&trees) {
        mount.unmount();
        check_file_system(disk);
        let mount = Ext4Mount::new(disk);
        check_tree(mount.path(), tree, "after the recovery");
        mount.unmount();
    }
}

/// A server whose Target has a thin Raw File on LUN 1 and a thin QCOW2 image
/// of 64 KiB clusters on LUN 2, of 64 MiB each, with `target_options` for
/// `target add`.
fn serve_kernel_file_systems(image_dir: &tempfile::TempDir) -> LiveTargetPair {
    let spec = riscsi_qcow2::ImageSpec {
        cluster_bits: KERNEL_FS_CLUSTER_BITS,
        ..riscsi_qcow2::ImageSpec::empty(KERNEL_FS_LUN_BLOCKS * LOGICAL_BLOCK_SIZE)
    };
    serve_provisioned_image(image_dir, "thin", KERNEL_FS_LUN_BLOCKS, &spec, &[])
}

/// Run `program` with `args`, and fail unless it succeeds.
fn run_ok(program: &str, args: &[&str]) -> Output {
    let mut command = Command::new(program);
    command.args(args);
    let output = run_timeout(command, CHILD_TIMEOUT, program);
    succeeds(output.clone(), &format!("{program} {}", args.join(" ")));
    output
}

/// `e2fsck -fn`: fail unless the file system on `disk` is clean.
fn check_file_system(disk: &str) {
    run_ok("e2fsck", &["-fn", disk]);
}

/// One file a test writes: its contents are [`seeded_pattern`] of `seed`.
#[derive(Clone)]
struct FileSpec {
    name: String,
    len: usize,
    seed: u64,
}

impl FileSpec {
    /// Write the file in `dir` and make it durable.
    fn write(&self, dir: &std::path::Path) -> io::Result<()> {
        use std::io::Write;
        let mut file = File::create(dir.join(&self.name))?;
        file.write_all(&seeded_pattern(self.seed, self.len))?;
        file.sync_all()
    }
}

/// The files the survival test writes on LUN `lun`: [`SMALL_FILES`] of 1 MiB
/// and one of 16 MiB, each with a seed of its own.
fn file_tree(lun: u32) -> Vec<FileSpec> {
    let base = u64::from(lun) << 48;
    let mut tree: Vec<_> = (0..SMALL_FILES)
        .map(|index| FileSpec {
            name: format!("small{index:02}"),
            len: SMALL_FILE_BYTES,
            seed: base + index,
        })
        .collect();
    tree.push(FileSpec {
        name: "large".to_owned(),
        len: LARGE_FILE_BYTES,
        seed: base + SMALL_FILES,
    });
    tree
}

/// Fail unless each file of `tree` in `dir` holds its pattern.
fn check_tree(dir: &std::path::Path, tree: &[FileSpec], when: &str) {
    for file in tree {
        let path = dir.join(&file.name);
        let read =
            std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        assert!(
            read == seeded_pattern(file.seed, file.len),
            "{} does not read back {when}",
            path.display()
        );
    }
}

/// `len` bytes of an xorshift64 stream that only `seed` starts.
fn seeded_pattern(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut bytes = Vec::with_capacity(len + 8);
    while bytes.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.extend_from_slice(&state.to_le_bytes());
    }
    bytes.truncate(len);
    bytes
}

/// An ext4 file system mounted from a disk on a temporary directory. Dropping
/// it unmounts, lazily if it is busy.
struct Ext4Mount {
    dir: tempfile::TempDir,
    mounted: bool,
}

impl Ext4Mount {
    fn new(disk: &str) -> Self {
        let dir = tempfile::tempdir().expect("mount point");
        let point = dir.path().to_str().expect("mount point is utf-8");
        run_ok("mount", &["-t", "ext4", disk, point]);
        Self { dir, mounted: true }
    }

    fn path(&self) -> &std::path::Path {
        self.dir.path()
    }

    fn unmount(mut self) {
        let point = self.dir.path().to_str().expect("mount point is utf-8");
        run_ok("umount", &[point]);
        self.mounted = false;
    }
}

impl Drop for Ext4Mount {
    fn drop(&mut self) {
        if !self.mounted {
            return;
        }
        let point = self.dir.path().to_owned();
        let mut umount = Command::new("umount");
        umount.arg(&point);
        if !run_timeout(umount, CHILD_TIMEOUT, "umount")
            .status
            .success()
        {
            let mut lazy = Command::new("umount");
            lazy.arg("--lazy").arg(&point);
            let _ = run_timeout(lazy, CHILD_TIMEOUT, "umount --lazy");
        }
    }
}

/// A thread that rewrites [`WRITER_FILES`] files of 1 MiB on a mounted file
/// system in turn, each with a new seed and a sync, until it is stopped or a
/// write or sync fails.
struct Writer {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    written: std::sync::Arc<std::sync::atomic::AtomicU64>,
    handle: Option<JoinHandle<io::Result<Vec<FileSpec>>>>,
}

impl Writer {
    fn start(dir: PathBuf, lun: u32) -> Self {
        use std::sync::atomic::Ordering;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let written = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let handle = thread::spawn({
            let stop = stop.clone();
            let written = written.clone();
            move || {
                let mut last: Vec<Option<FileSpec>> = vec![None; WRITER_FILES as usize];
                let mut round = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    let index = round % WRITER_FILES;
                    let file = FileSpec {
                        name: format!("slot{index}"),
                        len: SMALL_FILE_BYTES,
                        seed: (u64::from(lun) << 48) + round,
                    };
                    file.write(&dir).map_err(|error| {
                        io::Error::new(
                            error.kind(),
                            format!("{} in {}: {error}", file.name, dir.display()),
                        )
                    })?;
                    last[index as usize] = Some(file);
                    written.fetch_add(1, Ordering::Relaxed);
                    round += 1;
                }
                Ok(last.into_iter().flatten().collect())
            }
        });
        Self {
            stop,
            written,
            handle: Some(handle),
        }
    }

    fn written(&self) -> u64 {
        self.written.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn is_finished(&self) -> bool {
        self.handle.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Stop the thread, and return the files it wrote last. Fails if a write
    /// or sync failed, or if the thread does not end within
    /// [`KERNEL_RECOVERY_TIMEOUT`].
    fn finish(mut self) -> Vec<FileSpec> {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let deadline = Instant::now() + KERNEL_RECOVERY_TIMEOUT;
        while !self.is_finished() {
            assert!(
                Instant::now() < deadline,
                "a writer did not stop within {KERNEL_RECOVERY_TIMEOUT:?}"
            );
            thread::sleep(Duration::from_millis(100));
        }
        let handle = self.handle.take().expect("a writer finishes once");
        match handle.join() {
            Ok(Ok(files)) => files,
            Ok(Err(error)) => panic!("a write failed: {error}"),
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Wait until each writer has finished two more files since this call, so
/// that writes were in flight across what came before it and go on after it.
fn wait_for_writes(writers: &mut Vec<Writer>, when: &str) {
    let marks: Vec<u64> = writers.iter().map(Writer::written).collect();
    let deadline = Instant::now() + KERNEL_RECOVERY_TIMEOUT;
    while writers
        .iter()
        .zip(&marks)
        .any(|(writer, mark)| writer.written() < mark + 2)
    {
        if let Some(index) = writers.iter().position(Writer::is_finished) {
            writers.swap_remove(index).finish();
            panic!("a writer stopped {when}");
        }
        assert!(
            Instant::now() < deadline,
            "writes made no progress {when} within {KERNEL_RECOVERY_TIMEOUT:?}"
        );
        thread::sleep(Duration::from_millis(100));
    }
}

/// An established TCP connection on the loopback, as `ss` lists it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Established {
    local: SocketAddr,
    peer: SocketAddr,
}

/// Every established TCP connection of the host.
fn established() -> Vec<Established> {
    let output = run_ok("ss", &["-Htn", "state", "established"]);
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let mut addresses = line.split_whitespace().skip(2);
            Some(Established {
                local: addresses.next()?.parse().ok()?,
                peer: addresses.next()?.parse().ok()?,
            })
        })
        .collect()
}

/// Cut the one Connection open-iscsi has to the Target at `port`: drop its
/// packets both ways. open-iscsi gives up on it after a NOP-Out goes
/// unanswered and logs in again from another TCP port, with TSIH 0 and the
/// same ISID. riscsi still holds the old Session, which no packet can end, so
/// that login reinstates it. Wait until the new Connection is up and riscsi
/// has closed the old one, then restore the packets.
fn cut_until_reinstated(port: u16) {
    let initiator: Vec<_> = established()
        .into_iter()
        .filter(|connection| connection.peer.port() == port)
        .collect();
    let [old] = initiator[..] else {
        panic!("expected one Connection to port {port}, found {initiator:?}");
    };
    let cut = PacketDrop::new(old.local.port(), port);
    let deadline = Instant::now() + KERNEL_RECOVERY_TIMEOUT;
    loop {
        let target: Vec<_> = established()
            .into_iter()
            .filter(|connection| connection.local.port() == port)
            .collect();
        let old_open = target.iter().any(|connection| connection.peer == old.local);
        let new_open = target.iter().any(|connection| connection.peer != old.local);
        if new_open && !old_open {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no Session reinstatement within {KERNEL_RECOVERY_TIMEOUT:?}: the Target \
             side of the cut Connection is {}, a new one is {}",
            if old_open { "open" } else { "closed" },
            if new_open { "up" } else { "not up" },
        );
        thread::sleep(Duration::from_millis(100));
    }
    drop(cut);
}

/// An nftables table that drops every TCP packet between two loopback ports.
/// Dropping it deletes the table.
struct PacketDrop;

impl PacketDrop {
    fn new(initiator_port: u16, target_port: u16) -> Self {
        let mut stale = Command::new("nft");
        stale.args(["delete", "table", "inet", NFT_TABLE]);
        let _ = run_timeout(stale, CHILD_TIMEOUT, "nft delete table");
        let rules = format!(
            "table inet {NFT_TABLE} {{\n\
             \tchain input {{\n\
             \t\ttype filter hook input priority raw; policy accept;\n\
             \t\tip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp sport {initiator_port} \
             tcp dport {target_port} drop\n\
             \t\tip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp sport {target_port} \
             tcp dport {initiator_port} drop\n\
             \t}}\n\
             }}\n"
        );
        let file = tempfile::NamedTempFile::new().expect("nft rules file");
        std::fs::write(file.path(), rules).expect("write nft rules");
        run_ok("nft", &["-f", file.path().to_str().expect("utf-8 path")]);
        Self
    }
}

impl Drop for PacketDrop {
    fn drop(&mut self) {
        let mut delete = Command::new("nft");
        delete.args(["delete", "table", "inet", NFT_TABLE]);
        let _ = run_timeout(delete, CHILD_TIMEOUT, "nft delete table");
    }
}

/// Each session adds to one counter with COMPARE AND WRITE. An update can only
/// be lost if a compare and its write are not one uninterrupted sequence, and
/// a session whose turn to go on is never kicked times out here.
#[test]
fn compare_and_write_loses_no_update_between_sessions() {
    const SESSIONS: u64 = 3;
    const INCREMENTS: u64 = 40;
    let live = serve_one_raw_lun();
    let port = live.port;
    let workers: Vec<_> = (0..SESSIONS)
        .map(|_| {
            std::thread::spawn(move || {
                let mut initiator = session(port);
                let mut done = 0;
                while done < INCREMENTS {
                    let (status, read) = initiator.run(1, 512, &read10(0, 1), &[]);
                    if status == STATUS_TASK_SET_FULL {
                        continue;
                    }
                    assert_eq!(status, 0, "READ");
                    let count = u64::from_be_bytes(read[..8].try_into().unwrap());
                    let mut data = read.clone();
                    data.extend_from_slice(&read);
                    data[512..520].copy_from_slice(&(count + 1).to_be_bytes());
                    let (status, sense) = initiator.run(1, 1024, &compare_and_write(0, 1), &data);
                    match status {
                        0 => done += 1,
                        STATUS_TASK_SET_FULL => {}
                        STATUS_CHECK_CONDITION => {
                            assert_eq!(sense[2] & 0x0F, MISCOMPARE);
                        }
                        other => panic!("status {other:#x}"),
                    }
                }
            })
        })
        .collect();
    for worker in workers {
        join_within(worker, CHILD_TIMEOUT, "session");
    }
    let mut initiator = session(port);
    let (_, read) = initiator.run(1, 512, &read10(0, 1), &[]);
    let count = u64::from_be_bytes(read[..8].try_into().unwrap());
    assert_eq!(count, SESSIONS * INCREMENTS);
}

/// Commands `iscsi-test-cu` has no test for here, or cannot address as asked.
#[test]
fn administration_commands_on_the_wire() {
    let live = serve_one_raw_lun();
    cmd(
        &live.server,
        &["lun", "add", "--target-name", TARGET, "--number", "2"],
        "lun add unbound",
    );
    let client = raw::login(live.port, &[("TargetName", TARGET)]);
    let mut initiator = Initiator::past_power_on(client);
    const MISSING: u8 = 9;

    let (status, luns) = initiator.run(MISSING, 64, &[0xA0, 0, 0, 0, 0, 0, 0, 0, 0, 64, 0, 0], &[]);
    assert_eq!(status, 0, "GOOD");
    assert_eq!(luns[..4], 24u32.to_be_bytes());
    assert_eq!((luns[9], luns[17], luns[25]), (0, 1, 2));

    let request_sense = [0x03, 0, 0, 0, 252, 0];
    for (lun, key, asc) in [
        (1, 0x00, 0x00),
        (2, NOT_READY, 0x3A),
        (MISSING, ILLEGAL_REQUEST, 0x25),
    ] {
        let (status, sense) = initiator.run(lun, 252, &request_sense, &[]);
        assert_eq!(status, 0, "GOOD");
        assert_eq!((sense[2], sense[12]), (key, asc), "LUN {lun}");
    }

    let (status, mode) = initiator.run(1, 255, &[0x5A, 0, 0x08, 0, 0, 0, 0, 0, 255, 0], &[]);
    assert_eq!(status, 0, "GOOD");
    assert_eq!(mode[3], 0x10, "DPOFUA");
    assert_eq!(mode[7], 8, "block descriptor length");
    assert_eq!(mode[16..19], [0x08, 0x12, 0x04], "caching page with WCE");
    assert_eq!(
        initiator.refused(0, 255, &[0x5A, 0, 0x08, 0, 0, 0, 0, 0, 255, 0], &[]),
        (ILLEGAL_REQUEST, 0x20),
        "MODE SENSE on LUN 0"
    );

    let length = mode.len() as u8;
    let mode_select = [0x55, 0x10, 0, 0, 0, 0, 0, 0, length, 0];
    let (status, _) = initiator.run(1, u32::from(length), &mode_select, &mode);
    assert_eq!(status, 0, "the current values are legal");
    let mut changed = mode.clone();
    changed[18] = 0;
    assert_eq!(
        initiator.refused(1, u32::from(length), &mode_select, &changed),
        (ILLEGAL_REQUEST, 0x26),
        "WCE is not changeable"
    );
    let truncated = [0x55, 0x10, 0, 0, 0, 0, 0, 0, 20, 0];
    assert_eq!(
        initiator.refused(1, 20, &truncated, &mode[..20]),
        (ILLEGAL_REQUEST, 0x1A),
        "a list cut inside a page"
    );

    // What sg_format reads and sends back before FORMAT UNIT.
    let (status, recovery) = initiator.run(1, 255, &[0x5A, 0, 0x01, 0, 0, 0, 0, 0, 255, 0], &[]);
    assert_eq!(status, 0, "GOOD");
    assert_eq!(recovery.len(), 8 + 8 + 12);
    assert_eq!(recovery[16..18], [0x01, 0x0A], "Read-Write Error Recovery");
    assert!(recovery[18..].iter().all(|byte| *byte == 0));
    let length = recovery.len() as u8;
    let mode_select = [0x55, 0x10, 0, 0, 0, 0, 0, 0, length, 0];
    let (status, _) = initiator.run(1, u32::from(length), &mode_select, &recovery);
    assert_eq!(status, 0, "the current error recovery values are legal");

    let (status, _) = initiator.run(1, 0, &[0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0], &[]);
    assert_eq!(status, 0, "SYNCHRONIZE CACHE");
    let (status, _) = initiator.run(
        1,
        0,
        &[0x91, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        &[],
    );
    assert_eq!(status, 0, "SYNCHRONIZE CACHE (16)");
    let mut past_the_end = [0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    past_the_end[2..6].copy_from_slice(&(BLOCK_COUNT as u32).to_be_bytes());
    assert_eq!(
        initiator.refused(1, 0, &past_the_end, &[]),
        (ILLEGAL_REQUEST, 0x21),
        "SYNCHRONIZE CACHE past the medium"
    );
    // IMMED=1: GOOD before the flush, which runs on while the next command
    // does (ADR-0116).
    initiator.good(
        1,
        0,
        &[0x35, 0x02, 0, 0, 0, 0, 0, 0, 0, 0],
        &[],
        "SYNCHRONIZE CACHE with IMMED",
    );
    initiator.good(1, 512, &READ_ONE, &[], "READ after it");
    initiator.good(
        1,
        0,
        &[0x91, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        &[],
        "SYNCHRONIZE CACHE (16) with IMMED",
    );
    initiator.good(1, 512, &READ_ONE, &[], "READ after it");

    // The Session survived every refusal.
    let (status, _) = initiator.run(1, 0, &[0x00, 0, 0, 0, 0, 0], &[]);
    assert_eq!(status, 0, "TEST UNIT READY");
}

const INQUIRY: [u8; 6] = [0x12, 0, 0, 0, 36, 0];
const TEST_UNIT_READY: [u8; 6] = [0x00, 0, 0, 0, 0, 0];
const READ_ONE: [u8; 10] = [0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0];
const WRITE_ONE: [u8; 10] = [0x2A, 0, 0, 0, 0, 0, 0, 0, 1, 0];
const STOP: [u8; 6] = [0x1B, 0, 0, 0, 0, 0];
const STOP_IMMED: [u8; 6] = [0x1B, 1, 0, 0, 0, 0];
const START: [u8; 6] = [0x1B, 0, 0, 0, 1, 0];
const EJECT: [u8; 6] = [0x1B, 0, 0, 0, 2, 0];
const PREVENT: [u8; 6] = [0x1E, 0, 0, 0, 1, 0];
const ALLOW: [u8; 6] = [0x1E, 0, 0, 0, 0, 0];
const FORMAT: [u8; 6] = [0x04, 0, 0, 0, 0, 0];
const FORMAT_SHORT_HEADER: [u8; 6] = [0x04, 0x10, 0, 0, 0, 0];
const FORMAT_LONG_HEADER: [u8; 6] = [0x04, 0x30, 0, 0, 0, 0];
const REPORT_LUNS: [u8; 12] = [0xA0, 0, 0, 0, 0, 0, 0, 0, 0, 64, 0, 0];
const REPORT_WELL_KNOWN_LUNS: [u8; 12] = [0xA0, 0, 0x01, 0, 0, 0, 0, 0, 0, 64, 0, 0];
const REQUEST_SENSE: [u8; 6] = [0x03, 0, 0, 0, 252, 0];

impl Initiator {
    fn good(&mut self, lun: u8, edtl: u32, cdb: &[u8], out: &[u8], what: &str) -> Vec<u8> {
        let (status, data) = self.run(lun, edtl, cdb, out);
        assert_eq!(status, 0, "{what}: {data:02x?}");
        data
    }
}

/// `stop` turns the LU away from a second Session too, and INQUIRY still works.
#[test]
fn start_stop_unit_on_the_wire() {
    let live = serve_one_raw_lun();
    let client = raw::login(live.port, &[("TargetName", TARGET)]);
    let mut initiator = Initiator::past_power_on(client);
    let mut other = Initiator::past_power_on(raw::login(live.port, &[("TargetName", TARGET)]));

    initiator.good(1, 0, &STOP, &[], "stop");
    assert_eq!(
        other.refused(1, 0, &TEST_UNIT_READY, &[]),
        (NOT_READY, 0x04),
        "the stop reaches every Session"
    );
    assert_eq!(initiator.refused(1, 512, &READ_ONE, &[]), (NOT_READY, 0x04));
    initiator.good(1, 36, &INQUIRY, &[], "INQUIRY of a stopped LU");
    initiator.good(1, 8, &[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0], &[], "capacity");
    let sense = initiator.good(1, 252, &[0x03, 0, 0, 0, 252, 0], &[], "REQUEST SENSE");
    assert_eq!((sense[2], sense[12], sense[13]), (NOT_READY, 0x04, 0x02));

    other.good(1, 0, &START, &[], "start from the other Session");
    initiator.good(1, 0, &TEST_UNIT_READY, &[], "ready again");
    initiator.good(1, 512, &READ_ONE, &[], "READ after start");

    initiator.good(1, 0, &STOP_IMMED, &[], "stop with IMMED");
    assert_eq!(
        initiator.refused(1, 0, &TEST_UNIT_READY, &[]),
        (NOT_READY, 0x04)
    );
    initiator.good(1, 0, &START, &[], "start");

    assert_eq!(
        initiator.refused(1, 0, &EJECT, &[]),
        (ILLEGAL_REQUEST, 0x24),
        "a fixed medium cannot eject"
    );
    assert_eq!(
        initiator.refused(1, 0, &[0x1B, 0, 0, 0, 0x30, 0], &[]),
        (ILLEGAL_REQUEST, 0x24),
        "power conditions are not supported"
    );
    assert_eq!(
        initiator.refused(0, 0, &START, &[]),
        (ILLEGAL_REQUEST, 0x20),
        "LUN 0 is administrative"
    );
}

const LOAD: [u8; 6] = [0x1B, 0, 0, 0, 3, 0];

/// A removable LUN ejects and loads, tells the other Session each time, and a
/// prevention holds off an eject but not a load (ADR-0100).
#[test]
fn eject_and_load_on_the_wire() {
    let live = serve_one_raw_lun();
    cmd(
        &live.server,
        &[
            "lun",
            "add",
            "--target-name",
            TARGET,
            "--number",
            "2",
            "--block-device-name",
            BLOCK_DEVICE,
            "--removable",
            "true",
        ],
        "lun add removable",
    );
    let client = raw::login(live.port, &[("TargetName", TARGET)]);
    let mut initiator = Initiator::past_power_on(client);
    let mut other = Initiator::past_power_on(raw::login(live.port, &[("TargetName", TARGET)]));
    let show = || {
        let output = cmd(
            &live.server,
            &["lun", "show", "--target-name", TARGET, "--number", "2"],
            "lun show",
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    };

    let inquiry = initiator.good(2, 36, &INQUIRY, &[], "INQUIRY");
    assert_eq!(inquiry[1], 0x80, "RMB");
    other.good(2, 0, &TEST_UNIT_READY, &[], "the other Session meets LUN 2");

    initiator.good(2, 0, &EJECT, &[], "eject");
    assert!(show().contains("ejected"), "{}", show());
    assert_eq!(
        other.refused(2, 0, &TEST_UNIT_READY, &[]),
        (UNIT_ATTENTION, 0x3A),
        "the other Session hears of the eject"
    );
    assert_eq!(
        initiator.refused(2, 0, &TEST_UNIT_READY, &[]),
        (NOT_READY, 0x3A),
        "the ejecting Session hears of no change"
    );
    let sense = other.good(2, 252, &REQUEST_SENSE, &[], "REQUEST SENSE");
    assert_eq!((sense[2], sense[12], sense[13]), (NOT_READY, 0x3A, 0x02));
    initiator.good(1, 0, &TEST_UNIT_READY, &[], "LUN 1 shares the device");

    initiator.good(2, 0, &LOAD, &[], "load");
    assert!(show().contains("loaded"), "{}", show());
    assert_eq!(
        other.refused(2, 0, &TEST_UNIT_READY, &[]),
        (UNIT_ATTENTION, 0x28),
        "the other Session hears of the load"
    );
    other.good(2, 512, &READ_ONE, &[], "READ after the load");

    other.good(2, 0, &PREVENT, &[], "prevent");
    assert_eq!(
        initiator.refused(2, 0, &EJECT, &[]),
        (ILLEGAL_REQUEST, 0x53),
        "another Session's prevention holds off the eject"
    );
    initiator.good(2, 0, &TEST_UNIT_READY, &[], "the medium stayed in");
    initiator.good(2, 0, &LOAD, &[], "a load while prevented");
    other.good(2, 0, &ALLOW, &[], "allow");
    initiator.good(2, 0, &EJECT, &[], "eject once allowed");
}

/// `lun insert_medium` and `lun remove_medium` move the medium of a removable
/// LUN, tell the Session, and leave a fixed LUN alone. A prevention holds off
/// the removal. Each also changes the Block Limits page, and the Session hears
/// INQUIRY DATA HAS CHANGED after the medium condition (ADR-0135).
#[test]
fn lun_insert_and_remove_medium_on_the_wire() {
    const INQUIRY_DATA_HAS_CHANGED: (u8, u8, u8) = (UNIT_ATTENTION, 0x3F, 0x03);
    let live = serve_one_raw_lun();
    cmd(
        &live.server,
        &[
            "lun",
            "add",
            "--target-name",
            TARGET,
            "--number",
            "2",
            "--removable",
            "true",
        ],
        "lun add removable unbound",
    );
    let client = raw::login(live.port, &[("TargetName", TARGET)]);
    let mut initiator = Initiator::past_power_on(client);
    let insert = || {
        cmd_status(
            &live.server,
            &[
                "lun",
                "insert-medium",
                "--target-name",
                TARGET,
                "--number",
                "2",
                "--block-device-name",
                BLOCK_DEVICE,
            ],
        )
    };
    let remove = |number: &str| {
        cmd_status(
            &live.server,
            &[
                "lun",
                "remove-medium",
                "--target-name",
                TARGET,
                "--number",
                number,
            ],
        )
    };
    let max_transfer_length = |initiator: &mut Initiator| {
        let limits = initiator.good(2, 64, &[0x12, 0x01, 0xB0, 0, 64, 0], &[], "Block Limits");
        u32::from_be_bytes(limits[8..12].try_into().unwrap())
    };

    assert_eq!(
        initiator.refused(2, 0, &TEST_UNIT_READY, &[]),
        (NOT_READY, 0x3A),
        "no medium yet"
    );
    assert_eq!(
        max_transfer_length(&mut initiator),
        0,
        "no Block Device yet"
    );
    let (succeeded, output) = remove("1");
    assert!(
        !succeeded && output.contains("only lun destroy"),
        "a fixed LUN keeps its medium: {output}"
    );
    let (succeeded, output) = remove("2");
    assert!(!succeeded, "nothing to remove: {output}");

    let (succeeded, output) = insert();
    assert!(succeeded, "lun insert-medium: {output}");
    assert_eq!(
        initiator.refused(2, 0, &TEST_UNIT_READY, &[]),
        (UNIT_ATTENTION, 0x28),
        "the Session hears of the insert"
    );
    assert_eq!(
        initiator.refused_with(2, 0, &TEST_UNIT_READY, &[]),
        INQUIRY_DATA_HAS_CHANGED,
        "then of the Block Device's VPD pages"
    );
    assert_ne!(
        max_transfer_length(&mut initiator),
        0,
        "the Block Device's limits"
    );
    initiator.good(2, 512, &READ_ONE, &[], "READ after the insert");
    let (succeeded, output) = insert();
    assert!(!succeeded, "already bound: {output}");

    initiator.good(2, 0, &PREVENT, &[], "prevent");
    let (succeeded, output) = remove("2");
    assert!(!succeeded && output.contains("busy"), "{output}");
    initiator.good(2, 0, &ALLOW, &[], "allow");

    initiator.good(2, 0, &EJECT, &[], "an ejected medium is removed too");
    let (succeeded, output) = remove("2");
    assert!(succeeded, "lun remove-medium: {output}");
    assert_eq!(
        initiator.refused(2, 0, &TEST_UNIT_READY, &[]),
        (UNIT_ATTENTION, 0x3A),
        "a removal is told to every Session"
    );
    let sense = initiator.good(2, 252, &REQUEST_SENSE, &[], "REQUEST SENSE");
    assert_eq!(
        (sense[2], sense[12], sense[13]),
        (NOT_READY, 0x3A, 0x00),
        "not ready goes before a unit attention (SPC-4 6.39)"
    );
    assert_eq!(
        initiator.refused_with(2, 0, &TEST_UNIT_READY, &[]),
        INQUIRY_DATA_HAS_CHANGED,
        "then the Session hears of the VPD pages"
    );
    assert_eq!(max_transfer_length(&mut initiator), 0, "the limits went");
    initiator.good(1, 512, &READ_ONE, &[], "LUN 1 kept the Block Device");
}

/// `block_device rescan` serves a grown Raw File without a `lun destroy`,
/// and every Session hears CAPACITY DATA HAS CHANGED once. A size that is
/// not whole blocks is refused and the capacity stays (ADR-0131).
#[test]
fn a_rescan_serves_a_grown_raw_file_on_the_wire() {
    const READ_CAPACITY: [u8; 10] = [0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const CAPACITY_DATA_HAS_CHANGED: (u8, u8, u8) = (UNIT_ATTENTION, 0x2A, 0x09);
    let live = serve_one_raw_lun();
    let mut first = session(live.port);
    let mut second = session(live.port);
    let last_lba = |initiator: &mut Initiator| {
        let data = initiator.good(1, 8, &READ_CAPACITY, &[], "READ CAPACITY (10)");
        u64::from(u32::from_be_bytes(data[..4].try_into().unwrap()))
    };
    let rescan = || {
        let output = cmd(
            &live.server,
            &[
                "-O",
                "json-line",
                "block_device",
                "rescan",
                "--name",
                BLOCK_DEVICE,
            ],
            "block_device rescan",
        );
        let shown: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
        shown["ok"]["capacity_bytes"]
            .as_u64()
            .expect("capacity_bytes")
    };
    let image = std::fs::OpenOptions::new()
        .write(true)
        .open(&live.image)
        .expect("open image");
    assert_eq!(last_lba(&mut first), BLOCK_COUNT - 1);

    image
        .set_len(2 * BLOCK_COUNT * LOGICAL_BLOCK_SIZE)
        .expect("grow image");
    assert_eq!(rescan(), 2 * BLOCK_COUNT * LOGICAL_BLOCK_SIZE);
    for (initiator, which) in [(&mut first, "first"), (&mut second, "second")] {
        assert_eq!(
            initiator.refused_with(1, 0, &TEST_UNIT_READY, &[]),
            CAPACITY_DATA_HAS_CHANGED,
            "{which} Session"
        );
        initiator.good(1, 0, &TEST_UNIT_READY, &[], "once");
        assert_eq!(last_lba(initiator), 2 * BLOCK_COUNT - 1, "{which}");
    }
    let mut read_last = READ_ONE;
    read_last[2..6].copy_from_slice(&u32::try_from(2 * BLOCK_COUNT - 1).unwrap().to_be_bytes());
    first.good(1, 512, &read_last, &[], "READ of the last grown block");

    assert_eq!(rescan(), 2 * BLOCK_COUNT * LOGICAL_BLOCK_SIZE);
    first.good(
        1,
        0,
        &TEST_UNIT_READY,
        &[],
        "an unchanged size raises nothing",
    );

    image
        .set_len(2 * BLOCK_COUNT * LOGICAL_BLOCK_SIZE + 100)
        .expect("misalign image");
    let (succeeded, output) = cmd_status(
        &live.server,
        &["block_device", "rescan", "--name", BLOCK_DEVICE],
    );
    assert!(!succeeded && output.contains("invalid_params"), "{output}");
    second.good(1, 0, &TEST_UNIT_READY, &[], "a refused size raises nothing");
    assert_eq!(last_lba(&mut second), 2 * BLOCK_COUNT - 1);
}

/// A prevention blocks `lun destroy`, and either a release or the end of the
/// Session lifts it.
#[test]
fn prevent_allow_medium_removal_on_the_wire() {
    let live = serve_one_raw_lun();
    cmd(
        &live.server,
        &["lun", "add", "--target-name", TARGET, "--number", "2"],
        "lun add unbound",
    );
    cmd(
        &live.server,
        &["lun", "add", "--target-name", TARGET, "--number", "3"],
        "lun add unbound",
    );
    let client = raw::login(live.port, &[("TargetName", TARGET)]);
    let mut initiator = Initiator::past_power_on(client);
    let destroy = |number: &str| {
        cmd_status(
            &live.server,
            &[
                "lun",
                "destroy",
                "--target-name",
                TARGET,
                "--number",
                number,
            ],
        )
    };

    initiator.good(1, 0, &PREVENT, &[], "prevent");
    initiator.good(2, 0, &PREVENT, &[], "prevent on an unbound LUN");
    let (succeeded, output) = destroy("1");
    assert!(!succeeded, "a bound LUN stays: {output}");
    assert!(output.contains("busy"), "{output}");
    let (succeeded, output) = destroy("2");
    assert!(!succeeded, "an unbound LUN stays: {output}");

    initiator.good(
        1,
        0,
        &TEST_UNIT_READY,
        &[],
        "the refused destroy changed nothing",
    );
    initiator.good(1, 0, &ALLOW, &[], "allow");
    assert_eq!(
        initiator.refused(1, 0, &[0x1E, 0, 0, 0, 2, 0], &[]),
        (ILLEGAL_REQUEST, 0x24),
        "PREVENT 10b is obsolete"
    );
    let (succeeded, output) = destroy("1");
    assert!(succeeded, "released: {output}");

    // The destroy changed the inventory, so PREVENT would hear of that first.
    initiator.good(0, 64, &REPORT_LUNS, &[], "report luns");
    initiator.good(3, 0, &PREVENT, &[], "prevent again");
    drop(initiator);
    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        let (succeeded, output) = destroy("2");
        if succeeded {
            break;
        }
        assert!(Instant::now() < deadline, "still held: {output}");
        std::thread::sleep(Duration::from_millis(20));
    }
    let (succeeded, output) = destroy("3");
    assert!(succeeded, "the Session ended: {output}");
}

/// PERSISTENT RESERVE IN READ KEYS, allocation length 64.
const READ_KEYS: [u8; 10] = [0x5E, 0, 0, 0, 0, 0, 0, 0, 64, 0];
const STATUS_RESERVATION_CONFLICT: u8 = 0x18;
const INVALID_FIELD_IN_PARAMETER_LIST: u8 = 0x26;

/// PERSISTENT RESERVE OUT of `action` with a 24-byte parameter list.
fn persistent_reserve_out(action: u8) -> [u8; 10] {
    [0x5F, action, 0, 0, 0, 0, 0, 0, 24, 0]
}

/// The basic parameter list of a registration: RESERVATION KEY, SERVICE
/// ACTION RESERVATION KEY, and byte 20.
fn register_list(reservation_key: u64, service_action_key: u64, flags: u8) -> [u8; 24] {
    let mut list = [0u8; 24];
    list[0..8].copy_from_slice(&reservation_key.to_be_bytes());
    list[8..16].copy_from_slice(&service_action_key.to_be_bytes());
    list[20] = flags;
    list
}

/// PRGENERATION and the keys READ KEYS reports for `lun`.
fn read_keys(initiator: &mut Initiator, lun: u8) -> (u32, Vec<u64>) {
    let data = initiator.good(lun, 64, &READ_KEYS, &[], "READ KEYS");
    let generation = u32::from_be_bytes(data[0..4].try_into().expect("PRGENERATION"));
    let length = u32::from_be_bytes(data[4..8].try_into().expect("ADDITIONAL LENGTH"));
    assert_eq!(length as usize, data.len() - 8, "{data:02x?}");
    let keys = data[8..]
        .chunks(8)
        .map(|key| u64::from_be_bytes(key.try_into().expect("key")))
        .collect();
    (generation, keys)
}

/// A Registration belongs to its Initiator port on the LUN, not to the
/// Session that made it: another port sees it and cannot use it, and it
/// outlives a Logout and a Session reinstatement (SPC-3 5.6.4.1, ADR-0117).
#[test]
fn registrations_belong_to_initiator_ports_on_the_wire() {
    let live = serve_one_raw_lun_capped(&["--max-tcp-connections", "3"], &[]);
    cmd(
        &live.server,
        &["lun", "add", "--target-name", TARGET, "--number", "2"],
        "lun add unbound",
    );
    let keys = [("TargetName", TARGET)];
    let port = raw::InitiatorPort::fresh();
    let login = |port: &raw::InitiatorPort| {
        let (client, response) = raw::try_login(live.port, port, &keys, 0, 0, 0);
        raw::accepted(&response);
        Initiator::past_power_on(client)
    };
    let register = persistent_reserve_out(0);

    let mut first = login(&port);
    assert_eq!(read_keys(&mut first, 1), (0, vec![]));
    first.good(1, 24, &register, &register_list(0, 5, 0), "register");
    let mut other = session(live.port);
    assert_eq!(read_keys(&mut other, 1), (1, vec![5]));
    assert_eq!(
        other.run(1, 24, &register, &register_list(5, 6, 0)),
        (STATUS_RESERVATION_CONFLICT, vec![]),
        "another port holds no key"
    );

    assert_eq!(first.logout(0, 0), 0, "Logout");
    let mut again = login(&port);
    assert_eq!(
        read_keys(&mut again, 1),
        (1, vec![5]),
        "kept past the Logout"
    );
    let reinstated = login(&port);
    assert!(again.client.at_end(), "the old Session ended");
    let mut again = reinstated;
    assert_eq!(
        read_keys(&mut again, 1),
        (1, vec![5]),
        "kept past reinstatement"
    );
    again.good(1, 24, &register, &register_list(5, 0, 0), "unregister");
    assert_eq!(read_keys(&mut other, 1), (2, vec![]));

    let mut spec_i_pt = register_list(0, 7, 0x08);
    assert_eq!(
        again.refused(1, 24, &register, &spec_i_pt),
        (ILLEGAL_REQUEST, INVALID_FIELD_IN_PARAMETER_LIST)
    );
    spec_i_pt[20] = 0x01;
    assert_eq!(
        again.refused(1, 24, &register, &spec_i_pt),
        (ILLEGAL_REQUEST, INVALID_FIELD_IN_PARAMETER_LIST),
        "APTPL"
    );
    assert_eq!(
        again.refused_before_r2t(1, 24, &persistent_reserve_out(7)),
        (ILLEGAL_REQUEST, INVALID_FIELD_IN_CDB),
        "a reserved service action"
    );
    assert_eq!(read_keys(&mut again, 2), (0, vec![]), "an unbound LUN");
    assert_eq!(
        again.refused_before_r2t(2, 24, &register),
        (NOT_READY, MEDIUM_NOT_PRESENT),
        "an unbound LUN has no buffer for the list"
    );
    assert_eq!(
        again.refused(0, 64, &READ_KEYS, &[]),
        (ILLEGAL_REQUEST, INVALID_OPCODE),
        "LUN 0"
    );
}

/// `InitiatorName,i,0x<ISID>`, as `lun show` names an Initiator port.
fn port_name(port: &raw::InitiatorPort) -> String {
    let isid: String = port.isid.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{},i,0x{isid}", port.name)
}

/// `lun show` reports each Registration of a LUN with its Initiator port and
/// key, PRGENERATION, and the Persistent reservation with its holder, past
/// the end of the Sessions that made them (ADR-0117, ADR-0118).
#[test]
fn lun_show_reports_registrations_past_their_sessions() {
    let live = serve_one_raw_lun();
    let keys = [("TargetName", TARGET)];
    let login = |port: &raw::InitiatorPort| {
        let (client, response) = raw::try_login(live.port, port, &keys, 0, 0, 0);
        raw::accepted(&response);
        Initiator::past_power_on(client)
    };
    let show = || {
        let output = cmd(
            &live.server,
            &[
                "-O",
                "json-line",
                "lun",
                "show",
                "--target-name",
                TARGET,
                "--number",
                "1",
            ],
            "lun show",
        );
        let shown: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("lun show json");
        shown["ok"].clone()
    };
    let shown = show();
    assert_eq!(shown["prgeneration"], 0, "{shown}");
    assert_eq!(shown["persistent_reservation"], serde_json::Value::Null);
    assert_eq!(shown["registrations"], serde_json::json!([]));

    let register = persistent_reserve_out(0);
    let (holder_port, other_port) = (raw::InitiatorPort::fresh(), raw::InitiatorPort::fresh());
    let mut holder = login(&holder_port);
    let top_bit = 0x8000_0000_0000_0005;
    holder.good(1, 24, &register, &register_list(0, top_bit, 0), "register");
    holder.reserve(1, top_bit, WRITE_EXCLUSIVE);
    let mut other = login(&other_port);
    other.good(1, 24, &register, &register_list(0, 6, 0), "register");
    assert_eq!(holder.logout(0, 0), 0, "Logout");
    assert_eq!(other.logout(0, 0), 0, "Logout");

    let shown = show();
    assert_eq!(shown["prgeneration"], 2, "{shown}");
    assert_eq!(shown["persistent_reservation"], "write_exclusive");
    assert_eq!(
        shown["registrations"],
        serde_json::json!([
            {
                "initiator_port": port_name(&holder_port),
                "tpgt": 1,
                "reservation_key": 0x8000_0000_0000_0005_u64,
                "holder": true,
            },
            {
                "initiator_port": port_name(&other_port),
                "tpgt": 1,
                "reservation_key": 6,
                "holder": false,
            },
        ])
    );
}

/// PERSISTENT RESERVE IN of `action` with `allocation_length`.
fn persistent_reserve_in(action: u8, allocation_length: u16) -> [u8; 10] {
    let [high, low] = allocation_length.to_be_bytes();
    [0x5E, action, 0, 0, 0, 0, 0, high, low, 0]
}

/// The full status descriptor of a Registration of `key` from `port` on
/// relative port 1: no reservation held, and the port's iSCSI TransportID,
/// format 01b (SPC-3 tables 111 and 290).
fn full_status_descriptor(key: u64, port: &raw::InitiatorPort) -> Vec<u8> {
    full_status_descriptor_through(key, port, 1)
}

/// As [`full_status_descriptor`], for the Target port of relative target port
/// identifier `relative_target_port`.
fn full_status_descriptor_through(
    key: u64,
    port: &raw::InitiatorPort,
    relative_target_port: u16,
) -> Vec<u8> {
    let isid: String = port.isid.iter().map(|byte| format!("{byte:02x}")).collect();
    let mut name = format!("{},i,0x{isid}", port.name).into_bytes();
    name.push(0);
    name.resize(name.len().next_multiple_of(4).max(20), 0);
    let mut transport_id = vec![0x45, 0];
    transport_id.extend_from_slice(&(name.len() as u16).to_be_bytes());
    transport_id.extend_from_slice(&name);
    let mut descriptor = key.to_be_bytes().to_vec();
    descriptor.extend_from_slice(&[0; 10]);
    descriptor.extend_from_slice(&relative_target_port.to_be_bytes());
    descriptor.extend_from_slice(&(transport_id.len() as u32).to_be_bytes());
    descriptor.extend_from_slice(&transport_id);
    descriptor
}

/// READ RESERVATION, REPORT CAPABILITIES and READ FULL STATUS: each
/// Registration with the Initiator port that holds it, no reservation, and
/// the capabilities ADR-0117 lists, truncated to the allocation length.
#[test]
fn persistent_reserve_in_reports_each_initiator_port_on_the_wire() {
    let live = serve_one_raw_lun();
    cmd(
        &live.server,
        &["lun", "add", "--target-name", TARGET, "--number", "2"],
        "lun add unbound",
    );
    let keys = [("TargetName", TARGET)];
    let login = |port: &raw::InitiatorPort| {
        let (client, response) = raw::try_login(live.port, port, &keys, 0, 0, 0);
        raw::accepted(&response);
        Initiator::past_power_on(client)
    };
    let (first_port, second_port) = (raw::InitiatorPort::fresh(), raw::InitiatorPort::fresh());
    let mut first = login(&first_port);
    let mut second = login(&second_port);
    let full_status = persistent_reserve_in(0x03, 512);
    assert_eq!(
        first.good(1, 512, &full_status, &[], "READ FULL STATUS"),
        [0; 8],
        "no Registration yet"
    );
    first.good(
        1,
        24,
        &persistent_reserve_out(0),
        &register_list(0, 0x0102_0304_0506_0708, 0),
        "register",
    );
    second.good(
        1,
        24,
        &persistent_reserve_out(6),
        &register_list(0, 9, 0),
        "register and ignore existing key",
    );

    let mut descriptors = full_status_descriptor(0x0102_0304_0506_0708, &first_port);
    descriptors.extend(full_status_descriptor(9, &second_port));
    let mut expected = vec![0, 0, 0, 2];
    expected.extend_from_slice(&(descriptors.len() as u32).to_be_bytes());
    expected.extend_from_slice(&descriptors);
    assert_eq!(
        second.good(1, 512, &full_status, &[], "READ FULL STATUS"),
        expected
    );
    assert_eq!(
        first.good(1, 40, &persistent_reserve_in(0x03, 40), &[], "short"),
        expected[..40]
    );

    let reservation = persistent_reserve_in(0x01, 64);
    assert_eq!(
        first.good(1, 64, &reservation, &[], "READ RESERVATION"),
        [0, 0, 0, 2, 0, 0, 0, 0]
    );
    assert_eq!(
        first.good(1, 4, &persistent_reserve_in(0x01, 4), &[], "short"),
        [0, 0, 0, 2]
    );
    let capabilities = [0, 8, 0x04, 0x80, 0xEA, 0x01, 0, 0];
    assert_eq!(
        first.good(
            1,
            64,
            &persistent_reserve_in(0x02, 64),
            &[],
            "REPORT CAPABILITIES"
        ),
        capabilities
    );
    assert_eq!(
        first.good(1, 2, &persistent_reserve_in(0x02, 2), &[], "short"),
        capabilities[..2]
    );

    assert_eq!(
        first.good(2, 512, &full_status, &[], "an unbound LUN"),
        [0; 8]
    );
    assert_eq!(
        first.good(2, 64, &reservation, &[], "an unbound LUN"),
        [0; 8]
    );
    assert_eq!(
        first.good(
            2,
            64,
            &persistent_reserve_in(0x02, 64),
            &[],
            "an unbound LUN"
        ),
        capabilities
    );
    assert_eq!(
        first.refused(1, 64, &persistent_reserve_in(0x04, 64), &[]),
        (ILLEGAL_REQUEST, INVALID_FIELD_IN_CDB),
        "04h is reserved"
    );
}

/// PERSISTENT RESERVE OUT RESERVE (1), RELEASE (2) or CLEAR (3) of `kind`,
/// with LU_SCOPE.
fn reservation_out(action: u8, kind: u8) -> [u8; 10] {
    [0x5F, action, kind, 0, 0, 0, 0, 0, 24, 0]
}

const WRITE_EXCLUSIVE: u8 = 0x1;
const EXCLUSIVE_ACCESS: u8 = 0x3;
const WRITE_EXCLUSIVE_REGISTRANTS_ONLY: u8 = 0x5;
const EXCLUSIVE_ACCESS_REGISTRANTS_ONLY: u8 = 0x6;
const RESERVATIONS_RELEASED: (u8, u8, u8) = (UNIT_ATTENTION, 0x2A, 0x04);
const RESERVATIONS_PREEMPTED: (u8, u8, u8) = (UNIT_ATTENTION, 0x2A, 0x03);
const REGISTRATIONS_PREEMPTED: (u8, u8, u8) = (UNIT_ATTENTION, 0x2A, 0x05);

/// The key and type READ RESERVATION reports for `lun`, if one is held.
fn read_reservation(initiator: &mut Initiator, lun: u8) -> Option<(u64, u8)> {
    let data = initiator.good(
        lun,
        64,
        &persistent_reserve_in(0x01, 64),
        &[],
        "READ RESERVATION",
    );
    (data.len() > 8).then(|| {
        (
            u64::from_be_bytes(data[8..16].try_into().expect("key")),
            data[21],
        )
    })
}

impl Initiator {
    fn reserve(&mut self, lun: u8, key: u64, kind: u8) {
        let list = register_list(key, 0, 0);
        self.good(lun, 24, &reservation_out(1, kind), &list, "RESERVE");
    }

    fn release(&mut self, lun: u8, key: u64, kind: u8) {
        let list = register_list(key, 0, 0);
        self.good(lun, 24, &reservation_out(2, kind), &list, "RELEASE");
    }

    /// The status of a READ (10) and a WRITE (10) of one block of `lun`.
    fn read_and_write(&mut self, lun: u8) -> (u8, u8) {
        let read = self.run(lun, 512, &READ_ONE, &[]).0;
        let write = self.run(lun, 512, &WRITE_ONE, &[0x5A; 512]).0;
        (read, write)
    }

    /// Sense key, ASC and ASCQ of a command that ends in CHECK CONDITION.
    fn refused_with(&mut self, lun: u8, edtl: u32, cdb: &[u8], out: &[u8]) -> (u8, u8, u8) {
        let (status, sense) = self.run(lun, edtl, cdb, out);
        assert_eq!(status, STATUS_CHECK_CONDITION, "{sense:02x?}");
        (sense[2] & 0x0F, sense[12], sense[13])
    }
}

/// A Persistent reservation fences the Initiator ports that do not hold it,
/// as SPC-3 table 31 and SBC-3 table 5 say, with RESERVATION CONFLICT and no
/// sense. It belongs to the holder's port, so it outlives a Logout and a
/// Session reinstatement, LOGICAL UNIT RESET keeps it, and its reset
/// condition goes before the conflict. TARGET COLD RESET ends it (ADR-0118).
#[test]
fn a_persistent_reservation_fences_other_initiator_ports_on_the_wire() {
    let live = serve_one_raw_lun_capped(&["--max-tcp-connections", "4"], &[]);
    let keys = [("TargetName", TARGET)];
    let login = |port: &raw::InitiatorPort| {
        let (client, response) = raw::try_login(live.port, port, &keys, 0, 0, 0);
        raw::accepted(&response);
        Initiator::past_power_on(client)
    };
    let holder_port = raw::InitiatorPort::fresh();
    let mut holder = login(&holder_port);
    let mut other = session(live.port);
    let register = persistent_reserve_out(0);
    holder.good(1, 24, &register, &register_list(0, 5, 0), "register");

    holder.reserve(1, 5, WRITE_EXCLUSIVE);
    assert_eq!(read_reservation(&mut other, 1), Some((5, WRITE_EXCLUSIVE)));
    assert_eq!(holder.read_and_write(1), (0, 0), "the holder");
    assert_eq!(
        other.read_and_write(1),
        (0, STATUS_RESERVATION_CONFLICT),
        "Write Exclusive"
    );
    assert_eq!(
        other.run(
            1,
            24,
            &reservation_out(1, WRITE_EXCLUSIVE),
            &register_list(0, 0, 0)
        ),
        (STATUS_RESERVATION_CONFLICT, vec![]),
        "RESERVE from a port that is not registered"
    );
    holder.release(1, 5, WRITE_EXCLUSIVE);
    assert_eq!(read_reservation(&mut other, 1), None);

    holder.reserve(1, 5, EXCLUSIVE_ACCESS);
    assert_eq!(
        other.read_and_write(1),
        (STATUS_RESERVATION_CONFLICT, STATUS_RESERVATION_CONFLICT),
        "Exclusive Access"
    );
    other.good(1, 0, &TEST_UNIT_READY, &[], "TEST UNIT READY is allowed");
    assert_eq!(
        other.run(1, 0, &PREVENT, &[]),
        (STATUS_RESERVATION_CONFLICT, vec![]),
        "PREVENT is not"
    );
    assert_eq!(
        holder.refused_with(
            1,
            24,
            &reservation_out(2, WRITE_EXCLUSIVE),
            &register_list(5, 0, 0)
        ),
        (ILLEGAL_REQUEST, 0x26, 0x04),
        "INVALID RELEASE OF PERSISTENT RESERVATION"
    );

    assert_eq!(holder.logout(0, 0), 0, "Logout");
    let mut holder = login(&holder_port);
    assert_eq!(holder.read_and_write(1), (0, 0), "held past the Logout");
    let reinstated = login(&holder_port);
    assert!(holder.client.at_end(), "the old Session ended");
    let mut holder = reinstated;
    assert_eq!(holder.read_and_write(1), (0, 0), "held past reinstatement");

    let mut issuer = raw::login(live.port, &keys);
    issuer.send_raw(&lu_reset_bhs(0, 0), &[], false);
    assert_eq!(abort_set_response(&mut issuer).0, 0);
    assert_eq!(
        other.refused(1, 512, &READ_ONE, &[]),
        (UNIT_ATTENTION, 0x29),
        "the reset condition goes before the conflict"
    );
    assert_eq!(
        other.run(1, 512, &READ_ONE, &[]).0,
        STATUS_RESERVATION_CONFLICT,
        "LOGICAL UNIT RESET keeps the reservation"
    );

    let mut issuer = raw::login(live.port, &keys);
    issuer.send_raw(&cold_reset_bhs(0, 0), &[], false);
    assert_eq!(abort_set_response(&mut issuer).0, 0, "Function complete");
    let mut other = session(live.port);
    assert_eq!(read_reservation(&mut other, 1), None, "a power-on ends it");
    assert_eq!(read_keys(&mut other, 1), (0, vec![]));
}

/// A Registrants Only reservation lets every registered port in, and its
/// release, by RELEASE or by the holder unregistering, raises RESERVATIONS
/// RELEASED on the other registered ports, not on the holder nor on a port
/// that is not registered (SPC-3 5.6.10.2, 5.6.10.3).
#[test]
fn a_registrants_only_release_tells_the_registrants_on_the_wire() {
    let live = serve_one_raw_lun_capped(&["--max-tcp-connections", "3"], &[]);
    let mut holder = session(live.port);
    let mut registrant = session(live.port);
    let mut outsider = session(live.port);
    let register = persistent_reserve_out(0);
    holder.good(1, 24, &register, &register_list(0, 5, 0), "register");
    registrant.good(1, 24, &register, &register_list(0, 6, 0), "register");

    holder.reserve(1, 5, WRITE_EXCLUSIVE_REGISTRANTS_ONLY);
    assert_eq!(registrant.read_and_write(1), (0, 0), "a registrant");
    assert_eq!(
        outsider.read_and_write(1),
        (0, STATUS_RESERVATION_CONFLICT),
        "not registered"
    );
    assert_eq!(
        registrant.run(
            1,
            24,
            &reservation_out(1, WRITE_EXCLUSIVE_REGISTRANTS_ONLY),
            &register_list(6, 0, 0)
        ),
        (STATUS_RESERVATION_CONFLICT, vec![]),
        "only the holder reserves"
    );
    registrant.good(
        1,
        24,
        &reservation_out(2, WRITE_EXCLUSIVE_REGISTRANTS_ONLY),
        &register_list(6, 0, 0),
        "a registrant's RELEASE changes nothing",
    );
    assert_eq!(
        read_reservation(&mut outsider, 1),
        Some((5, WRITE_EXCLUSIVE_REGISTRANTS_ONLY))
    );

    holder.release(1, 5, WRITE_EXCLUSIVE_REGISTRANTS_ONLY);
    assert_eq!(
        registrant.refused_with(1, 0, &TEST_UNIT_READY, &[]),
        RESERVATIONS_RELEASED
    );
    registrant.good(1, 0, &TEST_UNIT_READY, &[], "reported once");
    holder.good(1, 0, &TEST_UNIT_READY, &[], "not the holder");
    outsider.good(
        1,
        0,
        &TEST_UNIT_READY,
        &[],
        "not a port that is not registered",
    );

    holder.reserve(1, 5, EXCLUSIVE_ACCESS_REGISTRANTS_ONLY);
    holder.good(1, 24, &register, &register_list(5, 0, 0), "unregister");
    assert_eq!(read_reservation(&mut outsider, 1), None, "released");
    assert_eq!(
        registrant.refused_with(1, 0, &TEST_UNIT_READY, &[]),
        RESERVATIONS_RELEASED
    );
    holder.good(1, 0, &TEST_UNIT_READY, &[], "the port that unregistered");
}

/// CLEAR from any registered port drops every Registration and the
/// reservation, and raises RESERVATIONS PREEMPTED on the other registered
/// ports, not on itself nor on a port that is not registered. Another key
/// conflicts, and so does CLEAR from a port that is not registered (SPC-3
/// 5.6.10.6, table 32).
#[test]
fn clear_ends_every_registration_on_the_wire() {
    let live = serve_one_raw_lun_capped(&["--max-tcp-connections", "3"], &[]);
    let mut holder = session(live.port);
    let mut clearer = session(live.port);
    let mut outsider = session(live.port);
    let register = persistent_reserve_out(0);
    holder.good(1, 24, &register, &register_list(0, 5, 0), "register");
    clearer.good(1, 24, &register, &register_list(0, 6, 0), "register");
    holder.reserve(1, 5, EXCLUSIVE_ACCESS);

    let clear = reservation_out(3, 0);
    assert_eq!(
        outsider.run(1, 24, &clear, &register_list(0, 0, 0)),
        (STATUS_RESERVATION_CONFLICT, vec![]),
        "not registered"
    );
    assert_eq!(
        clearer.run(1, 24, &clear, &register_list(5, 0, 0)),
        (STATUS_RESERVATION_CONFLICT, vec![]),
        "another port's key"
    );
    assert_eq!(read_keys(&mut outsider, 1), (2, vec![5, 6]));
    clearer.good(1, 24, &clear, &register_list(6, 0, 0), "CLEAR");
    assert_eq!(read_reservation(&mut outsider, 1), None, "released");
    assert_eq!(read_keys(&mut outsider, 1), (3, vec![]), "counted once");
    assert_eq!(
        holder.refused_with(1, 0, &TEST_UNIT_READY, &[]),
        RESERVATIONS_PREEMPTED
    );
    holder.good(1, 0, &TEST_UNIT_READY, &[], "reported once");
    clearer.good(1, 0, &TEST_UNIT_READY, &[], "not the port that cleared");
    assert_eq!(outsider.read_and_write(1), (0, 0), "no longer fenced");
}

/// PREEMPT from a registered port ends the Registration of the key it
/// names, counts once, and raises REGISTRATIONS PREEMPTED on that port, as
/// `SCSI.ProutPreempt.RemoveRegistration` checks. The holder's key takes the
/// reservation, and a Registrants Only type replaced by another tells the
/// other registrants. A PREEMPT from a port that is not registered, or of
/// a key no port holds, conflicts (SPC-3 5.6.10.4, table 32).
#[test]
fn preempt_ends_registrations_and_takes_the_reservation_on_the_wire() {
    let live = serve_one_raw_lun_capped(&["--max-tcp-connections", "3"], &[]);
    let mut first = session(live.port);
    let mut second = session(live.port);
    let mut third = session(live.port);
    let register = persistent_reserve_out(0);
    first.good(1, 24, &register, &register_list(0, 5, 0), "register");
    second.good(1, 24, &register, &register_list(0, 6, 0), "register");

    let preempt = |kind| reservation_out(4, kind);
    assert_eq!(
        third.run(1, 24, &preempt(EXCLUSIVE_ACCESS), &register_list(0, 5, 0)),
        (STATUS_RESERVATION_CONFLICT, vec![]),
        "not registered"
    );
    assert_eq!(
        second.run(1, 24, &preempt(EXCLUSIVE_ACCESS), &register_list(6, 9, 0)),
        (STATUS_RESERVATION_CONFLICT, vec![]),
        "a key no port holds"
    );
    assert_eq!(
        second.refused(1, 24, &preempt(EXCLUSIVE_ACCESS), &register_list(6, 0, 0)),
        (ILLEGAL_REQUEST, INVALID_FIELD_IN_PARAMETER_LIST),
        "key zero with no All Registrants reservation"
    );
    second.good(
        1,
        24,
        &preempt(EXCLUSIVE_ACCESS),
        &register_list(6, 5, 0),
        "PREEMPT",
    );
    assert_eq!(read_keys(&mut third, 1), (3, vec![6]), "counted once");
    assert_eq!(read_reservation(&mut third, 1), None, "none taken");
    assert_eq!(
        first.refused_with(1, 0, &TEST_UNIT_READY, &[]),
        REGISTRATIONS_PREEMPTED
    );
    first.good(1, 0, &TEST_UNIT_READY, &[], "reported once");
    second.good(1, 0, &TEST_UNIT_READY, &[], "not the port that preempted");

    first.good(1, 24, &register, &register_list(0, 5, 0), "register again");
    third.good(1, 24, &register, &register_list(0, 7, 0), "register");
    first.reserve(1, 5, WRITE_EXCLUSIVE_REGISTRANTS_ONLY);
    second.good(
        1,
        24,
        &preempt(EXCLUSIVE_ACCESS),
        &register_list(6, 5, 0),
        "PREEMPT the holder",
    );
    assert_eq!(
        first.refused_with(1, 0, &TEST_UNIT_READY, &[]),
        REGISTRATIONS_PREEMPTED
    );
    assert_eq!(
        third.refused_with(1, 0, &TEST_UNIT_READY, &[]),
        RESERVATIONS_RELEASED
    );
    second.good(1, 0, &TEST_UNIT_READY, &[], "the new holder");
    assert_eq!(read_reservation(&mut third, 1), Some((6, EXCLUSIVE_ACCESS)));
    assert_eq!(read_keys(&mut third, 1), (6, vec![6, 7]));
    assert_eq!(
        third.read_and_write(1),
        (STATUS_RESERVATION_CONFLICT, STATUS_RESERVATION_CONFLICT),
        "fenced by the new type"
    );
    assert_eq!(second.read_and_write(1), (0, 0));
    assert_eq!(
        second.refused(1, 24, &preempt(0x02), &register_list(6, 6, 0)),
        (ILLEGAL_REQUEST, INVALID_FIELD_IN_CDB),
        "an obsolete type, once it would take the reservation"
    );
    assert_eq!(read_reservation(&mut third, 1), Some((6, EXCLUSIVE_ACCESS)));
}

const PREEMPT_AND_ABORT: u8 = 5;
const COMMANDS_CLEARED: (u8, u8, u8) = (UNIT_ATTENTION, 0x2F, 0x00);
const TMF_FUNCTION_REJECTED: u8 = 255;

/// Send a PERSISTENT RESERVE OUT of `action` and `kind` on `lun` with the
/// basic parameter list `list`, acknowledging every status before
/// `exp_stat_sn`, and its Data-Out. Returns its tag.
fn send_reserve_out(
    client: &mut raw::DigestClient,
    lun: u8,
    (action, kind): (u8, u8),
    (cmd_sn, exp_stat_sn): (u32, u32),
    list: &[u8; 24],
) -> u32 {
    let itt = 0x4000 + cmd_sn;
    let mut bhs = scsi_command(0xA0, &reservation_out(action, kind), itt, cmd_sn);
    bhs[9] = lun;
    bhs[20..24].copy_from_slice(&24u32.to_be_bytes());
    bhs[28..32].copy_from_slice(&exp_stat_sn.to_be_bytes());
    client.send_raw(&bhs, &[], false);
    let (r2t, _) = client.read();
    assert_eq!(r2t[0] & 0x3F, 0x31, "R2T");
    send_data_out(client, &r2t, itt, lun, list, false);
    itt
}

/// Read the status of the command `itt`, past any Window update. Returns its
/// status and StatSN.
fn status_of(client: &mut raw::DigestClient, itt: u32) -> (u8, u32) {
    loop {
        let (bhs, _) = client.read();
        match bhs[0] & 0x3F {
            0x21 => {
                assert_eq!(bhs[16..20], itt.to_be_bytes(), "the status of {itt:#x}");
                return (bhs[3], stat_sn_of(&bhs));
            }
            0x20 if bhs[16..24] == [0xFF; 8] => {}
            opcode => panic!("opcode {opcode:#x}"),
        }
    }
}

/// [`send_reserve_out`], then its status and StatSN.
fn reserve_out_acked(
    client: &mut raw::DigestClient,
    lun: u8,
    action: (u8, u8),
    serials: (u32, u32),
    list: &[u8; 24],
) -> (u8, u32) {
    let itt = send_reserve_out(client, lun, action, serials, list);
    status_of(client, itt)
}

/// Run a command on `lun` with no Data-Out and `edtl` bytes of Data-In,
/// acknowledging every status before `exp_stat_sn`. Returns its status,
/// the sense key, ASC and ASCQ of its sense data if any, and its StatSN.
fn run_acked(
    client: &mut raw::DigestClient,
    lun: u8,
    cdb: &[u8],
    (cmd_sn, exp_stat_sn): (u32, u32),
    edtl: u32,
) -> (u8, Option<(u8, u8, u8)>, u32) {
    let itt = 0x6000 + cmd_sn;
    let flags = if edtl == 0 { 0x80 } else { 0xC0 };
    let mut bhs = scsi_command(flags, cdb, itt, cmd_sn);
    bhs[9] = lun;
    bhs[20..24].copy_from_slice(&edtl.to_be_bytes());
    bhs[28..32].copy_from_slice(&exp_stat_sn.to_be_bytes());
    client.send_raw(&bhs, &[], false);
    loop {
        let (bhs, data) = client.read();
        match bhs[0] & 0x3F {
            0x25 if bhs[1] & 0x01 == 0 => {}
            0x25 => return (bhs[3], None, stat_sn_of(&bhs)),
            0x21 => {
                let sense = data
                    .get(2..)
                    .filter(|sense| sense.len() >= 14)
                    .map(|sense| (sense[2] & 0x0F, sense[12], sense[13]));
                return (bhs[3], sense, stat_sn_of(&bhs));
            }
            opcode => panic!("opcode {opcode:#x}"),
        }
    }
}

/// The StatSN the next status of `initiator` on `lun` will carry, from a
/// TEST UNIT READY that acknowledges nothing.
fn next_stat_sn(initiator: &mut Initiator, lun: u8) -> u32 {
    let (status, sense, stat_sn) = run_acked(
        &mut initiator.client,
        lun,
        &TEST_UNIT_READY,
        (initiator.cmd_sn, 0),
        0,
    );
    assert_eq!((status, sense), (0, None), "TEST UNIT READY");
    initiator.cmd_sn += 1;
    stat_sn.wrapping_add(1)
}

/// PREEMPT AND ABORT preempts as PREEMPT does, and aborts every task of the
/// preempted port on the LU. A WRITE that waits for its Data-Out ends
/// without writing, the window opens, and that Session hears of the lost
/// Registration, then of the lost task, before RESERVATION CONFLICT. The
/// issuer hears nothing but its GOOD (SPC-3 5.6.10.5, ADR-0118).
#[test]
fn preempt_and_abort_ends_the_tasks_of_a_preempted_port_on_the_wire() {
    let live = serve_one_raw_lun();
    let mut holder = session(live.port);
    let mut fencer = session(live.port);
    let register = persistent_reserve_out(0);
    holder.good(1, 24, &register, &register_list(0, 5, 0), "register");
    fencer.good(1, 24, &register, &register_list(0, 6, 0), "register");
    holder.reserve(1, 5, WRITE_EXCLUSIVE);
    let (itt, r2t) = start_write(&mut holder.client, holder.cmd_sn);
    holder.cmd_sn += 1;

    let acknowledged = next_stat_sn(&mut fencer, 1);
    let (status, stat_sn) = reserve_out_acked(
        &mut fencer.client,
        1,
        (PREEMPT_AND_ABORT, EXCLUSIVE_ACCESS),
        (fencer.cmd_sn, acknowledged),
        &register_list(6, 5, 0),
    );
    fencer.cmd_sn += 1;
    assert_eq!(status, 0, "GOOD");

    window_update(&mut holder.client);
    let block = vec![0x5Au8; LOGICAL_BLOCK_SIZE as usize];
    send_data_out(&mut holder.client, &r2t, itt, 1, &block, false);
    let (status, sense, first) = run_acked(
        &mut holder.client,
        1,
        &TEST_UNIT_READY,
        (holder.cmd_sn, 0),
        0,
    );
    assert_eq!(
        (status, sense),
        (STATUS_CHECK_CONDITION, Some(REGISTRATIONS_PREEMPTED))
    );
    let serials = (holder.cmd_sn + 1, first.wrapping_add(1));
    let (status, sense, second) = run_acked(&mut holder.client, 1, &TEST_UNIT_READY, serials, 0);
    assert_eq!(
        (status, sense),
        (STATUS_CHECK_CONDITION, Some(COMMANDS_CLEARED)),
        "behind the fence of the first condition"
    );
    let serials = (holder.cmd_sn + 2, second.wrapping_add(1));
    let edtl = LOGICAL_BLOCK_SIZE as u32;
    let (status, sense, _) = run_acked(&mut holder.client, 1, &READ_ONE, serials, edtl);
    assert_eq!((status, sense), (STATUS_RESERVATION_CONFLICT, None));
    holder.cmd_sn += 3;

    let serials = (fencer.cmd_sn, stat_sn.wrapping_add(1));
    let (status, sense, next) = run_acked(&mut fencer.client, 1, &TEST_UNIT_READY, serials, 0);
    assert_eq!((status, sense), (0, None), "the issuer hears nothing more");
    let (_, read_back) = read_one(&mut fencer.client, fencer.cmd_sn + 1, next.wrapping_add(1));
    fencer.cmd_sn += 2;
    assert!(
        read_back.iter().all(|byte| *byte == 0),
        "the aborted WRITE wrote nothing"
    );
    assert_eq!(
        read_reservation(&mut fencer, 1),
        Some((6, EXCLUSIVE_ACCESS))
    );
    assert_eq!(read_keys(&mut fencer, 1), (3, vec![6]), "counted once");
}

/// A holder that names its own key aborts its own tasks on the LU too, but
/// not the PROUT. Its GOOD waits for the end of its own WRITE's sequence,
/// the WRITE writes nothing, and the Session hears of it by the GOOD alone
/// (SAM-3 5.7.2, RFC 7143 4.2.3.3 a).
#[test]
fn preempt_and_abort_waits_for_the_issuers_own_sequence_on_the_wire() {
    let live = serve_one_raw_lun();
    let mut holder = session(live.port);
    let register = persistent_reserve_out(0);
    holder.good(1, 24, &register, &register_list(0, 5, 0), "register");
    holder.reserve(1, 5, WRITE_EXCLUSIVE);
    let acknowledged = next_stat_sn(&mut holder, 1);
    let (itt, r2t) = start_write(&mut holder.client, holder.cmd_sn);
    holder.cmd_sn += 1;
    let preempt = send_reserve_out(
        &mut holder.client,
        1,
        (PREEMPT_AND_ABORT, EXCLUSIVE_ACCESS),
        (holder.cmd_sn, acknowledged),
        &register_list(5, 5, 0),
    );
    holder.cmd_sn += 1;
    let block = vec![0x5Au8; LOGICAL_BLOCK_SIZE as usize];
    send_data_out(&mut holder.client, &r2t, itt, 1, &block, false);
    let (status, stat_sn) = status_of(&mut holder.client, preempt);
    assert_eq!(status, 0, "GOOD once the sequence ended");

    let serials = (holder.cmd_sn, stat_sn.wrapping_add(1));
    let (status, sense, next) = run_acked(&mut holder.client, 1, &TEST_UNIT_READY, serials, 0);
    assert_eq!((status, sense), (0, None), "no unit attention");
    let (_, read_back) = read_one(&mut holder.client, holder.cmd_sn + 1, next.wrapping_add(1));
    holder.cmd_sn += 2;
    assert!(
        read_back.iter().all(|byte| *byte == 0),
        "the aborted WRITE wrote nothing"
    );
    assert_eq!(
        read_reservation(&mut holder, 1),
        Some((5, EXCLUSIVE_ACCESS))
    );
    assert_eq!(read_keys(&mut holder, 1), (2, vec![5]));
}

/// The GOOD of PREEMPT AND ABORT waits for the acknowledgement of what was
/// sent before it, and until it has gone and been acknowledged, the
/// Connection holds its one fence: ABORT TASK SET there is rejected, as a
/// second function would be (ADR-0075, ADR-0118).
#[test]
fn preempt_and_abort_overlaps_a_function_on_the_wire() {
    let live = serve_one_raw_lun();
    let mut holder = session(live.port);
    let mut fencer = session(live.port);
    let register = persistent_reserve_out(0);
    holder.good(1, 24, &register, &register_list(0, 5, 0), "register");
    fencer.good(1, 24, &register, &register_list(0, 6, 0), "register");
    let preempt = send_reserve_out(
        &mut fencer.client,
        1,
        (PREEMPT_AND_ABORT, EXCLUSIVE_ACCESS),
        (fencer.cmd_sn, 0),
        &register_list(6, 5, 0),
    );
    fencer.cmd_sn += 1;
    let (nop_in, _) = fencer.client.read();
    assert_eq!(
        nop_in[0] & 0x3F,
        0x20,
        "the GOOD asks for an acknowledgement"
    );
    assert_ne!(nop_in[20..24], [0xFF; 4], "an answer is wanted");
    fencer
        .client
        .send_raw(&abort_set_bhs(fencer.cmd_sn, 0), &[], false);
    let (response, stat_sn) = abort_set_response(&mut fencer.client);
    assert_eq!(response, TMF_FUNCTION_REJECTED);
    let mut nop_out = [0u8; 48];
    nop_out[0] = 0x40;
    nop_out[1] = 0x80;
    nop_out[16..20].copy_from_slice(&[0xFF; 4]);
    nop_out[20..24].copy_from_slice(&nop_in[20..24]);
    nop_out[24..28].copy_from_slice(&fencer.cmd_sn.to_be_bytes());
    nop_out[28..32].copy_from_slice(&stat_sn.wrapping_add(1).to_be_bytes());
    fencer.client.send_raw(&nop_out, &[], false);
    let (status, good) = status_of(&mut fencer.client, preempt);
    assert_eq!(status, 0);
    assert_eq!(good, stat_sn.wrapping_add(1));
    fencer.client.send_raw(
        &abort_set_bhs(fencer.cmd_sn, good.wrapping_add(1)),
        &[],
        false,
    );
    assert_eq!(
        abort_set_response(&mut fencer.client).0,
        0,
        "the fence has cleared"
    );
}

/// The preempted port lets go of its prevention of medium removal on the LU,
/// as PREVENT ALLOW MEDIUM REMOVAL with `PREVENT=0` would (SPC-3 6.13).
#[test]
fn preempt_and_abort_ends_the_prevention_of_a_preempted_port_on_the_wire() {
    let live = serve_one_raw_lun();
    cmd(
        &live.server,
        &[
            "lun",
            "add",
            "--target-name",
            TARGET,
            "--number",
            "2",
            "--block-device-name",
            BLOCK_DEVICE,
            "--removable",
            "true",
        ],
        "lun add removable",
    );
    let mut holder = session(live.port);
    let mut fencer = session(live.port);
    let register = persistent_reserve_out(0);
    holder.good(2, 24, &register, &register_list(0, 5, 0), "register");
    fencer.good(2, 24, &register, &register_list(0, 6, 0), "register");
    holder.good(2, 0, &PREVENT, &[], "prevent");
    assert_eq!(
        fencer.refused(2, 0, &EJECT, &[]),
        (ILLEGAL_REQUEST, 0x53),
        "prevented"
    );
    let acknowledged = next_stat_sn(&mut fencer, 2);
    let (status, stat_sn) = reserve_out_acked(
        &mut fencer.client,
        2,
        (PREEMPT_AND_ABORT, WRITE_EXCLUSIVE),
        (fencer.cmd_sn, acknowledged),
        &register_list(6, 5, 0),
    );
    fencer.cmd_sn += 1;
    assert_eq!(status, 0, "GOOD");
    let serials = (fencer.cmd_sn, stat_sn.wrapping_add(1));
    let (status, sense, _) = run_acked(&mut fencer.client, 2, &EJECT, serials, 0);
    fencer.cmd_sn += 1;
    assert_eq!(
        (status, sense),
        (0, None),
        "the prevention went with the port"
    );
}

/// Each READ races PREEMPT AND ABORT, so it ends with its status, or as an
/// aborted Ring operation that the GOOD waited for and only a Window update
/// and COMMANDS CLEARED BY ANOTHER INITIATOR tell of. REGISTRATIONS
/// PREEMPTED comes first either way.
#[test]
fn preempt_and_abort_races_the_reads_of_a_preempted_port_on_the_wire() {
    const ROUNDS: u32 = 16;
    const BLOCKS: u8 = 255;
    let live = serve_one_raw_lun();
    let mut reader = raw_session(live.port);
    let mut fencer = session(live.port);
    let register = persistent_reserve_out(0);
    fencer.good(1, 24, &register, &register_list(0, 6, 0), "register");
    let mut fencer_acknowledged = next_stat_sn(&mut fencer, 1);
    let (mut cmd_sn, mut acknowledged) = (0, 0);
    let mut lost = 0;
    for _ in 0..ROUNDS {
        let (status, stat_sn) = reserve_out_acked(
            &mut reader,
            1,
            (0, 0),
            (cmd_sn, acknowledged),
            &register_list(0, 5, 0),
        );
        assert_eq!(status, 0, "register");
        (cmd_sn, acknowledged) = (cmd_sn + 1, stat_sn.wrapping_add(1));
        let mut read = scsi_command(0xC0, &read10(0, BLOCKS), 0x2000 + cmd_sn, cmd_sn);
        let edtl = u32::from(BLOCKS) * LOGICAL_BLOCK_SIZE as u32;
        read[20..24].copy_from_slice(&edtl.to_be_bytes());
        read[28..32].copy_from_slice(&acknowledged.to_be_bytes());
        reader.send_raw(&read, &[], false);
        cmd_sn += 1;
        let (status, stat_sn) = reserve_out_acked(
            &mut fencer.client,
            1,
            (PREEMPT_AND_ABORT, WRITE_EXCLUSIVE),
            (fencer.cmd_sn, fencer_acknowledged),
            &register_list(6, 5, 0),
        );
        assert_eq!(status, 0, "PREEMPT AND ABORT");
        fencer.cmd_sn += 1;
        fencer_acknowledged = stat_sn.wrapping_add(1);
        let aborted = loop {
            let (bhs, _) = reader.read();
            match bhs[0] & 0x3F {
                0x25 if bhs[1] & 0x01 == 0 => {}
                0x25 | 0x21 => {
                    acknowledged = stat_sn_of(&bhs).wrapping_add(1);
                    break false;
                }
                0x20 => {
                    assert_eq!(bhs[16..24], [0xFF; 8], "no answer is wanted");
                    break true;
                }
                opcode => panic!("opcode {opcode:#x}"),
            }
        };
        let (status, sense, stat_sn) =
            run_acked(&mut reader, 1, &TEST_UNIT_READY, (cmd_sn, acknowledged), 0);
        assert_eq!(
            (status, sense),
            (STATUS_CHECK_CONDITION, Some(REGISTRATIONS_PREEMPTED))
        );
        (cmd_sn, acknowledged) = (cmd_sn + 1, stat_sn.wrapping_add(1));
        let (status, sense, stat_sn) =
            run_acked(&mut reader, 1, &TEST_UNIT_READY, (cmd_sn, acknowledged), 0);
        (cmd_sn, acknowledged) = (cmd_sn + 1, stat_sn.wrapping_add(1));
        if aborted {
            assert_eq!(
                (status, sense),
                (STATUS_CHECK_CONDITION, Some(COMMANDS_CLEARED))
            );
            lost += 1;
        } else {
            assert_eq!((status, sense), (0, None), "a READ that ended lost nothing");
        }
    }
    eprintln!("{lost} of {ROUNDS} READs aborted");
}

/// A reservation made before `lun remove_medium` holds on the unbound LUN,
/// where RESERVATION CONFLICT goes before MEDIUM NOT PRESENT, and RESERVE from
/// the holder is MEDIUM NOT PRESENT. `lun insert_medium` keeps it too
/// (ADR-0118).
#[test]
fn a_reservation_holds_through_a_medium_removal_on_the_wire() {
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_removable_raw_and_qcow2(&image_dir);
    let mut holder = session(live.port);
    let mut other = session(live.port);
    let register = persistent_reserve_out(0);
    holder.good(1, 24, &register, &register_list(0, 5, 0), "register");
    holder.reserve(1, 5, EXCLUSIVE_ACCESS);
    cmd(
        &live.server,
        &[
            "lun",
            "remove-medium",
            "--target-name",
            TARGET,
            "--number",
            "1",
        ],
        "lun remove-medium",
    );
    assert_eq!(
        other.run(1, 512, &READ_ONE, &[]).0,
        STATUS_RESERVATION_CONFLICT,
        "before MEDIUM NOT PRESENT, and before the removal's condition"
    );
    for initiator in [&mut other, &mut holder] {
        assert_eq!(
            initiator.refused(1, 0, &TEST_UNIT_READY, &[]),
            (UNIT_ATTENTION, MEDIUM_NOT_PRESENT),
            "a conflict leaves the removal's conditions pending"
        );
        assert_eq!(
            initiator.refused(1, 0, &TEST_UNIT_READY, &[]),
            (UNIT_ATTENTION, 0x3F),
            "INQUIRY DATA HAS CHANGED follows (ADR-0135)"
        );
    }
    assert_eq!(read_reservation(&mut other, 1), Some((5, EXCLUSIVE_ACCESS)));
    assert_eq!(
        holder.refused_before_r2t(1, 24, &reservation_out(1, EXCLUSIVE_ACCESS)),
        (NOT_READY, MEDIUM_NOT_PRESENT)
    );
    cmd(
        &live.server,
        &[
            "lun",
            "insert-medium",
            "--target-name",
            TARGET,
            "--number",
            "1",
            "--block-device-name",
            "disk0",
        ],
        "lun insert-medium",
    );
    assert_eq!(
        other.refused(1, 0, &TEST_UNIT_READY, &[]),
        (UNIT_ATTENTION, 0x28),
        "the insert's condition, which TEST UNIT READY reports"
    );
    assert_eq!(
        other.run(1, 512, &READ_ONE, &[]).0,
        STATUS_RESERVATION_CONFLICT,
        "held past the insert"
    );
}

/// The copy manager reads and writes a copy target from the port that sent
/// the EXTENDED COPY, so a reservation another port holds on the
/// destination ends the copy with COPY ABORTED, THIRD PARTY DEVICE FAILURE,
/// and the RESERVATION CONFLICT the destination returned (ADR-0118).
#[test]
fn a_reservation_on_a_copy_destination_stops_the_copy_on_the_wire() {
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_provisioned_sized(&image_dir, "thin", EXTENDED_COPY_LUN_BLOCKS);
    let mut holder = session(live.port);
    let mut other = session(live.port);
    let register = persistent_reserve_out(0);
    holder.good(2, 24, &register, &register_list(0, 5, 0), "register");
    holder.reserve(2, 5, WRITE_EXCLUSIVE);
    let designators = [lu_designator(&mut other, 1), lu_designator(&mut other, 2)];

    let into_two = extended_copy_list(3, &designators, &[(0, 1, 8, 0, 0)]);
    let (status, sense) = other.run(
        1,
        into_two.len() as u32,
        &extended_copy(into_two.len()),
        &into_two,
    );
    assert_eq!(status, STATUS_CHECK_CONDITION);
    assert_eq!(
        (sense[2] & 0x0F, sense[12], sense[13]),
        (0x0A, 0x0D, 0x01),
        "COPY ABORTED, THIRD PARTY DEVICE FAILURE"
    );
    let at = usize::from(sense[9]);
    assert_ne!(at, 0, "the destination returned a status: {sense:02x?}");
    assert_eq!(sense[at], STATUS_RESERVATION_CONFLICT);
    assert_eq!(sense.len(), at + 1, "with no sense");

    let from_two = extended_copy_list(4, &designators, &[(1, 0, 8, 0, 0)]);
    let (status, sense) = other.run(
        1,
        from_two.len() as u32,
        &extended_copy(from_two.len()),
        &from_two,
    );
    assert_eq!(status, 0x00, "Write Exclusive lets it read: {sense:02x?}");
    let (status, _) = holder.run(
        1,
        into_two.len() as u32,
        &extended_copy(into_two.len()),
        &into_two,
    );
    assert_eq!(status, 0x00, "the holder copies into it");
}

impl Initiator {
    /// A command that hears of REPORTED LUNS DATA HAS CHANGED, and the same
    /// command again, which does not: the report cleared it.
    fn hears_of_the_change_once(&mut self, lun: u8) {
        self.expect_change(lun);
        self.good(lun, 0, &TEST_UNIT_READY, &[], "cleared by the report");
    }

    fn expect_change(&mut self, lun: u8) {
        self.expect_unit_attention(lun, CHANGED);
    }

    /// A TEST UNIT READY that hears of the POWER ON OCCURRED an I_T_L starts
    /// with (ADR-0128).
    fn expect_power_on(&mut self, lun: u8) {
        self.expect_unit_attention(lun, POWER_ON);
    }

    fn expect_unit_attention(&mut self, lun: u8, expected: (u8, u8, u8)) {
        let (status, sense) = self.run(lun, 0, &TEST_UNIT_READY, &[]);
        assert_eq!(status, STATUS_CHECK_CONDITION, "LUN {lun}");
        assert_eq!(sense[0], 0x70, "LUN {lun}");
        assert_eq!((sense[2], sense[12], sense[13]), expected, "LUN {lun}");
    }

    /// The sorted inventory, from one LUN's REPORT LUNS.
    fn report_luns(&mut self, lun: u8) -> Vec<u8> {
        let data = self.good(lun, 64, &REPORT_LUNS, &[], "report luns");
        data[8..].chunks(8).map(|entry| entry[1]).collect()
    }
}

/// UNIT ATTENTION, REPORTED LUNS DATA HAS CHANGED.
const CHANGED: (u8, u8, u8) = (0x06, 0x3F, 0x0E);
/// UNIT ATTENTION, POWER ON OCCURRED.
const POWER_ON: (u8, u8, u8) = (0x06, 0x29, 0x01);

/// `lun add` during two Sessions, each of which clears on its own, on its own
/// I_T_Ls. The added I_T_L starts with POWER ON OCCURRED, ahead of the
/// change. A third Session that logs in afterwards hears of POWER ON
/// OCCURRED alone, on LUN 0, a bound LUN and an unbound one (ADR-0128).
#[test]
fn lun_add_during_a_session_raises_a_unit_attention() {
    let live = serve_one_raw_lun();
    let mut first = session(live.port);
    let mut second = session(live.port);
    first.good(1, 0, &TEST_UNIT_READY, &[], "nothing pending at login");
    cmd(
        &live.server,
        &["lun", "add", "--target-name", TARGET, "--number", "2"],
        "lun add unbound",
    );

    first.good(1, 36, &INQUIRY, &[], "INQUIRY neither reports nor clears");
    first.hears_of_the_change_once(1);

    let sense = first.good(0, 252, &REQUEST_SENSE, &[], "REQUEST SENSE on LUN 0");
    assert_eq!((sense[2], sense[12], sense[13]), CHANGED);
    let sense = first.good(0, 252, &REQUEST_SENSE, &[], "REQUEST SENSE again");
    assert_eq!((sense[2], sense[12]), (0x00, 0x00));

    first.expect_power_on(2);
    first.expect_change(2);
    assert_eq!(
        first.refused(2, 0, &TEST_UNIT_READY, &[]),
        (NOT_READY, 0x3A),
        "the conditions have gone, so the unbound LUN answers"
    );

    second.hears_of_the_change_once(1);
    let data = second.good(1, 64, &REPORT_WELL_KNOWN_LUNS, &[], "well known LUs");
    assert_eq!(data[..4], 0u32.to_be_bytes());
    second.expect_change(0);
    assert_eq!(second.report_luns(1), [0, 1, 2]);
    second.good(0, 0, &TEST_UNIT_READY, &[], "REPORT LUNS cleared it");
    second.expect_power_on(2);
    assert_eq!(
        second.refused(2, 0, &TEST_UNIT_READY, &[]),
        (NOT_READY, 0x3A),
        "and on every LUN, while POWER ON OCCURRED was left"
    );

    let mut late = session_with_power_on(live.port);
    for lun in [0, 1, 2] {
        late.expect_power_on(lun);
    }
    late.good(0, 0, &TEST_UNIT_READY, &[], "heard once");
    late.good(1, 0, &TEST_UNIT_READY, &[], "heard once");
    assert_eq!(
        late.refused(2, 0, &TEST_UNIT_READY, &[]),
        (NOT_READY, 0x3A),
        "heard once, so the unbound LUN answers"
    );
}

/// `lun destroy` takes the I_T_L and its conditions, and raises the condition
/// on those left. REPORT LUNS clears it, whatever LUN it is sent to.
#[test]
fn lun_destroy_during_a_session_raises_a_unit_attention() {
    let live = serve_one_raw_lun();
    for number in ["2", "3"] {
        cmd(
            &live.server,
            &["lun", "add", "--target-name", TARGET, "--number", number],
            "lun add unbound",
        );
    }
    let mut first = session(live.port);
    let mut second = session(live.port);
    cmd(
        &live.server,
        &["lun", "destroy", "--target-name", TARGET, "--number", "3"],
        "lun destroy",
    );

    assert_eq!(
        first.refused(3, 0, &TEST_UNIT_READY, &[]),
        (ILLEGAL_REQUEST, 0x25),
        "the gone LUN has no I_T_L"
    );
    first.hears_of_the_change_once(1);
    assert_eq!(first.report_luns(3), [0, 1, 2]);
    first.good(0, 0, &TEST_UNIT_READY, &[], "REPORT LUNS cleared it");

    second.hears_of_the_change_once(0);
    second.hears_of_the_change_once(1);
}

/// Every form of FORMAT UNIT that runs erases the LU, on both backends.
#[test]
fn format_unit_on_the_wire() {
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_raw_and_qcow2(&image_dir);
    let client = raw::login(live.port, &[("TargetName", TARGET)]);
    let mut initiator = Initiator::past_power_on(client);
    let block = [0xA5u8; 512];
    let zeros = [0u8; 512];

    for lun in [1, 2] {
        for (cdb, header) in [
            (&FORMAT, &[][..]),
            (&FORMAT_SHORT_HEADER, &[0u8; 4][..]),
            (&FORMAT_LONG_HEADER, &[0u8; 8][..]),
        ] {
            initiator.good(lun, 512, &WRITE_ONE, &block, "write");
            let read = initiator.good(lun, 512, &READ_ONE, &[], "read");
            assert_eq!(read, block, "lun {lun}");
            initiator.good(lun, header.len() as u32, cdb, header, "format");
            let read = initiator.good(lun, 512, &READ_ONE, &[], "read after format");
            assert_eq!(read, zeros, "lun {lun} header {}", header.len());
        }
    }

    initiator.good(1, 512, &WRITE_ONE, &block, "write");
    assert_eq!(
        initiator.refused(1, 4, &FORMAT_SHORT_HEADER, &[0, 0, 0, 8]),
        (ILLEGAL_REQUEST, 0x26),
        "a defect list in the header"
    );
    assert_eq!(
        initiator.refused(1, 0, &[0x04, 0x01, 0, 0, 0, 0], &[]),
        (ILLEGAL_REQUEST, 0x24),
        "a defect list format"
    );
    assert_eq!(
        initiator.refused(0, 0, &FORMAT, &[]),
        (ILLEGAL_REQUEST, 0x20),
        "LUN 0 is administrative"
    );
    let read = initiator.good(1, 512, &READ_ONE, &[], "read after the refusals");
    assert_eq!(read, block, "a refused format erases nothing");

    initiator.good(1, 0, &STOP, &[], "stop");
    assert_eq!(initiator.refused(1, 0, &FORMAT, &[]), (NOT_READY, 0x04));
}

/// A FORMAT UNIT parameter list header with `IMMED=1`.
const IMMED_HEADER: [u8; 4] = [0, 0x02, 0, 0];

/// FORMAT UNIT with `IMMED=1` answers GOOD at once and runs on with no
/// Connection (ADR-0099), on both backends, thin and fully provisioned. An
/// older WRITE of another Session holds it until its Data-Out comes, so each
/// step is seen while it waits.
#[test]
fn format_unit_with_immed_runs_on_after_its_good() {
    let block = [0xA5u8; 512];
    for provisioning in ["thin", "full"] {
        let image_dir = tempfile::tempdir().expect("image tempdir");
        let live = serve_provisioned(&image_dir, provisioning);
        for lun in [1u8, 2] {
            let what = format!("{provisioning} LUN {lun}");
            let mut writer = session(live.port);
            let mut formatter = session(live.port);
            formatter.good(lun, 512, &WRITE_ONE, &block, "write");

            let itt = 0x1000 + writer.cmd_sn;
            let mut write = scsi_command(0xA0, &WRITE_ONE, itt, writer.cmd_sn);
            write[9] = lun;
            write[20..24].copy_from_slice(&512u32.to_be_bytes());
            writer.cmd_sn += 1;
            writer.client.send_raw(&write, &[], false);
            let (r2t, _) = writer.client.read();
            assert_eq!(r2t[0] & 0x3F, 0x31, "R2T");

            formatter.good(lun, 4, &FORMAT_SHORT_HEADER, &IMMED_HEADER, "IMMED");
            assert_eq!(
                formatter.refused(lun, 0, &TEST_UNIT_READY, &[]),
                (NOT_READY, 0x04),
                "{what}: the format waits for the older WRITE"
            );
            let number = lun.to_string();
            let (destroyed, output) = cmd_status(
                &live.server,
                &[
                    "lun",
                    "destroy",
                    "--target-name",
                    TARGET,
                    "--number",
                    &number,
                ],
            );
            assert!(!destroyed, "{what}: lun destroy during a format: {output}");
            assert_eq!(formatter.logout(0, 0), 0, "{what}: Logout does not wait");

            send_data_out(&mut writer.client, &r2t, itt, lun, &block, false);
            let (status, _) = writer.client.read();
            assert_eq!(status[0] & 0x3F, 0x21, "SCSI Response");
            assert_eq!(status[3], 0, "{what}: the older WRITE");
            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                let (status, sense) = writer.run(lun, 0, &TEST_UNIT_READY, &[]);
                if status == 0 {
                    break;
                }
                assert_eq!(
                    (sense[2] & 0x0F, sense[12], sense[13]),
                    (NOT_READY, 0x04, 0x04),
                    "{what}: FORMAT IN PROGRESS until it ends"
                );
                assert!(Instant::now() < deadline, "{what}: the format never ended");
                thread::sleep(Duration::from_millis(10));
            }
            let read = writer.good(lun, 512, &READ_ONE, &[], "read after the format");
            assert_eq!(read, [0u8; 512], "{what}: the format erased the WRITE");
        }
    }
}

/// Build `tests/<name>.c` against libiscsi.
fn compile_check(dir: &std::path::Path, name: &str) -> PathBuf {
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("tests/{name}.c"));
    let binary = dir.join(name);
    let mut command = Command::new("cc");
    command
        .args(["-Wall", "-Wextra", "-Werror", "-O2", "-o"])
        .arg(&binary)
        .arg(&source)
        .arg("-liscsi");
    let output = run_timeout(command, CHILD_TIMEOUT, "cc");
    assert!(
        output.status.success(),
        "cc {name}.c failed status={:?} stdout={} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    binary
}

/// A running server with a Raw File on LUN 1, a QCOW2 image on LUN 2, and one portal.
struct LiveTargetPair {
    server: Server,
    port: u16,
}

fn serve_raw_and_qcow2(image_dir: &tempfile::TempDir) -> LiveTargetPair {
    serve_provisioned(image_dir, "thin")
}

fn serve_provisioned(image_dir: &tempfile::TempDir, provisioning: &str) -> LiveTargetPair {
    serve_provisioned_sized(image_dir, provisioning, BLOCK_COUNT)
}

/// As [`serve_provisioned`], with LUNs of `blocks` logical blocks.
fn serve_provisioned_sized(
    image_dir: &tempfile::TempDir,
    provisioning: &str,
    blocks: u64,
) -> LiveTargetPair {
    serve_provisioned_target(image_dir, provisioning, blocks, &[])
}

/// As [`serve_provisioned_sized`], with `target_options` for `target add`.
fn serve_provisioned_target(
    image_dir: &tempfile::TempDir,
    provisioning: &str,
    blocks: u64,
    target_options: &[&str],
) -> LiveTargetPair {
    let spec = riscsi_qcow2::ImageSpec::empty(blocks * LOGICAL_BLOCK_SIZE);
    serve_provisioned_image(image_dir, provisioning, blocks, &spec, target_options)
}

/// As [`serve_provisioned_target`], with the QCOW2 image written from `spec`.
fn serve_provisioned_image(
    image_dir: &tempfile::TempDir,
    provisioning: &str,
    blocks: u64,
    spec: &riscsi_qcow2::ImageSpec,
    target_options: &[&str],
) -> LiveTargetPair {
    let mut server = spawn_server();
    wait_until_ready(&mut server);

    let raw = image_dir.path().join("disk.raw");
    let file = File::create(&raw).expect("create raw image");
    file.set_len(blocks * LOGICAL_BLOCK_SIZE)
        .expect("set raw image length");
    drop(file);
    let qcow = image_dir.path().join("disk.qcow2");
    riscsi_qcow2::write_image(&qcow, spec).expect("write qcow2 image");

    let raw_path = raw.to_str().expect("raw path is utf-8");
    let qcow_path = qcow.to_str().expect("qcow2 path is utf-8");
    cmd(
        &server,
        &[
            "block_device",
            "add",
            "--name",
            "disk0",
            "--path",
            raw_path,
            "--backend",
            "raw_file",
            "--provisioning",
            provisioning,
        ],
        "raw block_device add",
    );
    cmd(
        &server,
        &[
            "block_device",
            "add",
            "--name",
            "disk1",
            "--path",
            qcow_path,
            "--backend",
            "qcow2",
            "--provisioning",
            provisioning,
        ],
        "qcow2 block_device add",
    );
    cmd(
        &server,
        &["daemon", "set", "--task-queue-length", "4"],
        "daemon set",
    );
    let mut target_add = vec!["target", "add", "--name", TARGET];
    target_add.extend_from_slice(target_options);
    cmd(&server, &target_add, "target add");
    cmd(
        &server,
        &[
            "lun",
            "add",
            "--target-name",
            TARGET,
            "--number",
            "1",
            "--block-device-name",
            "disk0",
        ],
        "raw lun add",
    );
    cmd(
        &server,
        &[
            "lun",
            "add",
            "--target-name",
            TARGET,
            "--number",
            "2",
            "--block-device-name",
            "disk1",
        ],
        "qcow2 lun add",
    );
    let port = add_portal(&server);
    LiveTargetPair { server, port }
}

/// A running server with one Raw File bound to LUN 1 and one portal.
struct LiveTarget {
    server: Server,
    port: u16,
    image: PathBuf,
    _image_dir: tempfile::TempDir,
}

fn serve_one_raw_lun() -> LiveTarget {
    serve_one_raw_lun_with(&[])
}

/// As [`serve_one_raw_lun`], with more arguments for `target add`.
fn serve_one_raw_lun_with(target_args: &[&str]) -> LiveTarget {
    serve_one_raw_lun_capped(&[], target_args)
}

/// As [`serve_one_raw_lun_with`], with more arguments for `daemon set`.
fn serve_one_raw_lun_capped(daemon_args: &[&str], target_args: &[&str]) -> LiveTarget {
    serve_one_raw_lun_sized(BLOCK_COUNT, daemon_args, target_args)
}

/// As [`serve_one_raw_lun_capped`], with a LUN of `blocks` logical blocks.
fn serve_one_raw_lun_sized(blocks: u64, daemon_args: &[&str], target_args: &[&str]) -> LiveTarget {
    serve_one_raw_lun_of(blocks, &[], daemon_args, target_args)
}

/// As [`serve_one_raw_lun_sized`], with more arguments for `block_device add`.
fn serve_one_raw_lun_of(
    blocks: u64,
    device_args: &[&str],
    daemon_args: &[&str],
    target_args: &[&str],
) -> LiveTarget {
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let mut server = spawn_server();
    wait_until_ready(&mut server);

    let image = image_dir.path().join("disk.raw");
    let file = File::create(&image).expect("create image");
    file.set_len(blocks * LOGICAL_BLOCK_SIZE)
        .expect("set image length");
    drop(file);
    let image_path = image.to_str().expect("image path is utf-8");

    let mut device_add = vec![
        "block_device",
        "add",
        "--name",
        BLOCK_DEVICE,
        "--path",
        image_path,
    ];
    device_add.extend_from_slice(device_args);
    cmd(&server, &device_add, "block_device add");
    // Depth 4 keeps MaxBurstLength medium buffers and Connection PDU regions
    // inside an 8 MiB locked-memory limit. Caps are copied when the Target spawns.
    let depth = TASK_QUEUE_LENGTH.to_string();
    let mut daemon_set = vec!["daemon", "set", "--task-queue-length", &depth];
    daemon_set.extend_from_slice(daemon_args);
    cmd(&server, &daemon_set, "daemon set");
    let mut target_add = vec!["target", "add", "--name", TARGET];
    target_add.extend_from_slice(target_args);
    cmd(&server, &target_add, "target add");
    cmd(
        &server,
        &[
            "lun",
            "add",
            "--target-name",
            TARGET,
            "--number",
            "1",
            "--block-device-name",
            BLOCK_DEVICE,
        ],
        "lun add",
    );
    let port = add_portal(&server);
    LiveTarget {
        server,
        port,
        image,
        _image_dir: image_dir,
    }
}

fn require_iscsi_test_cu() {
    match Command::new("iscsi-test-cu").arg("--help").output() {
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {
            panic!("iscsi-test-cu not found on PATH; install libiscsi-bin");
        }
        Err(error) => panic!("failed to invoke iscsi-test-cu: {error}"),
    }
}

fn spawn_server() -> Server {
    spawn_server_with(Stdio::inherit(), &[])
}

/// A server whose log goes to `stderr`, with `envs` set for it.
fn spawn_server_with(stderr: Stdio, envs: &[(&str, &str)]) -> Server {
    spawn_server_as(|command| {
        command.envs(envs.iter().copied()).stderr(stderr);
    })
}

/// A server whose locked-memory limit is `bytes`, which caps the buffers its
/// Targets register.
fn spawn_server_with_memlock(bytes: u64) -> Server {
    spawn_server_as(|command| {
        let limit = libc::rlimit {
            rlim_cur: bytes,
            rlim_max: bytes,
        };
        // SAFETY: the hook runs in the child between fork and exec, and only
        // calls setrlimit, which is async-signal-safe, on a value it owns.
        unsafe {
            command.pre_exec(move || {
                if libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) == 0 {
                    Ok(())
                } else {
                    Err(io::Error::last_os_error())
                }
            });
        }
        command.stderr(Stdio::inherit());
    })
}

/// A server, with `configure` applied to its command before it spawns.
fn spawn_server_as(configure: impl FnOnce(&mut Command)) -> Server {
    let dir = tempfile::tempdir().expect("tempdir");
    let control_socket = dir.path().join("control.sock");
    let server_bin = PathBuf::from(env!("CARGO_BIN_EXE_riscsi-server"));
    let cmd_bin = server_bin.with_file_name("riscsi-cmd");
    assert!(
        cmd_bin.is_file(),
        "riscsi-cmd missing at {}; make test builds it",
        cmd_bin.display()
    );

    let mut command = Command::new(&server_bin);
    command
        .arg("--control-socket")
        .arg(&control_socket)
        .stdout(Stdio::null());
    configure(&mut command);
    let child = command
        .spawn()
        .unwrap_or_else(|error| panic!("spawn riscsi-server: {error}"));

    Server {
        child,
        control_socket,
        cmd_bin,
        _dir: dir,
    }
}

fn wait_until_ready(server: &mut Server) {
    let deadline = Instant::now() + READY_TIMEOUT;
    let mut last: Option<Output> = None;
    while Instant::now() < deadline {
        if server.control_socket.exists() {
            let mut command = Command::new(&server.cmd_bin);
            command
                .arg("--control-socket")
                .arg(&server.control_socket)
                .args(["daemon", "show"]);
            let output = run_timeout(command, Duration::from_secs(2), "riscsi-cmd daemon show");
            if output.status.success() {
                return;
            }
            last = Some(output);
        }
        match server.child.try_wait() {
            Ok(None) => {}
            Ok(Some(status)) => panic!("riscsi-server exited before ready: {status}"),
            Err(error) => panic!("riscsi-server wait: {error}"),
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("riscsi-server not ready after {READY_TIMEOUT:?}; last daemon show={last:?}");
}

fn cmd(server: &Server, args: &[&str], label: &str) -> Output {
    let mut command = Command::new(&server.cmd_bin);
    command
        .arg("--control-socket")
        .arg(&server.control_socket)
        .args(args);
    let output = run_timeout(command, CHILD_TIMEOUT, label);
    assert!(
        output.status.success(),
        "{label} failed status={:?} stdout={} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// `portal add` with port 0. The returned port is the one the server bound.
fn add_portal(server: &Server) -> u16 {
    add_portal_on(server, "127.0.0.1")
}

/// `portal add` on `address` with port 0. The returned port is the one the
/// server bound.
fn add_portal_on(server: &Server, address: &str) -> u16 {
    let output = cmd(
        server,
        &["portal", "add", "--address", address, "--port", "0"],
        "portal add",
    );
    let port = port_from_portal_add(&output.stdout);
    assert_ne!(
        port,
        0,
        "portal add reported port 0: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    port
}

/// `portal set` on the loopback portal at `port` with `args`.
fn set_portal(server: &Server, port: u16, args: &[&str]) {
    let port = port.to_string();
    let mut portal_set = vec!["portal", "set", "--address", "127.0.0.1", "--port", &port];
    portal_set.extend_from_slice(args);
    cmd(server, &portal_set, "portal set");
}

fn port_from_portal_add(stdout: &[u8]) -> u16 {
    let text = String::from_utf8_lossy(stdout);
    let key = "\"port\":";
    let start = text
        .find(key)
        .unwrap_or_else(|| panic!("portal add response has no port: {text}"))
        + key.len();
    let rest = text[start..].trim_start();
    let end = rest
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end]
        .parse()
        .unwrap_or_else(|_| panic!("portal add port is not a number: {text}"))
}

/// Run a control command that may be refused: whether it succeeded, and what
/// `riscsi-cmd` printed.
fn cmd_status(server: &Server, args: &[&str]) -> (bool, String) {
    let mut command = Command::new(&server.cmd_bin);
    command
        .arg("--control-socket")
        .arg(&server.control_socket)
        .args(args);
    let output = run_timeout(command, CHILD_TIMEOUT, "riscsi-cmd");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    (output.status.success(), format!("{stdout}{stderr}"))
}

fn join_within(handle: JoinHandle<()>, timeout: Duration, what: &str) {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let _ = sender.send(handle.join());
    });
    match receiver.recv_timeout(timeout) {
        Ok(Ok(())) => {}
        Ok(Err(payload)) => std::panic::resume_unwind(payload),
        Err(RecvTimeoutError::Timeout) => panic!("{what} timed out after {timeout:?}"),
        Err(RecvTimeoutError::Disconnected) => panic!("{what} ended before it finished"),
    }
}

fn run_timeout(mut command: Command, timeout: Duration, name: &str) -> Output {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .unwrap_or_else(|error| panic!("spawn {name}: {error}"));
    match wait_timeout(&mut child, timeout) {
        Ok(Some(_)) => child
            .wait_with_output()
            .unwrap_or_else(|error| panic!("{name} output: {error}")),
        Ok(None) => {
            let _ = child.kill();
            let output = child.wait_with_output();
            panic!("{name} timed out after {timeout:?}: {output:?}");
        }
        Err(error) => panic!("{name} wait: {error}"),
    }
}

fn wait_timeout(child: &mut Child, timeout: Duration) -> io::Result<Option<ExitStatus>> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(50));
    }
}

const LOGOUT_ITT: u32 = 0x4C4F;

impl Initiator {
    /// Send a Logout Request for `reason` and `cid`, and return its Logout
    /// Response code. Checks the tag and that no other PDU is in the way.
    fn logout(&mut self, reason: u8, cid: u16) -> u8 {
        self.logout_with(reason, cid, false)
    }

    /// As [`Self::logout`]. An immediate Request carries the next CmdSN without
    /// using it up.
    fn logout_with(&mut self, reason: u8, cid: u16, immediate: bool) -> u8 {
        let mut bhs = [0u8; 48];
        bhs[0] = if immediate { 0x46 } else { 0x06 };
        bhs[1] = 0x80 | reason;
        bhs[16..20].copy_from_slice(&LOGOUT_ITT.to_be_bytes());
        bhs[20..22].copy_from_slice(&cid.to_be_bytes());
        bhs[24..28].copy_from_slice(&self.cmd_sn.to_be_bytes());
        if !immediate {
            self.cmd_sn += 1;
        }
        self.client.send_raw(&bhs, &[], false);
        let (response, data) = self.client.read();
        assert_eq!(response[0] & 0x3F, 0x26, "Logout Response");
        assert!(data.is_empty());
        assert_eq!(response[16..20], LOGOUT_ITT.to_be_bytes());
        response[2]
    }
}

#[test]
fn logout_closes_the_session_after_the_response() {
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_provisioned(&image_dir, "full");
    // The Connection is CID 0, which only reason 1 looks at.
    for (reason, cid) in [(0, 0), (0, 7), (1, 0)] {
        let mut initiator = session(live.port);
        assert_eq!(initiator.run(1, 512, &read10(0, 1), &[]).0, 0);
        assert_eq!(initiator.logout(reason, cid), 0, "reason {reason}");
        assert!(initiator.client.at_end(), "closed after reason {reason}");
        // The Session is gone, so a new one logs in again.
        let mut again = session(live.port);
        assert_eq!(again.run(1, 512, &read10(0, 1), &[]).0, 0);
    }
}

#[test]
fn logout_of_another_cid_or_for_recovery_leaves_the_connection_open() {
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_provisioned(&image_dir, "full");
    let mut initiator = session(live.port);
    assert_eq!(initiator.logout(1, 9), 1, "CID not found");
    assert_eq!(initiator.run(1, 512, &read10(0, 1), &[]).0, 0);
    assert_eq!(initiator.logout(2, 0), 2, "recovery is not supported");
    assert_eq!(initiator.run(1, 512, &read10(0, 1), &[]).0, 0);
    assert_eq!(initiator.logout(0, 0), 0);
    assert!(initiator.client.at_end());
}

#[test]
fn an_immediate_logout_is_answered_and_closes() {
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let live = serve_provisioned(&image_dir, "full");
    let mut initiator = session(live.port);
    assert_eq!(initiator.run(1, 512, &read10(0, 1), &[]).0, 0);
    assert_eq!(initiator.logout_with(0, 0, true), 0);
    assert!(initiator.client.at_end());
}

const TEXT_ITT: u32 = 0x5445;
const OTHER_TARGET: &str = "iqn.2026-01.com.example:other";

fn text_bhs(flags: u8, ttt: u32, cmd_sn: u32, dsl: usize) -> [u8; 48] {
    let mut bhs = [0u8; 48];
    bhs[0] = 0x04;
    bhs[1] = flags;
    bhs[5..8].copy_from_slice(&(dsl as u32).to_be_bytes()[1..]);
    bhs[16..20].copy_from_slice(&TEXT_ITT.to_be_bytes());
    bhs[20..24].copy_from_slice(&ttt.to_be_bytes());
    bhs[24..28].copy_from_slice(&cmd_sn.to_be_bytes());
    bhs
}

impl Initiator {
    /// Send one Text Request with F set, and ask for each further part of the
    /// answer as RFC 7143 11.10.4 shows. Returns every Text Response.
    fn text_parts(&mut self, text: &str) -> Vec<([u8; 48], Vec<u8>)> {
        let mut request = text_bhs(0x80, 0xFFFF_FFFF, self.cmd_sn, text.len());
        let mut data = text.as_bytes().to_vec();
        let mut parts = Vec::new();
        loop {
            self.cmd_sn += 1;
            self.client.send_raw(&request, &data, false);
            let (bhs, answer) = self.client.read();
            assert_eq!(bhs[0] & 0x3F, 0x24, "Text Response, not {:#x}", bhs[0]);
            assert_eq!(bhs[16..20], TEXT_ITT.to_be_bytes());
            let last = bhs[1] & 0x80 != 0;
            let ttt = u32::from_be_bytes(bhs[20..24].try_into().unwrap());
            parts.push((bhs, answer));
            if last {
                return parts;
            }
            request = text_bhs(0x80, ttt, self.cmd_sn, 0);
            data = Vec::new();
        }
    }

    /// The whole answer to one Text Request, as the text keys it holds.
    fn text(&mut self, text: &str) -> Vec<String> {
        let answer: Vec<u8> = self
            .text_parts(text)
            .into_iter()
            .flat_map(|(_, data)| data)
            .collect();
        String::from_utf8(answer)
            .expect("utf-8 keys")
            .split('\0')
            .filter(|key| !key.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// READ(10) of `blocks` blocks from LUN 1: the size of each Data-In PDU.
    fn read_sizes(&mut self, blocks: u8) -> Vec<usize> {
        let cdb = [0x28, 0, 0, 0, 0, 0, 0, 0, blocks, 0];
        let edtl = u32::from(blocks) * LOGICAL_BLOCK_SIZE as u32;
        let mut bhs = scsi_command(0xC0, &cdb, 0x2000 + self.cmd_sn, self.cmd_sn);
        bhs[20..24].copy_from_slice(&edtl.to_be_bytes());
        self.cmd_sn += 1;
        self.client.send_raw(&bhs, &[], false);
        let mut sizes = Vec::new();
        loop {
            let (bhs, data) = self.client.read();
            assert_eq!(bhs[0] & 0x3F, 0x25, "Data-In");
            sizes.push(data.len());
            if bhs[1] & 0x01 != 0 {
                assert_eq!(bhs[3], 0, "GOOD");
                return sizes;
            }
        }
    }

    /// A command that must still work: the Connection survived.
    fn still_works(&mut self) {
        assert_eq!(
            self.run(1, 0, &[0, 0, 0, 0, 0, 0], &[]).0,
            0,
            "TEST UNIT READY"
        );
    }
}

fn add_portals(live: &LiveTarget, count: usize) -> Vec<u16> {
    let mut ports = vec![live.port];
    while ports.len() <= count {
        let port = add_portal(&live.server);
        assert!(
            !ports.contains(&port),
            "portal add reused a live port {port}"
        );
        ports.push(port);
    }
    ports.remove(0);
    ports
}

#[test]
fn send_targets_on_a_normal_session_answers_for_its_own_target_only() {
    let live = serve_one_raw_lun();
    cmd(
        &live.server,
        &["target", "add", "--name", OTHER_TARGET],
        "second target add",
    );
    let mut initiator = session(live.port);
    let own_address = format!("TargetAddress=127.0.0.1:{},1", live.port);
    let own = vec![format!("TargetName={TARGET}"), own_address.clone()];

    assert_eq!(initiator.text("SendTargets="), own, "no value");
    assert_eq!(initiator.text(&format!("SendTargets={TARGET}")), own);
    assert_eq!(initiator.text("SendTargets=All"), ["SendTargets=Reject"]);
    assert_eq!(
        initiator.text(&format!("SendTargets={OTHER_TARGET}")),
        Vec::<String>::new(),
        "another target is not this Session's"
    );
    initiator.still_works();

    // A portal added after the login is in the next answer, and gone with its
    // removal (ADR-0046).
    let port = add_portal(&live.server);
    let listed = initiator.text("SendTargets=");
    assert_eq!(listed[0], own[0]);
    let mut addresses = listed[1..].to_vec();
    addresses.sort();
    let mut expected = vec![own_address, format!("TargetAddress=127.0.0.1:{port},1")];
    expected.sort();
    assert_eq!(addresses, expected);
    cmd(
        &live.server,
        &[
            "portal",
            "destroy",
            "--address",
            "127.0.0.1",
            "--port",
            &port.to_string(),
        ],
        "portal destroy",
    );
    assert_eq!(initiator.text("SendTargets="), own);
    initiator.still_works();

    // A Target that starts after the portals exist has the list too.
    let late = "iqn.2026-01.com.example:late";
    cmd(
        &live.server,
        &["target", "add", "--name", late],
        "late target add",
    );
    let client = raw::login(live.port, &[("TargetName", late)]);
    let mut late_initiator = Initiator::past_power_on(client);
    assert_eq!(
        late_initiator.text("SendTargets="),
        [format!("TargetName={late}"), own_address_of(live.port)]
    );
}

fn own_address_of(port: u16) -> String {
    format!("TargetAddress=127.0.0.1:{port},1")
}

#[test]
fn a_long_send_targets_answer_comes_in_parts() {
    let live = serve_one_raw_lun();
    let ports = add_portals(&live, 30);
    let client = raw::login(
        live.port,
        &[("TargetName", TARGET), ("MaxRecvDataSegmentLength", "512")],
    );
    let mut initiator = Initiator::past_power_on(client);
    let parts = initiator.text_parts("SendTargets=");
    assert!(parts.len() >= 3, "parts: {}", parts.len());
    let (last, others) = parts.split_last().unwrap();
    let tag = &others[0].0[20..24];
    assert_ne!(tag, [0xFF; 4]);
    for (bhs, data) in others {
        assert_eq!(bhs[1], 0x40, "C, not F");
        assert_eq!(&bhs[20..24], tag, "one tag for the whole answer");
        assert!(data.len() <= 512);
    }
    assert_eq!(last.0[1], 0x80, "F, not C");
    assert_eq!(last.0[20..24], [0xFF; 4]);
    let whole = parts
        .iter()
        .flat_map(|(_, data)| data.clone())
        .collect::<Vec<u8>>();
    let whole = String::from_utf8(whole).expect("utf-8");
    assert!(whole.starts_with(&format!("TargetName={TARGET}\0")));
    for port in ports.iter().chain([&live.port]) {
        assert!(
            whole.contains(&format!("TargetAddress=127.0.0.1:{port},1\0")),
            "port {port}"
        );
    }
    initiator.still_works();
}

#[test]
fn a_declared_max_recv_data_segment_length_applies_to_the_next_read() {
    let live = serve_one_raw_lun();
    let mut initiator = session(live.port);
    assert_eq!(initiator.read_sizes(4), [2048], "one Data-In by default");
    assert_eq!(
        initiator.text("MaxRecvDataSegmentLength=512"),
        ["MaxRecvDataSegmentLength=8192"],
        "the Target declares what it receives"
    );
    assert_eq!(initiator.read_sizes(4), [512; 4]);
    initiator.still_works();
}

#[test]
fn keys_that_cannot_be_negotiated_in_full_feature_phase_are_refused_in_place() {
    let live = serve_one_raw_lun();
    let mut initiator = session(live.port);
    for (request, answer) in [
        ("InitialR2T=No", "InitialR2T=Reject"),
        ("HeaderDigest=None", "HeaderDigest=Reject"),
        ("MaxConnections=2", "MaxConnections=Reject"),
        ("SessionType=Discovery", "SessionType=Reject"),
        ("iSCSIProtocolLevel=1", "iSCSIProtocolLevel=Reject"),
        ("AuthMethod=None", "AuthMethod=Reject"),
        ("IFMarker=Yes", "IFMarker=Reject"),
        ("X-com.example.key=1", "X-com.example.key=NotUnderstood"),
        ("Bogus=1", "Bogus=NotUnderstood"),
        (
            "MaxRecvDataSegmentLength=100",
            "MaxRecvDataSegmentLength=Reject",
        ),
        (
            "MaxRecvDataSegmentLength=16777216",
            "MaxRecvDataSegmentLength=Reject",
        ),
    ] {
        assert_eq!(initiator.text(request), [answer], "{request}");
        initiator.still_works();
    }
    assert_eq!(initiator.read_sizes(4), [2048], "no limit was applied");
}

/// The reconnect of libiscsi after a `NotUnderstood` (ADR-0009): it drops the
/// Connection and logs in a new Session from a new ISID at a CmdSN of its
/// own. The Login Response expects that CmdSN, and an immediate Text Request
/// at it is answered.
#[test]
fn a_session_logged_in_after_a_dropped_one_expects_its_own_cmd_sn() {
    let live = serve_one_raw_lun();
    let keys = [("TargetName", TARGET)];
    let (mut dropped, response) =
        raw::try_login(live.port, &raw::InitiatorPort::fresh(), &keys, 0, 0, 7);
    raw::accepted(&response);
    let text = b"SendTargetsPlease=All\0";
    let mut request = text_bhs(0x80, u32::MAX, 7, text.len());
    request[0] |= 0x40;
    dropped.send_raw(&request, text, false);
    let (answer, data) = dropped.read();
    assert_eq!(answer[0] & 0x3F, 0x24, "Text Response");
    assert_eq!(data, b"SendTargetsPlease=NotUnderstood\0");
    drop(dropped);

    let cmd_sn = 0x1D2D_0F4D;
    let (mut client, response) =
        raw::try_login(live.port, &raw::InitiatorPort::fresh(), &keys, 0, 0, cmd_sn);
    raw::accepted(&response);
    assert_eq!(
        (response.exp_cmd_sn, response.max_cmd_sn),
        window_with(cmd_sn, 0),
        "the window starts at the CmdSN of the login"
    );
    let text = b"SendTargets=Alle\0";
    let mut request = text_bhs(0x80, u32::MAX, cmd_sn, text.len());
    request[0] |= 0x40;
    client.send_raw(&request, text, false);
    let (answer, data) = client.read();
    assert_eq!(answer[0] & 0x3F, 0x24, "Text Response");
    assert!(data.is_empty(), "no Target has that name");
    assert_eq!(window_of(&answer), window_with(cmd_sn, 0));
}

#[test]
fn an_expired_ping_closes_a_connection_with_an_open_text_exchange() {
    let live = serve_one_raw_lun();
    set_portal(
        &live.server,
        live.port,
        &["--nop-idle-interval", "1", "--nop-response-timeout", "1"],
    );
    add_portals(&live, 30);
    let mut client = raw::login(
        live.port,
        &[("TargetName", TARGET), ("MaxRecvDataSegmentLength", "512")],
    );
    client.send_raw(
        &text_bhs(0x80, 0xFFFF_FFFF, 0, 13),
        b"SendTargets=\0",
        false,
    );
    let (first, _) = client.read();
    assert_eq!(first[0] & 0x3F, 0x24);
    assert_eq!(first[1], 0x40, "the exchange is open");
    // The initiator now goes quiet. The Target pings, and closes when the
    // ping goes unanswered.
    let (ping, _) = client.read();
    assert_eq!(ping[0] & 0x3F, 0x20, "NOP-In");
    assert!(client.at_end(), "the Connection closed");
}

/// Each Connection pings with the NOP-In settings of the portal it was
/// accepted through (ADR-0148). Both log in to the same Target at once: the
/// one through the pinging portal is pinged and closed, while the other,
/// idle as long, has had no ping when it pings the Target itself.
#[test]
fn each_connection_pings_with_the_settings_of_its_portal() {
    let live = serve_one_raw_lun();
    set_portal(
        &live.server,
        live.port,
        &["--nop-idle-interval", "1", "--nop-response-timeout", "1"],
    );
    let [quiet_port] = add_portals(&live, 1)[..] else {
        panic!("one more portal");
    };
    let session_keys = [("TargetName", TARGET)];
    let mut pinged = raw::login(live.port, &session_keys);
    let mut quiet = raw::login(quiet_port, &session_keys);

    let (nop_in, _) = pinged.read();
    assert_eq!(nop_in[0] & 0x3F, 0x20, "NOP-In");
    assert_eq!(nop_in[16..20], [0xFF; 4], "a ping of the Target's own");
    assert!(pinged.at_end(), "the unanswered ping closed the Connection");

    ping(&mut quiet, 0);
}

/// A Session on a portal that pings after 1 quiet second and waits 1 second
/// for the answer.
fn pinged_session(live: &LiveTarget) -> raw::DigestClient {
    set_portal(
        &live.server,
        live.port,
        &["--nop-idle-interval", "1", "--nop-response-timeout", "1"],
    );
    raw_session(live.port)
}

/// The Target's ping, which closes the Connection when it goes unanswered.
fn read_last_ping(client: &mut raw::DigestClient) {
    let (ping, _) = client.read();
    assert_eq!(ping[0] & 0x3F, 0x20, "NOP-In");
    assert_eq!(ping[16..20], [0xFF; 4], "a ping of the Target's own");
    assert!(client.at_end(), "the unanswered ping closed the Connection");
}

/// Wait until the Target lists no Session.
fn no_session_listed(live: &LiveTarget, what: &str) {
    session_list_until(live, what, <[serde_json::Value]>::is_empty);
}

/// How a test initiator stops, given a NOP-Out that carries 100 bytes.
type StopMidPdu = fn(&mut raw::DigestClient, &[u8; 48]);

/// An initiator that stops partway through a PDU, or after an R2T, leaves
/// the Connection quiet. Its ping goes unanswered, the Connection closes, and
/// its Session leaves `session list` (ADR-0148).
#[test]
fn a_ping_ends_a_session_whose_initiator_stops_mid_pdu() {
    let mut segment = ping_bhs(0);
    segment[5..8].copy_from_slice(&[0, 0, 100]);
    let cases: [(&str, StopMidPdu); 3] = [
        ("half a header", |client, bhs| client.send_cut(bhs, &[], 20)),
        ("part of a data segment", |client, bhs| {
            client.send_cut(bhs, &[0u8; 100], 48 + 4 + 10);
        }),
        ("no Data-Out after an R2T", |client, _| {
            let cdb = [0x2A, 0, 0, 0, 0, 0, 0, 0, 1, 0];
            client.send_raw(&scsi_command(0xA0, &cdb, 0x100, 0), &[], false);
            let (r2t, _) = client.read();
            assert_eq!(r2t[0] & 0x3F, 0x31, "R2T");
        }),
    ];
    for (what, stop) in cases {
        let live = serve_one_raw_lun();
        let mut client = pinged_session(&live);
        stop(&mut client, &segment);
        read_last_ping(&mut client);
        no_session_listed(&live, what);
    }
}

/// An initiator that stops reading leaves the Target's send unfinished. The
/// ping waits behind it, goes unanswered, and the Session leaves
/// `session list` (ADR-0148).
#[test]
fn a_ping_ends_a_session_whose_initiator_stops_reading() {
    // 32 READs of a whole burst each are 8 MiB, more than the Target's send
    // buffer and the client's locked receive buffer hold together.
    let live = serve_one_raw_lun_sized(512, &[], &[]);
    let mut client = pinged_session(&live);
    client.set_receive_buffer(4096);
    let cdb = [0x28, 0, 0, 0, 0, 0, 0, 0x02, 0x00, 0];
    for cmd_sn in 0..32 {
        let mut bhs = scsi_command(0xC0, &cdb, 0x300 + cmd_sn, cmd_sn);
        bhs[20..24].copy_from_slice(&(512 * 512u32).to_be_bytes());
        client.send_raw(&bhs, &[], false);
    }
    no_session_listed(&live, "the Session of an initiator that stopped reading");
}

const ABORT_SET_ITT: u32 = 0x5A5A;

/// ABORT TASK SET on LUN 1, marked for immediate delivery.
fn abort_set_bhs(cmd_sn: u32, exp_stat_sn: u32) -> [u8; 48] {
    let mut bhs = [0u8; 48];
    bhs[0] = 0x42;
    bhs[1] = 0x82;
    bhs[9] = 1;
    bhs[16..20].copy_from_slice(&ABORT_SET_ITT.to_be_bytes());
    bhs[20..24].copy_from_slice(&u32::MAX.to_be_bytes());
    bhs[24..28].copy_from_slice(&cmd_sn.to_be_bytes());
    bhs[28..32].copy_from_slice(&exp_stat_sn.to_be_bytes());
    bhs
}

fn stat_sn_of(bhs: &[u8; 48]) -> u32 {
    u32::from_be_bytes(bhs[24..28].try_into().unwrap())
}

/// READ one block of LUN 1. Returns the StatSN of its status, and the block.
fn read_one(client: &mut raw::DigestClient, cmd_sn: u32, exp_stat_sn: u32) -> (u32, Vec<u8>) {
    send_read_one(client, cmd_sn, exp_stat_sn);
    read_status(client)
}

fn send_read_one(client: &mut raw::DigestClient, cmd_sn: u32, exp_stat_sn: u32) {
    let mut bhs = scsi_command(0xC0, &read10(0, 1), 0x2000 + cmd_sn, cmd_sn);
    bhs[28..32].copy_from_slice(&exp_stat_sn.to_be_bytes());
    client.send_raw(&bhs, &[], false);
}

fn read_status(client: &mut raw::DigestClient) -> (u32, Vec<u8>) {
    let (bhs, data) = client.read();
    assert_eq!(bhs[0] & 0x3F, 0x25, "Data-In");
    assert_eq!(bhs[1] & 0x01, 0x01, "with status");
    assert_eq!(bhs[3], 0, "GOOD");
    (stat_sn_of(&bhs), data)
}

/// Read the NOP-In that solicits an acknowledgement, and answer it, or leave
/// it unanswered with `None`. Returns the StatSN it carries.
fn solicit(client: &mut raw::DigestClient, answer: Option<(u32, u32)>) -> u32 {
    let (nop_in, data) = client.read();
    assert_eq!(nop_in[0] & 0x3F, 0x20, "NOP-In");
    assert_eq!(nop_in[16..20], [0xFF; 4], "not an answer to anything");
    assert_ne!(nop_in[20..24], [0xFF; 4], "an answer is wanted");
    assert!(data.is_empty());
    if let Some((cmd_sn, exp_stat_sn)) = answer {
        let mut nop_out = [0u8; 48];
        nop_out[0] = 0x40;
        nop_out[1] = 0x80;
        nop_out[16..20].copy_from_slice(&[0xFF; 4]);
        nop_out[20..24].copy_from_slice(&nop_in[20..24]);
        nop_out[24..28].copy_from_slice(&cmd_sn.to_be_bytes());
        nop_out[28..32].copy_from_slice(&exp_stat_sn.to_be_bytes());
        client.send_raw(&nop_out, &[], false);
    }
    stat_sn_of(&nop_in)
}

/// Read the response to ABORT TASK SET. Returns its code and StatSN.
fn abort_set_response(client: &mut raw::DigestClient) -> (u8, u32) {
    let (bhs, _) = client.read();
    assert_eq!(bhs[0] & 0x3F, 0x22, "Task Management Function Response");
    assert_eq!(bhs[16..20], ABORT_SET_ITT.to_be_bytes());
    (bhs[2], stat_sn_of(&bhs))
}

/// The Connection's status is out and unacknowledged, so the response waits and
/// the Target asks with pings off. The fence then holds the next status until
/// the response itself is acknowledged, though the initiator sends only a READ.
#[test]
fn abort_task_set_waits_on_exp_stat_sn_on_the_wire() {
    let live = serve_one_raw_lun();
    let mut client = raw_session(live.port);
    let (status, _) = read_one(&mut client, 0, 0);
    client.send_raw(&abort_set_bhs(1, status), &[], false);
    let next = status.wrapping_add(1);
    assert_eq!(solicit(&mut client, Some((1, next))), next);
    assert_eq!(abort_set_response(&mut client), (0, next));
    send_read_one(&mut client, 1, next);
    let after = next.wrapping_add(1);
    assert_eq!(solicit(&mut client, Some((2, after))), after, "fenced");
    assert_eq!(read_status(&mut client).0, after);
}

#[test]
fn an_unanswered_solicit_closes_the_connection_on_the_wire() {
    let live = serve_one_raw_lun();
    set_portal(&live.server, live.port, &["--nop-response-timeout", "1"]);
    let mut client = raw_session(live.port);
    let (status, _) = read_one(&mut client, 0, 0);
    client.send_raw(&abort_set_bhs(1, status), &[], false);
    solicit(&mut client, None);
    assert!(client.at_end(), "the Connection closed");
}

/// The WRITE is in `Collecting`. The function waits for the initiator to end
/// its sequence, which it does early, and the sequence writes nothing.
#[test]
fn abort_task_set_of_a_collecting_write_on_the_wire() {
    let live = serve_one_raw_lun();
    let mut client = raw_session(live.port);
    let block = vec![0x11u8; LOGICAL_BLOCK_SIZE as usize];
    write_one_block(&mut client, 0, &block, false);
    let (status, _) = client.read();
    assert_eq!(status[3], 0, "GOOD");
    let acknowledged = stat_sn_of(&status).wrapping_add(1);

    let itt = 0x300;
    let cdb = [0x2A, 0, 0, 0, 0, 0, 0, 0, 2, 0];
    let mut write = scsi_command(0xA0, &cdb, itt, 1);
    write[20..24].copy_from_slice(&(2 * LOGICAL_BLOCK_SIZE as u32).to_be_bytes());
    client.send_raw(&write, &[], false);
    let (r2t, _) = client.read();
    assert_eq!(r2t[0] & 0x3F, 0x31, "R2T");
    client.send_raw(&abort_set_bhs(2, acknowledged), &[], false);
    let other = vec![0x5Au8; LOGICAL_BLOCK_SIZE as usize];
    send_data_out(&mut client, &r2t, itt, 1, &other, false);
    assert_eq!(abort_set_response(&mut client), (0, acknowledged));

    let (_, read_back) = read_one(&mut client, 2, acknowledged.wrapping_add(1));
    assert_eq!(read_back, block, "the aborted WRITE changed nothing");
}

/// A task of another Session on the LU is not in the set (SAM-3 7.3).
#[test]
fn abort_task_set_leaves_another_session_alone_on_the_wire() {
    let live = serve_one_raw_lun();
    let mut issuer = raw_session(live.port);
    let mut other = raw_session(live.port);
    let itt = 0x300;
    let cdb = [0x2A, 0, 0, 0, 0, 0, 0, 0, 1, 0];
    other.send_raw(&scsi_command(0xA0, &cdb, itt, 0), &[], false);
    let (r2t, _) = other.read();
    assert_eq!(r2t[0] & 0x3F, 0x31, "R2T");
    issuer.send_raw(&abort_set_bhs(0, 0), &[], false);
    assert_eq!(abort_set_response(&mut issuer).0, 0);
    let block = vec![0x5Au8; LOGICAL_BLOCK_SIZE as usize];
    send_data_out(&mut other, &r2t, itt, 1, &block, false);
    let (status, _) = other.read();
    assert_eq!(status[0] & 0x3F, 0x21, "SCSI Response");
    assert_eq!(status[3], 0, "GOOD");
    let (_, read_back) = read_one(&mut other, 1, stat_sn_of(&status).wrapping_add(1));
    assert_eq!(read_back, block);
}

/// RFC 7143 11.5.1 speaks of Text Response tags only for those related to the
/// affected task set. No Text exchange here belongs to an LU, so an open one
/// goes on, and a Text Request is answered while the response is held.
#[test]
fn text_exchanges_do_not_notice_abort_task_set() {
    let live = serve_one_raw_lun();
    add_portals(&live, 30);
    let mut client = raw::login(
        live.port,
        &[("TargetName", TARGET), ("MaxRecvDataSegmentLength", "512")],
    );
    let text = b"SendTargets=\0";
    client.send_raw(&text_bhs(0x80, u32::MAX, 0, text.len()), text, false);
    let (first, _) = client.read();
    assert_eq!(first[1], 0x40, "the exchange is open");
    let acknowledged = stat_sn_of(&first).wrapping_add(1);
    client.send_raw(&abort_set_bhs(1, acknowledged), &[], false);
    assert_eq!(abort_set_response(&mut client), (0, acknowledged));

    let tag = u32::from_be_bytes(first[20..24].try_into().unwrap());
    client.send_raw(&text_bhs(0x80, tag, 1, 0), &[], false);
    let (second, data) = client.read();
    assert_eq!(second[0] & 0x3F, 0x24, "Text Response");
    assert!(!data.is_empty(), "the exchange went on");
}

#[test]
fn a_text_request_is_answered_while_the_response_is_held() {
    let live = serve_one_raw_lun();
    let mut client = raw_session(live.port);
    let (status, _) = read_one(&mut client, 0, 0);
    client.send_raw(&abort_set_bhs(1, status), &[], false);
    let next = solicit(&mut client, None);
    let text = b"SendTargets=\0";
    client.send_raw(&text_bhs(0x80, u32::MAX, 1, text.len()), text, false);
    let (answer, _) = client.read();
    assert_eq!(answer[0] & 0x3F, 0x24, "Text Response");
    assert_eq!(stat_sn_of(&answer), next);
    let mut nop_out = [0u8; 48];
    nop_out[0] = 0x40;
    nop_out[1] = 0x80;
    nop_out[16..20].copy_from_slice(&[0xFF; 4]);
    nop_out[20..24].copy_from_slice(&[0xFF; 4]);
    nop_out[24..28].copy_from_slice(&2u32.to_be_bytes());
    nop_out[28..32].copy_from_slice(&next.to_be_bytes());
    client.send_raw(&nop_out, &[], false);
    assert_eq!(abort_set_response(&mut client), (0, next.wrapping_add(1)));
}

/// CLEAR TASK SET on LUN 1, marked for immediate delivery.
fn clear_set_bhs(cmd_sn: u32, exp_stat_sn: u32) -> [u8; 48] {
    let mut bhs = abort_set_bhs(cmd_sn, exp_stat_sn);
    bhs[1] = 0x84;
    bhs
}

/// Have `other` start a WRITE of one block on LUN 1 and stop in `Collecting`.
/// Returns its tag and R2T.
fn start_write(other: &mut raw::DigestClient, cmd_sn: u32) -> (u32, [u8; 48]) {
    start_write_at(other, cmd_sn, 0)
}

/// As [`start_write`], for the block at `lba`.
fn start_write_at(other: &mut raw::DigestClient, cmd_sn: u32, lba: u8) -> (u32, [u8; 48]) {
    let itt = 0x300 + cmd_sn;
    let cdb = [0x2A, 0, 0, 0, 0, lba, 0, 0, 1, 0];
    other.send_raw(&scsi_command(0xA0, &cdb, itt, cmd_sn), &[], false);
    let (r2t, _) = other.read();
    assert_eq!(r2t[0] & 0x3F, 0x31, "R2T");
    (itt, r2t)
}

/// ExpCmdSN and MaxCmdSN of a PDU from the Target.
fn window_of(bhs: &[u8; 48]) -> (u32, u32) {
    (
        u32::from_be_bytes(bhs[28..32].try_into().unwrap()),
        u32::from_be_bytes(bhs[32..36].try_into().unwrap()),
    )
}

/// The Command window that expects `exp_cmd_sn` with `in_flight` of its
/// places taken.
fn window_with(exp_cmd_sn: u32, in_flight: u32) -> (u32, u32) {
    (exp_cmd_sn, exp_cmd_sn + TASK_QUEUE_LENGTH - 1 - in_flight)
}

/// Read the NOP-In that carries a window no status will. It asks for nothing,
/// and every place of the window is free.
fn window_update(client: &mut raw::DigestClient) {
    let (nop_in, data) = client.read();
    assert_eq!(nop_in[0] & 0x3F, 0x20, "NOP-In");
    assert_eq!(nop_in[16..24], [0xFF; 8], "no answer is wanted");
    assert!(data.is_empty());
    let (exp_cmd_sn, max_cmd_sn) = window_of(&nop_in);
    assert_eq!((exp_cmd_sn, max_cmd_sn), window_with(exp_cmd_sn, 0));
}

/// Read the CHECK CONDITION that tells of aborted tasks. Returns its StatSN.
fn commands_cleared(client: &mut raw::DigestClient) -> u32 {
    let (status, sense) = client.read();
    assert_eq!(status[0] & 0x3F, 0x21, "SCSI Response");
    assert_eq!(status[3], 0x02, "CHECK CONDITION");
    assert_eq!(sense[2 + 2] & 0x0F, 0x06, "UNIT ATTENTION");
    assert_eq!(sense[2 + 12..2 + 14], [0x2F, 0x00]);
    stat_sn_of(&status)
}

/// The function reaches another Session, unlike ABORT TASK SET. It does not wait
/// for that Session's Data-Out, whose bytes never reach the medium, and that
/// Session hears of it on its next command.
#[test]
fn clear_task_set_ends_another_session_on_the_wire() {
    let live = serve_one_raw_lun();
    let mut issuer = raw_session(live.port);
    let mut other = raw_session(live.port);
    let (itt, r2t) = start_write(&mut other, 0);
    issuer.send_raw(&clear_set_bhs(0, 0), &[], false);
    let (response, stat_sn) = abort_set_response(&mut issuer);
    assert_eq!(response, 0);
    window_update(&mut other);
    let block = vec![0x5Au8; LOGICAL_BLOCK_SIZE as usize];
    send_data_out(&mut other, &r2t, itt, 1, &block, false);
    send_read_one(&mut other, 1, 0);
    let status = commands_cleared(&mut other);
    let (_, read_back) = read_one(&mut other, 2, status.wrapping_add(1));
    assert!(
        read_back.iter().all(|byte| *byte == 0),
        "nothing was written"
    );
    // SAM-3 5.7.2: the issuer's own response was its whole notice.
    let (_, read_back) = read_one(&mut issuer, 0, stat_sn.wrapping_add(1));
    assert!(read_back.iter().all(|byte| *byte == 0));
}

/// An initiator that has not heard of the abort may still have Data-Out to send
/// behind its next command, and that must not close the Connection.
#[test]
fn data_out_behind_the_next_command_is_dropped_on_the_wire() {
    let live = serve_one_raw_lun();
    let mut issuer = raw_session(live.port);
    let mut other = raw_session(live.port);
    let (itt, r2t) = start_write(&mut other, 0);
    issuer.send_raw(&clear_set_bhs(0, 0), &[], false);
    assert_eq!(abort_set_response(&mut issuer).0, 0);
    window_update(&mut other);
    send_read_one(&mut other, 1, 0);
    let status = commands_cleared(&mut other);
    let block = vec![0x5Au8; LOGICAL_BLOCK_SIZE as usize];
    send_data_out(&mut other, &r2t, itt, 1, &block, false);
    read_one(&mut other, 2, status.wrapping_add(1));
}

/// A Session with nothing on the LU lost nothing, so it hears nothing.
#[test]
fn clear_task_set_leaves_an_idle_session_alone_on_the_wire() {
    let live = serve_one_raw_lun();
    let mut issuer = raw_session(live.port);
    let mut idle = raw_session(live.port);
    issuer.send_raw(&clear_set_bhs(0, 0), &[], false);
    assert_eq!(abort_set_response(&mut issuer).0, 0);
    read_one(&mut idle, 0, 0);
}

/// RFC 7143 4.2.3.3 e: the status that tells of the abort is fenced, so a stale
/// ExpStatSN holds the next status, and the Target asks for the acknowledgement.
#[test]
fn the_status_of_the_condition_is_fenced_on_the_wire() {
    let live = serve_one_raw_lun();
    let mut issuer = raw_session(live.port);
    let mut other = raw_session(live.port);
    start_write(&mut other, 0);
    issuer.send_raw(&clear_set_bhs(0, 0), &[], false);
    assert_eq!(abort_set_response(&mut issuer).0, 0);
    window_update(&mut other);
    send_read_one(&mut other, 1, 0);
    let status = commands_cleared(&mut other);
    send_read_one(&mut other, 2, status);
    let next = status.wrapping_add(1);
    assert_eq!(solicit(&mut other, Some((3, next))), next, "fenced");
    assert_eq!(read_status(&mut other).0, next);
}

/// That wait closes only the Connection that owes the acknowledgement.
#[test]
fn an_unanswered_third_party_fence_closes_its_own_connection_on_the_wire() {
    let live = serve_one_raw_lun();
    set_portal(&live.server, live.port, &["--nop-response-timeout", "1"]);
    let mut issuer = raw_session(live.port);
    let mut other = raw_session(live.port);
    start_write(&mut other, 0);
    issuer.send_raw(&clear_set_bhs(0, 0), &[], false);
    let (response, stat_sn) = abort_set_response(&mut issuer);
    assert_eq!(response, 0);
    window_update(&mut other);
    send_read_one(&mut other, 1, 0);
    let status = commands_cleared(&mut other);
    send_read_one(&mut other, 2, status);
    solicit(&mut other, None);
    assert!(other.at_end(), "the Connection closed");
    read_one(&mut issuer, 0, stat_sn.wrapping_add(1));
}

/// Each READ races the function, so it ends with its status, or as an aborted
/// Ring operation that only a NOP-In tells of. Both Sessions go on either way:
/// the issuer's response came, and the window opened.
#[test]
fn clear_task_set_races_the_reads_of_another_session_on_the_wire() {
    const ROUNDS: u32 = 64;
    const BLOCKS: u8 = 255;
    let live = serve_one_raw_lun();
    let mut issuer = raw::login(live.port, &[("TargetName", TARGET)]);
    let mut other = raw::login(live.port, &[("TargetName", TARGET)]);
    let (mut issuer_acknowledged, mut acknowledged) = (0, 0);
    for cmd_sn in 0..ROUNDS {
        let mut read = scsi_command(0xC0, &read10(0, BLOCKS), 0x2000 + cmd_sn, cmd_sn);
        let edtl = u32::from(BLOCKS) * LOGICAL_BLOCK_SIZE as u32;
        read[20..24].copy_from_slice(&edtl.to_be_bytes());
        read[28..32].copy_from_slice(&u32::to_be_bytes(acknowledged));
        other.send_raw(&read, &[], false);
        issuer.send_raw(&clear_set_bhs(0, issuer_acknowledged), &[], false);
        let (response, stat_sn) = abort_set_response(&mut issuer);
        assert_eq!(response, 0);
        issuer_acknowledged = stat_sn.wrapping_add(1);
        loop {
            let (bhs, _) = other.read();
            match bhs[0] & 0x3F {
                0x25 if bhs[1] & 0x01 == 0 => {}
                0x25 | 0x21 => {
                    acknowledged = stat_sn_of(&bhs).wrapping_add(1);
                    break;
                }
                0x20 => {
                    assert_eq!(bhs[16..24], [0xFF; 8], "no answer is wanted");
                    break;
                }
                opcode => panic!("opcode {opcode:#x}"),
            }
        }
    }
}

/// LOGICAL UNIT RESET of LUN 1, marked for immediate delivery.
fn lu_reset_bhs(cmd_sn: u32, exp_stat_sn: u32) -> [u8; 48] {
    let mut bhs = abort_set_bhs(cmd_sn, exp_stat_sn);
    bhs[1] = 0x85;
    bhs
}

/// Read the CHECK CONDITION that reports BUS DEVICE RESET FUNCTION OCCURRED.
/// Returns its StatSN.
fn reset_occurred(client: &mut raw::DigestClient) -> u32 {
    let (status, sense) = client.read();
    assert_eq!(status[0] & 0x3F, 0x21, "SCSI Response");
    assert_eq!(status[3], 0x02, "CHECK CONDITION");
    assert_eq!(sense[2 + 2] & 0x0F, 0x06, "UNIT ATTENTION");
    assert_eq!(sense[2 + 12..2 + 14], [0x29, 0x03]);
    stat_sn_of(&status)
}

/// The reset ends another Session's write without waiting for its Data-Out,
/// and that Session hears of it by the reset condition alone, behind a fence
/// (RFC 7143 4.2.3.3 e).
#[test]
fn logical_unit_reset_ends_another_session_on_the_wire() {
    let live = serve_one_raw_lun();
    let mut issuer = raw_session(live.port);
    let mut other = raw_session(live.port);
    let (itt, r2t) = start_write(&mut other, 0);
    issuer.send_raw(&lu_reset_bhs(0, 0), &[], false);
    assert_eq!(abort_set_response(&mut issuer).0, 0);
    window_update(&mut other);
    let block = vec![0x5Au8; LOGICAL_BLOCK_SIZE as usize];
    send_data_out(&mut other, &r2t, itt, 1, &block, false);
    send_read_one(&mut other, 1, 0);
    let status = reset_occurred(&mut other);
    send_read_one(&mut other, 2, status);
    let next = status.wrapping_add(1);
    assert_eq!(solicit(&mut other, Some((3, next))), next, "fenced");
    let (_, read_back) = read_status(&mut other);
    assert!(
        read_back.iter().all(|byte| *byte == 0),
        "nothing was written"
    );
}

/// Every I_T_L of the LU hears of the reset: the issuer on its next command,
/// and a Session that had nothing on the LU, which CLEAR TASK SET leaves alone.
#[test]
fn logical_unit_reset_reaches_the_issuer_and_an_idle_session_on_the_wire() {
    let live = serve_one_raw_lun();
    let mut issuer = raw_session(live.port);
    let mut idle = raw_session(live.port);
    // Login answers before the Target thread holds the Session, and a reset
    // reaches only the Sessions it holds. This READ ends before the reset.
    read_one(&mut idle, 0, 0);
    issuer.send_raw(&lu_reset_bhs(0, 0), &[], false);
    let (response, stat_sn) = abort_set_response(&mut issuer);
    assert_eq!(response, 0);
    send_read_one(&mut issuer, 0, stat_sn.wrapping_add(1));
    let status = reset_occurred(&mut issuer);
    read_one(&mut issuer, 1, status.wrapping_add(1));
    send_read_one(&mut idle, 1, 0);
    let status = reset_occurred(&mut idle);
    read_one(&mut idle, 2, status.wrapping_add(1));
}

/// SBC-4 5.14 d: the reset ends another Session's prevention, so `lun destroy`
/// goes through, and a stopped LU stays stopped (ADR-0086).
#[test]
fn logical_unit_reset_ends_a_prevention_and_keeps_a_stop_on_the_wire() {
    let live = serve_one_raw_lun();
    let client = raw::login(live.port, &[("TargetName", TARGET)]);
    let mut initiator = Initiator::past_power_on(client);
    let destroy = || {
        cmd_status(
            &live.server,
            &["lun", "destroy", "--target-name", TARGET, "--number", "1"],
        )
    };
    initiator.good(1, 0, &PREVENT, &[], "prevent");
    initiator.good(1, 0, &STOP, &[], "stop");
    let (succeeded, output) = destroy();
    assert!(!succeeded, "prevented: {output}");

    let mut issuer = raw::login(live.port, &[("TargetName", TARGET)]);
    issuer.send_raw(&lu_reset_bhs(0, 0), &[], false);
    assert_eq!(abort_set_response(&mut issuer).0, 0);
    assert_eq!(
        initiator.refused(1, 0, &TEST_UNIT_READY, &[]),
        (UNIT_ATTENTION, 0x29),
        "the reset"
    );
    assert_eq!(
        initiator.refused(1, 0, &TEST_UNIT_READY, &[]),
        (NOT_READY, 0x04),
        "still stopped"
    );
    let (succeeded, output) = destroy();
    assert!(succeeded, "no prevention is left: {output}");
}

/// TARGET WARM RESET, marked for immediate delivery. Its LUN field is
/// reserved (RFC 7143 11.5.3).
fn warm_reset_bhs(cmd_sn: u32, exp_stat_sn: u32) -> [u8; 48] {
    let mut bhs = abort_set_bhs(cmd_sn, exp_stat_sn);
    bhs[1] = 0x86;
    bhs
}

/// TARGET WARM RESET ends another Session's write as LOGICAL UNIT RESET
/// does, and that Session hears of it behind a fence (ADR-0095).
#[test]
fn target_warm_reset_ends_another_session_on_the_wire() {
    let live = serve_one_raw_lun();
    let mut issuer = raw_session(live.port);
    let mut other = raw_session(live.port);
    let (itt, r2t) = start_write(&mut other, 0);
    issuer.send_raw(&warm_reset_bhs(0, 0), &[], false);
    assert_eq!(abort_set_response(&mut issuer).0, 0);
    window_update(&mut other);
    send_data_out(&mut other, &r2t, itt, 1, &block_of(0x5A), false);
    send_read_one(&mut other, 1, 0);
    let status = reset_occurred(&mut other);
    send_read_one(&mut other, 2, status);
    let next = status.wrapping_add(1);
    assert_eq!(solicit(&mut other, Some((3, next))), next, "fenced");
    let (_, read_back) = read_status(&mut other);
    assert_eq!(read_back, block_of(0), "nothing was written");
}

/// Every LU of the Target is reset, LUN 0 included, on every Session, and
/// the Sessions carry on. Preventions end and a stop stays, as on each LU of
/// a LOGICAL UNIT RESET (ADR-0086).
#[test]
fn target_warm_reset_reaches_every_lu_and_keeps_the_sessions_on_the_wire() {
    let live = serve_one_raw_lun();
    let client = raw::login(live.port, &[("TargetName", TARGET)]);
    let mut initiator = Initiator::past_power_on(client);
    let destroy = || {
        cmd_status(
            &live.server,
            &["lun", "destroy", "--target-name", TARGET, "--number", "1"],
        )
    };
    initiator.good(1, 0, &PREVENT, &[], "prevent");
    initiator.good(1, 0, &STOP, &[], "stop");

    let mut issuer = raw::login(live.port, &[("TargetName", TARGET)]);
    issuer.send_raw(&warm_reset_bhs(0, 0), &[], false);
    let (response, stat_sn) = abort_set_response(&mut issuer);
    assert_eq!(response, 0);
    for lun in [0, 1] {
        assert_eq!(
            initiator.refused(lun, 0, &TEST_UNIT_READY, &[]),
            (UNIT_ATTENTION, 0x29),
            "the reset on LUN {lun}"
        );
    }
    assert_eq!(
        initiator.refused(1, 0, &TEST_UNIT_READY, &[]),
        (NOT_READY, 0x04),
        "still stopped"
    );
    initiator.good(0, 0, &TEST_UNIT_READY, &[], "LUN 0 reported once");
    let (succeeded, output) = destroy();
    assert!(succeeded, "no prevention is left: {output}");

    let mut on_lun_0 = scsi_command(0x80, &TEST_UNIT_READY, 0x400, 0);
    on_lun_0[9] = 0;
    on_lun_0[20..24].fill(0);
    on_lun_0[28..32].copy_from_slice(&stat_sn.wrapping_add(1).to_be_bytes());
    issuer.send_raw(&on_lun_0, &[], false);
    reset_occurred(&mut issuer);
}

/// TARGET COLD RESET, marked for immediate delivery.
fn cold_reset_bhs(cmd_sn: u32, exp_stat_sn: u32) -> [u8; 48] {
    let mut bhs = abort_set_bhs(cmd_sn, exp_stat_sn);
    bhs[1] = 0x87;
    bhs
}

/// TARGET COLD RESET ends every Session of its Target once its response is
/// out: the issuer's other Connection, a Session with a WRITE that waits for
/// its Data-Out, and an idle Session. A stopped LU has started, a new login
/// works and hears of POWER ON OCCURRED, and a Session of another Target
/// stays (ADR-0095, ADR-0128).
#[test]
fn target_cold_reset_ends_every_session_of_the_target_on_the_wire() {
    let live = serve_one_raw_lun_capped(&["--max-tcp-connections", "4"], &[]);
    let other_target = "iqn.2026-01.com.example:other";
    cmd(
        &live.server,
        &["target", "add", "--name", other_target],
        "target add",
    );
    let client = raw::login(live.port, &[("TargetName", other_target)]);
    let mut bystander = Initiator::past_power_on(client);
    let mut writer = raw_session(live.port);
    start_write(&mut writer, 0);
    let mut initiator = session(live.port);
    initiator.good(1, 0, &STOP, &[], "stop");

    let port = raw::InitiatorPort::fresh();
    let keys = [("TargetName", TARGET), ("MaxConnections", "2")];
    let (mut issuer, response) = raw::try_login(live.port, &port, &keys, 0, 0, 0);
    raw::accepted(&response);
    let keys = [("TargetName", TARGET)];
    let (mut sibling, joined) = raw::try_login(live.port, &port, &keys, response.tsih, 1, 0);
    raw::accepted(&joined);

    issuer.send_raw(&cold_reset_bhs(0, 0), &[], false);
    assert_eq!(abort_set_response(&mut issuer).0, 0, "Function complete");
    assert!(issuer.at_end(), "the issuer closed");
    assert!(sibling.at_end(), "its other Connection closed");
    assert!(writer.at_end(), "the Session with a WRITE closed");
    assert!(initiator.client.at_end(), "the idle Session closed");

    // A login after it is a new I_T nexus (ADR-0128).
    let mut again = session_with_power_on(live.port);
    again.expect_power_on(1);
    again.good(1, 0, &TEST_UNIT_READY, &[], "started");
    bystander.good(0, 0, &TEST_UNIT_READY, &[], "the other Target");
}

// Several commands of one Session at once (ADR-0091, ADR-0092, ADR-0093).

const ORDERED: u8 = 0x02;
const HEAD_OF_QUEUE: u8 = 0x03;
const PING_ITT: u32 = 0x5049;

/// An immediate NOP-Out that asks for a NOP-In.
fn ping_bhs(cmd_sn: u32) -> [u8; 48] {
    let mut bhs = [0u8; 48];
    bhs[0] = 0x40;
    bhs[1] = 0x80;
    bhs[16..20].copy_from_slice(&PING_ITT.to_be_bytes());
    bhs[20..24].copy_from_slice(&[0xFF; 4]);
    bhs[24..28].copy_from_slice(&cmd_sn.to_be_bytes());
    bhs
}

/// Ping, and read the NOP-In that answers. The Target took what was sent
/// before the ping, and a command among it that waits has sent nothing.
fn ping(client: &mut raw::DigestClient, cmd_sn: u32) -> [u8; 48] {
    client.send_raw(&ping_bhs(cmd_sn), &[], false);
    let (nop_in, _) = client.read();
    assert_eq!(nop_in[0] & 0x3F, 0x20, "NOP-In");
    assert_eq!(nop_in[16..20], PING_ITT.to_be_bytes(), "the ping's answer");
    nop_in
}

/// READ one block at `lba` of LUN 1 with a Task attribute, tagged by CmdSN.
fn send_read_at(client: &mut raw::DigestClient, cmd_sn: u32, lba: u8, attribute: u8) {
    let read = scsi_command(0xC0 | attribute, &read10(lba, 1), 0x2000 + cmd_sn, cmd_sn);
    client.send_raw(&read, &[], false);
}

/// TEST UNIT READY on LUN 1, acknowledging statuses below `exp_stat_sn`.
fn send_ready_check(client: &mut raw::DigestClient, itt: u32, cmd_sn: u32, exp_stat_sn: u32) {
    let mut bhs = scsi_command(0x80, &TEST_UNIT_READY, itt, cmd_sn);
    bhs[20..24].copy_from_slice(&[0; 4]);
    bhs[28..32].copy_from_slice(&exp_stat_sn.to_be_bytes());
    client.send_raw(&bhs, &[], false);
}

/// Read the SCSI Response of a command that moved no data in.
fn read_response(client: &mut raw::DigestClient) -> [u8; 48] {
    let (bhs, _) = client.read();
    assert_eq!(bhs[0] & 0x3F, 0x21, "SCSI Response");
    bhs
}

fn tag_of(bhs: &[u8; 48]) -> u32 {
    u32::from_be_bytes(bhs[16..20].try_into().unwrap())
}

/// Read a GOOD SCSI Response, and return its tag.
fn good_tag(client: &mut raw::DigestClient) -> u32 {
    let status = read_response(client);
    assert_eq!(status[3], 0, "GOOD");
    tag_of(&status)
}

/// One block filled with `byte`.
fn block_of(byte: u8) -> Vec<u8> {
    vec![byte; LOGICAL_BLOCK_SIZE as usize]
}

/// Read the block at each of `lbas` with a new Session, which waits for no
/// command of another one.
fn blocks_at(port: u16, lbas: &[u8]) -> Vec<Vec<u8>> {
    let mut reader = session(port);
    lbas.iter()
        .map(|&lba| {
            let (status, block) = reader.run(1, 512, &read10(lba, 1), &[]);
            assert_eq!(status, 0, "READ of block {lba}");
            block
        })
        .collect()
}

/// An immediate ABORT TASK on LUN 1 for the task `referenced`, whose command
/// carried `ref_cmd_sn`.
fn abort_task_bhs(referenced: u32, ref_cmd_sn: u32, cmd_sn: u32) -> [u8; 48] {
    let mut bhs = abort_set_bhs(cmd_sn, 0);
    bhs[1] = 0x81;
    bhs[20..24].copy_from_slice(&referenced.to_be_bytes());
    bhs[32..36].copy_from_slice(&ref_cmd_sn.to_be_bytes());
    bhs
}

/// The Command window holds more than one command, so a READ runs and ends
/// while an older WRITE of its Connection still waits for its Data-Out.
#[test]
fn a_read_ends_while_an_older_write_waits_for_its_data_out() {
    let live = serve_one_raw_lun();
    let mut client = raw_session(live.port);
    let (itt, r2t) = start_write_at(&mut client, 0, 0);
    assert_eq!(window_of(&r2t), window_with(1, 1), "the WRITE took a place");

    send_read_at(&mut client, 1, 8, 0);
    let (data_in, read) = client.read();
    assert_eq!(data_in[0] & 0x3F, 0x25, "Data-In");
    assert_eq!((data_in[1] & 0x01, data_in[3]), (0x01, 0), "with GOOD");
    assert_eq!(read, block_of(0));
    assert_eq!(
        window_of(&data_in),
        window_with(2, 1),
        "the READ gave its place back, and the WRITE keeps its own"
    );

    send_data_out(&mut client, &r2t, itt, 1, &block_of(0x5A), false);
    let status = read_response(&mut client);
    assert_eq!((tag_of(&status), status[3]), (itt, 0), "the WRITE, GOOD");
    assert_eq!(window_of(&status), window_with(2, 0));
    assert_eq!(blocks_at(live.port, &[0]), [block_of(0x5A)]);
}

/// Restricted reordering: a READ behind a WRITE of its Session to the same
/// block waits for it, and returns what it wrote.
#[test]
fn a_read_waits_for_the_older_write_of_its_session_to_its_block() {
    let live = serve_one_raw_lun();
    let mut client = raw_session(live.port);
    let (itt, r2t) = start_write_at(&mut client, 0, 0);
    send_read_at(&mut client, 1, 0, 0);
    let nop_in = ping(&mut client, 2);
    assert_eq!(window_of(&nop_in), window_with(2, 2), "both are in flight");

    send_data_out(&mut client, &r2t, itt, 1, &block_of(0x5A), false);
    assert_eq!(good_tag(&mut client), itt, "the WRITE ends first");
    assert_eq!(read_status(&mut client).1, block_of(0x5A));
}

/// A SIMPLE READ does not wait for the WRITE of another Session whose data has
/// not come. An ORDERED one waits for every older task of the logical unit
/// (SAM-3 8.6.2).
#[test]
fn an_ordered_read_waits_for_the_write_of_another_session() {
    let live = serve_one_raw_lun();
    let mut writer = raw_session(live.port);
    let mut reader = raw_session(live.port);
    let (itt, r2t) = start_write_at(&mut writer, 0, 0);

    send_read_at(&mut reader, 0, 0, 0);
    assert_eq!(read_status(&mut reader).1, block_of(0), "SIMPLE went ahead");

    send_read_at(&mut reader, 1, 0, ORDERED);
    ping(&mut reader, 2);
    send_data_out(&mut writer, &r2t, itt, 1, &block_of(0x5A), false);
    assert_eq!(good_tag(&mut writer), itt);
    assert_eq!(read_status(&mut reader).1, block_of(0x5A), "ORDERED waited");
}

/// A HEAD OF QUEUE READ waits for no older task (SAM-3 8.6.3), so it reads
/// the block before the WRITE of its Session that it overlaps has its data.
#[test]
fn a_head_of_queue_read_passes_the_write_of_its_session() {
    let live = serve_one_raw_lun();
    let mut client = raw_session(live.port);
    let (itt, r2t) = start_write_at(&mut client, 0, 0);
    send_read_at(&mut client, 1, 0, HEAD_OF_QUEUE);
    assert_eq!(read_status(&mut client).1, block_of(0), "the old block");
    send_data_out(&mut client, &r2t, itt, 1, &block_of(0x5A), false);
    assert_eq!(good_tag(&mut client), itt);
    assert_eq!(blocks_at(live.port, &[0]), [block_of(0x5A)]);
}

/// Three WRITEs wait for their Data-Out. ABORT TASK ends the one it names,
/// and the other two go on.
#[test]
fn abort_task_ends_one_task_among_several() {
    let live = serve_one_raw_lun();
    let mut client = raw_session(live.port);
    let writes: Vec<_> = (0..3u8)
        .map(|lba| start_write_at(&mut client, u32::from(lba), lba))
        .collect();
    let (aborted, _) = writes[1];
    client.send_raw(&abort_task_bhs(aborted, 1, 3), &[], false);
    let (answer, _) = client.read();
    assert_eq!(answer[0] & 0x3F, 0x22, "Task Management Function Response");
    assert_eq!(answer[2], 0, "function complete");
    assert_eq!(
        window_of(&answer),
        window_with(3, 2),
        "the aborted task gave its place back"
    );

    // The Data-Out of the aborted task is dropped.
    for (itt, r2t) in &writes {
        send_data_out(&mut client, r2t, *itt, 1, &block_of(0x5A), false);
    }
    let mut ended = [good_tag(&mut client), good_tag(&mut client)];
    ended.sort_unstable();
    assert_eq!(ended, [writes[0].0, writes[2].0]);
    assert_eq!(
        blocks_at(live.port, &[0, 1, 2]),
        [block_of(0x5A), block_of(0), block_of(0x5A)]
    );
}

/// ABORT TASK SET with three WRITEs in `Collecting` waits for each sequence
/// to end, and none of them writes.
#[test]
fn abort_task_set_ends_several_tasks() {
    let live = serve_one_raw_lun();
    let mut client = raw_session(live.port);
    let writes: Vec<_> = (0..3u8)
        .map(|lba| start_write_at(&mut client, u32::from(lba), lba))
        .collect();
    client.send_raw(&abort_set_bhs(3, 0), &[], false);
    for (itt, r2t) in &writes {
        send_data_out(&mut client, r2t, *itt, 1, &block_of(0x5A), false);
    }
    let (answer, _) = client.read();
    assert_eq!(answer[0] & 0x3F, 0x22, "Task Management Function Response");
    assert_eq!(answer[2], 0, "function complete");
    assert_eq!(window_of(&answer), window_with(3, 0), "every place is free");
    send_ready_check(&mut client, 0x400, 3, stat_sn_of(&answer).wrapping_add(1));
    assert_eq!(good_tag(&mut client), 0x400);
    assert_eq!(blocks_at(live.port, &[0, 1, 2]), vec![block_of(0); 3]);
}

/// LOGICAL UNIT RESET with two WRITEs of its own Session and two of another
/// in `Collecting`. It waits for its own Session's sequences, not for the
/// other's, and nothing is written.
#[test]
fn logical_unit_reset_ends_the_tasks_of_two_sessions() {
    let live = serve_one_raw_lun();
    let mut issuer = raw_session(live.port);
    let mut other = raw_session(live.port);
    let own: Vec<_> = (0..2u8)
        .map(|lba| start_write_at(&mut issuer, u32::from(lba), lba))
        .collect();
    let theirs: Vec<_> = (0..2u8)
        .map(|lba| start_write_at(&mut other, u32::from(lba), 2 + lba))
        .collect();
    issuer.send_raw(&lu_reset_bhs(2, 0), &[], false);
    for (itt, r2t) in &own {
        send_data_out(&mut issuer, r2t, *itt, 1, &block_of(0x5A), false);
    }
    assert_eq!(abort_set_response(&mut issuer).0, 0);

    window_update(&mut other);
    for (itt, r2t) in &theirs {
        send_data_out(&mut other, r2t, *itt, 1, &block_of(0x5A), false);
    }
    send_read_one(&mut other, 2, 0);
    let status = reset_occurred(&mut other);
    let (_, read) = read_one(&mut other, 3, status.wrapping_add(1));
    assert_eq!(read, block_of(0));
    assert_eq!(
        blocks_at(live.port, &[0, 1, 2, 3])[1..],
        vec![block_of(0); 3]
    );
}

/// Each Session may send as many commands as the Target has task slots, so
/// two Sessions can overrun the task table. The command that finds no slot
/// ends with TASK SET FULL, and goes through once a slot is free.
#[test]
fn two_sessions_overrun_the_task_table() {
    let live = serve_one_raw_lun();
    let mut first = raw_session(live.port);
    let mut second = raw_session(live.port);
    let writes: Vec<_> = (0..3u8)
        .map(|lba| start_write_at(&mut first, u32::from(lba), lba))
        .collect();
    let (itt, r2t) = start_write_at(&mut second, 0, 3);
    assert_eq!(
        window_of(&r2t),
        window_with(1, 1),
        "three more by its window"
    );

    send_ready_check(&mut second, 0x400, 1, 0);
    let refused = read_response(&mut second);
    assert_eq!(
        (tag_of(&refused), refused[3]),
        (0x400, STATUS_TASK_SET_FULL),
        "no task slot is free"
    );
    assert_eq!(window_of(&refused), window_with(2, 1));

    let (first_itt, first_r2t) = writes[0];
    send_data_out(&mut first, &first_r2t, first_itt, 1, &block_of(0x5A), false);
    assert_eq!(good_tag(&mut first), first_itt);
    send_ready_check(&mut second, 0x401, 2, stat_sn_of(&refused).wrapping_add(1));
    assert_eq!(good_tag(&mut second), 0x401, "a slot is free again");
    send_data_out(&mut second, &r2t, itt, 1, &block_of(0x5A), false);
    assert_eq!(good_tag(&mut second), itt);
}

/// An immediate NOP-Out is answered whatever CmdSN it carries, and a command
/// that is not immediate is ignored outside the Command window (RFC 7143
/// 4.2.2.1).
#[test]
fn an_immediate_ping_is_taken_ahead_of_exp_cmd_sn_and_a_command_past_the_window_is_not() {
    let live = serve_one_raw_lun();
    let mut client = raw_session(live.port);
    send_ready_check(&mut client, 0x400, TASK_QUEUE_LENGTH, 0);
    let nop_in = ping(&mut client, TASK_QUEUE_LENGTH - 1);
    assert_eq!(window_of(&nop_in), window_with(0, 0), "nothing was taken");
    send_ready_check(&mut client, 0x401, 0, 0);
    assert_eq!(good_tag(&mut client), 0x401);
}

/// A command whose CmdSN lies below ExpCmdSN is ignored, and its Connection
/// stays open (RFC 7143 4.2.2.1).
#[test]
fn a_command_below_exp_cmd_sn_is_ignored_and_the_connection_stays() {
    let live = serve_one_raw_lun();
    let mut client = raw_session(live.port);
    send_ready_check(&mut client, 0x400, 0, 0);
    let status = read_response(&mut client);
    assert_eq!((status[3], tag_of(&status)), (0, 0x400), "GOOD");
    let acknowledged = stat_sn_of(&status).wrapping_add(1);
    send_ready_check(&mut client, 0x401, 0, acknowledged);
    let nop_in = ping(&mut client, 1);
    assert_eq!(window_of(&nop_in), window_with(1, 0), "nothing was taken");
    send_ready_check(&mut client, 0x402, 1, acknowledged);
    assert_eq!(good_tag(&mut client), 0x402);
}

/// A Data-Out that repeats the DataSN of the one before it, which the Target
/// took, closes the Connection with no SCSI Response (ADR-0097, RFC 7143 7.9).
#[test]
fn a_repeated_data_sn_closes_the_connection_with_no_response() {
    let live = serve_one_raw_lun();
    let mut client = raw_session(live.port);
    let itt = 0x500;
    let cdb = [0x2A, 0, 0, 0, 0, 100, 0, 0, 2, 0];
    let block_size = LOGICAL_BLOCK_SIZE as u32;
    let mut write = scsi_command(0xA0, &cdb, itt, 0);
    write[20..24].copy_from_slice(&(2 * block_size).to_be_bytes());
    client.send_raw(&write, &[], false);
    let (r2t, _) = client.read();
    assert_eq!(r2t[0] & 0x3F, 0x31, "R2T");
    let block = [0xA6u8; LOGICAL_BLOCK_SIZE as usize];
    for (offset, final_pdu) in [(0, false), (block_size, true)] {
        let mut data_out = [0u8; 48];
        data_out[0] = 0x05;
        if final_pdu {
            data_out[1] = 0x80;
        }
        data_out[5..8].copy_from_slice(&block_size.to_be_bytes()[1..]);
        data_out[9] = 1;
        data_out[16..20].copy_from_slice(&itt.to_be_bytes());
        data_out[20..24].copy_from_slice(&r2t[20..24]);
        data_out[40..44].copy_from_slice(&offset.to_be_bytes());
        client.send_raw(&data_out, &block, false);
    }
    assert!(
        client.at_end(),
        "the Connection closed with no SCSI Response"
    );
}

/// A Text Request that is not immediate takes its CmdSN behind two WRITEs in
/// flight, and is answered while they wait for their Data-Out.
#[test]
fn a_text_request_is_answered_between_commands_in_flight() {
    let live = serve_one_raw_lun();
    let mut client = raw_session(live.port);
    let writes: Vec<_> = (0..2u8)
        .map(|lba| start_write_at(&mut client, u32::from(lba), lba))
        .collect();
    let text = b"SendTargets=\0";
    client.send_raw(&text_bhs(0x80, u32::MAX, 2, text.len()), text, false);
    let (answer, data) = client.read();
    assert_eq!(answer[0] & 0x3F, 0x24, "Text Response");
    assert!(!data.is_empty());
    assert_eq!(window_of(&answer), window_with(3, 2), "it took CmdSN 2");
    for (itt, r2t) in &writes {
        send_data_out(&mut client, r2t, *itt, 1, &block_of(0x5A), false);
        assert_eq!(good_tag(&mut client), *itt);
    }
}

/// An immediate SCSI Command runs and takes no CmdSN and no place in the
/// Command window. A second one meanwhile is rejected, and commands that are
/// not immediate go on (RFC 7143 4.2.2.1, ADR-0094).
#[test]
fn an_immediate_command_runs_beside_the_command_window() {
    let live = serve_one_raw_lun();
    let mut client = raw_session(live.port);
    let mut write = scsi_command(0xA0, &WRITE10_ONE, 0x10, 0);
    write[0] |= 0x40;
    client.send_raw(&write, &[], false);
    let (r2t, _) = client.read();
    assert_eq!(r2t[0] & 0x3F, 0x31, "R2T");
    assert_eq!(window_of(&r2t), window_with(0, 0), "no CmdSN, no place");

    let mut second = scsi_command(0xC0, &READ10_ONE, 0x20, 0);
    second[0] |= 0x40;
    client.send_raw(&second, &[], false);
    let (reject, header) = client.read();
    assert_eq!(reject[0] & 0x3F, 0x3F, "Reject");
    assert_eq!(reject[2], 0x06, "too many immediate commands");
    assert_eq!(header, second, "the rejected header");
    assert_eq!(window_of(&reject), window_with(0, 0));

    send_ready_check(&mut client, 0x30, 0, 0);
    let status = read_response(&mut client);
    assert_eq!((tag_of(&status), status[3]), (0x30, 0));
    assert_eq!(window_of(&status), window_with(1, 0), "it took CmdSN 0");

    send_data_out(&mut client, &r2t, 0x10, 1, &block_of(0x5A), false);
    assert_eq!(good_tag(&mut client), 0x10);
    second[24..28].copy_from_slice(&1u32.to_be_bytes());
    client.send_raw(&second, &[], false);
    let (_, block) = read_status(&mut client);
    assert_eq!(block, block_of(0x5A), "the READ came again and ran");

    send_ready_check(&mut client, 0x40, 1, 0);
    assert_eq!(good_tag(&mut client), 0x40);
}

/// Log in a Session of two Connections. Returns the leading one and the
/// other, with no command sent.
fn two_connections(live: &LiveTarget) -> (raw::DigestClient, raw::DigestClient) {
    let initiator = raw::InitiatorPort::fresh();
    let keys = [("TargetName", TARGET), ("MaxConnections", "2")];
    let (first, response) = login_as_past_power_on(live.port, &initiator, &keys, &[1]);
    let keys = [("TargetName", TARGET)];
    let (second, joined) = raw::try_login(live.port, &initiator, &keys, response.tsih, 1, 0);
    raw::accepted(&joined);
    assert_eq!(
        (joined.exp_cmd_sn, joined.max_cmd_sn),
        window_with(0, 0),
        "the Session's window"
    );
    (first, second)
}

/// The READ with CmdSN 1 arrives before the WRITE with CmdSN 0, on another
/// Connection of the Session. It is held until the WRITE has come, runs
/// behind it, and returns what the WRITE wrote.
#[test]
fn commands_of_two_connections_run_in_cmd_sn_order() {
    let live = serve_one_raw_lun();
    let (mut first, mut second) = two_connections(&live);
    send_read_at(&mut second, 1, 0, 0);
    let nop_in = ping(&mut second, 0);
    assert_eq!(
        window_of(&nop_in),
        window_with(0, 0),
        "a held command has no CmdSN and no place yet"
    );

    let (itt, r2t) = start_write_at(&mut first, 0, 0);
    let nop_in = ping(&mut second, 2);
    assert_eq!(window_of(&nop_in), window_with(2, 2), "both were taken");
    send_data_out(&mut first, &r2t, itt, 1, &block_of(0x5A), false);
    assert_eq!(good_tag(&mut first), itt);
    assert_eq!(read_status(&mut second).1, block_of(0x5A));
}

/// A NOP-Out with the reserved ITT and the I bit clear is a format error
/// (RFC 7143 7.7, 11.18.1), so the Target closes every Connection of its
/// Session, not only the one that carried it.
#[test]
fn a_format_error_on_one_connection_closes_both_on_the_wire() {
    let live = serve_one_raw_lun();
    let (mut first, mut second) = two_connections(&live);
    let mut nop_out = [0u8; 48];
    nop_out[0] = 0x00;
    nop_out[1] = 0x80;
    nop_out[16..20].copy_from_slice(&[0xFF; 4]);
    nop_out[20..24].copy_from_slice(&[0xFF; 4]);
    second.send_raw(&nop_out, &[], false);
    assert!(second.at_end(), "the Connection with the fault closed");
    assert!(first.at_end(), "the other Connection of the Session closed");
}

/// The command with CmdSN 0 never comes. ABORT TASK with its RefCmdSN counts
/// that CmdSN as received (RFC 7143 11.6.1 b), so the command held behind it
/// runs, and a late copy of the lost one is ignored.
#[test]
fn abort_task_closes_a_cmd_sn_gap_on_the_wire() {
    let live = serve_one_raw_lun();
    let mut client = raw_session(live.port);
    send_ready_check(&mut client, 0x401, 1, 0);
    let nop_in = ping(&mut client, 0);
    assert_eq!(window_of(&nop_in), window_with(0, 0), "held");

    client.send_raw(&abort_task_bhs(0x400, 0, 2), &[], false);
    let mut answered = None;
    let mut status = None;
    let mut acknowledged = 0;
    for _ in 0..2 {
        let (bhs, _) = client.read();
        acknowledged = acknowledged.max(stat_sn_of(&bhs).wrapping_add(1));
        match bhs[0] & 0x3F {
            0x22 => answered = Some(bhs[2]),
            0x21 => status = Some(bhs),
            opcode => panic!("opcode {opcode:#x}"),
        }
    }
    assert_eq!(answered, Some(0), "function complete");
    let status = status.expect("the held command ran");
    assert_eq!((tag_of(&status), status[3]), (0x401, 0), "GOOD");
    assert_eq!(window_of(&status).0, 2, "both CmdSNs are taken");

    send_ready_check(&mut client, 0x400, 0, acknowledged);
    send_ready_check(&mut client, 0x402, 2, acknowledged);
    assert_eq!(good_tag(&mut client), 0x402, "the late copy was ignored");
}

/// An immediate ABORT TASK SET with a CmdSN ahead of ExpCmdSN waits for the
/// commands below it (RFC 7143 4.2.3.3 b). The one that then comes takes its
/// CmdSN and ends without a status: the response is its end.
#[test]
fn a_function_on_a_set_waits_for_the_commands_below_its_cmd_sn_on_the_wire() {
    let live = serve_one_raw_lun();
    let mut client = raw_session(live.port);
    client.send_raw(&abort_set_bhs(1, 0), &[], false);
    let nop_in = ping(&mut client, 1);
    assert_eq!(window_of(&nop_in), window_with(0, 0), "no response yet");

    // The function also waits until its Connection has acknowledged what it
    // was sent, which is the ping's answer.
    let acknowledged = stat_sn_of(&nop_in).wrapping_add(1);
    send_ready_check(&mut client, 0x400, 0, acknowledged);
    let mut answer = None;
    while answer.is_none() {
        let (bhs, _) = client.read();
        match bhs[0] & 0x3F {
            // The NOP-In that carries the window the command moved.
            0x20 => assert_eq!(bhs[16..24], [0xFF; 8], "no answer is wanted"),
            0x22 => answer = Some(bhs),
            opcode => panic!("opcode {opcode:#x}"),
        }
    }
    let answer = answer.expect("answered");
    assert_eq!(answer[2], 0, "function complete");
    assert_eq!(window_of(&answer), window_with(1, 0));
    send_ready_check(&mut client, 0x401, 1, stat_sn_of(&answer).wrapping_add(1));
    let status = loop {
        let (bhs, _) = client.read();
        if bhs[0] & 0x3F != 0x20 {
            break bhs;
        }
    };
    assert_eq!(status[0] & 0x3F, 0x21, "SCSI Response");
    assert_eq!((tag_of(&status), status[3]), (0x401, 0), "GOOD");
}

/// `daemon config merge` builds the server a Config directory describes,
/// sends nothing on a second run or on a conflict, and stops at a refused step.
#[test]
fn config_merge_applies_a_config_directory_once() {
    let mut server = spawn_server();
    wait_until_ready(&mut server);
    let image_dir = tempfile::tempdir().expect("image dir");
    let raw = image_dir.path().join("disk.raw");
    File::create(&raw)
        .and_then(|file| file.set_len(BLOCK_COUNT * LOGICAL_BLOCK_SIZE))
        .expect("create raw image");
    let qcow = image_dir.path().join("disk.qcow2");
    let spec = riscsi_qcow2::ImageSpec::empty(BLOCK_COUNT * LOGICAL_BLOCK_SIZE);
    riscsi_qcow2::write_image(&qcow, &spec).expect("write qcow2 image");
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|holder| holder.local_addr())
        .expect("find a free port")
        .port();
    let config_dir = image_dir.path().join("riscsi.d");
    std::fs::create_dir(&config_dir).expect("create config dir");
    write_config(
        &config_dir.join("10-devices.toml"),
        &format!(
            "[daemon]\ntask_queue_length = 8\n\
             [[block_device]]\nname = \"disk0\"\npath = {raw:?}\n\
             [[block_device]]\nname = \"disk1\"\npath = {qcow:?}\n\
             backend = \"qcow2\"\nl2_cache_size = 8192\nrefcount_cache_size = 4096\n"
        ),
    );
    write_config(
        &config_dir.join("20-target.toml"),
        &format!(
            "[[portal]]\naddress = \"127.0.0.1\"\nport = {port}\nnop_idle_interval = 5\n\
             [[target]]\nname = \"{TARGET}\"\n\
             [[lun]]\ntarget_name = \"{TARGET}\"\nnumber = 1\nblock_device_name = \"disk0\"\n\
             [[lun]]\ntarget_name = \"{TARGET}\"\nnumber = 2\nblock_device_name = \"disk1\"\n"
        ),
    );

    let first = config_merge(&server, &config_dir);
    assert!(first.status.success(), "first merge: {first:?}");
    assert_eq!(
        merge_steps(&first),
        [
            ("daemon", "set", "applied"),
            ("portal", "add", "applied"),
            ("block_device", "add", "applied"),
            ("block_device", "add", "applied"),
            ("target", "add", "applied"),
            ("lun", "add", "applied"),
            ("lun", "add", "applied"),
        ]
        .map(|(layer, op, status)| (layer.to_owned(), op.to_owned(), status.to_owned())),
    );
    let shown = cmd(
        &server,
        &["-O", "json-line", "block_device", "show", "--name", "disk1"],
        "block_device show",
    );
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).expect("show json");
    assert_eq!(shown["ok"]["l2_cache_size"], 8192, "{shown}");
    assert_eq!(shown["ok"]["refcount_cache_size"], 4096, "{shown}");

    let second = config_merge(&server, &config_dir);
    assert!(second.status.success(), "second merge: {second:?}");
    assert_eq!(merge_steps(&second), []);

    let conflict = config_dir.join("30-conflict.toml");
    write_config(
        &conflict,
        "[[block_device]]\nname = \"disk0\"\npath = \"/elsewhere\"\n\
         [[target]]\nname = \"iqn.2026-01.com.example:extra\"\n",
    );
    let refused = config_merge(&server, &config_dir);
    assert!(!refused.status.success(), "conflicting merge: {refused:?}");
    assert!(refused.stdout.is_empty(), "conflicting merge: {refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("merge sent nothing"),
        "conflicting merge: {refused:?}"
    );
    let targets = cmd(
        &server,
        &["-O", "json-line", "target", "list"],
        "target list",
    );
    assert!(
        !String::from_utf8_lossy(&targets.stdout).contains("extra"),
        "a conflicting merge added a Target"
    );
    std::fs::remove_file(&conflict).expect("remove conflict document");

    write_config(
        &config_dir.join("30-refused.toml"),
        &format!(
            "[[portal]]\naddress = \"127.0.0.1\"\nport = {port}\noperational = false\n\
             [[block_device]]\nname = \"absent\"\npath = {:?}\n\
             [[target]]\nname = \"iqn.2026-01.com.example:extra\"\n",
            image_dir.path().join("absent.raw")
        ),
    );
    let stopped = config_merge(&server, &config_dir);
    assert!(!stopped.status.success(), "refused merge: {stopped:?}");
    assert_eq!(
        merge_steps(&stopped),
        [
            ("portal", "destroy", "applied"),
            ("block_device", "add", "refused"),
            ("target", "add", "not_sent"),
        ]
        .map(|(layer, op, status)| (layer.to_owned(), op.to_owned(), status.to_owned())),
    );
    assert!(
        String::from_utf8_lossy(&stopped.stderr).contains("not_found"),
        "refused merge: {stopped:?}"
    );
}

fn write_config(path: &std::path::Path, document: &str) {
    std::fs::write(path, document)
        .unwrap_or_else(|error| panic!("write {}: {error}", path.display()));
}

fn config_merge(server: &Server, config: &std::path::Path) -> Output {
    let mut command = Command::new(&server.cmd_bin);
    command
        .arg("--control-socket")
        .arg(&server.control_socket)
        .arg("--config")
        .arg(config)
        .args(["-O", "json-line", "daemon", "config", "merge"]);
    run_timeout(command, CHILD_TIMEOUT, "daemon config merge")
}

/// The layer, op and status of each step a merge reported.
fn merge_steps(output: &Output) -> Vec<(String, String, String)> {
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("merge report is not json ({error}): {output:?}"));
    report["steps"]
        .as_array()
        .unwrap_or_else(|| panic!("merge report has no steps: {report}"))
        .iter()
        .map(|step| {
            let field = |key: &str| step[key].as_str().unwrap_or_default().to_owned();
            (field("layer"), field("op"), field("status"))
        })
        .collect()
}

/// Answer `r2t` with the share of `data` it solicits, in Data-Outs of 4 KiB,
/// DataSN from 0 and the F bit on the last.
fn send_burst(client: &mut raw::DigestClient, r2t: &[u8; 48], itt: u32, data: &[u8]) {
    let offset = u32::from_be_bytes(r2t[40..44].try_into().expect("offset")) as usize;
    let length = u32::from_be_bytes(r2t[44..48].try_into().expect("length")) as usize;
    let burst = &data[offset..offset + length];
    for (data_sn, chunk) in burst.chunks(4096).enumerate() {
        let start = offset + data_sn * 4096;
        let mut data_out = [0u8; 48];
        data_out[0] = 0x05;
        if start + chunk.len() == offset + length {
            data_out[1] = 0x80;
        }
        data_out[5..8].copy_from_slice(&(chunk.len() as u32).to_be_bytes()[1..]);
        data_out[9] = 1;
        data_out[16..20].copy_from_slice(&itt.to_be_bytes());
        data_out[20..24].copy_from_slice(&r2t[20..24]);
        data_out[36..40].copy_from_slice(&(data_sn as u32).to_be_bytes());
        data_out[40..44].copy_from_slice(&(start as u32).to_be_bytes());
        client.send_raw(&data_out, chunk, false);
    }
}

/// A Session logged in to the live Target with `MaxBurstLength=offered`,
/// and the MaxBurstLength the Target answered.
fn session_offering_max_burst(port: u16, offered: u32) -> (Initiator, u32) {
    let (client, response) = raw::try_login(
        port,
        &raw::InitiatorPort::fresh(),
        &[
            ("TargetName", TARGET),
            ("MaxBurstLength", &offered.to_string()),
        ],
        0,
        0,
        0,
    );
    raw::accepted(&response);
    let answer = TextKeys::parse(&response.data_segment).expect("login keys");
    let agreed = answer
        .lookup("MaxBurstLength")
        .expect("MaxBurstLength answered")
        .parse()
        .expect("MaxBurstLength is a number");
    (Initiator::past_power_on(client), agreed)
}

/// WRITE (10) `data` from LBA 0, answering every R2T. Returns each R2T's
/// R2TSN, Buffer Offset and Desired Data Transfer Length.
fn write_in_bursts(initiator: &mut Initiator, itt: u32, data: &[u8]) -> Vec<(u32, u32, u32)> {
    let [blocks0, blocks1] = u16::try_from(data.len() / LOGICAL_BLOCK_SIZE as usize)
        .expect("blocks fit WRITE (10)")
        .to_be_bytes();
    let cdb = [0x2A, 0, 0, 0, 0, 0, 0, blocks0, blocks1, 0];
    let mut bhs = scsi_command(0xA0, &cdb, itt, initiator.cmd_sn);
    bhs[20..24].copy_from_slice(&(data.len() as u32).to_be_bytes());
    initiator.cmd_sn += 1;
    initiator.client.send_raw(&bhs, &[], false);
    let mut r2ts = Vec::new();
    loop {
        let (pdu, _) = initiator.client.read();
        if pdu[0] & 0x3F == 0x21 {
            assert_eq!(pdu[3], 0, "WRITE GOOD");
            return r2ts;
        }
        assert_eq!(pdu[0] & 0x3F, 0x31, "R2T");
        r2ts.push((
            u32::from_be_bytes(pdu[36..40].try_into().unwrap()),
            u32::from_be_bytes(pdu[40..44].try_into().unwrap()),
            u32::from_be_bytes(pdu[44..48].try_into().unwrap()),
        ));
        send_burst(&mut initiator.client, &pdu, itt, data);
    }
}

/// READ (10) `bytes` from LBA 0. Returns the bytes and where each Data-In
/// with the F bit ends.
fn read_in_bursts(initiator: &mut Initiator, itt: u32, bytes: usize) -> (Vec<u8>, Vec<usize>) {
    let [blocks0, blocks1] = u16::try_from(bytes / LOGICAL_BLOCK_SIZE as usize)
        .expect("blocks fit READ (10)")
        .to_be_bytes();
    let cdb = [0x28, 0, 0, 0, 0, 0, 0, blocks0, blocks1, 0];
    let mut bhs = scsi_command(0xC0, &cdb, itt, initiator.cmd_sn);
    bhs[20..24].copy_from_slice(&(bytes as u32).to_be_bytes());
    initiator.cmd_sn += 1;
    initiator.client.send_raw(&bhs, &[], false);
    let mut read = Vec::new();
    let mut ends = Vec::new();
    let mut data_sn = 0;
    loop {
        let (pdu, segment) = initiator.client.read();
        assert_eq!(pdu[0] & 0x3F, 0x25, "Data-In");
        assert_eq!(
            u32::from_be_bytes(pdu[36..40].try_into().unwrap()),
            data_sn,
            "DataSN counts on"
        );
        data_sn += 1;
        read.extend_from_slice(&segment);
        if pdu[1] & 0x80 != 0 {
            ends.push(read.len());
        }
        if pdu[1] & 0x01 != 0 {
            assert_eq!(pdu[3], 0, "READ GOOD");
            return (read, ends);
        }
    }
}

fn pattern(bytes: usize) -> Vec<u8> {
    (0..bytes).map(|byte| (byte % 253) as u8).collect()
}

/// An initiator that offers a MaxBurstLength below riscsi's gets it, and a
/// WRITE and a READ longer than it move in Bursts of that size: one R2T after
/// another, and Data-In with the F bit at the end of each Burst.
#[test]
fn a_smaller_max_burst_length_splits_writes_and_reads_into_bursts() {
    const MAX_BURST: usize = 16_384;
    let live = serve_one_raw_lun();
    let (mut initiator, agreed) = session_offering_max_burst(live.port, MAX_BURST as u32);
    assert_eq!(agreed, MAX_BURST as u32);

    let data = pattern(128 * LOGICAL_BLOCK_SIZE as usize);
    let bursts = data.len() / MAX_BURST;
    let expected: Vec<_> = (0..bursts)
        .map(|burst| (burst as u32, (burst * MAX_BURST) as u32, MAX_BURST as u32))
        .collect();
    assert_eq!(write_in_bursts(&mut initiator, 0x3000, &data), expected);

    let (read, ends) = read_in_bursts(&mut initiator, 0x3001, data.len());
    assert_eq!(read, data);
    let expected: Vec<_> = (1..=bursts).map(|burst| burst * MAX_BURST).collect();
    assert_eq!(ends, expected, "the F bit ends each Burst");
    initiator.still_works();
}

/// A Target set above the default answers an offer above its setting with
/// the setting, and moves a command of that size in one Burst each way.
#[test]
fn a_targets_max_burst_length_caps_the_answer_and_sizes_one_burst() {
    const SETTING: u32 = 524_288;
    let live = serve_one_raw_lun_sized(
        u64::from(SETTING) / LOGICAL_BLOCK_SIZE,
        &[],
        &["--max-burst-length", &SETTING.to_string()],
    );
    let (mut initiator, agreed) = session_offering_max_burst(live.port, 16_777_215);
    assert_eq!(agreed, SETTING);

    let data = pattern(SETTING as usize);
    assert_eq!(
        write_in_bursts(&mut initiator, 0x3100, &data),
        vec![(0, 0, SETTING)],
        "one R2T for the whole command"
    );
    let (read, ends) = read_in_bursts(&mut initiator, 0x3101, data.len());
    assert_eq!(read, data);
    assert_eq!(ends, vec![data.len()], "one Burst of Data-In");
    initiator.still_works();
}

/// A Target set to the smallest value answers with it and refuses a command
/// larger than it, which a Target at the default accepts.
#[test]
fn a_targets_smallest_max_burst_length_refuses_a_larger_command() {
    const SETTING: u32 = 65_536;
    let live = serve_one_raw_lun_with(&["--max-burst-length", &SETTING.to_string()]);
    let (mut initiator, agreed) = session_offering_max_burst(live.port, 16_777_215);
    assert_eq!(agreed, SETTING);

    let blocks = u16::try_from(2 * u64::from(SETTING) / LOGICAL_BLOCK_SIZE).unwrap();
    let [blocks0, blocks1] = blocks.to_be_bytes();
    let cdb = [0x2A, 0, 0, 0, 0, 0, 0, blocks0, blocks1, 0];
    assert_eq!(
        initiator.refused_before_r2t(1, 2 * SETTING, &cdb),
        (ILLEGAL_REQUEST, INVALID_FIELD_IN_CDB)
    );
    let data = pattern(SETTING as usize);
    assert_eq!(
        write_in_bursts(&mut initiator, 0x3200, &data),
        vec![(0, 0, SETTING)]
    );
    initiator.still_works();
}

fn read_write16(opcode: u8, blocks: u32) -> [u8; 16] {
    let mut cdb = [0u8; 16];
    cdb[0] = opcode;
    cdb[10..14].copy_from_slice(&blocks.to_be_bytes());
    cdb
}

/// Block Limits reports the medium slot as MAXIMUM TRANSFER LENGTH, a READ, a
/// WRITE and a VERIFY of that many blocks go through, and one block more is
/// refused (ADR-0056).
#[test]
fn block_limits_report_the_transfer_limit_that_reads_and_writes_keep() {
    const LIMIT: u32 = 262_144 / LOGICAL_BLOCK_SIZE as u32;
    let live = serve_one_raw_lun_sized(2 * u64::from(LIMIT), &[], &[]);
    let mut initiator = session(live.port);

    let (status, limits) = initiator.run(1, 64, &[0x12, 0x01, 0xB0, 0, 64, 0], &[]);
    assert_eq!(status, 0, "INQUIRY GOOD");
    assert_eq!(
        limits[8..12],
        LIMIT.to_be_bytes(),
        "MAXIMUM TRANSFER LENGTH"
    );

    let data = pattern(LIMIT as usize * LOGICAL_BLOCK_SIZE as usize);
    write_in_bursts(&mut initiator, 0x3300, &data);
    let (read, _) = read_in_bursts(&mut initiator, 0x3301, data.len());
    assert_eq!(read, data, "the transfer at the limit reads back");
    let (status, moved) = initiator.run(1, 0, &read_write16(0x8F, LIMIT), &[]);
    assert_eq!(
        (status, moved.len()),
        (0, 0),
        "VERIFY (16) at the limit reads it all and sends nothing"
    );

    let past = (LIMIT + 1) * LOGICAL_BLOCK_SIZE as u32;
    let refused = (ILLEGAL_REQUEST, INVALID_FIELD_IN_CDB);
    assert_eq!(
        initiator.refused(1, past, &read_write16(0x88, LIMIT + 1), &[]),
        refused,
        "READ (16) one block past the limit"
    );
    assert_eq!(
        initiator.refused_before_r2t(1, past, &read_write16(0x8A, LIMIT + 1)),
        refused,
        "WRITE (16) one block past the limit"
    );
    assert_eq!(
        initiator.refused(1, 0, &read_write16(0x8F, LIMIT + 1), &[]),
        refused,
        "VERIFY (16) one block past the limit"
    );
    initiator.still_works();
}

/// The InitiatorName of the CHAP tests.
const CHAP_INITIATOR: &str = "iqn.2026-12.com.example:chap";

/// `riscsi-cmd` with `secret` and a line ending piped to its stdin.
fn cmd_with_secret(server: &Server, args: &[&str], secret: &str, label: &str) -> Output {
    use std::io::Write;
    let mut child = Command::new(&server.cmd_bin)
        .arg("--control-socket")
        .arg(&server.control_socket)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("spawn {label}: {error}"));
    let mut stdin = child.stdin.take().expect("stdin");
    stdin
        .write_all(format!("{secret}\n").as_bytes())
        .expect("write the secret");
    drop(stdin);
    match wait_timeout(&mut child, CHILD_TIMEOUT) {
        Ok(Some(_)) => {}
        Ok(None) => {
            let _ = child.kill();
            panic!("{label} timed out after {CHILD_TIMEOUT:?}");
        }
        Err(error) => panic!("{label} wait: {error}"),
    }
    let output = child
        .wait_with_output()
        .unwrap_or_else(|error| panic!("{label} output: {error}"));
    assert!(
        output.status.success(),
        "{label} failed status={:?} stdout={} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// `iscsi-inq` on LUN 1 as [`CHAP_INITIATOR`], with `user` (`name%secret`)
/// in the URL when given, and `envs`. Whether it got the INQUIRY data.
fn chap_inquiry(port: u16, user: Option<&str>, envs: &[(&str, &str)]) -> bool {
    let user = user.map_or(String::new(), |user| format!("{user}@"));
    let url = format!("iscsi://{user}127.0.0.1:{port}/{TARGET}/1");
    let mut inquiry = Command::new("iscsi-inq");
    inquiry
        .args(["-i", CHAP_INITIATOR, &url])
        .env_remove("LIBISCSI_CHAP_USERNAME")
        .env_remove("LIBISCSI_CHAP_PASSWORD")
        .env_remove("LIBISCSI_CHAP_TARGET_USERNAME")
        .env_remove("LIBISCSI_CHAP_TARGET_PASSWORD")
        .envs(envs.iter().copied());
    run_timeout(inquiry, CHILD_TIMEOUT, "iscsi-inq")
        .status
        .success()
}

/// An initiator with a credential logs in with CHAP and its secret only, and
/// a Target credential answers target authentication (ADR-0130). Neither
/// secret shows in `target show`.
#[test]
fn chap_logins_need_the_right_secret() {
    let live = serve_one_raw_lun_with(&["--initiator-acl", CHAP_INITIATOR]);
    assert!(
        chap_inquiry(live.port, None, &[]),
        "AuthMethod=None before a credential"
    );
    cmd_with_secret(
        &live.server,
        &[
            "target",
            "initiator-credential",
            "set",
            "--name",
            TARGET,
            "--initiator-name",
            CHAP_INITIATOR,
            "--chap-name",
            "alice",
        ],
        "alice-secret-1",
        "initiator-credential set",
    );
    assert!(chap_inquiry(live.port, Some("alice%alice-secret-1"), &[]));
    assert!(!chap_inquiry(live.port, Some("alice%wrong-secret-1"), &[]));
    assert!(!chap_inquiry(
        live.port,
        Some("mallory%alice-secret-1"),
        &[]
    ));
    assert!(!chap_inquiry(live.port, None, &[]), "None is refused");

    cmd_with_secret(
        &live.server,
        &[
            "target",
            "target-credential",
            "set",
            "--name",
            TARGET,
            "--chap-name",
            "disk",
        ],
        "target-secret-1",
        "target-credential set",
    );
    let mutual = [
        ("LIBISCSI_CHAP_TARGET_USERNAME", "disk"),
        ("LIBISCSI_CHAP_TARGET_PASSWORD", "target-secret-1"),
    ];
    assert!(chap_inquiry(
        live.port,
        Some("alice%alice-secret-1"),
        &mutual
    ));
    let forged = [
        ("LIBISCSI_CHAP_TARGET_USERNAME", "disk"),
        ("LIBISCSI_CHAP_TARGET_PASSWORD", "other-secret-1"),
    ];
    assert!(
        !chap_inquiry(live.port, Some("alice%alice-secret-1"), &forged),
        "the initiator refuses a Target that does not know its secret"
    );

    let shown = cmd(
        &live.server,
        &["-Ojson-line", "target", "show", "--name", TARGET],
        "target show",
    );
    let shown = String::from_utf8_lossy(&shown.stdout);
    assert!(
        !shown.contains("alice-secret-1") && !shown.contains("target-secret-1"),
        "{shown}"
    );
    assert!(shown.contains("\"chap_name\":\"alice\""), "{shown}");

    cmd(
        &live.server,
        &[
            "target",
            "initiator-credential",
            "clear",
            "--name",
            TARGET,
            "--initiator-name",
            CHAP_INITIATOR,
        ],
        "initiator-credential clear",
    );
    assert!(chap_inquiry(live.port, None, &[]), "None once cleared");
}

/// libiscsi's `iSCSI.iSCSICHAP` with both its InitiatorNames in the ACL,
/// each with the URL's CHAP name and secret. Each test logs in again as the
/// second name and rewrites its `CHAP_A`: `Simple` offers `5,6,7,8` and
/// expects the login to succeed, `Invalid` offers `56` and then an empty
/// list and expects each to fail (ADR-0130). Both skip unless the suite's
/// own Session agreed `CHAP_A=5`.
#[test]
fn chap_suite_negotiates_chap_a() {
    require_iscsi_test_cu();
    let second = "iqn.2026-12.com.example:chap-2";
    let acl = format!("{CHAP_INITIATOR},{second}");
    let live = serve_one_raw_lun_with(&["--initiator-acl", &acl]);
    for initiator in [CHAP_INITIATOR, second] {
        cmd_with_secret(
            &live.server,
            &[
                "target",
                "initiator-credential",
                "set",
                "--name",
                TARGET,
                "--initiator-name",
                initiator,
                "--chap-name",
                "chap-suite",
            ],
            "chap-suite-secret-1",
            "initiator-credential set",
        );
    }
    let url = format!(
        "iscsi://chap-suite%chap-suite-secret-1@127.0.0.1:{}/{TARGET}/1",
        live.port
    );
    let mut test_cu = Command::new("iscsi-test-cu");
    test_cu
        .args(["-i", CHAP_INITIATOR, "-I", second])
        .args(["--fail", "--test=iSCSI.iSCSICHAP.*", &url])
        .env_remove("LIBISCSI_CHAP_USERNAME")
        .env_remove("LIBISCSI_CHAP_PASSWORD")
        .env_remove("LIBISCSI_CHAP_TARGET_USERNAME")
        .env_remove("LIBISCSI_CHAP_TARGET_PASSWORD");
    let output = run_timeout(test_cu, CHILD_TIMEOUT, "iscsi-test-cu");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "status={:?} stdout={stdout} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_all_ran(&stdout, 2, &[]);
}

/// A Config document's CHAP credentials reach the Target through a merge,
/// which hides them in its report, and a document that others may read is
/// refused before anything is sent (ADR-0130).
#[test]
fn a_merged_config_document_sets_chap_credentials() {
    use std::os::unix::fs::PermissionsExt;
    let live = serve_one_raw_lun();
    let dir = tempfile::tempdir().expect("config tempdir");
    let config = dir.path().join("chap.toml");
    write_config(
        &config,
        &format!(
            "[[target]]\nname = \"{TARGET}\"\ninitiator_acl = [\n    \
             {{ initiator_name = \"{CHAP_INITIATOR}\", chap_name = \"alice\", \
             chap_secret = \"alice-secret-1\" }},\n]\n\
             target_credential = {{ chap_name = \"disk\", chap_secret = \"target-secret-1\" }}\n"
        ),
    );
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o644)).expect("chmod 644");
    let refused = config_merge(&live.server, &config);
    assert!(!refused.status.success(), "shared document: {refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("chmod go="),
        "{refused:?}"
    );
    assert!(
        chap_inquiry(live.port, None, &[]),
        "nothing was sent: the Target is still open"
    );

    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
    let merged = config_merge(&live.server, &config);
    assert!(merged.status.success(), "merge: {merged:?}");
    let report = String::from_utf8_lossy(&merged.stdout);
    assert!(
        !report.contains("alice-secret-1") && !report.contains("target-secret-1"),
        "{report}"
    );
    assert_eq!(
        merge_steps(&merged),
        [
            ("target", "set", "applied"),
            ("target", "set_initiator_credential", "applied"),
            ("target", "set_target_credential", "applied"),
        ]
        .map(|(layer, op, status)| (layer.to_owned(), op.to_owned(), status.to_owned())),
    );
    assert!(!chap_inquiry(live.port, None, &[]), "None is refused");
    let mutual = [
        ("LIBISCSI_CHAP_TARGET_USERNAME", "disk"),
        ("LIBISCSI_CHAP_TARGET_PASSWORD", "target-secret-1"),
    ];
    assert!(chap_inquiry(
        live.port,
        Some("alice%alice-secret-1"),
        &mutual
    ));

    let again = config_merge(&live.server, &config);
    assert!(again.status.success(), "merge again: {again:?}");
    assert_eq!(
        merge_steps(&again),
        [
            ("target", "set_initiator_credential", "applied"),
            ("target", "set_target_credential", "applied"),
        ]
        .map(|(layer, op, status)| (layer.to_owned(), op.to_owned(), status.to_owned())),
        "a secret cannot be compared, so it is sent again"
    );
}

/// One Initiator port through two Portal Groups of a Target holds two I_T
/// nexuses: two Sessions, neither of which reinstates the other, a TSIH that
/// cannot be joined through the other group, a REGISTER with ALL_TG_PT that
/// registers through both Target ports, and a Device Identification page that
/// names the Target port each command came through (ADR-0117, ADR-0138).
#[test]
fn one_initiator_port_through_two_portal_groups_is_two_i_t_nexuses() {
    let live = serve_one_raw_lun();
    let addresses = ["127.0.1.1", "127.0.2.1"].map(|address| {
        let port = add_portal_on(&live.server, address);
        std::net::SocketAddr::new(address.parse().expect("address"), port)
    });
    let groups = addresses.map(|address| {
        let tag = if address.ip().to_string() == "127.0.1.1" {
            1
        } else {
            2
        };
        format!("{tag}={address}")
    });
    cmd(
        &live.server,
        &[
            "target",
            "set",
            "--name",
            TARGET,
            "--portal-group",
            &groups[0],
            "--portal-group",
            &groups[1],
        ],
        "target set portal groups",
    );
    let port = raw::InitiatorPort::fresh();
    let keys = [("TargetName", TARGET)];
    let login = |address| {
        let (client, response) = raw::try_login_at(address, &port, &keys, 0, 0, 0);
        raw::accepted(&response);
        (client, response.tsih)
    };
    let (first_client, first_tsih) = login(addresses[0]);
    let (second_client, second_tsih) = login(addresses[1]);
    assert_ne!(first_tsih, second_tsih, "two Sessions");
    let (_refused, response) = raw::try_login_at(addresses[1], &port, &keys, first_tsih, 1, 1);
    assert_eq!(
        (response.status_class, response.status_detail),
        (0x02, 0x0A),
        "no Session of that TSIH through the other group"
    );
    let mut first = Initiator::past_power_on(first_client);
    let mut second = Initiator::past_power_on(second_client);
    first.good(1, 0, &[0; 6], &[], "the first Session is still live");

    first.good(
        1,
        24,
        &persistent_reserve_out(0),
        &register_list(0, 5, 0x04),
        "register through every Target port",
    );
    let mut descriptors = full_status_descriptor_through(5, &port, 1);
    descriptors.extend(full_status_descriptor_through(5, &port, 2));
    let mut expected = vec![0, 0, 0, 1];
    expected.extend_from_slice(&(descriptors.len() as u32).to_be_bytes());
    expected.extend_from_slice(&descriptors);
    assert_eq!(
        second.good(
            1,
            512,
            &persistent_reserve_in(0x03, 512),
            &[],
            "READ FULL STATUS"
        ),
        expected
    );

    let page = second.good(
        1,
        255,
        &[0x12, 0x01, 0x83, 0x00, 0xFF, 0x00],
        &[],
        "VPD 83h",
    );
    assert!(
        page.windows(8)
            .any(|window| window == [0x51, 0x94, 0, 4, 0, 0, 0, 2]),
        "relative target port 2: {page:02x?}"
    );
    let name = format!("{TARGET},t,0x0002");
    assert!(
        page.windows(name.len())
            .any(|window| window == name.as_bytes()),
        "target port name: {page:02x?}"
    );
}

/// Unix seconds now.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs()
}

/// Unix seconds of `YYYY-MM-DDTHH:MM:SSZ`, as `riscsi-cmd` prints a time.
fn unix_seconds_of(text: &str) -> u64 {
    let field = |range: std::ops::Range<usize>| -> i64 {
        text.get(range)
            .and_then(|digits| digits.parse().ok())
            .unwrap_or_else(|| panic!("not an RFC 3339 UTC time: {text}"))
    };
    assert_eq!(text.len(), 20, "not an RFC 3339 UTC time: {text}");
    assert!(text.ends_with('Z'), "not UTC: {text}");
    let (year, month, day) = (field(0..4), field(5..7), field(8..10));
    // Days since 1970-01-01 of a proleptic Gregorian date, from a year that
    // starts in March so that February ends it.
    let shifted = if month <= 2 { year - 1 } else { year };
    let era = shifted.div_euclid(400);
    let year_of_era = shifted - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let seconds = days * 86_400 + field(11..13) * 3600 + field(14..16) * 60 + field(17..19);
    u64::try_from(seconds).expect("after the epoch")
}

#[test]
fn unix_seconds_of_reads_rfc_3339_utc() {
    assert_eq!(unix_seconds_of("1970-01-01T00:00:00Z"), 0);
    assert_eq!(unix_seconds_of("2000-03-01T00:00:01Z"), 951_868_801);
    assert_eq!(unix_seconds_of("2027-01-15T08:00:00Z"), 1_800_000_000);
}

/// `session list` through `riscsi-cmd`: the `ok` object of its reply.
fn session_list(live: &LiveTarget) -> serde_json::Value {
    let output = cmd(
        &live.server,
        &[
            "-O",
            "json-line",
            "session",
            "list",
            "--target-name",
            TARGET,
        ],
        "session list",
    );
    let listed: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("session list json");
    listed["ok"].clone()
}

/// Poll `session list` until `settled` holds of its Sessions.
fn session_list_until(
    live: &LiveTarget,
    what: &str,
    settled: impl Fn(&[serde_json::Value]) -> bool,
) -> Vec<serde_json::Value> {
    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        let listed = session_list(live);
        let sessions = listed["sessions"].as_array().expect("sessions").clone();
        if settled(&sessions) {
            return sessions;
        }
        assert!(
            Instant::now() < deadline,
            "{what} not listed in {READY_TIMEOUT:?}: {listed}"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

/// The CIDs of a listed Session's Connections.
fn listed_cids(session: &serde_json::Value) -> Vec<u64> {
    session["connections"]
        .as_array()
        .expect("connections")
        .iter()
        .map(|connection| connection["cid"].as_u64().expect("cid"))
        .collect()
}

/// `session list` reports each Normal Session of the Target with what its
/// login agreed and its Connections with their addresses, by TSIH and CID; a
/// dropped Connection and a Logout take their rows away (ADR-0141).
#[test]
fn session_list_reports_sessions_and_connections() {
    let live = serve_one_raw_lun_capped(&["--max-tcp-connections", "3"], &[]);
    let before = unix_now();
    let first_port = raw::InitiatorPort::fresh();
    let (leading, response) = raw::try_login(
        live.port,
        &first_port,
        &[("TargetName", TARGET), ("MaxConnections", "2")],
        0,
        0,
        0,
    );
    raw::accepted(&response);
    let first_tsih = response.tsih;
    let keys = [("TargetName", TARGET)];
    let (joined, response) = raw::try_login(
        live.port,
        &first_port,
        &keys,
        first_tsih,
        1,
        response.exp_cmd_sn,
    );
    raw::accepted(&response);
    let second_port = raw::InitiatorPort::fresh();
    let (other, response) = raw::try_login(live.port, &second_port, &keys, 0, 0, 0);
    raw::accepted(&response);
    let mut other = Initiator::new(other, response.exp_cmd_sn);
    let second_tsih = response.tsih;
    let after = unix_now();

    let listed = session_list(&live);
    assert_eq!(listed["target_name"], TARGET);
    let sessions = listed["sessions"].as_array().expect("sessions");
    let tsihs: Vec<_> = sessions
        .iter()
        .map(|session| session["tsih"].as_u64().expect("tsih"))
        .collect();
    assert_eq!(tsihs, [u64::from(first_tsih), u64::from(second_tsih)]);
    let [first, second] = sessions.as_slice() else {
        panic!("two Sessions: {listed}");
    };
    assert_eq!(first["initiator_port"], port_name(&first_port), "{first}");
    assert_eq!(second["initiator_port"], port_name(&second_port));
    assert_eq!(first["tpgt"], riscsi_iscsi::DEFAULT_TARGET_PORTAL_GROUP_TAG);
    assert!(first.get("chap_name").is_none(), "AuthMethod=None: {first}");
    assert_eq!(first["ending"], false);
    assert_eq!(first["max_connections"], 2);
    assert_eq!(second["max_connections"], 1);
    assert_eq!(first["max_burst_length"], riscsi_iscsi::MAX_BURST_LENGTH);
    assert_eq!(
        first["first_burst_length"],
        riscsi_iscsi::FIRST_BURST_LENGTH
    );
    assert_eq!(first["immediate_data"], riscsi_iscsi::IMMEDIATE_DATA);
    assert_eq!(first["commands_in_flight"], 0);
    assert_eq!(first["reinstating"], 0);
    let sequence = |key: &str| u32::try_from(first[key].as_u64().expect(key)).expect(key);
    assert_eq!(
        sequence("max_cmd_sn"),
        sequence("exp_cmd_sn")
            .wrapping_sub(1)
            .wrapping_add(TASK_QUEUE_LENGTH),
        "{first}"
    );
    let logged_in_at = unix_seconds_of(first["logged_in_at"].as_str().expect("time"));
    assert!((before..=after).contains(&logged_in_at), "{first}");

    assert_eq!(listed_cids(first), [0, 1]);
    let connections = first["connections"].as_array().expect("connections");
    for (connection, client) in connections.iter().zip([&leading, &joined]) {
        assert_eq!(connection["peer"], client.local_addr().to_string());
        assert_eq!(connection["portal"], format!("127.0.0.1:{}", live.port));
        assert_eq!(connection["header_digest"], "CRC32C");
        assert_eq!(connection["data_digest"], "CRC32C");
        assert_eq!(connection["closing"], false);
        assert_eq!(connection["commands"], 0);
        assert_eq!(connection["stat_sn"], connection["exp_stat_sn"]);
        let connected_at = unix_seconds_of(connection["connected_at"].as_str().expect("time"));
        assert!(
            (logged_in_at..=after).contains(&connected_at),
            "{connection}"
        );
    }
    assert_eq!(
        connections[0]["connected_at"], first["logged_in_at"],
        "the Session's time is its Leading Connection's"
    );

    drop(joined);
    let sessions = session_list_until(&live, "the dropped CID 1 gone", |sessions| {
        sessions
            .first()
            .is_some_and(|first| listed_cids(first) == [0])
    });
    assert_eq!(sessions.len(), 2, "{sessions:?}");

    assert_eq!(other.logout(0, 0), 0, "Logout");
    let sessions = session_list_until(&live, "the logged out Session gone", |sessions| {
        sessions.len() == 1
    });
    assert_eq!(sessions[0]["tsih"], first_tsih);
    drop(leading);
}

/// `export add` serves an image as the lowest free LUN of a live Target.
/// `export destroy` refuses that LUN while an initiator holds a Registration
/// on it, and takes it and its Block Device away from a Session that is
/// logged in but idle, which then hears of the change (ADR-0149).
#[test]
fn an_export_comes_and_goes_under_a_logged_in_session() {
    let live = serve_one_raw_lun();
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let image = image_dir.path().join("export.raw");
    let mut contents = vec![0u8; (BLOCK_COUNT * LOGICAL_BLOCK_SIZE) as usize];
    contents[..512].fill(0xE5);
    std::fs::write(&image, &contents).expect("write image");
    let json = |args: &[&str], label: &str| -> serde_json::Value {
        let mut all = vec!["-O", "json-line"];
        all.extend_from_slice(args);
        let output = cmd(&live.server, &all, label);
        serde_json::from_slice(&output.stdout).expect("reply json")
    };
    let added = json(
        &[
            "export",
            "add",
            "--target-name",
            TARGET,
            "--path",
            image.to_str().expect("image path is utf-8"),
        ],
        "export add",
    );
    let name = added["ok"]["block_device"]["name"]
        .as_str()
        .unwrap_or_else(|| panic!("export add: {added}"))
        .to_owned();
    assert_eq!(added["ok"]["lun"]["number"], 2, "{added}");
    assert_eq!(added["ok"]["lun"]["block_device_name"], name.as_str());

    let mut initiator = session(live.port);
    let block = initiator.good(2, 512, &read10_at(0), &[], "read the Export");
    assert_eq!(block, contents[..512], "LUN 2 serves the exported image");
    let register = persistent_reserve_out(0);
    initiator.good(2, 24, &register, &register_list(0, 5, 0), "register");
    let destroy = [
        "export",
        "destroy",
        "--target-name",
        TARGET,
        "--number",
        "2",
    ];
    let (destroyed, output) = cmd_status(&live.server, &destroy);
    assert!(!destroyed, "a Registration holds the LUN: {output}");
    assert!(output.contains("busy"), "{output}");
    initiator.good(2, 24, &register, &register_list(5, 0, 0), "unregister");

    cmd(&live.server, &destroy, "export destroy");
    let listed = json(&["block_device", "list"], "block_device list");
    let names: Vec<&str> = listed["ok"]["block_devices"]
        .as_array()
        .unwrap_or_else(|| panic!("block_device list: {listed}"))
        .iter()
        .filter_map(|device| device["name"].as_str())
        .collect();
    assert_eq!(names, [BLOCK_DEVICE], "the Export's Block Device closed");
    assert_eq!(
        initiator.refused(2, 0, &TEST_UNIT_READY, &[]),
        (ILLEGAL_REQUEST, 0x25),
        "the gone LUN has no I_T_L"
    );
    initiator.hears_of_the_change_once(1);
    assert_eq!(initiator.report_luns(0), [0, 1]);
}

/// A Block Device that `export add` opened is closed again when its LUN
/// cannot bind: here the medium buffers of a MaxBurstLength near 16 MiB do
/// not fit a 32 MiB locked-memory limit (ADR-0149).
#[test]
fn export_add_closes_its_block_device_when_the_lun_cannot_bind() {
    let mut server = spawn_server_with_memlock(32 << 20);
    wait_until_ready(&mut server);
    let image_dir = tempfile::tempdir().expect("image tempdir");
    let image = image_dir.path().join("export.raw");
    File::create(&image)
        .and_then(|file| file.set_len(BLOCK_COUNT * LOGICAL_BLOCK_SIZE))
        .expect("create image");
    let depth = TASK_QUEUE_LENGTH.to_string();
    cmd(
        &server,
        &["daemon", "set", "--task-queue-length", &depth],
        "daemon set",
    );
    cmd(
        &server,
        &[
            "target",
            "add",
            "--name",
            TARGET,
            "--max-burst-length",
            "16777215",
        ],
        "target add",
    );
    let (added, output) = cmd_status(
        &server,
        &[
            "export",
            "add",
            "--target-name",
            TARGET,
            "--path",
            image.to_str().expect("image path is utf-8"),
        ],
    );
    assert!(!added, "the medium buffers do not fit: {output}");
    assert!(output.contains("add data LUN failed"), "{output}");
    let listed = cmd(
        &server,
        &["-O", "json-line", "block_device", "list"],
        "block_device list",
    );
    let listed: serde_json::Value = serde_json::from_slice(&listed.stdout).expect("list json");
    assert_eq!(
        listed["ok"]["block_devices"],
        serde_json::json!([]),
        "{listed}"
    );
    let luns = cmd(
        &server,
        &["-O", "json-line", "lun", "list", "--target-name", TARGET],
        "lun list",
    );
    let luns: serde_json::Value = serde_json::from_slice(&luns.stdout).expect("lun json");
    assert_eq!(
        luns["ok"]["luns"].as_array().map(Vec::len),
        Some(1),
        "{luns}"
    );
    server.terminate(TEARDOWN_TIMEOUT);
}
