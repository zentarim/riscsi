#!/usr/bin/env python3.14
import argparse
import contextlib
import hashlib
import itertools
import json
import math
import os
import platform
import re
import resource
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from collections.abc import Iterator
from collections.abc import Mapping
from collections.abc import Sequence
from datetime import UTC
from datetime import datetime
from pathlib import Path
from typing import NamedTuple
from typing import Optional

LOAD_TESTING = Path(__file__).resolve().parent
sys.path.insert(0, str(LOAD_TESTING / "lib"))

import suite  # noqa: E402

_REPO = LOAD_TESTING.parent
_CACHE = _REPO / "target" / "cpu-benchmark"
_ADDRESS = "127.0.0.1"
_TARGET = "iqn.2026-01.com.example:data"
_BLOCK_DEVICE = "disk0"
_IMAGE_BYTES = 1_073_741_824
_FULL_PASSES = 8
_SIGNIFICANCE = 0.05
_INSTRUCTION_FLOOR_PERCENT = 0.25
_CYCLE_FLOOR_PERCENT = 2.0
_LOAD_LIMIT = 2.0
_CODE_SECTIONS = (".text", ".rodata", ".data.rel.ro")
_PROFILE_ROWS = 15
_REPORT_SEPARATOR = "\x1f"
_REPORT_LINE = re.compile(r"\s*([0-9.]+)%\s*\x1f\[[.k]\] (.*?)\s*(?:\x1f.*)?")
_USER_MODE_NOTE = "User mode only. Kernel work, including io_uring, is not counted."
_DIRECT_SIDES = {"off": (), "on": ("base", "head"), "head": ("head",)}
_QCOW2_IMAGES = ("qcow2", "qcow2-backing")
_OPTION_KEY = re.compile(r"[a-z][a-z0-9_]*")


class Job(NamedTuple):
    name: str
    loops: int
    gates_cycles: bool


JOBS = (
    Job("randread-4k-qd1", 1, True),
    Job("randread-4k-qd32", 1, True),
    Job("randwrite-4k-qd1", 1, True),
    Job("randwrite-4k-qd32", 1, True),
    Job("read-256k-qd32", 12, False),
    Job("write-256k-qd32", 12, False),
)
EXTRA_JOBS = (
    Job("randwrite-4k-qd1-fsync", 1, True),
    Job("randread-4k-qd2", 1, True),
    Job("randread-4k-qd4", 1, True),
    Job("randread-4k-qd8", 1, True),
    Job("randread-4k-qd16", 1, True),
    Job("randwrite-4k-qd2", 1, True),
    Job("randwrite-4k-qd4", 1, True),
    Job("randwrite-4k-qd8", 1, True),
    Job("randwrite-4k-qd16", 1, True),
    Job("read-64k-qd32", 12, False),
)
_SMOKE_JOBS = JOBS[:1]


class Counters(NamedTuple):
    instructions: int
    cycles: int


class Sample(NamedTuple):
    commands: int
    instructions: float
    cycles: float
    iops: float


class Comparison(NamedTuple):
    base: float
    head: float
    change_percent: float
    noise_percent: float
    p_value: float


class JobResult(NamedTuple):
    name: str
    verdict: str
    instructions: Comparison
    cycles: Comparison
    iops: Comparison
    cycle_verdict: str


class SymbolShift(NamedTuple):
    symbol: str
    base: float
    head: float


class Profile(NamedTuple):
    job: str
    shifts: tuple[SymbolShift, ...]


class Round(NamedTuple):
    order: tuple[str, ...]
    loads: tuple[float, ...]
    results: tuple[JobResult, ...]
    samples: Mapping[str, Mapping[str, Sequence[Sample]]]


class Host(NamedTuple):
    pin: tuple[str, ...]
    events: str
    initiator: tuple[str, ...] = ()


class Build(NamedTuple):
    server: Path
    cmd: Path


class Settings(NamedTuple):
    jobs: tuple[Job, ...]
    image: str
    image_dir: Path
    port: int
    fio: str
    data_digest: bool = False
    address: str = _ADDRESS


class SideArguments(NamedTuple):
    block_device: tuple[str, ...]
    target: tuple[str, ...]
    portal: tuple[str, ...] = ()


class RunInfo(NamedTuple):
    base_ref: str
    base_commit: str
    head_ref: str
    head_commit: str
    image: str
    direct: str
    image_dir: str
    data_digest: bool
    base_options: tuple[str, ...]
    head_options: tuple[str, ...]
    base_target_options: tuple[str, ...]
    head_target_options: tuple[str, ...]
    order: tuple[str, ...]
    cpu_model: str
    kernel: str
    fio_version: str
    events: str
    load: float
    smoke: bool


def pass_order(count: int) -> tuple[str, ...]:
    if count < 2 or count % 2 != 0:
        raise ValueError(f"passes must be a positive even number, got {count}")
    return tuple("head" if index.bit_count() % 2 else "base" for index in range(count))


def fixed_work(text: str, loops: int) -> str:
    lines = text.splitlines()
    kept = tuple(line for line in lines if not line.startswith(("runtime=", "ramp_time=", "time_based=")))
    if len(lines) - len(kept) != 3:
        raise RuntimeError("expected runtime, ramp_time and time_based in the job file")
    return "\n".join((*kept, f"loops={loops}", ""))


def substitute(text: str, url: str) -> str:
    rendered = text.replace("__ISCSI_FILENAME__", suite.escape_fio_filename(url))
    rendered = rendered.replace("__FILL_BYTES__", str(_IMAGE_BYTES))
    if "__" in rendered:
        raise RuntimeError("unsubstituted placeholder in the job file")
    return rendered


def parse_perf(text: str) -> Counters:
    counts: dict[str, int] = {}
    for line in text.splitlines():
        if line == "" or line.startswith("#"):
            continue
        fields = line.split(",")
        [value, _unit, event, _running_ns, running_percent, *_] = fields
        if not value.isdecimal():
            raise RuntimeError(f"perf did not count {event}: {value}")
        if float(running_percent) < 100.0:
            raise RuntimeError(f"perf counter {event} ran {running_percent}% of the time")
        for name in ("instructions", "cycles"):
            if name in event:
                counts[name] = int(value)
    try:
        return Counters(counts["instructions"], counts["cycles"])
    except KeyError as missing:
        raise RuntimeError(f"perf output has no {missing.args[0]} count") from None


def parse_fio(text: str) -> tuple[int, float]:
    job = json.loads(text)["jobs"][0]
    if job["error"] != 0:
        raise RuntimeError(f"fio job error {job['error']}")
    side = job["read"] if job["read"]["total_ios"] > 0 else job["write"]
    if side["total_ios"] == 0:
        raise RuntimeError("fio recorded no I/O")
    return side["total_ios"] + job["sync"]["total_ios"], side["iops"]


def parse_option(text: str) -> tuple[str, str]:
    [key, separator, value] = text.partition("=")
    if separator == "" or _OPTION_KEY.fullmatch(key) is None or value == "":
        raise argparse.ArgumentTypeError(f"expected key=value with a lowercase key, got {text!r}")
    return key, value


def accepted_options(help_text: str, options: Sequence[tuple[str, str]]) -> tuple[tuple[str, str], ...]:
    flags = frozenset(re.findall(r"--[a-z][a-z0-9_-]*", help_text))
    return tuple(option for option in options if f"--{option[0]}" in flags)


def option_arguments(options: Sequence[tuple[str, str]]) -> tuple[str, ...]:
    return tuple(itertools.chain.from_iterable((f"--{key}", value) for [key, value] in options))


def make_sample(counters: Counters, commands: int, iops: float) -> Sample:
    return Sample(commands, counters.instructions / commands, counters.cycles / commands, iops)


def permutation_p(base: Sequence[float], head: Sequence[float]) -> float:
    values = (*base, *head)
    size = len(base)
    total = sum(values)
    observed = abs(statistics.mean(head) - statistics.mean(base))
    limit = observed * (1 - 1e-9)
    groups = tuple(itertools.combinations(values, size))
    extreme = sum(abs(2 * sum(group) - total) / size >= limit for group in groups)
    return extreme / len(groups)


def spread_percent(values: Sequence[float]) -> float:
    return (max(values) - min(values)) / statistics.mean(values) * 100


def compare(base: Sequence[float], head: Sequence[float]) -> Comparison:
    base_mean = statistics.mean(base)
    head_mean = statistics.mean(head)
    return Comparison(
        base_mean,
        head_mean,
        (head_mean / base_mean - 1) * 100,
        max(spread_percent(base), spread_percent(head)),
        permutation_p(base, head),
    )


def judge(instructions: Comparison, per_side: int, smoke: bool) -> str:
    if smoke:
        return "smoke run, not a measurement"
    if 2 / math.comb(2 * per_side, per_side) > _SIGNIFICANCE:
        return "too few passes"
    if instructions.p_value > _SIGNIFICANCE:
        return "no clear change"
    if abs(instructions.change_percent) <= max(instructions.noise_percent, _INSTRUCTION_FLOOR_PERCENT):
        return "no clear change"
    return "regressed" if instructions.change_percent > 0 else "improved"


def judge_cycles(job: Job, cycles: Comparison, per_side: int, smoke: bool, loaded: bool) -> str:
    if smoke:
        return "smoke run, not a measurement"
    if not job.gates_cycles:
        return "shown only"
    if 2 / math.comb(2 * per_side, per_side) > _SIGNIFICANCE:
        return "too few passes"
    if loaded:
        return "not judged, load"
    if cycles.p_value > _SIGNIFICANCE:
        return "no clear change"
    if abs(cycles.change_percent) <= max(cycles.noise_percent, _CYCLE_FLOOR_PERCENT):
        return "no clear change"
    return "regressed" if cycles.change_percent > 0 else "improved"


def is_loaded(loads: Sequence[float]) -> bool:
    return max(loads) > _LOAD_LIMIT


def summarise(job: Job, base: Sequence[Sample], head: Sequence[Sample], smoke: bool, loaded: bool) -> JobResult:
    instructions = compare(tuple(item.instructions for item in base), tuple(item.instructions for item in head))
    cycles = compare(tuple(item.cycles for item in base), tuple(item.cycles for item in head))
    return JobResult(
        job.name,
        judge(instructions, len(base), smoke),
        instructions,
        cycles,
        compare(tuple(item.iops for item in base), tuple(item.iops for item in head)),
        judge_cycles(job, cycles, len(base), smoke, loaded),
    )


def rerun_jobs(jobs: Sequence[Job], results: Sequence[JobResult]) -> tuple[Job, ...]:
    risen = {result.name for result in results if result.cycle_verdict == "regressed"}
    return tuple(job for job in jobs if job.name in risen)

def parse_perf_report(text: str) -> dict[str, float]:
    shares: dict[str, float] = {}
    for line in text.splitlines():
        if line.strip() == "" or line.startswith("#"):
            continue
        found = _REPORT_LINE.fullmatch(line)
        if found is None:
            raise RuntimeError(f"unexpected perf report line: {line!r}")
        shares[found.group(2)] = shares.setdefault(found.group(2), 0.0) + float(found.group(1))
    return shares


def symbol_shifts(
    base: Mapping[str, float],
    head: Mapping[str, float],
    base_instructions: float,
    head_instructions: float,
) -> tuple[SymbolShift, ...]:
    shifts = tuple(
        SymbolShift(
            symbol,
            base.get(symbol, 0.0) * base_instructions / 100,
            head.get(symbol, 0.0) * head_instructions / 100,
        )
        for symbol in {*base, *head}
    )
    ranked = sorted(shifts, key=lambda shift: (-abs(shift.head - shift.base), shift.symbol))
    return tuple(ranked[:_PROFILE_ROWS])


def gate_reasons(results: Sequence[JobResult], rerun: Sequence[JobResult]) -> tuple[str, ...]:
    risen = {result.name for result in results if result.cycle_verdict == "regressed"}
    instructions = tuple(f"{result.name} instructions" for result in results if result.verdict == "regressed")
    cycles = tuple(
        f"{result.name} cycles" for result in rerun if result.name in risen and result.cycle_verdict == "regressed"
    )
    return instructions + cycles

def gate_line(reasons: Sequence[str]) -> str:
    if len(reasons) == 0:
        return "Gate: pass"
    return f"Gate: stop ({', '.join(reasons)})"


def detect_host(cpu_core_cpus: Path) -> Host:
    try:
        cpus = cpu_core_cpus.read_text().strip()
    except FileNotFoundError:
        return Host((), "instructions:u,cycles:u")
    return Host(("taskset", "-c", cpus), "cpu_core/instructions/u,cpu_core/cycles/u")


def perf_command(host: Host, pid: int, output: Path, workload: Sequence[str]) -> tuple[str, ...]:
    # -x, writes CSV; -p counts the server, and the workload only sets the duration.
    return (
        *host.pin,
        "env",
        "LC_ALL=C",
        "perf",
        "stat",
        "-x,",
        "-o",
        str(output),
        "-e",
        host.events,
        "-p",
        str(pid),
        "--",
        *host.initiator,
        *workload,
    )


def record_command(host: Host, pid: int, output: Path, workload: Sequence[str]) -> tuple[str, ...]:
    [instructions, *_] = host.events.split(",")
    return (
        *host.pin,
        "env",
        "LC_ALL=C",
        "perf",
        "record",
        "-q",
        "-e",
        instructions,
        "-o",
        str(output),
        "-p",
        str(pid),
        "--",
        *host.initiator,
        *workload,
    )


def report_command(data: Path) -> tuple[str, ...]:
    return (
        "env",
        "LC_ALL=C",
        "perf",
        "report",
        "-i",
        str(data),
        "--stdio",
        "--no-children",
        "--sort",
        "symbol",
        "-F",
        "overhead,sym",
        f"--field-separator={_REPORT_SEPARATOR}",
        "--percent-limit",
        "0.1",
    )


def fio_command(fio: str, limit_seconds: int, job_path: Path, output: Path) -> tuple[str, ...]:
    return (
        "timeout",
        "--kill-after=15",
        str(limit_seconds),
        fio,
        "--output-format=json",
        f"--output={output}",
        str(job_path),
    )


def run_checked(command: Sequence[str], cwd: Path = _REPO, env: Optional[Mapping[str, str]] = None) -> str:
    try:
        done = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True, timeout=1_200)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"timed out: {' '.join(command)}") from None
    if done.returncode != 0:
        raise RuntimeError(f"failed with {done.returncode}: {' '.join(command)}\n{done.stdout}{done.stderr}")
    return done.stdout


def refuse_tracked_changes(repo: Path):
    status = run_checked(("git", "status", "--porcelain"), repo).splitlines()
    untracked = tuple(line for line in status if line.startswith("?? "))
    changed = tuple(line for line in status if not line.startswith("?? "))
    if len(changed) > 0:
        raise RuntimeError(
            "only commits are measured, and tracked files have uncommitted changes; "
            "commit them or run from a clean worktree:\n" + "\n".join(changed)
        )
    if len(untracked) > 0:
        print("untracked files are not measured:", *untracked, sep="\n", file=sys.stderr, flush=True)


def resolve_commit(ref: str) -> str:
    return run_checked(("git", "rev-parse", "--verify", f"{ref}^{{commit}}")).strip()


def toolchain_key() -> str:
    version = run_checked(("rustc", "-vV"))
    return hashlib.sha256(version.encode()).hexdigest()[:12]


def build_commit(commit: str, logs: Path) -> Build:
    cache = _CACHE / f"{commit}-{toolchain_key()}"
    built = Build(cache / "riscsi-server", cache / "riscsi-cmd")
    try:
        cache.stat()
    except FileNotFoundError:
        print(f"building {commit[:12]}", flush=True)
    else:
        print(f"using cached build of {commit[:12]}", flush=True)
        return built
    worktree = _CACHE / f"worktree-{commit}"
    staging = _CACHE / f"staging-{commit}"
    _CACHE.mkdir(parents=True, exist_ok=True)
    shutil.rmtree(worktree, ignore_errors=True)
    shutil.rmtree(staging, ignore_errors=True)
    run_checked(("git", "worktree", "prune"))
    run_checked(("git", "worktree", "add", "--detach", str(worktree), commit))
    try:
        make_release(worktree, logs / f"build-{commit[:12]}.log")
        staging.mkdir()
        shutil.copy2(worktree / "target" / "release" / "riscsi-server", staging)
        shutil.copy2(worktree / "target" / "release" / "riscsi-cmd", staging)
        staging.rename(cache)
    finally:
        run_checked(("git", "worktree", "remove", "--force", str(worktree)))
    return built


def code_digest(binary: Path) -> str:
    digest = hashlib.sha256()
    with tempfile.TemporaryDirectory(prefix="riscsi-cpu-code-") as scratch:
        dumps = tuple(Path(scratch) / f"section-{index}" for index in range(len(_CODE_SECTIONS)))
        arguments = itertools.chain.from_iterable(
            ("--dump-section", f"{name}={dump}") for [name, dump] in zip(_CODE_SECTIONS, dumps)
        )
        run_checked(("objcopy", *arguments, str(binary), str(Path(scratch) / "discard")))
        for [name, dump] in zip(_CODE_SECTIONS, dumps):
            data = dump.read_bytes()
            digest.update(f"{name}:{len(data)}:".encode())
            digest.update(data)
    return digest.hexdigest()


def make_release(worktree: Path, log_path: Path):
    env = {key: value for [key, value] in os.environ.items() if key != "CARGO_TARGET_DIR"}
    with log_path.open("w") as log:
        done = subprocess.run(("make", "release"), cwd=worktree, env=env, stdout=log, stderr=subprocess.STDOUT)
    if done.returncode != 0:
        raise RuntimeError(f"make release failed; see {log_path}")


def raise_memlock():
    [_soft, hard] = resource.getrlimit(resource.RLIMIT_MEMLOCK)
    resource.setrlimit(resource.RLIMIT_MEMLOCK, (hard, hard))
    medium_kib = 32 * 256
    data_kib = 2 * 33 * 256
    scratch_kib = 32 * 64
    ring_kib = 1_024
    need_bytes = (medium_kib + data_kib + scratch_kib + ring_kib) * 1_024
    if hard != resource.RLIM_INFINITY and hard < need_bytes:
        raise RuntimeError(f"locked memory limit is {hard} bytes; the server needs about {need_bytes}")


def check_perf(host: Host):
    with tempfile.TemporaryDirectory(prefix="riscsi-cpu-perf-") as scratch:
        output = Path(scratch) / "probe.perf"
        run_checked((*host.pin, "env", "LC_ALL=C", "perf", "stat", "-x,", "-o", str(output), "-e", host.events, "--", "true"))
        parse_perf(output.read_text())


def control(build: Build, socket_path: Path, *arguments: str):
    run_checked((str(build.cmd), "--control-socket", str(socket_path), *arguments))


def wait_until_ready(server: subprocess.Popen[bytes], build: Build, socket_path: Path, log_path: Path):
    command = (str(build.cmd), "--control-socket", str(socket_path), "daemon", "show")
    for _attempt in range(150):
        if server.poll() is not None:
            raise RuntimeError(f"riscsi-server exited with {server.returncode}:\n{log_path.read_text()}")
        done = subprocess.run(command, capture_output=True)
        if done.returncode == 0:
            return
        time.sleep(0.1)
    raise RuntimeError(f"riscsi-server did not become ready:\n{log_path.read_text()}")


@contextlib.contextmanager
def running_server(build: Build, host: Host, socket_path: Path, log_path: Path) -> Iterator[subprocess.Popen[bytes]]:
    env = {key: value for [key, value] in os.environ.items() if key != "RUST_LOG"}
    with log_path.open("w") as log:
        server = subprocess.Popen(
            (*host.pin, str(build.server), "--control-socket", str(socket_path)),
            stdout=log,
            stderr=subprocess.STDOUT,
            env=env,
        )
    try:
        wait_until_ready(server, build, socket_path, log_path)
        yield server
    finally:
        server.terminate()
        try:
            server.wait(timeout=30)
        except subprocess.TimeoutExpired:
            print("riscsi-server ignored SIGTERM; killing it", file=sys.stderr, flush=True)
            server.kill()
            server.wait(timeout=30)


def create_raw(path: Path):
    with path.open("wb") as file:
        file.truncate(_IMAGE_BYTES)


def create_image(path: Path, image: str):
    if image == "raw":
        create_raw(path)
        return
    if image == "qcow2":
        run_checked(("qemu-img", "create", "-f", "qcow2", str(path), str(_IMAGE_BYTES)))
        return
    base = path.with_name("base.raw")
    create_raw(base)
    run_checked(("qemu-img", "create", "-f", "qcow2", "-b", str(base), "-F", "raw", str(path), str(_IMAGE_BYTES)))


def is_filled(image: str) -> bool:
    return image != "qcow2-backing"


def job_image(shared: Path, image: str, job: Job) -> Path:
    if is_filled(image):
        return shared
    return shared.with_name(f"{job.name}.{image}")


def portal_port(requested: int, address: str = _ADDRESS) -> int:
    return suite.portal_port(address, requested)


def expose_image(
    build: Build,
    socket_path: Path,
    image_path: Path,
    settings: Settings,
    arguments: SideArguments,
) -> str:
    backend = "raw_file" if settings.image == "raw" else "qcow2"
    port = portal_port(settings.port, settings.address)
    url = f"iscsi://{settings.address}:{port}/{_TARGET}/1"
    control(build, socket_path, "daemon", "set", "--task-queue-length", "32", "--max-tcp-connections", "1")
    control(build, socket_path, "portal", "add", "--address", settings.address, "--port", str(port), *arguments.portal)
    control(
        build,
        socket_path,
        "block_device",
        "add",
        "--name",
        _BLOCK_DEVICE,
        "--path",
        str(image_path),
        "--logical_block_size",
        "512",
        "--backend",
        backend,
        *arguments.block_device,
    )
    control(build, socket_path, "target", "add", "--name", _TARGET, *arguments.target)
    [target_flag, block_device_flag] = lun_add_flags(build)
    control(build, socket_path, "lun", "add", target_flag, _TARGET, "--number", "1", block_device_flag, _BLOCK_DEVICE)
    run_checked(("timeout", "30", "iscsi-inq", "-d", "1", url))
    return fio_url(url, settings.data_digest)


def fio_url(url: str, data_digest: bool) -> str:
    return f"{url}?data_digest=crc32c" if data_digest else url


def lun_add_flags(build: Build) -> tuple[str, str]:
    help_text = run_checked((str(build.cmd), "lun", "add", "--help"))
    if "--target-name" in help_text:
        return "--target-name", "--block-device-name"
    return "--target", "--block_device"


def require_data_digest(fio: str):
    filename = suite.escape_fio_filename(f"iscsi://{_ADDRESS}:1/{_TARGET}/1?data_digest=unknown")
    probe = subprocess.run(
        (fio, "--name=probe", "--ioengine=libiscsi", f"--filename={filename}", "--rw=read", "--size=4k"),
        capture_output=True,
        text=True,
        timeout=30,
    )
    if "Invalid URL argument for data_digest" not in probe.stdout + probe.stderr:
        raise RuntimeError(f"{fio} ignores data_digest in the URL; --data-digest needs fio-remote 3.41-3 or later")


def run_fill(fio: str, host: Host, url: str, directory: Path, fio_env: Mapping[str, str]):
    job_path = directory / "fill-256k.fio"
    job_path.write_text(substitute((LOAD_TESTING / "baseline" / "fill-256k.fio").read_text(), url))
    run_checked((*host.pin, *host.initiator, *fio_command(fio, 900, job_path, directory / "fill-256k.json")), env=fio_env)


def run_job(
    job: Job,
    server: subprocess.Popen[bytes],
    host: Host,
    settings: Settings,
    url: str,
    directory: Path,
    fio_env: Mapping[str, str],
) -> Sample:
    job_path = directory / f"{job.name}.fio"
    fio_output = directory / f"{job.name}.json"
    perf_output = directory / f"{job.name}.perf"
    template = (LOAD_TESTING / "baseline" / f"{job.name}.fio").read_text()
    job_path.write_text(substitute(fixed_work(template, job.loops), url))
    workload = fio_command(settings.fio, 300, job_path, fio_output)
    run_checked(perf_command(host, server.pid, perf_output, workload), env=fio_env)
    if server.poll() is not None:
        raise RuntimeError(f"riscsi-server exited with {server.returncode} during {job.name}")
    [commands, iops] = parse_fio(fio_output.read_text())
    return make_sample(parse_perf(perf_output.read_text()), commands, iops)


def profile_job(
    job: Job,
    server: subprocess.Popen[bytes],
    host: Host,
    settings: Settings,
    url: str,
    directory: Path,
    fio_env: Mapping[str, str],
) -> dict[str, float]:
    job_path = directory / f"{job.name}.fio"
    data = directory / f"{job.name}.perf.data"
    template = (LOAD_TESTING / "baseline" / f"{job.name}.fio").read_text()
    job_path.write_text(substitute(fixed_work(template, job.loops), url))
    workload = fio_command(settings.fio, 300, job_path, directory / f"{job.name}.json")
    run_checked(record_command(host, server.pid, data, workload), env=fio_env)
    if server.poll() is not None:
        raise RuntimeError(f"riscsi-server exited with {server.returncode} during {job.name}")
    return parse_perf_report(run_checked(report_command(data)))


def run_pass[T](
    build: Build,
    host: Host,
    settings: Settings,
    directory: Path,
    arguments: SideArguments,
    measure: Callable[[Job, subprocess.Popen[bytes], Host, Settings, str, Path, Mapping[str, str]], T] = run_job,
) -> dict[str, T]:
    directory.mkdir(parents=True)
    fio_env = {key: value for [key, value] in os.environ.items() if not key.startswith("LIBISCSI_CHAP_")}
    with (
        tempfile.TemporaryDirectory(prefix="riscsi-cpu-", dir="/tmp") as scratch,
        tempfile.TemporaryDirectory(prefix="riscsi-cpu-image-", dir=settings.image_dir) as images,
    ):
        socket_path = Path(scratch) / "control.sock"
        shared = Path(images) / f"disk.{settings.image}"
        if is_filled(settings.image):
            create_image(shared, settings.image)
            with running_server(build, host, socket_path, directory / "fill.server.log"):
                url = expose_image(build, socket_path, shared, settings, arguments)
                run_fill(settings.fio, host, url, directory, fio_env)
        measured: dict[str, T] = {}
        for job in settings.jobs:
            image_path = job_image(shared, settings.image, job)
            if not is_filled(settings.image):
                create_image(image_path, settings.image)
            with running_server(build, host, socket_path, directory / f"{job.name}.server.log") as server:
                url = expose_image(build, socket_path, image_path, settings, arguments)
                measured[job.name] = measure(job, server, host, settings, url, directory, fio_env)
        return measured


def options_text(arguments: Sequence[str]) -> str:
    if len(arguments) == 0:
        return "none"
    return f"`{' '.join(arguments)}`"


def number(value: float) -> str:
    return f"{value:,.0f}".replace(",", " ")


def cycle_rows(results: Sequence[JobResult]) -> list[str]:
    rows = [
        "| Job | Cycles/cmd base | Cycles/cmd head | Change | Noise | p | Verdict | IOPS base | IOPS head | Change | Noise |",
        "| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: |",
    ]
    for result in results:
        cycles = result.cycles
        iops = result.iops
        rows.append(
            f"| {result.name} | {number(cycles.base)} | {number(cycles.head)} | {cycles.change_percent:+.2f}% "
            f"| {cycles.noise_percent:.2f}% | {cycles.p_value:.3f} | {result.cycle_verdict} "
            f"| {number(iops.base)} | {number(iops.head)} | {iops.change_percent:+.2f}% | {iops.noise_percent:.2f}% |"
        )
    return rows


def render_identical(info: RunInfo) -> str:
    sections = ", ".join(f"`{name}`" for name in _CODE_SECTIONS)
    return "\n".join(
        (
            "# CPU benchmark",
            "",
            f"- Base: `{info.base_ref}` (`{info.base_commit[:12]}`)",
            f"- Head: `{info.head_ref}` (`{info.head_commit[:12]}`)",
            "",
            f"Identical code, not measured: the two riscsi-server builds have the same {sections}.",
            "",
            gate_line(()),
            "",
        )
    )


def profile_rows(profile: Profile) -> list[str]:
    rows = [
        f"## Profile of {profile.job}",
        "",
        "Instructions per command by symbol, from one `perf record` pass per build, largest change first.",
        "",
        "| Symbol | Instr/cmd base | Instr/cmd head | Change |",
        "| --- | ---: | ---: | ---: |",
    ]
    for shift in profile.shifts:
        symbol = shift.symbol.replace("|", "\\|")
        rows.append(f"| `{symbol}` | {number(shift.base)} | {number(shift.head)} | {shift.head - shift.base:+,.0f} |")
    return rows


def render_markdown(
    info: RunInfo,
    main: Round,
    rerun: Optional[Round],
    profiles: Sequence[Profile],
    reasons: Sequence[str],
) -> str:
    lines = [
        "# CPU benchmark",
        "",
        f"- Base: `{info.base_ref}` (`{info.base_commit[:12]}`)",
        f"- Head: `{info.head_ref}` (`{info.head_commit[:12]}`)",
        f"- Image: {info.image}, {len(info.order)} passes, order {' '.join(info.order)}",
        f"- Direct I/O: {info.direct}, image in `{info.image_dir}`",
        f"- Data-Digest: {'CRC32C' if info.data_digest else 'None'}",
        f"- Block device options: base {options_text(info.base_options)}, head {options_text(info.head_options)}",
        f"- Target options: base {options_text(info.base_target_options)}, "
        f"head {options_text(info.head_target_options)}",
        f"- Host: {info.cpu_model}, kernel {info.kernel}, `{info.fio_version}`",
        f"- Events: `{info.events}`",
        f"- Load before each pass: {' '.join(f'{load:.2f}' for load in main.loads)}",
        "",
        "Instructions per command decide the verdict. A change counts only with "
        f"p <= {_SIGNIFICANCE} and a size above both the noise between passes of one build "
        f"and {_INSTRUCTION_FLOOR_PERCENT}%.",
        "",
        "| Job | Instr/cmd base | Instr/cmd head | Change | Noise | p | Verdict |",
        "| --- | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for result in main.results:
        item = result.instructions
        lines.append(
            f"| {result.name} | {number(item.base)} | {number(item.head)} | {item.change_percent:+.2f}% "
            f"| {item.noise_percent:.2f}% | {item.p_value:.3f} | {result.verdict} |"
        )
    lines.extend(
        (
            "",
            "## Cycles and IOPS",
            "",
            "Cycles are judged on 4 KiB jobs only, by the same rule with a floor of "
            f"{_CYCLE_FLOOR_PERCENT}%, and only when no pass started above load {_LOAD_LIMIT}. "
            "A rise is rerun, and stops the gate only if the rerun repeats it. IOPS are shown, not judged.",
            "",
            *cycle_rows(main.results),
        )
    )
    if rerun is not None:
        lines.extend(
            (
                "",
                "## Cycle rerun",
                "",
                f"{len(rerun.order)} passes, order {' '.join(rerun.order)}, "
                f"load before each pass {' '.join(f'{load:.2f}' for load in rerun.loads)}",
                "",
                *cycle_rows(rerun.results),
            )
        )
    for profile in profiles:
        lines.extend(("", *profile_rows(profile)))
    lines.extend(("", _USER_MODE_NOTE, ""))
    if any(is_loaded(found.loads) for found in (main, rerun) if found is not None):
        note = f"Load passed {_LOAD_LIMIT} before a pass, so cycles were not judged and IOPS may be noisier."
        lines.extend((note, ""))
    lines.extend((gate_line(reasons), ""))
    return "\n".join(lines)

def jobs_json(found: Round) -> Mapping[str, object]:
    return {
        result.name: {
            "verdict": result.verdict,
            "cycle_verdict": result.cycle_verdict,
            "instructions_per_command": result.instructions._asdict(),
            "cycles_per_command": result.cycles._asdict(),
            "iops": result.iops._asdict(),
            "samples": {side: [item._asdict() for item in found.samples[result.name][side]] for side in ("base", "head")},
        }
        for result in found.results
    }


def render_json(
    info: RunInfo,
    main: Optional[Round],
    rerun: Optional[Round],
    profiles: Sequence[Profile],
    reasons: Sequence[str],
) -> str:
    if main is None:
        return json.dumps(
            {"info": info._asdict(), "identical_code": True, "gate": {"stop": False, "reasons": []}, "jobs": {}},
            indent=2,
        ) + "\n"
    rerun_json = None
    if rerun is not None:
        rerun_json = {"order": list(rerun.order), "loads": list(rerun.loads), "jobs": jobs_json(rerun)}
    report = {
        "info": info._asdict(),
        "identical_code": False,
        "limits": _USER_MODE_NOTE,
        "gate": {"stop": len(reasons) > 0, "reasons": list(reasons)},
        "jobs": jobs_json(main),
        "loads": list(main.loads),
        "rerun": rerun_json,
        "profiles": {profile.job: [shift._asdict() for shift in profile.shifts] for profile in profiles},
    }
    return json.dumps(report, indent=2) + "\n"

def cpu_model() -> str:
    for line in Path("/proc/cpuinfo").read_text().splitlines():
        if line.startswith("model name"):
            return line.split(":", 1)[1].strip()
    raise RuntimeError("/proc/cpuinfo has no model name")


def parse_jobs(text: str) -> tuple[Job, ...]:
    known = {job.name: job for job in (*JOBS, *EXTRA_JOBS)}
    try:
        return tuple(known[name] for name in text.split(","))
    except KeyError as unknown:
        raise argparse.ArgumentTypeError(f"unknown job {unknown.args[0]}; choose from {', '.join(known)}") from None


def parse_arguments(arguments: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compare the user-mode instructions per command of riscsi-server at two commits."
    )
    parser.add_argument("base", help="the commit to compare against")
    parser.add_argument("head", nargs="?", default="HEAD", help="the commit to measure (default: HEAD)")
    parser.add_argument("--jobs", type=parse_jobs, help="comma-separated jobs (default: the six baseline jobs)")
    parser.add_argument(
        "--image",
        choices=("raw", *_QCOW2_IMAGES),
        default="raw",
        help="image: raw, filled qcow2, or an unfilled qcow2-backing over a raw base (default: raw)",
    )
    parser.add_argument(
        "--qcow2-option",
        type=parse_option,
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="pass --KEY VALUE to block_device add on each side whose riscsi-cmd accepts it (repeatable)",
    )
    parser.add_argument(
        "--direct",
        choices=tuple(_DIRECT_SIDES),
        default="off",
        help="open the image for direct I/O on both sides, or on head only (default: off)",
    )
    parser.add_argument(
        "--image-dir",
        type=Path,
        help="directory for the image (default: /tmp, or the repo's target directory with --direct)",
    )
    parser.add_argument(
        "--max-io-workers",
        type=int,
        help="pass --max-io-workers N to target add on each side whose riscsi-cmd accepts it",
    )
    parser.add_argument(
        "--nop-idle-interval",
        type=int,
        default=0,
        help=(
            "give the head side's portal a NOP idle interval of N: --nop-idle-interval on portal add,"
            " or --nopin-interval on portal add or target add on an older riscsi-cmd;"
            " base keeps the default 0 (default: 0)"
        ),
    )
    parser.add_argument(
        "--data-digest",
        action="store_true",
        help="have fio ask for a CRC32C Data-Digest on both sides; needs fio-remote 3.41-3 or later",
    )
    parser.add_argument("--passes", type=int, help=f"even pass count, up to 20 (default: {_FULL_PASSES})")
    parser.add_argument("--smoke", action="store_true", help="two passes of one job, to check the harness works")
    parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="iSCSI portal port; 0 picks a free one at each server start (default: 0)",
    )
    parser.add_argument("--fio", default="/usr/local/bin/fio", help="fio binary (default: /usr/local/bin/fio)")
    options = parser.parse_args(arguments)
    if options.smoke and (options.jobs is not None or options.passes is not None):
        parser.error("--smoke sets its own jobs and passes")
    if options.smoke:
        options.jobs = _SMOKE_JOBS
        options.passes = 2
    if options.jobs is None:
        options.jobs = JOBS
    if options.passes is None:
        options.passes = _FULL_PASSES
    if options.passes < 2 or options.passes > 20 or options.passes % 2 != 0:
        parser.error("--passes must be even and between 2 and 20")
    if options.port < 0 or options.port > 65_535:
        parser.error("--port must be between 0 and 65535")
    if options.nop_idle_interval < 0:
        parser.error("--nop-idle-interval must not be negative")
    if len(options.qcow2_option) > 0 and options.image not in _QCOW2_IMAGES:
        parser.error("--qcow2-option needs a qcow2 image")
    options.qcow2_option = tuple(options.qcow2_option)
    if options.image_dir is None:
        options.image_dir = Path("/tmp") if options.direct == "off" else _REPO / "target"
    return options


def run_round(
    builds: Mapping[str, Build],
    host: Host,
    settings: Settings,
    passes: int,
    directory: Path,
    add_arguments: Mapping[str, SideArguments],
    smoke: bool,
) -> Round:
    order = pass_order(passes)
    loads: list[float] = []
    samples: dict[str, dict[str, list[Sample]]] = {}
    for [index, side] in enumerate(order, start=1):
        loads.append(os.getloadavg()[0])
        print(f"{directory.name} pass {index}/{len(order)}: {side}, load {loads[-1]:.2f}", flush=True)
        measured = run_pass(builds[side], host, settings, directory / f"{index:02}-{side}", add_arguments[side])
        for [name, sample] in measured.items():
            samples.setdefault(name, {"base": [], "head": []})[side].append(sample)
    loaded = is_loaded(loads)
    results = tuple(
        summarise(job, samples[job.name]["base"], samples[job.name]["head"], smoke, loaded) for job in settings.jobs
    )
    return Round(order, tuple(loads), results, samples)


def run_profiles(
    builds: Mapping[str, Build],
    host: Host,
    settings: Settings,
    directory: Path,
    add_arguments: Mapping[str, SideArguments],
    results: Sequence[JobResult],
) -> tuple[Profile, ...]:
    shares = {
        side: run_pass(builds[side], host, settings, directory / side, add_arguments[side], profile_job)
        for side in ("base", "head")
    }
    found = {result.name: result for result in results}
    return tuple(
        Profile(
            job.name,
            symbol_shifts(
                shares["base"][job.name],
                shares["head"][job.name],
                found[job.name].instructions.base,
                found[job.name].instructions.head,
            ),
        )
        for job in settings.jobs
    )


def side_arguments(
    build: Build,
    direct: bool,
    qcow2_options: Sequence[tuple[str, str]],
    target_options: Sequence[tuple[str, str]],
    nop_idle_interval: int,
) -> SideArguments:
    direct_flag = ("--direct", "true") if direct else ()
    block_device = direct_flag
    if len(qcow2_options) > 0:
        help_text = run_checked((str(build.cmd), "block_device", "add", "--help"))
        block_device = (*direct_flag, *option_arguments(accepted_options(help_text, qcow2_options)))
    target: tuple[str, ...] = ()
    if len(target_options) > 0:
        help_text = run_checked((str(build.cmd), "target", "add", "--help"))
        target = option_arguments(accepted_options(help_text, target_options))
    if nop_idle_interval == 0:
        return SideArguments(block_device, target)
    interval = str(nop_idle_interval)
    portal_help = run_checked((str(build.cmd), "portal", "add", "--help"))
    for flag in ("nop-idle-interval", "nopin-interval"):
        portal = accepted_options(portal_help, ((flag, interval),))
        if len(portal) > 0:
            return SideArguments(block_device, target, option_arguments(portal))
    return SideArguments(block_device, ("--nopin-interval", interval, *target))


def target_options(max_io_workers: Optional[int]) -> tuple[tuple[str, str], ...]:
    if max_io_workers is None:
        return ()
    return (("max-io-workers", str(max_io_workers)),)


def run_benchmark(options: argparse.Namespace) -> Path:
    refuse_tracked_changes(_REPO)
    base_commit = resolve_commit(options.base)
    head_commit = resolve_commit(options.head)
    host = detect_host(Path("/sys/devices/cpu_core/cpus"))
    check_perf(host)
    raise_memlock()
    fio_version = run_checked((options.fio, "--version")).strip()
    if options.data_digest:
        require_data_digest(options.fio)
    load = os.getloadavg()[0]
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    results_dir = LOAD_TESTING / "results" / f"cpu-benchmark-{stamp}-{base_commit[:8]}-{head_commit[:8]}"
    results_dir.mkdir(parents=True)
    builds = {"base": build_commit(base_commit, results_dir), "head": build_commit(head_commit, results_dir)}
    direct_sides = _DIRECT_SIDES[options.direct]
    add_arguments = {
        side: side_arguments(
            builds[side],
            side in direct_sides,
            options.qcow2_option,
            target_options(options.max_io_workers),
            options.nop_idle_interval if side == "head" else 0,
        )
        for side in ("base", "head")
    }

    def run_info(order: tuple[str, ...]) -> RunInfo:
        return RunInfo(
            options.base,
            base_commit,
            options.head,
            head_commit,
            options.image,
            options.direct,
            str(options.image_dir),
            options.data_digest,
            add_arguments["base"].block_device,
            add_arguments["head"].block_device,
            add_arguments["base"].target,
            add_arguments["head"].target,
            order,
            cpu_model(),
            platform.release(),
            fio_version,
            host.events,
            load,
            options.smoke,
        )

    same_arguments = add_arguments["base"] == add_arguments["head"]
    if same_arguments and code_digest(builds["base"].server) == code_digest(builds["head"].server):
        info = run_info(())
        report = render_identical(info)
        (results_dir / "report.md").write_text(report)
        (results_dir / "report.json").write_text(render_json(info, None, None, (), ()))
        print(report)
        return results_dir
    settings = Settings(
        options.jobs, options.image, options.image_dir, options.port, options.fio, options.data_digest
    )
    main = run_round(builds, host, settings, options.passes, results_dir / "main", add_arguments, options.smoke)
    risen = rerun_jobs(settings.jobs, main.results)
    rerun = None
    if len(risen) > 0:
        rerun_settings = settings._replace(jobs=risen)
        rerun = run_round(builds, host, rerun_settings, options.passes, results_dir / "rerun", add_arguments, False)
    info = run_info(main.order)
    reasons = gate_reasons(main.results, () if rerun is None else rerun.results)
    regressed = tuple(job for job in settings.jobs if f"{job.name} instructions" in reasons)
    profiles: tuple[Profile, ...] = ()
    if len(regressed) > 0:
        print(f"profiling {', '.join(job.name for job in regressed)}", flush=True)
        profile_settings = settings._replace(jobs=regressed)
        profiles = run_profiles(builds, host, profile_settings, results_dir / "profile", add_arguments, main.results)
    report = render_markdown(info, main, rerun, profiles, reasons)
    (results_dir / "report.md").write_text(report)
    (results_dir / "report.json").write_text(render_json(info, main, rerun, profiles, reasons))
    print(report)
    return results_dir


def main(arguments: Sequence[str]) -> int:
    options = parse_arguments(arguments)
    try:
        results_dir = run_benchmark(options)
    except (RuntimeError, OSError) as error:
        print(f"cpu-benchmark: {error}", file=sys.stderr)
        return 1
    print(f"results: {results_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
