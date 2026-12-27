#!/usr/bin/env python3
"""Load-test helpers: steady state, fio filenames, and job metadata.

The five-round rule is virtual-disk-test-suite.md section 2.5. A window of
five values is steady when max-min is at most 20% of the mean and the
least-squares slope changes the value by at most 10% of the mean.
"""

from __future__ import annotations

import argparse
import json
import shutil
import socket
import subprocess
import sys
from pathlib import Path


QUEUE_CAP = 256


class SuiteError(Exception):
    """A job, knee file, or queue setting the runner must not ignore."""


def linear_slope(values: list[float]) -> float:
    """Slope of the least-squares line through (0, y0), (1, y1), ..."""
    count = len(values)
    if count == 0:
        raise SuiteError("slope needs at least one value")
    x_mean = (count - 1) / 2
    y_mean = sum(values) / count
    numerator = 0.0
    denominator = 0.0
    for index, value in enumerate(values):
        dx = index - x_mean
        numerator += dx * (value - y_mean)
        denominator += dx * dx
    if denominator == 0:
        return 0.0
    return numerator / denominator


def steady_state(window: list[float]) -> bool:
    """True when five rounds meet the section 2.5 range and slope limits."""
    if len(window) != 5:
        raise SuiteError("steady state takes five rounds")
    average = sum(window) / len(window)
    range_ok = (max(window) - min(window)) <= 0.20 * average
    slope_ok = abs(linear_slope(window)) * (len(window) - 1) <= 0.10 * average
    return range_ok and slope_ok


def escape_fio_filename(text: str) -> str:
    """Escape every colon so fio's filename splitter keeps one name.

    fio splits filenames on ':' unless the colon is written as '\\:'.
    A backslash already in the name is escaped too, so the splitter does
    not treat it as the colon escape.
    """
    escaped: list[str] = []
    for char in text:
        if char == "\\":
            escaped.append("\\\\")
        elif char == ":":
            escaped.append("\\:")
        else:
            escaped.append(char)
    return "".join(escaped)


def fio_split(text: str) -> list[str]:
    """Split one fio filename string the way get_next_str does."""
    names: list[str] = []
    rest = text
    while rest:
        name, rest = _next_fio_name(rest)
        if name is None or name == "":
            break
        names.append(name)
    return names


def _next_fio_name(text: str) -> tuple[str | None, str]:
    if not text:
        return None, ""
    buf = list(text)
    start = 0
    index = 0
    while True:
        try:
            colon = buf.index(":", index)
        except ValueError:
            return "".join(buf[start:]), ""
        if colon == start:
            start += 1
            index = start
            continue
        if buf[colon - 1] != "\\":
            name = "".join(buf[start:colon])
            rest = "".join(buf[colon + 1 :])
            return name, rest
        del buf[colon - 1]
        index = colon
        if index > len(buf):
            return "".join(buf[start:]), ""


def task_queue_length(threads: int, depth: int, cap: int = QUEUE_CAP) -> int:
    """threads x queue depth, refused above the suite cap of 256."""
    if threads < 1 or depth < 1:
        raise SuiteError("threads and queue depth must be at least 1")
    product = threads * depth
    if product > cap:
        raise SuiteError(f"task_queue_length {product} exceeds {cap}")
    return product


def portal_port(address: str, requested: int) -> int:
    """The requested port, or a free one on the address when it is 0."""
    if requested < 0 or requested > 65_535:
        raise SuiteError(f"port {requested} is not between 0 and 65535")
    if requested != 0:
        return requested
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind((address, 0))
        return probe.getsockname()[1]


def _code(line: str) -> str:
    return line.split("#", 1)[0].strip()


def assignment(text: str, key: str) -> str | None:
    prefix = key + "="
    for raw in text.splitlines():
        code = _code(raw)
        if code.startswith(prefix):
            return code.split("=", 1)[1].strip()
    return None


def riscsi_comment(text: str, key: str) -> str | None:
    prefix = f"# riscsi-{key}="
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped.startswith(prefix):
            return stripped[len(prefix) :].strip()
    return None


def meta(path: Path, key: str) -> str:
    text = path.read_text()
    if key == "placeholder":
        marker = "# riscsi-placeholder=bssplit"
        return "1" if any(line.strip() == marker for line in text.splitlines()) else "0"
    if key == "kind":
        if path.suffix == ".fio":
            return "fio"
        kind = assignment(text, "kind")
        if kind is None:
            raise SuiteError(f"{path} has no kind")
        return kind
    if key in {"numjobs", "iodepth"}:
        value = assignment(text, key)
        if value is None:
            raise SuiteError(f"{path} has no {key}")
        return value
    comment = riscsi_comment(text, key)
    if comment is not None:
        return comment
    if path.suffix == ".cell":
        value = assignment(text, key)
        if value is not None:
            return value
    return ""


def read_knee(path: Path, which: str) -> str:
    if which not in {"max", "mid", "min"}:
        raise SuiteError(f"unknown knee {which}")
    if not path.is_file():
        raise SuiteError(
            f"{path} is missing. After the 3.7 sweep, set "
            f"{which}=dirth-tT-qQ to the measured point."
        )
    found: str | None = None
    for raw in path.read_text().splitlines():
        code = _code(raw)
        if not code or "=" not in code:
            continue
        key, value = code.split("=", 1)
        if key.strip() == which:
            found = value.strip()
    if not found:
        raise SuiteError(f"{path} has no {which}=dirth-tT-qQ entry")
    if not _dirth_id(found):
        raise SuiteError(f"{which}={found} is not a dirth-tT-qQ id")
    return found


def _dirth_id(value: str) -> bool:
    if not value.startswith("dirth-t") or "-q" not in value:
        return False
    threads, _, depth = value.removeprefix("dirth-t").partition("-q")
    return threads.isdigit() and depth.isdigit() and threads != "" and depth != ""


def prepare_job(
    src: Path,
    dest: Path,
    filename: str,
    numjobs: str | None,
    iodepth: str | None,
    engine: str | None,
    direct: bool,
) -> None:
    if "\n" in filename or "#" in filename:
        raise SuiteError("filename contains a newline or a hash")
    text = src.read_text()
    text = text.replace("__ISCSI_FILENAME__", escape_fio_filename(filename))
    if numjobs is not None:
        text = text.replace("__NUMJOBS__", numjobs)
    if iodepth is not None:
        text = text.replace("__IODEPTH__", iodepth)
    if engine is not None:
        if "ioengine=libiscsi" not in text:
            raise SuiteError(f"{src} has no libiscsi engine")
        text = text.replace("ioengine=libiscsi", f"ioengine={engine}")
    if direct:
        text = text.replace("ioengine=", "direct=1\nioengine=", 1)
    for line in text.splitlines():
        if "__" in _code(line):
            raise SuiteError(f"unresolved token in {line}")
    dest.write_text(text)


def _job_records(document: dict) -> list[dict]:
    jobs = document.get("jobs")
    if not isinstance(jobs, list) or not jobs:
        raise SuiteError("fio json has no jobs")
    return jobs


def metric(path: Path, kind: str) -> float:
    document = json.loads(path.read_text())
    jobs = _job_records(document)
    if kind == "iops":
        total = 0.0
        for job in jobs:
            total += float(job["read"]["iops"]) + float(job["write"]["iops"])
        return total
    if kind == "write-bw":
        return sum(float(job["write"]["bw"]) for job in jobs)
    if kind == "write-lat-ns":
        numerator = 0.0
        denominator = 0.0
        for job in jobs:
            weight = float(job["write"]["iops"])
            numerator += weight * float(job["write"]["lat_ns"]["mean"])
            denominator += weight
        if denominator == 0:
            raise SuiteError(f"{path} recorded no write IOPS")
        return numerator / denominator
    raise SuiteError(f"unknown metric {kind}")


def _round_jsons(cell: Path) -> list[Path]:
    rounds = sorted(
        path for path in cell.glob("round-*") if (path / "result.json").is_file()
    )
    if len(rounds) >= 5:
        rounds = rounds[-5:]
    return [path / "result.json" for path in rounds]


def _mean(values: list[float]) -> float:
    if not values:
        raise SuiteError("mean of an empty list")
    return sum(values) / len(values)


def _job_weight(job: dict, direction: str) -> float:
    return float(job[direction]["iops"])


def _weighted_mean_lat(jobs: list[dict]) -> float:
    numerator = 0.0
    denominator = 0.0
    for job in jobs:
        for direction in ("read", "write"):
            weight = _job_weight(job, direction)
            numerator += weight * float(job[direction]["lat_ns"]["mean"])
            denominator += weight
    if denominator == 0:
        raise SuiteError("fio json recorded no IOPS")
    return numerator / denominator


def _weighted_percentiles(jobs: list[dict]) -> dict[str, float]:
    totals: dict[str, float] = {}
    weights: dict[str, float] = {}
    for job in jobs:
        for direction in ("read", "write"):
            weight = _job_weight(job, direction)
            percentiles = job[direction]["lat_ns"].get("percentile") or {}
            if weight == 0 or not percentiles:
                continue
            for key, value in percentiles.items():
                totals[key] = totals.get(key, 0.0) + weight * float(value)
                weights[key] = weights.get(key, 0.0) + weight
    return {key: totals[key] / weights[key] for key in totals}


def _bs_kib(token: str) -> float:
    if token == "512":
        return 0.5
    if token.endswith("k") and token[:-1].isdigit():
        return float(token[:-1])
    raise SuiteError(f"transfer size {token} is not a suite block size")


def _iops_cell(name: str) -> tuple[int, str] | None:
    # iops-m100-bs4k
    if not name.startswith("iops-m") or "-bs" not in name:
        return None
    mix, _, size = name.removeprefix("iops-m").partition("-bs")
    if not mix.isdigit() or size == "":
        return None
    return int(mix), size


def _dirth_cell(name: str) -> tuple[int, int] | None:
    if not name.startswith("dirth-t") or "-q" not in name:
        return None
    threads, _, depth = name.removeprefix("dirth-t").partition("-q")
    if not threads.isdigit() or not depth.isdigit():
        return None
    return int(threads), int(depth)


def _parse_fio_log(path: Path) -> list[tuple[float, float, int, int]]:
    """Rows of (time_ms, value, direction, block_bytes) from a fio log."""
    rows: list[tuple[float, float, int, int]] = []
    for line_number, raw in enumerate(path.read_text().splitlines(), 1):
        text = raw.strip()
        if not text or text.startswith("#"):
            continue
        fields = text.split(",")
        if len(fields) < 4:
            raise SuiteError(f"{path}:{line_number} has fewer than 4 fields")
        try:
            rows.append(
                (
                    float(fields[0]),
                    float(fields[1]),
                    int(fields[2]),
                    int(float(fields[3])),
                )
            )
        except ValueError as error:
            raise SuiteError(f"{path}:{line_number} is not a fio log row") from error
    return rows


def _latest_round(cell: Path) -> Path | None:
    rounds = sorted(path for path in cell.glob("round-*") if path.is_dir())
    if not rounds:
        return None
    return rounds[-1]


def _write_iops_matrix(results: Path, plots: Path) -> Path | None:
    points: list[tuple[float, int, float]] = []
    for cell in sorted(results.iterdir()):
        parsed = _iops_cell(cell.name)
        if parsed is None or not cell.is_dir():
            continue
        mix, size = parsed
        jsons = _round_jsons(cell)
        if not jsons:
            continue
        iops = _mean([metric(path, "iops") for path in jsons])
        points.append((_bs_kib(size), mix, iops))
    if not points:
        return None
    data = plots / "iops-matrix.dat"
    lines = ["# bs_kib read_percent iops"]
    for bs_kib, mix, iops in sorted(points):
        lines.append(f"{bs_kib:.4g} {mix} {iops:.8g}")
    data.write_text("\n".join(lines) + "\n")
    mixes = sorted({mix for _, mix, _ in points})
    series = []
    for mix in mixes:
        series.append(
            f"'{data.name}' using ($2=={mix} ? $1 : 1/0):3 "
            f"with linespoints title '{mix}% read'"
        )
    script = plots / "iops-matrix.gp"
    script.write_text(
        "\n".join(
            [
                "set terminal svg size 960,640",
                "set output 'iops-matrix.svg'",
                "set title 'IOPS versus transfer size and read mix'",
                "set xlabel 'transfer size (KiB)'",
                "set ylabel 'IOPS'",
                "set logscale x 2",
                "set grid",
                "set key outside",
                "plot " + ", \\\n     ".join(series),
                "set output 'iops-matrix-3d.svg'",
                "set title 'IOPS'",
                "set xlabel 'transfer size (KiB)'",
                "set ylabel 'read percent'",
                "set zlabel 'IOPS'",
                "set logscale x 2",
                "set view 60, 45",
                "unset key",
                f"splot '{data.name}' using 1:2:3 with points pt 7 title 'IOPS'",
                "",
            ]
        )
    )
    return script


def _write_dirth(results: Path, plots: Path) -> list[Path]:
    rows: list[tuple[int, float, float]] = []
    series: dict[str, dict[str, float]] = {}
    for cell in sorted(results.iterdir()):
        parsed = _dirth_cell(cell.name)
        if parsed is None or not cell.is_dir():
            continue
        threads, depth = parsed
        jsons = _round_jsons(cell)
        if not jsons:
            continue
        document = json.loads(jsons[-1].read_text())
        jobs = _job_records(document)
        queue = threads * depth
        rows.append((queue, metric(jsons[-1], "iops"), _weighted_mean_lat(jobs)))
        percentiles = _weighted_percentiles(jobs)
        if percentiles:
            series[f"t{threads}q{depth}"] = percentiles
    scripts: list[Path] = []
    if rows:
        data = plots / "dirth.dat"
        lines = ["# task_queue_length iops mean_lat_ns"]
        for queue, iops, latency in sorted(rows):
            lines.append(f"{queue} {iops:.8g} {latency:.8g}")
        data.write_text("\n".join(lines) + "\n")
        script = plots / "dirth.gp"
        script.write_text(
            "\n".join(
                [
                    "set terminal svg size 960,520",
                    "set output 'dirth.svg'",
                    "set title 'DIRTH'",
                    "set xlabel 'task queue length'",
                    "set ylabel 'IOPS'",
                    "set y2label 'mean latency (ns)'",
                    "set ytics nomirror",
                    "set y2tics",
                    "set grid",
                    f"plot '{data.name}' using 1:2 with linespoints axes x1y1 title 'IOPS', \\",
                    f"     '{data.name}' using 1:3 with linespoints axes x1y2 title 'mean latency'",
                    "",
                ]
            )
        )
        scripts.append(script)
    if series:
        keys = sorted({key for values in series.values() for key in values}, key=float)
        names = sorted(series)
        header = ["percentile", *names]
        body = [" ".join(header)]
        for key in keys:
            cells = [key]
            for name in names:
                value = series[name].get(key)
                cells.append("NaN" if value is None else f"{value:.8g}")
            body.append(" ".join(cells))
        data = plots / "dirth-pct.dat"
        data.write_text("\n".join(body) + "\n")
        columns = ", \\\n     ".join(
            f"'{data.name}' using 1:{index} with lines title '{name}'"
            for index, name in enumerate(names, start=2)
        )
        script = plots / "dirth-pct.gp"
        script.write_text(
            "\n".join(
                [
                    "set terminal svg size 960,520",
                    "set datafile columnheaders",
                    "set datafile missing 'NaN'",
                    "set output 'dirth-pct.svg'",
                    "set title 'DIRTH response-time percentiles'",
                    "set xlabel 'percentile'",
                    "set ylabel 'latency (ns)'",
                    "set grid",
                    "set logscale y",
                    "set key outside",
                    "plot " + columns,
                    "",
                ]
            )
        )
        scripts.append(script)
    return scripts


def _write_sustained(results: Path, plots: Path) -> Path | None:
    cell = results / "sustained-4k-write"
    if not cell.is_dir():
        return None
    latest = _latest_round(cell)
    if latest is None:
        return None
    iops_logs = sorted(latest.glob("*_iops*.log"))
    if not iops_logs:
        return None
    lat_logs = sorted(latest.glob("*_lat*.log"))
    iops_rows: dict[tuple[float, int], list[tuple[float, int]]] = {}
    for path in iops_logs:
        for time_ms, value, direction, block in _parse_fio_log(path):
            iops_rows.setdefault((time_ms, direction), []).append((value, block))
    lat_rows: dict[tuple[float, int], list[float]] = {}
    for path in lat_logs:
        for time_ms, value, direction, _block in _parse_fio_log(path):
            lat_rows.setdefault((time_ms, direction), []).append(value)

    by_time: dict[float, dict[str, float]] = {}
    for (time_ms, direction), samples in iops_rows.items():
        blocks = {block for _, block in samples}
        if len(blocks) != 1:
            raise SuiteError(f"{cell.name} iops log mixes block sizes at {time_ms}")
        block = blocks.pop()
        total = sum(value for value, _ in samples)
        slot = by_time.setdefault(
            time_ms,
            {
                "iops": 0.0,
                "write_iops": 0.0,
                "block": float(block),
                "lat_num": 0.0,
                "lat_den": 0.0,
            },
        )
        slot["iops"] += total
        if direction == 1:
            slot["write_iops"] += total
            slot["block"] = float(block)
        lats = lat_rows.get((time_ms, direction), [])
        if lats:
            slot["lat_num"] += total * _mean(lats)
            slot["lat_den"] += total

    if not by_time:
        return None
    written = 0.0
    previous: float | None = None
    lines = ["# time_s iops lat_ns gb_written"]
    for time_ms in sorted(by_time):
        slot = by_time[time_ms]
        if previous is None:
            delta_s = time_ms / 1000.0
        else:
            delta_s = max(0.0, (time_ms - previous) / 1000.0)
        previous = time_ms
        written += slot["write_iops"] * delta_s * slot["block"]
        latency = slot["lat_num"] / slot["lat_den"] if slot["lat_den"] else 0.0
        lines.append(
            f"{time_ms / 1000.0:.8g} {slot['iops']:.8g} {latency:.8g} {written / 1e9:.8g}"
        )
    data = plots / "sustained.dat"
    data.write_text("\n".join(lines) + "\n")
    script = plots / "sustained.gp"
    script.write_text(
        "\n".join(
            [
                "set terminal svg size 960,520",
                "set output 'sustained-time.svg'",
                "set title 'Sustained write'",
                "set xlabel 'time (s)'",
                "set ylabel 'IOPS'",
                "set y2label 'latency (ns)'",
                "set ytics nomirror",
                "set y2tics",
                "set grid",
                f"plot '{data.name}' using 1:2 with lines axes x1y1 title 'IOPS', \\",
                f"     '{data.name}' using 1:3 with lines axes x1y2 title 'latency'",
                "set output 'sustained-bytes.svg'",
                "set xlabel 'GB written'",
                "set title 'Sustained write versus bytes written'",
                f"plot '{data.name}' using 4:2 with lines axes x1y1 title 'IOPS', \\",
                f"     '{data.name}' using 4:3 with lines axes x1y2 title 'latency'",
                "",
            ]
        )
    )
    return script


def plot_results(results: Path, gnuplot: str | None = None) -> list[Path]:
    """Write gnuplot figures for whatever fio results are already on disk."""
    if not results.is_dir():
        raise SuiteError(f"{results} is not a directory")
    plots = results / "plots"
    plots.mkdir(parents=True, exist_ok=True)
    scripts: list[Path] = []
    matrix = _write_iops_matrix(results, plots)
    if matrix is not None:
        scripts.append(matrix)
    scripts.extend(_write_dirth(results, plots))
    sustained = _write_sustained(results, plots)
    if sustained is not None:
        scripts.append(sustained)
    if not scripts:
        try:
            plots.rmdir()
        except OSError:
            pass
        return []
    program = gnuplot if gnuplot is not None else shutil.which("gnuplot")
    if not program:
        raise SuiteError("gnuplot is not on PATH")
    written: list[Path] = []
    for script in scripts:
        completed = subprocess.run(
            [program, script.name],
            cwd=script.parent,
            check=False,
            capture_output=True,
            text=True,
        )
        if completed.returncode != 0:
            detail = completed.stderr.strip() or completed.stdout.strip()
            raise SuiteError(f"gnuplot {script.name} failed: {detail}")
        for line in script.read_text().splitlines():
            stripped = line.strip()
            if stripped.startswith("set output "):
                name = stripped.split(None, 2)[2].strip("'\"")
                written.append(script.parent / name)
    return written


def list_cells(jobs_dir: Path) -> list[str]:
    names = [
        path.stem
        for path in jobs_dir.iterdir()
        if path.suffix in {".fio", ".cell"}
    ]
    return sorted(names)


def _print_or_exit(action) -> None:
    try:
        result = action()
    except SuiteError as error:
        print(error, file=sys.stderr)
        sys.exit(1)
    if result is not None:
        print(result)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="riscsi load-test helpers")
    parser.add_argument("command")
    parser.add_argument("args", nargs="*")
    parsed = parser.parse_args(argv)
    command = parsed.command
    args = parsed.args

    if command == "steady":
        window = [float(value) for value in args]
        try:
            ok = steady_state(window)
        except SuiteError as error:
            print(error, file=sys.stderr)
            sys.exit(1)
        sys.exit(0 if ok else 1)

    if command == "escape":
        _print_or_exit(lambda: escape_fio_filename(args[0]))
        return

    if command == "split":
        names = fio_split(args[0])
        print(len(names))
        for name in names:
            print(name)
        return

    if command == "meta":
        _print_or_exit(lambda: meta(Path(args[0]), args[1]))
        return

    if command == "knee":
        _print_or_exit(lambda: read_knee(Path(args[0]), args[1]))
        return

    if command == "queue":
        _print_or_exit(lambda: task_queue_length(int(args[0]), int(args[1])))
        return

    if command == "port":
        _print_or_exit(lambda: portal_port(args[0], int(args[1])))
        return

    if command == "metric":
        _print_or_exit(lambda: format(metric(Path(args[1]), args[0]), ".17g"))
        return

    if command == "prepare":
        # prepare SRC DEST FILENAME NUMJOBS IODEPTH ENGINE DIRECT
        # ENGINE is '-' to keep libiscsi. DIRECT is 0 or 1.
        engine = None if args[5] == "-" else args[5]
        try:
            prepare_job(
                Path(args[0]),
                Path(args[1]),
                args[2],
                args[3],
                args[4],
                engine,
                args[6] == "1",
            )
        except SuiteError as error:
            print(error, file=sys.stderr)
            sys.exit(1)
        return

    if command == "list":
        for name in list_cells(Path(args[0])):
            print(name)
        return

    if command == "plots":
        gnuplot = args[1] if len(args) > 1 else None
        try:
            paths = plot_results(Path(args[0]), gnuplot)
        except SuiteError as error:
            print(error, file=sys.stderr)
            sys.exit(1)
        for path in paths:
            print(path)
        return

    print(f"unknown command {command}", file=sys.stderr)
    sys.exit(2)


if __name__ == "__main__":
    main()
