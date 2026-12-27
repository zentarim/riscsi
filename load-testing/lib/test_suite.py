#!/usr/bin/env python3
"""Checks for the load-test steady-state rule, filename escape, and job files."""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

LIB = Path(__file__).resolve().parent
ROOT = LIB.parent
sys.path.insert(0, str(LIB))

import suite  # noqa: E402


class SteadyStateTest(unittest.TestCase):
    def test_flat_window_is_steady(self) -> None:
        self.assertTrue(suite.steady_state([100, 100, 100, 100, 100]))

    def test_wide_range_is_not_steady(self) -> None:
        self.assertFalse(suite.steady_state([80, 90, 100, 110, 120]))

    def test_slope_fails_when_range_still_fits(self) -> None:
        window = [100, 103.75, 107.5, 111.25, 115]
        self.assertAlmostEqual(suite.linear_slope(window), 3.75)
        self.assertFalse(suite.steady_state(window))

    def test_window_must_be_five(self) -> None:
        with self.assertRaises(suite.SuiteError):
            suite.steady_state([1, 2, 3, 4])

    def test_zero_window_matches_the_formula(self) -> None:
        self.assertTrue(suite.steady_state([0, 0, 0, 0, 0]))


class FilenameTest(unittest.TestCase):
    def test_every_colon_stays_in_one_name(self) -> None:
        url = "iscsi://127.0.0.1:3260/iqn.2026-01.com.example:data/1"
        self.assertEqual(suite.fio_split(suite.escape_fio_filename(url)), [url])

    def test_unescaped_iqn_colon_splits(self) -> None:
        broken = r"iscsi\://192.168.1.10/iqn.2020-01.com.example:target1/0"
        parts = suite.fio_split(broken)
        self.assertEqual(
            parts,
            [
                "iscsi://192.168.1.10/iqn.2020-01.com.example",
                "target1/0",
            ],
        )


class QueueTest(unittest.TestCase):
    def test_product_and_cap(self) -> None:
        self.assertEqual(suite.task_queue_length(4, 32), 128)
        self.assertEqual(suite.task_queue_length(8, 32), 256)
        with self.assertRaises(suite.SuiteError):
            suite.task_queue_length(16, 32)
        with self.assertRaises(suite.SuiteError):
            suite.task_queue_length(32, 32)


class PortalPortTest(unittest.TestCase):
    def test_a_fixed_port_is_kept(self):
        self.assertEqual(suite.portal_port("127.0.0.1", 3260), 3260)

    def test_port_zero_picks_a_free_port(self):
        port = suite.portal_port("127.0.0.1", 0)
        self.assertNotEqual(port, 0)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", port))

    def test_refuses_a_port_out_of_range(self):
        for port in (-1, 65_536):
            with self.subTest(port=port), self.assertRaises(suite.SuiteError):
                suite.portal_port("127.0.0.1", port)

    def test_command_prints_the_port(self):
        completed = subprocess.run(
            (sys.executable, str(LIB / "suite.py"), "port", "127.0.0.1", "0"),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertGreater(int(completed.stdout), 0)


class PrepareTest(unittest.TestCase):
    def test_local_rewrite_escapes_and_sets_direct(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "job.fio"
            dest = Path(tmp) / "out.fio"
            src.write_text(
                "[job]\nioengine=libiscsi\nfilename=__ISCSI_FILENAME__\n"
                "numjobs=__NUMJOBS__\niodepth=__IODEPTH__\n"
            )
            suite.prepare_job(src, dest, "/data/disk:raw", "4", "32", "io_uring", True)
            text = dest.read_text()
            self.assertIn("direct=1\n", text)
            self.assertIn("ioengine=io_uring\n", text)
            self.assertNotIn("libiscsi", text)
            filename = next(line.split("=", 1)[1] for line in text.splitlines() if line.startswith("filename="))
            self.assertEqual(suite.fio_split(filename), ["/data/disk:raw"])
            self.assertNotIn("__", filename)


class JobsTest(unittest.TestCase):
    def test_rendered_jobs_match_the_script(self) -> None:
        subprocess.check_call([sys.executable, str(ROOT / "render-jobs.py"), "--check"])

    def test_inventory(self) -> None:
        spec = import_render()
        written = spec.jobs()
        names = set(written)
        sizes = ("512", "4k", "8k", "16k", "32k", "64k", "128k")
        mixes = (100, 95, 65, 50, 35, 5, 0)
        iops = {f"iops-m{mix}-bs{size}.fio" for mix in mixes for size in sizes}
        self.assertEqual(len(iops), 49)
        self.assertTrue(iops <= names)
        dirth = {
            "dirth-t8-q32.fio",
            "dirth-t4-q32.fio",
            "dirth-t4-q16.fio",
            "dirth-t4-q8.fio",
            "dirth-t2-q8.fio",
            "dirth-t2-q4.fio",
            "dirth-t1-q4.fio",
            "dirth-t1-q2.fio",
            "dirth-t1-q1.fio",
        }
        self.assertTrue(dirth <= names)
        self.assertNotIn("dirth-t32-q32.fio", names)
        self.assertNotIn("dirth-t16-q32.fio", names)
        for name, text in written.items():
            if not name.endswith(".fio"):
                continue
            self.assertIn("refill_buffers=1", text)
            self.assertNotIn("ioengine=libaio", text)
            for line in text.splitlines():
                code = line.split("#", 1)[0]
                self.assertNotIn("direct=", code)
                self.assertNotIn("buffer_compress_percentage", code)
            for banned in ("bs=256k", "bs=512k", "bs=1m", "bs=2m", "bs=4m", "bs=8m"):
                self.assertNotIn(banned, text, name)
        self.assertNotIn("riscsi-placeholder=bssplit", written["cbw-max.fio"])
        weights = bssplit_weights(written["cbw-max.fio"])
        self.assertEqual(sum(weights), 100)
        self.assertEqual(weights.count(1), 6)
        self.assertIn("1536/1", written["cbw-max.fio"])
        self.assertNotIn("128k", written["cbw-max.fio"].split("bssplit=", 1)[1].splitlines()[0])
        self.assertIn("per_job_logs=0", written["sustained-4k-write.fio"])
        self.assertEqual(suite.assignment(written["baseline-host.cell"], "kind"), "host")
        self.assertEqual(suite.assignment(written["baseline-login.cell"], "kind"), "login")
        self.assertIn("# riscsi-depth-from=dirth-t1-q1", written["cbw-min.fio"])
        self.assertIn("# riscsi-depth-from=knee:max", written["cbw-max.fio"])
        self.assertIn("rwmixread=40", written["cbw-mid.fio"])
        tracks = {
            name: suite.riscsi_comment(text, "track")
            for name, text in written.items()
            if suite.riscsi_comment(text, "track")
        }
        self.assertEqual(
            tracks,
            {
                "iops-m0-bs4k.fio": "iops",
                "iops-m65-bs64k.fio": "iops",
                "iops-m100-bs128k.fio": "iops",
                "tp-128k-write.fio": "write-bw",
                "lat-m0-bs4k.fio": "write-lat-ns",
            },
        )
        self.assertIn("percentile_list=50:90:99:99.9:99.99:99.999", written["lat-4k-write-20min.fio"])
        jumbo = written["baseline-jumbo.cell"]
        self.assertEqual(suite.assignment(jumbo, "kind"), "jumbo")
        self.assertEqual(suite.assignment(jumbo, "size"), "8972")
        script = (ROOT / "run-cell.sh").read_text()
        code = "\n".join(line.split("#", 1)[0] for line in script.splitlines())
        self.assertIn('-M "do"', script)
        self.assertIn('-s "$payload"', script)
        self.assertIn("iscsi-inq -d 6", script)
        self.assertIn("ethtool", script)
        self.assertIn("lscpu", script)
        self.assertIn('plots "$RESULTS"', script)
        self.assertNotIn("iscsiadm", code)
        self.assertNotIn("open-iscsi", code)
        makefile = (ROOT.parent / "Makefile").read_text()
        for load_script in ("run-cell.sh", "baseline-cell.sh", "cpu_benchmark.py"):
            self.assertNotIn(load_script, makefile)
        self.assertEqual(len(written), 87)


def bssplit_weights(text: str) -> list[int]:
    line = next(item for item in text.splitlines() if item.startswith("bssplit="))
    return [int(part.rsplit("/", 1)[1]) for part in line.split("=", 1)[1].split(":")]


class PlotTest(unittest.TestCase):
    def test_figures_from_json_and_iops_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_iops(root / "iops-m100-bs4k" / "round-01")
            self._write_iops(root / "iops-m100-bs4k" / "round-02", iops=30)
            self._write_iops(root / "iops-m0-bs512" / "round-01", read_iops=0, write_iops=8)
            self._write_dirth(root / "dirth-t1-q1" / "round-01")
            sustained = root / "sustained-4k-write" / "round-01"
            sustained.mkdir(parents=True)
            (sustained / "sustained-4k-write_iops.1.log").write_text(
                "60000, 100, 1, 4096, 0\n120000, 50, 1, 4096, 0\n"
            )
            (sustained / "sustained-4k-write_lat.1.log").write_text(
                "60000, 1000, 1, 4096, 0\n120000, 2000, 1, 4096, 0\n"
            )
            gnuplot = root / "gnuplot"
            gnuplot.write_text(
                "\n".join(
                    [
                        "#!/usr/bin/env python3",
                        "import pathlib, sys",
                        "script = pathlib.Path(sys.argv[1]).read_text()",
                        "for line in script.splitlines():",
                        "    line = line.strip()",
                        "    if line.startswith('set output '):",
                        "        name = line.split(None, 2)[2][1:-1]",
                        "        pathlib.Path(name).write_text('svg')",
                        "",
                    ]
                )
            )
            gnuplot.chmod(0o755)
            written = suite.plot_results(root, str(gnuplot))
            names = {path.name for path in written}
            self.assertEqual(
                names,
                {
                    "iops-matrix.svg",
                    "iops-matrix-3d.svg",
                    "dirth.svg",
                    "dirth-pct.svg",
                    "sustained-time.svg",
                    "sustained-bytes.svg",
                },
            )
            matrix = (root / "plots" / "iops-matrix.dat").read_text().splitlines()
            # Last two rounds of the 4k cell average to 25 IOPS. 512 is 0.5 KiB.
            four_k = next(line for line in matrix if line.startswith("4 "))
            self.assertEqual(four_k.split()[2], "25")
            half_k = next(line for line in matrix if line.startswith("0.5 "))
            self.assertEqual(half_k.split()[1], "0")
            sustained_rows = (root / "plots" / "sustained.dat").read_text().splitlines()
            # 100 IOPS * 60 s * 4096 bytes, then another 50 IOPS * 60 s * 4096.
            self.assertEqual(sustained_rows[1].split()[0], "60")
            self.assertEqual(sustained_rows[1].split()[3], "0.024576")
            self.assertEqual(sustained_rows[2].split()[3], "0.036864")

    def test_empty_results_do_not_need_gnuplot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(suite.plot_results(Path(tmp), "/nonexistent/gnuplot"), [])

    def _write_iops(
        self,
        directory: Path,
        read_iops: float = 10,
        write_iops: float = 10,
        iops: float | None = None,
    ) -> None:
        if iops is not None:
            read_iops = iops
            write_iops = 0
        directory.mkdir(parents=True)
        (directory / "result.json").write_text(
            json.dumps(_fio_json(read_iops, write_iops))
        )

    def _write_dirth(self, directory: Path) -> None:
        directory.mkdir(parents=True)
        document = _fio_json(65, 35)
        document["jobs"][0]["read"]["lat_ns"]["percentile"] = {"50.000000": 1000, "99.000000": 9000}
        document["jobs"][0]["write"]["lat_ns"]["percentile"] = {"50.000000": 2000, "99.000000": 4000}
        (directory / "result.json").write_text(json.dumps(document))


def _fio_json(read_iops: float, write_iops: float) -> dict:
    def direction(iops: float) -> dict:
        return {
            "iops": iops,
            "bw": iops,
            "lat_ns": {"mean": 1000, "percentile": {"50.000000": 1000}},
        }

    return {"jobs": [{"read": direction(read_iops), "write": direction(write_iops)}]}


def import_render():
    import importlib.util

    path = ROOT / "render-jobs.py"
    spec = importlib.util.spec_from_file_location("render_jobs", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


if __name__ == "__main__":
    unittest.main()
