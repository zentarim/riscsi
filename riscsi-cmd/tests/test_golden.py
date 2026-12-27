import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from collections.abc import Mapping
from collections.abc import Sequence
from pathlib import Path
from typing import Union

from riscsi_cmd import cli

_GOLDEN = Path(__file__).with_name("golden").joinpath("cases.json")
_CASES = json.loads(_GOLDEN.read_text())


def _stdin_bytes(case: Mapping[str, object]) -> bytes:
    if "lines" in case:
        text = "".join(f"{line}\n" for line in case["lines"])
    elif "stdin" in case:
        text = case["stdin"]
    else:
        text = ""
    return text.encode("utf-8", "surrogateescape")


def _write_files(case: Mapping[str, object], directory: str):
    if "files" not in case:
        return
    for [name, text] in case["files"].items():
        data = text.encode("utf-8", "surrogateescape")
        Path(directory, name).write_bytes(data)


def _run_cli(argv: Sequence[str]) -> int:
    try:
        return cli.run(argv)
    except SystemExit as error:
        return error.code


def _replay(case: Mapping[str, object]) -> tuple[int, str, str]:
    stdout = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    stderr = io.StringIO()
    stdin = io.TextIOWrapper(io.BytesIO(_stdin_bytes(case)), encoding="utf-8")
    with tempfile.TemporaryDirectory() as directory:
        _write_files(case, directory)
        argv = [item.replace("{dir}", directory) for item in case["argv"]]
        with (
            unittest.mock.patch.object(sys, "stdin", stdin),
            unittest.mock.patch.object(sys, "stdout", stdout),
            unittest.mock.patch.object(sys, "stderr", stderr),
            unittest.mock.patch.object(
                cli,
                "DEFAULT_CONTROL_SOCKET",
                os.path.join(directory, "absent.sock"),
            ),
        ):
            code = _run_cli(argv)
    stdout.flush()
    return code, stdout.buffer.getvalue().decode("utf-8"), stderr.getvalue()


def _deviation_tags(deviation: Union[str, Sequence[str]]) -> Sequence[str]:
    if isinstance(deviation, str):
        return (deviation,)
    return deviation


class GoldenTest(unittest.TestCase):
    def test_corpus_is_loaded(self):
        self.assertGreater(len(_CASES), 700)

    def test_cases_match_the_rust_binary(self):
        for case in _CASES:
            with self.subTest(case["name"]):
                [code, stdout, stderr] = _replay(case)
                self.assertEqual(code, case["exit"])
                self.assertEqual(len(stderr) > 0, case["stderr"])
                if case["stdout"] is not None:
                    self.assertEqual(stdout, case["stdout"])

    def test_deviations_are_only_known_tags(self):
        deviations = {
            tag
            for case in _CASES
            if "deviation" in case
            for tag in _deviation_tags(case["deviation"])
        }
        self.assertEqual(
            deviations,
            {
                "toml-1.1",
                "config-backend",
                "config-directory",
                "config-unknown-key",
                "flag-choices",
                "defaults-sent",
                "toml-null",
                "json-line-indented",
                "output-after-command",
                "toml-integer-range",
                "referenced-names",
                "nop-on-portal",
                "export",
            },
        )


class ProcessTest(unittest.TestCase):
    def _run(
        self,
        argv: Sequence[str],
        stdin: bytes,
    ) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-m", "riscsi_cmd", *argv],
            input=stdin,
            capture_output=True,
            timeout=10,
        )

    def test_exit_code_reaches_the_shell(self):
        self.assertEqual(self._run(["bogus"], b"").returncode, 2)
        self.assertEqual(
            self._run(["daemon", "config", "show"], b"").returncode,
            1,
        )
        self.assertEqual(self._run(["--help"], b"").returncode, 0)

    def test_stdio_endpoint_keeps_two_lines_that_arrive_together(self):
        stdin = (
            b'{"schema":"riscsi-control/1"}\n'
            b'{"id":"riscsi-cmd-1","ok":{}}\n'
        )
        completed = self._run(
            ["--control-socket", "-", "daemon", "show"],
            stdin,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_refused_command_prints_the_response_and_names_it_on_stderr(self):
        stdin = (
            b'{"schema":"riscsi-control/1"}\n'
            b'{"id":"riscsi-cmd-1","error":'
            b'{"code":"not_found","message":"gone"}}\n'
        )
        completed = self._run(
            ["--control-socket", "-", "daemon", "show"],
            stdin,
        )
        self.assertEqual(completed.returncode, 1)
        self.assertIn(b'"error"', completed.stdout)
        self.assertIn(b"not_found: gone", completed.stderr)

    def test_interrupt_exits_while_the_stdio_endpoint_waits(self):
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "riscsi_cmd",
                "--control-socket",
                "-",
                "daemon",
                "show",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        self.addCleanup(process.stdout.close)
        self.addCleanup(process.stdin.close)
        self.assertIn(b"riscsi-control/1", process.stdout.readline())
        process.send_signal(signal.SIGINT)
        self.assertEqual(process.wait(timeout=5), 130)

    def test_closed_stdout_exits_with_an_error_and_no_traceback(self):
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "riscsi_cmd",
                "--config",
                "-",
                "daemon",
                "config",
                "show",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        process.stdout.close()
        [_stdout, stderr] = process.communicate(b"[daemon]\n", timeout=10)
        self.assertEqual(process.returncode, 1, stderr)
        self.assertNotIn(b"Traceback", stderr)
        self.assertNotIn(b"Exception ignored", stderr)


if __name__ == "__main__":
    unittest.main()
