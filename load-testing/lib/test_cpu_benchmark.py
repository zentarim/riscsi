import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from collections.abc import Iterator
from collections.abc import Mapping
from collections.abc import Sequence
from pathlib import Path

LIB = Path(__file__).resolve().parent
LOAD_TESTING = LIB.parent
sys.path.insert(0, str(LOAD_TESTING))

import cpu_benchmark  # noqa: E402

PERF_OUTPUT = """# started on Sun Nov  1 23:17:23 2026

7285225603,,cpu_core/instructions/u,8651878979,100.00,,
3738619756,,cpu_core/cycles/u,8651878979,100.00,,
"""


def comparison(change_percent: float, noise_percent: float, p_value: float) -> cpu_benchmark.Comparison:
    return cpu_benchmark.Comparison(100.0, 100.0 + change_percent, change_percent, noise_percent, p_value)


def fio_output(reads: int, writes: int, error: int = 0, syncs: int = 0) -> str:
    return json.dumps(
        {
            "jobs": [
                {
                    "error": error,
                    "read": {"total_ios": reads, "iops": 2_000.5},
                    "write": {"total_ios": writes, "iops": 1_000.5},
                    "sync": {"total_ios": syncs},
                }
            ]
        }
    )


class PassOrderTest(unittest.TestCase):
    def test_eight_passes_follow_the_balanced_pattern(self):
        order = cpu_benchmark.pass_order(8)
        self.assertEqual("".join(side[0] for side in order), "bhhbhbbh")

    def test_every_even_count_is_balanced(self):
        for count in range(2, 22, 2):
            order = cpu_benchmark.pass_order(count)
            self.assertEqual(order.count("base"), order.count("head"))

    def test_odd_count_is_refused(self):
        with self.assertRaises(ValueError):
            cpu_benchmark.pass_order(3)


class JobFileTest(unittest.TestCase):
    def test_fixed_work_replaces_the_time_limit_with_loops(self):
        text = "[job]\nruntime=20\nramp_time=5\ntime_based=1\nbs=4k\n"
        self.assertEqual(cpu_benchmark.fixed_work(text, 12), "[job]\nbs=4k\nloops=12\n")

    def test_fixed_work_refuses_a_job_without_a_time_limit(self):
        with self.assertRaises(RuntimeError):
            cpu_benchmark.fixed_work("[job]\nbs=4k\n", 1)

    def test_substitute_escapes_the_url_and_fills_the_size(self):
        rendered = cpu_benchmark.substitute("filename=__ISCSI_FILENAME__\nsize=__FILL_BYTES__\n", "iscsi://a:1/b")
        self.assertEqual(rendered, "filename=iscsi\\://a\\:1/b\nsize=1073741824\n")

    def test_substitute_refuses_an_unknown_placeholder(self):
        with self.assertRaises(RuntimeError):
            cpu_benchmark.substitute("bs=__BLOCK__\n", "iscsi://a")

    def test_every_baseline_job_renders(self):
        for job in (*cpu_benchmark.JOBS, *cpu_benchmark.EXTRA_JOBS):
            template = (LOAD_TESTING / "baseline" / f"{job.name}.fio").read_text()
            rendered = cpu_benchmark.substitute(cpu_benchmark.fixed_work(template, job.loops), "iscsi://a:1/b")
            self.assertIn(f"loops={job.loops}", rendered)
            self.assertNotIn("time_based", rendered)

    def test_fill_job_renders(self):
        template = (LOAD_TESTING / "baseline" / "fill-256k.fio").read_text()
        self.assertIn("size=1073741824", cpu_benchmark.substitute(template, "iscsi://a:1/b"))


class ParsePerfTest(unittest.TestCase):
    def test_reads_both_counters(self):
        self.assertEqual(cpu_benchmark.parse_perf(PERF_OUTPUT), (7_285_225_603, 3_738_619_756))

    def test_reads_plain_event_names(self):
        text = "5,,instructions:u,9,100.00,,\n3,,cycles:u,9,100.00,,\n"
        self.assertEqual(cpu_benchmark.parse_perf(text), (5, 3))

    def test_refuses_an_uncounted_event(self):
        text = "<not counted>,,cpu_core/instructions/u,0,0.00,,\n3,,cpu_core/cycles/u,9,100.00,,\n"
        with self.assertRaisesRegex(RuntimeError, "did not count"):
            cpu_benchmark.parse_perf(text)

    def test_refuses_a_multiplexed_counter(self):
        text = "5,,cpu_core/instructions/u,9,87.50,,\n3,,cpu_core/cycles/u,9,100.00,,\n"
        with self.assertRaisesRegex(RuntimeError, "87.50%"):
            cpu_benchmark.parse_perf(text)

    def test_refuses_a_missing_counter(self):
        with self.assertRaisesRegex(RuntimeError, "no cycles"):
            cpu_benchmark.parse_perf("5,,cpu_core/instructions/u,9,100.00,,\n")

    def test_decimal_comma_output_is_not_trusted(self):
        text = "5,,cpu_core/instructions/u,9,87,50,,\n3,,cpu_core/cycles/u,9,87,50,,\n"
        with self.assertRaises(RuntimeError):
            cpu_benchmark.parse_perf(text)


class ParseFioTest(unittest.TestCase):
    def test_reads_the_side_that_ran(self):
        self.assertEqual(cpu_benchmark.parse_fio(fio_output(262_144, 0)), (262_144, 2_000.5))
        self.assertEqual(cpu_benchmark.parse_fio(fio_output(0, 49_152)), (49_152, 1_000.5))

    def test_counts_synchronize_cache_as_commands(self):
        self.assertEqual(cpu_benchmark.parse_fio(fio_output(0, 262_144, syncs=8_192)), (270_336, 1_000.5))

    def test_refuses_a_job_error(self):
        with self.assertRaisesRegex(RuntimeError, "job error 5"):
            cpu_benchmark.parse_fio(fio_output(1, 0, error=5))

    def test_refuses_a_job_with_no_io(self):
        with self.assertRaisesRegex(RuntimeError, "no I/O"):
            cpu_benchmark.parse_fio(fio_output(0, 0))

    def test_sample_is_per_command(self):
        sample = cpu_benchmark.make_sample(cpu_benchmark.Counters(1_000, 500), 10, 7.5)
        self.assertEqual(sample, (10, 100.0, 50.0, 7.5))


class StatisticsTest(unittest.TestCase):
    def test_full_separation_of_four_a_side_gives_the_smallest_p(self):
        self.assertAlmostEqual(cpu_benchmark.permutation_p((1, 2, 3, 4), (5, 6, 7, 8)), 2 / 70)

    def test_identical_sides_give_p_one(self):
        self.assertEqual(cpu_benchmark.permutation_p((5, 5), (5, 5)), 1.0)

    def test_large_counts_keep_the_smallest_p(self):
        base = (83_395.1, 83_395.2, 83_395.3, 83_395.4)
        head = (82_991.1, 82_991.2, 82_991.3, 82_991.4)
        self.assertAlmostEqual(cpu_benchmark.permutation_p(base, head), 2 / 70)

    def test_compare_reports_change_and_worst_spread(self):
        result = cpu_benchmark.compare((100.0, 100.0), (108.0, 112.0))
        self.assertEqual(result.base, 100.0)
        self.assertEqual(result.head, 110.0)
        self.assertAlmostEqual(result.change_percent, 10.0)
        self.assertAlmostEqual(result.noise_percent, 400 / 110)


class JudgeTest(unittest.TestCase):
    def test_small_real_change_counts_when_noise_is_smaller(self):
        self.assertEqual(cpu_benchmark.judge(comparison(-0.48, 0.0, 0.029), 4, False), "improved")

    def test_change_under_the_floor_is_no_clear_change(self):
        for change in (0.25, -0.25, 0.01, 0.0):
            with self.subTest(change=change):
                self.assertEqual(cpu_benchmark.judge(comparison(change, 0.0, 0.029), 4, False), "no clear change")

    def test_high_p_is_no_clear_change(self):
        self.assertEqual(cpu_benchmark.judge(comparison(-0.91, 1.43, 0.057), 4, False), "no clear change")

    def test_change_inside_the_noise_is_no_clear_change(self):
        self.assertEqual(cpu_benchmark.judge(comparison(1.0, 1.5, 0.029), 4, False), "no clear change")

    def test_change_equal_to_the_noise_is_no_clear_change(self):
        self.assertEqual(cpu_benchmark.judge(comparison(1.5, 1.5, 0.029), 4, False), "no clear change")

    def test_increase_is_a_regression(self):
        self.assertEqual(cpu_benchmark.judge(comparison(2.0, 0.5, 0.029), 4, False), "regressed")

    def test_three_passes_a_side_cannot_show_significance(self):
        self.assertEqual(cpu_benchmark.judge(comparison(5.0, 0.0, 0.1), 3, False), "too few passes")

    def test_smoke_run_gets_no_verdict(self):
        self.assertEqual(cpu_benchmark.judge(comparison(5.0, 0.0, 0.029), 4, True), "smoke run, not a measurement")


class JudgeCyclesTest(unittest.TestCase):
    small = cpu_benchmark.Job("randread-4k-qd1", 1, True)
    large = cpu_benchmark.Job("read-256k-qd32", 12, False)

    def verdict(self, job: cpu_benchmark.Job, cycles: cpu_benchmark.Comparison, loaded: bool = False) -> str:
        return cpu_benchmark.judge_cycles(job, cycles, 4, False, loaded)

    def test_a_rise_above_the_noise_and_the_floor_regresses(self):
        self.assertEqual(self.verdict(self.small, comparison(2.5, 1.0, 0.029)), "regressed")
        self.assertEqual(self.verdict(self.small, comparison(-2.5, 1.0, 0.029)), "improved")

    def test_a_rise_under_the_floor_or_the_noise_is_no_clear_change(self):
        for [change, noise] in ((1.65, 1.42), (2.0, 0.5), (2.33, 2.5)):
            with self.subTest(change=change, noise=noise):
                self.assertEqual(self.verdict(self.small, comparison(change, noise, 0.029)), "no clear change")

    def test_high_p_is_no_clear_change(self):
        self.assertEqual(self.verdict(self.small, comparison(5.0, 1.0, 0.057)), "no clear change")

    def test_a_loaded_round_is_not_judged(self):
        self.assertEqual(self.verdict(self.small, comparison(9.0, 1.0, 0.029), True), "not judged, load")
        self.assertTrue(cpu_benchmark.is_loaded((0.4, 2.01, 0.5)))
        self.assertFalse(cpu_benchmark.is_loaded((0.4, 2.0, 1.9)))

    def test_a_256k_job_is_shown_only(self):
        self.assertEqual(self.verdict(self.large, comparison(9.0, 1.0, 0.029), True), "shown only")

    def test_only_risen_jobs_are_rerun(self):
        flat = comparison(0.0, 0.0, 1.0)
        results = (
            cpu_benchmark.JobResult("randread-4k-qd1", "no clear change", flat, flat, flat, "regressed"),
            cpu_benchmark.JobResult("randread-4k-qd32", "no clear change", flat, flat, flat, "improved"),
        )
        self.assertEqual(cpu_benchmark.rerun_jobs(cpu_benchmark.JOBS, results), (cpu_benchmark.JOBS[0],))


class ProfileTest(unittest.TestCase):
    def test_reads_symbols_with_commas_and_the_ipc_column(self):
        text = (
            "# Overhead\x1fSymbol \x1fIPC   [IPC Coverage]\n"
            "#\n"
            " 17.77% \x1f[.] riscsi_server::target::thread::poll_turn   \x1f-      -            \n"
            " 3.02%  \x1f[.] <core::option::Option<(u32, u64)> as Clone>::clone \x1f-      -\n"
            " 1.50%  \x1f[k] 0xffffffff81000000\n"
            "\n"
        )
        self.assertEqual(
            cpu_benchmark.parse_perf_report(text),
            {
                "riscsi_server::target::thread::poll_turn": 17.77,
                "<core::option::Option<(u32, u64)> as Clone>::clone": 3.02,
                "0xffffffff81000000": 1.5,
            },
        )

    def test_refuses_an_unknown_line(self):
        with self.assertRaisesRegex(RuntimeError, "unexpected perf report line"):
            cpu_benchmark.parse_perf_report("garbage\n")

    def test_shifts_rank_by_instructions_per_command(self):
        base = {"a": 50.0, "b": 50.0}
        head = {"a": 40.0, "b": 50.0, "c": 10.0}
        shifts = cpu_benchmark.symbol_shifts(base, head, 1_000.0, 1_100.0)
        self.assertEqual(
            shifts,
            (
                cpu_benchmark.SymbolShift("c", 0.0, 110.0),
                cpu_benchmark.SymbolShift("a", 500.0, 440.0),
                cpu_benchmark.SymbolShift("b", 500.0, 550.0),
            ),
        )

    def test_record_samples_only_the_instruction_event(self):
        host = cpu_benchmark.Host(("taskset", "-c", "0-5"), "cpu_core/instructions/u,cpu_core/cycles/u")
        command = cpu_benchmark.record_command(host, 42, Path("out.data"), ("fio", "job.fio"))
        self.assertEqual(command[command.index("-e") + 1], "cpu_core/instructions/u")
        self.assertEqual(command[command.index("-p") + 1], "42")
        self.assertEqual(command[-3:], ("--", "fio", "job.fio"))


class GateTest(unittest.TestCase):
    def result(self, name: str, verdict: str, cycle_verdict: str = "no clear change") -> cpu_benchmark.JobResult:
        flat = comparison(0.0, 0.0, 1.0)
        return cpu_benchmark.JobResult(name, verdict, flat, flat, flat, cycle_verdict)

    def test_a_cycle_rise_stops_only_when_the_rerun_repeats_it(self):
        main = (self.result("a", "no clear change", "regressed"), self.result("b", "no clear change", "regressed"))
        rerun = (self.result("a", "no clear change", "regressed"), self.result("b", "no clear change", "no clear change"))
        self.assertEqual(cpu_benchmark.gate_reasons(main, rerun), ("a cycles",))
        self.assertEqual(cpu_benchmark.gate_reasons(main, ()), ())

    def test_only_an_instruction_regression_stops(self):
        results = (
            self.result("a", "improved"),
            self.result("b", "regressed"),
            self.result("c", "no clear change"),
            self.result("d", "regressed"),
        )
        reasons = cpu_benchmark.gate_reasons(results, ())
        self.assertEqual(reasons, ("b instructions", "d instructions"))
        self.assertEqual(cpu_benchmark.gate_line(reasons), "Gate: stop (b instructions, d instructions)")

    def test_no_regression_passes(self):
        reasons = cpu_benchmark.gate_reasons((self.result("a", "too few passes"),), ())
        self.assertEqual(cpu_benchmark.gate_line(reasons), "Gate: pass")


class HostTest(unittest.TestCase):
    def test_hybrid_host_pins_to_the_performance_cores(self):
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "cpus"
            path.write_text("0-5\n")
            host = cpu_benchmark.detect_host(path)
        self.assertEqual(host.pin, ("taskset", "-c", "0-5"))
        self.assertEqual(host.events, "cpu_core/instructions/u,cpu_core/cycles/u")

    def test_plain_host_uses_generic_events(self):
        with tempfile.TemporaryDirectory() as scratch:
            host = cpu_benchmark.detect_host(Path(scratch) / "missing")
        self.assertEqual(host.pin, ())
        self.assertEqual(host.events, "instructions:u,cycles:u")

    def test_only_the_workload_runs_in_the_initiators_namespace(self):
        host = cpu_benchmark.Host(("taskset", "-c", "0-4"), "cycles:u", ("nsenter", "-n"))
        command = cpu_benchmark.perf_command(host, 42, Path("out.perf"), ("fio", "job.fio"))
        self.assertEqual(command[:4], ("taskset", "-c", "0-4", "env"))
        self.assertEqual(command[-5:], ("--", "nsenter", "-n", "fio", "job.fio"))

    def test_perf_command_forces_the_c_locale_and_wraps_the_workload(self):
        host = cpu_benchmark.Host(("taskset", "-c", "0-5"), "instructions:u")
        command = cpu_benchmark.perf_command(host, 42, Path("out.perf"), ("fio", "job.fio"))
        self.assertEqual(command[:5], ("taskset", "-c", "0-5", "env", "LC_ALL=C"))
        self.assertEqual(command[command.index("-p") + 1], "42")
        self.assertEqual(command[-3:], ("--", "fio", "job.fio"))


class TrackedChangesTest(unittest.TestCase):
    @contextlib.contextmanager
    def repo(self) -> Iterator[Path]:
        with tempfile.TemporaryDirectory() as scratch:
            repo = Path(scratch)
            self.git(repo, "init", "--quiet")
            (repo / "tracked").write_text("one")
            self.git(repo, "add", "tracked")
            identity = ("-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false")
            self.git(repo, *identity, "commit", "--quiet", "--no-verify", "--message=first")
            yield repo

    def git(self, repo: Path, *arguments: str):
        subprocess.run(("git", *arguments), cwd=repo, check=True, timeout=30)

    def test_accepts_a_clean_tree_in_silence(self):
        with self.repo() as repo, contextlib.redirect_stderr(io.StringIO()) as stderr:
            cpu_benchmark.refuse_tracked_changes(repo)
        self.assertEqual(stderr.getvalue(), "")

    def test_lists_an_untracked_file_and_goes_on(self):
        with self.repo() as repo, contextlib.redirect_stderr(io.StringIO()) as stderr:
            (repo / "stray").write_text("x")
            cpu_benchmark.refuse_tracked_changes(repo)
        self.assertEqual(stderr.getvalue(), "untracked files are not measured:\n?? stray\n")

    def test_refuses_a_changed_tracked_file_and_names_only_that(self):
        with self.repo() as repo:
            (repo / "tracked").write_text("two")
            (repo / "stray").write_text("x")
            with self.assertRaisesRegex(RuntimeError, "clean worktree") as caught:
                cpu_benchmark.refuse_tracked_changes(repo)
        self.assertIn(" M tracked", str(caught.exception))
        self.assertNotIn("stray", str(caught.exception))

    def test_refuses_a_staged_new_file(self):
        with self.repo() as repo:
            (repo / "added").write_text("x")
            self.git(repo, "add", "added")
            with self.assertRaisesRegex(RuntimeError, "A  added"):
                cpu_benchmark.refuse_tracked_changes(repo)


class ArgumentsTest(unittest.TestCase):
    def test_defaults_cover_every_job_and_eight_passes(self):
        options = cpu_benchmark.parse_arguments(("main",))
        self.assertEqual(options.head, "HEAD")
        self.assertEqual(options.jobs, cpu_benchmark.JOBS)
        self.assertEqual(options.passes, 8)
        self.assertEqual(options.image, "raw")
        self.assertEqual(options.direct, "off")
        self.assertEqual(options.image_dir, Path("/tmp"))
        self.assertEqual(options.nop_idle_interval, 0)
        self.assertEqual(options.port, 0)
        self.assertFalse(options.data_digest)

    def test_a_fixed_port_is_read(self):
        self.assertEqual(cpu_benchmark.parse_arguments(("main", "--port", "3260")).port, 3260)

    def test_nop_idle_interval_is_read(self):
        options = cpu_benchmark.parse_arguments(("main", "--nop-idle-interval", "5"))
        self.assertEqual(options.nop_idle_interval, 5)

    def test_data_digest_is_read(self):
        self.assertTrue(cpu_benchmark.parse_arguments(("main", "--data-digest")).data_digest)

    def test_direct_moves_the_image_off_tmp(self):
        for direct in ("on", "head"):
            with self.subTest(direct=direct):
                options = cpu_benchmark.parse_arguments(("main", "--direct", direct))
                self.assertEqual(options.image_dir, cpu_benchmark.LOAD_TESTING.parent / "target")
        options = cpu_benchmark.parse_arguments(("main", "--direct", "on", "--image-dir", "/srv"))
        self.assertEqual(options.image_dir, Path("/srv"))

    def test_direct_suits_every_image(self):
        for image in ("raw", "qcow2", "qcow2-backing"):
            with self.subTest(image=image):
                options = cpu_benchmark.parse_arguments(("main", "--image", image, "--direct", "head"))
                self.assertEqual(options.direct, "head")
                self.assertEqual(options.image_dir, cpu_benchmark.LOAD_TESTING.parent / "target")

    def test_smoke_runs_two_passes_of_one_job(self):
        options = cpu_benchmark.parse_arguments(("main", "--smoke"))
        self.assertEqual(options.passes, 2)
        self.assertEqual(len(options.jobs), 1)

    def test_jobs_are_comma_separated(self):
        options = cpu_benchmark.parse_arguments(("main", "--jobs", "read-256k-qd32,write-256k-qd32"))
        self.assertEqual(tuple(job.loops for job in options.jobs), (12, 12))

    def test_extra_jobs_are_opt_in(self):
        for job in cpu_benchmark.EXTRA_JOBS:
            self.assertNotIn(job, cpu_benchmark.JOBS)
        options = cpu_benchmark.parse_arguments(("main", "--jobs", "randwrite-4k-qd1-fsync"))
        self.assertEqual(options.jobs, cpu_benchmark.EXTRA_JOBS[:1])

    def test_depth_jobs_fill_the_gap_between_one_and_thirty_two(self):
        for workload in ("randread", "randwrite"):
            names = ",".join(f"{workload}-4k-qd{depth}" for depth in (2, 4, 8, 16))
            options = cpu_benchmark.parse_arguments(("main", "--jobs", names))
            self.assertEqual(tuple(job.name for job in options.jobs), tuple(names.split(",")))
            for job in options.jobs:
                template = (LOAD_TESTING / "baseline" / f"{job.name}.fio").read_text()
                self.assertIn(f"iodepth={job.name.rpartition('qd')[2]}\n", template)
                self.assertIn(f"rw={workload}\n", template)

    def test_the_64k_read_is_opt_in_and_shown_only(self):
        options = cpu_benchmark.parse_arguments(("main", "--jobs", "read-64k-qd32"))
        [job] = options.jobs
        self.assertNotIn(job, cpu_benchmark.JOBS)
        template = (LOAD_TESTING / "baseline" / f"{job.name}.fio").read_text()
        self.assertIn("bs=64k\n", template)
        self.assertIn("iodepth=32\n", template)

    def test_qcow2_options_need_a_qcow2_image(self):
        for image in ("qcow2", "qcow2-backing"):
            with self.subTest(image=image):
                options = cpu_benchmark.parse_arguments(
                    ("main", "--image", image, "--qcow2-option", "l2_cache_size=131072", "--qcow2-option", "a=b")
                )
                self.assertEqual(options.qcow2_option, (("l2_cache_size", "131072"), ("a", "b")))
        self.assertEqual(cpu_benchmark.parse_arguments(("main",)).qcow2_option, ())

    def test_bad_arguments_are_refused(self):
        for arguments in (
            ("main", "--passes", "3"),
            ("main", "--passes", "22"),
            ("main", "--jobs", "nonsense"),
            ("main", "--smoke", "--passes", "8"),
            ("main", "--direct", "yes"),
            ("main", "--nop-idle-interval", "-1"),
            ("main", "--nop-idle-interval", "five"),
            ("main", "--nopin-interval", "5"),
            ("main", "--port", "-1"),
            ("main", "--port", "65536"),
            ("main", "--qcow2-option", "l2_cache_size=1"),
            ("main", "--image", "qcow2", "--qcow2-option", "l2_cache_size"),
            ("main", "--image", "qcow2", "--qcow2-option", "L2=1"),
            ("main", "--image", "qcow2", "--qcow2-option", "l2_cache_size="),
        ):
            with self.subTest(arguments=arguments), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    cpu_benchmark.parse_arguments(arguments)


class BlockDeviceOptionTest(unittest.TestCase):
    def test_only_options_the_help_lists_are_passed(self):
        help_text = "usage: riscsi-cmd block_device add [--direct {true,false}] [--l2_cache_size L2_CACHE_SIZE]"
        options = (("l2_cache_size", "131072"), ("refcount_cache_size", "262144"))
        accepted = cpu_benchmark.accepted_options(help_text, options)
        self.assertEqual(cpu_benchmark.option_arguments(accepted), ("--l2_cache_size", "131072"))

    def test_a_hyphenated_target_flag_is_found(self):
        help_text = "usage: riscsi-cmd target add [--immediate-data {true,false}] [--max-io-workers MAX_IO_WORKERS]"
        options = cpu_benchmark.target_options(16)
        accepted = cpu_benchmark.accepted_options(help_text, options)
        self.assertEqual(cpu_benchmark.option_arguments(accepted), ("--max-io-workers", "16"))
        self.assertEqual(cpu_benchmark.accepted_options("[--max-io N]", options), ())
        self.assertEqual(cpu_benchmark.target_options(None), ())

    def test_a_prefix_of_a_listed_flag_is_not_accepted(self):
        help_text = "[--l2_cache_size_max N]"
        self.assertEqual(cpu_benchmark.accepted_options(help_text, (("l2_cache_size", "1"),)), ())


class SideArgumentsTest(unittest.TestCase):
    def test_a_zero_nop_idle_interval_sends_nothing(self):
        build = cpu_benchmark.Build(Path("riscsi-server"), Path("riscsi-cmd"))
        with unittest.mock.patch.object(cpu_benchmark, "run_checked", side_effect=AssertionError("ran")):
            arguments = cpu_benchmark.side_arguments(build, False, (), (), 0)
        self.assertEqual(arguments, cpu_benchmark.SideArguments((), (), ()))

    def test_the_nop_idle_interval_goes_to_portal_add_when_it_takes_it(self):
        build = cpu_benchmark.Build(Path("riscsi-server"), Path("riscsi-cmd"))
        help_texts = {
            "target": "usage: riscsi-cmd target add [--max-io-workers MAX_IO_WORKERS]",
            "portal": "usage: riscsi-cmd portal add [--nop-idle-interval NOP_IDLE_INTERVAL]",
        }
        with unittest.mock.patch.object(
            cpu_benchmark,
            "run_checked",
            side_effect=lambda argv: help_texts[argv[1]],
        ):
            arguments = cpu_benchmark.side_arguments(build, True, (), cpu_benchmark.target_options(16), 5)
        self.assertEqual(arguments.block_device, ("--direct", "true"))
        self.assertEqual(arguments.target, ("--max-io-workers", "16"))
        self.assertEqual(arguments.portal, ("--nop-idle-interval", "5"))

    def test_an_older_side_takes_the_nopin_interval_on_portal_add(self):
        build = cpu_benchmark.Build(Path("riscsi-server"), Path("riscsi-cmd"))
        help_texts = {
            "target": "usage: riscsi-cmd target add [--max-io-workers MAX_IO_WORKERS]",
            "portal": "usage: riscsi-cmd portal add [--nopin-interval NOPIN_INTERVAL]",
        }
        with unittest.mock.patch.object(
            cpu_benchmark,
            "run_checked",
            side_effect=lambda argv: help_texts[argv[1]],
        ):
            arguments = cpu_benchmark.side_arguments(build, False, (), cpu_benchmark.target_options(16), 5)
        self.assertEqual(arguments.target, ("--max-io-workers", "16"))
        self.assertEqual(arguments.portal, ("--nopin-interval", "5"))

    def test_an_older_side_takes_the_nopin_interval_on_target_add(self):
        build = cpu_benchmark.Build(Path("riscsi-server"), Path("riscsi-cmd"))
        help_texts = {
            "target": "usage: riscsi-cmd target add [--nopin-interval N] [--max-io-workers MAX_IO_WORKERS]",
            "portal": "usage: riscsi-cmd portal add [--tcp-user-timeout TCP_USER_TIMEOUT]",
        }
        with unittest.mock.patch.object(
            cpu_benchmark,
            "run_checked",
            side_effect=lambda argv: help_texts[argv[1]],
        ):
            arguments = cpu_benchmark.side_arguments(build, False, (), cpu_benchmark.target_options(16), 5)
        self.assertEqual(arguments.target, ("--nopin-interval", "5", "--max-io-workers", "16"))
        self.assertEqual(arguments.portal, ())

    def test_direct_goes_ahead_of_the_accepted_qcow2_options(self):
        build = cpu_benchmark.Build(Path("riscsi-server"), Path("riscsi-cmd"))
        help_text = "usage: riscsi-cmd block_device add [--direct {true,false}] [--l2_cache_size N]"
        with unittest.mock.patch.object(cpu_benchmark, "run_checked", return_value=help_text):
            arguments = cpu_benchmark.side_arguments(build, True, (("l2_cache_size", "131072"),), (), 0)
        self.assertEqual(arguments.block_device, ("--direct", "true", "--l2_cache_size", "131072"))


class DataDigestTest(unittest.TestCase):
    def expose(self, data_digest: bool, address: str = "127.0.0.1") -> tuple[str, str]:
        checked: list[str] = []

        def run_checked(command: Sequence[str]) -> str:
            if "iscsi-inq" in command:
                checked.append(command[-1])
            return "--target-name"

        build = cpu_benchmark.Build(Path("riscsi-server"), Path("riscsi-cmd"))
        settings = cpu_benchmark.Settings((), "raw", Path("/tmp"), 3260, "fio", data_digest, address)
        with (
            unittest.mock.patch.object(cpu_benchmark, "run_checked", run_checked),
            unittest.mock.patch.object(cpu_benchmark, "portal_port", return_value=3260),
        ):
            url = cpu_benchmark.expose_image(
                build, Path("control.sock"), Path("disk.raw"), settings, cpu_benchmark.SideArguments((), ())
            )
        [inquired] = checked
        return url, inquired

    def test_only_the_url_fio_gets_asks_for_a_data_digest(self):
        plain = "iscsi://127.0.0.1:3260/iqn.2026-01.com.example:data/1"
        self.assertEqual(self.expose(False), (plain, plain))
        self.assertEqual(self.expose(True), (f"{plain}?data_digest=crc32c", plain))

    def test_the_portal_and_the_url_take_the_address(self):
        url = "iscsi://10.99.0.1:3260/iqn.2026-01.com.example:data/1"
        self.assertEqual(self.expose(False, "10.99.0.1"), (url, url))

    def test_a_fio_that_ignores_the_url_option_is_refused(self):
        for [error, refused] in (
            ("iscsi: failed to parse url: iscsi://: Invalid URL argument for data_digest: unknown", False),
            ("iscsi: failed to connect to LUN : Connection refused", True),
        ):
            probe = subprocess.CompletedProcess((), 1, "", error)
            with (
                self.subTest(error=error),
                unittest.mock.patch.object(cpu_benchmark.subprocess, "run", return_value=probe),
            ):
                if not refused:
                    cpu_benchmark.require_data_digest("fio")
                    continue
                with self.assertRaisesRegex(RuntimeError, "3.41-3"):
                    cpu_benchmark.require_data_digest("fio")


class LunAddFlagsTest(unittest.TestCase):
    def test_a_build_gets_the_flags_its_help_lists(self):
        build = cpu_benchmark.Build(Path("riscsi-server"), Path("riscsi-cmd"))
        for [help_text, flags] in (
            (
                "usage: riscsi-cmd lun add --target-name TARGET_NAME [--block-device-name N]",
                ("--target-name", "--block-device-name"),
            ),
            ("usage: riscsi-cmd lun add --target TARGET [--block_device B]", ("--target", "--block_device")),
        ):
            with self.subTest(flags=flags):
                with unittest.mock.patch.object(cpu_benchmark, "run_checked", return_value=help_text):
                    self.assertEqual(cpu_benchmark.lun_add_flags(build), flags)


class ImageTest(unittest.TestCase):
    def test_backing_image_is_an_unfilled_overlay_over_a_raw_base(self):
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "disk.qcow2-backing"
            cpu_benchmark.create_image(path, "qcow2-backing")
            info = json.loads(cpu_benchmark.run_checked(("qemu-img", "info", "--output=json", str(path))))
            base = Path(scratch) / "base.raw"
            self.assertEqual(info["backing-filename"], str(base))
            self.assertEqual(info["backing-filename-format"], "raw")
            self.assertEqual(info["virtual-size"], base.stat().st_size)
        self.assertFalse(cpu_benchmark.is_filled("qcow2-backing"))
        self.assertTrue(cpu_benchmark.is_filled("qcow2"))
        self.assertTrue(cpu_benchmark.is_filled("raw"))


class RunPassTest(unittest.TestCase):
    def run_pass(self, image: str) -> tuple[tuple[tuple[str, ...], ...], Mapping[str, str]]:
        events: list[tuple[str, ...]] = []

        @contextlib.contextmanager
        def running_server(
            _build: cpu_benchmark.Build,
            _host: cpu_benchmark.Host,
            _socket_path: Path,
            log_path: Path,
        ) -> Iterator[str]:
            events.append(("start", log_path.name))
            yield log_path.name
            events.append(("stop",))

        def create_image(path: Path, _image: str):
            events.append(("create", path.name))

        def expose_image(
            _build: cpu_benchmark.Build,
            _socket_path: Path,
            image_path: Path,
            _settings: cpu_benchmark.Settings,
            _arguments: cpu_benchmark.SideArguments,
        ) -> str:
            events.append(("expose", image_path.name))
            return "iscsi://127.0.0.1:3260/target/1"

        def run_fill(_fio: str, _host: cpu_benchmark.Host, _url: str, _directory: Path, _env: Mapping[str, str]):
            events.append(("fill",))

        def measure(
            job: cpu_benchmark.Job,
            server: str,
            _host: cpu_benchmark.Host,
            _settings: cpu_benchmark.Settings,
            _url: str,
            _directory: Path,
            _env: Mapping[str, str],
        ) -> str:
            events.append(("measure", job.name))
            return server

        jobs = (cpu_benchmark.Job("first", 1, True), cpu_benchmark.Job("second", 1, True))
        build = cpu_benchmark.Build(Path("riscsi-server"), Path("riscsi-cmd"))
        host = cpu_benchmark.Host((), "")
        with (
            tempfile.TemporaryDirectory() as scratch,
            unittest.mock.patch.object(cpu_benchmark, "running_server", running_server),
            unittest.mock.patch.object(cpu_benchmark, "create_image", create_image),
            unittest.mock.patch.object(cpu_benchmark, "expose_image", expose_image),
            unittest.mock.patch.object(cpu_benchmark, "run_fill", run_fill),
        ):
            settings = cpu_benchmark.Settings(jobs, image, Path(scratch), 3260, "fio")
            arguments = cpu_benchmark.SideArguments((), ())
            measured = cpu_benchmark.run_pass(build, host, settings, Path(scratch) / "pass", arguments, measure)
        return tuple(events), measured

    def test_a_filled_image_is_filled_on_its_own_server_then_shared_by_fresh_servers(self):
        [events, measured] = self.run_pass("raw")
        self.assertEqual(
            events,
            (
                ("create", "disk.raw"),
                ("start", "fill.server.log"),
                ("expose", "disk.raw"),
                ("fill",),
                ("stop",),
                ("start", "first.server.log"),
                ("expose", "disk.raw"),
                ("measure", "first"),
                ("stop",),
                ("start", "second.server.log"),
                ("expose", "disk.raw"),
                ("measure", "second"),
                ("stop",),
            ),
        )
        self.assertEqual(measured, {"first": "first.server.log", "second": "second.server.log"})

    def test_an_unfilled_image_is_created_fresh_for_each_job(self):
        [events, measured] = self.run_pass("qcow2-backing")
        self.assertEqual(
            events,
            (
                ("create", "first.qcow2-backing"),
                ("start", "first.server.log"),
                ("expose", "first.qcow2-backing"),
                ("measure", "first"),
                ("stop",),
                ("create", "second.qcow2-backing"),
                ("start", "second.server.log"),
                ("expose", "second.qcow2-backing"),
                ("measure", "second"),
                ("stop",),
            ),
        )
        self.assertEqual(measured, {"first": "first.server.log", "second": "second.server.log"})


class CodeDigestTest(unittest.TestCase):
    def test_the_build_id_does_not_change_the_code(self):
        with tempfile.TemporaryDirectory() as scratch:
            stripped = Path(scratch) / "true"
            subprocess.run(
                ("objcopy", "--remove-section", ".note.gnu.build-id", "/bin/true", str(stripped)),
                check=True,
                timeout=30,
            )
            self.assertEqual(cpu_benchmark.code_digest(Path("/bin/true")), cpu_benchmark.code_digest(stripped))

    def test_different_code_differs(self):
        self.assertNotEqual(cpu_benchmark.code_digest(Path("/bin/true")), cpu_benchmark.code_digest(Path("/bin/false")))


class ReportTest(unittest.TestCase):
    def report_inputs(self) -> tuple[cpu_benchmark.RunInfo, cpu_benchmark.Round]:
        info = cpu_benchmark.RunInfo(
            "main",
            "a" * 40,
            "HEAD",
            "b" * 40,
            "raw",
            "head",
            "/srv/images",
            False,
            (),
            ("--l2_cache_size", "131072"),
            (),
            ("--max-io-workers", "16"),
            ("base", "head"),
            "CPU",
            "7.2",
            "fio-3.41",
            "instructions:u,cycles:u",
            5.19,
            False,
        )
        base = (cpu_benchmark.Sample(10, 100.0, 50.0, 7.0),)
        head = (cpu_benchmark.Sample(10, 99.0, 50.0, 7.0),)
        result = cpu_benchmark.summarise(cpu_benchmark.JOBS[4], base, head, False, True)
        samples = {"read-256k-qd32": {"base": base, "head": head}}
        return info, cpu_benchmark.Round(("base", "head"), (0.5, 5.19), (result,), samples)

    def test_markdown_states_the_verdict_and_its_limits(self):
        [info, main] = self.report_inputs()
        text = cpu_benchmark.render_markdown(info, main, None, (), ())
        self.assertIn("| read-256k-qd32 | 100 | 99 | -1.00% | 0.00% | 1.000 | too few passes |", text)
        self.assertIn("| read-256k-qd32 | 50 | 50 | +0.00% | 0.00% | 1.000 | shown only |", text)
        self.assertNotIn("## Cycle rerun", text)
        self.assertNotIn("## Profile", text)
        self.assertIn("Kernel work, including io_uring, is not counted", text)
        self.assertIn("- Load before each pass: 0.50 5.19", text)
        self.assertIn("Load passed 2.0 before a pass, so cycles were not judged", text)
        self.assertIn("- Direct I/O: head, image in `/srv/images`", text)
        self.assertIn("- Data-Digest: None", text)
        self.assertIn("- Block device options: base none, head `--l2_cache_size 131072`", text)
        self.assertIn("- Target options: base none, head `--max-io-workers 16`", text)
        self.assertTrue(text.endswith("Gate: pass\n"))

    def test_markdown_shows_the_data_digest(self):
        [info, main] = self.report_inputs()
        text = cpu_benchmark.render_markdown(info._replace(data_digest=True), main, None, (), ())
        self.assertIn("- Data-Digest: CRC32C", text)

    def test_markdown_shows_a_rerun(self):
        [info, main] = self.report_inputs()
        text = cpu_benchmark.render_markdown(info, main, main, (), ("read-256k-qd32 cycles",))
        self.assertIn("## Cycle rerun\n\n2 passes, order base head, load before each pass 0.50 5.19", text)
        self.assertTrue(text.endswith("Gate: stop (read-256k-qd32 cycles)\n"))

    def test_identical_code_passes_without_a_measurement(self):
        [info, _main] = self.report_inputs()
        text = cpu_benchmark.render_identical(info._replace(order=()))
        self.assertIn("Identical code, not measured", text)
        self.assertTrue(text.endswith("Gate: pass\n"))
        report = json.loads(cpu_benchmark.render_json(info, None, None, (), ()))
        self.assertTrue(report["identical_code"])
        self.assertEqual(report["gate"], {"stop": False, "reasons": []})

    def test_json_keeps_the_verdict_and_every_sample(self):
        [info, main] = self.report_inputs()
        profile = cpu_benchmark.Profile("read-256k-qd32", (cpu_benchmark.SymbolShift("poll_turn", 10.0, 12.0),))
        report = json.loads(cpu_benchmark.render_json(info, main, main, (profile,), ("read-256k-qd32 instructions",)))
        job = report["jobs"]["read-256k-qd32"]
        self.assertEqual(job["verdict"], "too few passes")
        self.assertEqual(job["cycle_verdict"], "shown only")
        self.assertEqual(report["rerun"]["order"], ["base", "head"])
        self.assertEqual(report["loads"], [0.5, 5.19])
        self.assertFalse(report["identical_code"])
        self.assertEqual(report["profiles"], {"read-256k-qd32": [{"symbol": "poll_turn", "base": 10.0, "head": 12.0}]})
        self.assertIn("read-256k-qd32", report["rerun"]["jobs"])
        self.assertEqual(job["samples"]["head"][0]["instructions"], 99.0)
        self.assertEqual(report["info"]["head_commit"], "b" * 40)
        self.assertEqual(report["gate"], {"stop": True, "reasons": ["read-256k-qd32 instructions"]})

    def test_markdown_shows_a_profile(self):
        [info, main] = self.report_inputs()
        shifts = (
            cpu_benchmark.SymbolShift("riscsi_server::target::thread::poll_turn", 1_200.0, 2_050.0),
            cpu_benchmark.SymbolShift("<a as b>::c|d", 30.0, 10.0),
        )
        profile = cpu_benchmark.Profile("read-256k-qd32", shifts)
        text = cpu_benchmark.render_markdown(info, main, None, (profile,), ("read-256k-qd32 instructions",))
        self.assertIn("## Profile of read-256k-qd32", text)
        self.assertIn("| `riscsi_server::target::thread::poll_turn` | 1 200 | 2 050 | +850 |", text)
        self.assertIn("| `<a as b>::c\\|d` | 30 | 10 | -20 |", text)


if __name__ == "__main__":
    unittest.main()
