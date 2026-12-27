import argparse
import contextlib
import io
import json
import logging
import subprocess
import sys
import tempfile
import tomllib
import unittest
import unittest.mock
from collections.abc import Iterator
from collections.abc import Sequence
from datetime import UTC
from datetime import datetime
from pathlib import Path

from riscsi_cmd import DEFAULT_CONTROL_SOCKET
from riscsi_cmd import OutputFormat
from riscsi_cmd import PortalAddress
from riscsi_cmd import PortalGroupConfig
from riscsi_cmd import cli
from riscsi_cmd import manpage


def _usage_error(argv: Sequence[str]) -> int:
    with contextlib.redirect_stderr(io.StringIO()):
        try:
            return cli.run(argv)
        except SystemExit as error:
            return error.code


class ParseTest(unittest.TestCase):
    def test_default_control_socket_when_flag_omitted(self):
        args = cli.parse_args(["daemon", "show"])
        self.assertEqual(args.control_socket, DEFAULT_CONTROL_SOCKET)

    def test_a_repeated_control_socket_is_a_usage_error(self):
        cases = (
            ("/tmp/a.sock", "-"),
            ("/tmp/a.sock", "/tmp/a.sock"),
        )
        for [first, second] in cases:
            argv = [
                "--control-socket",
                first,
                "--control-socket",
                second,
                "portal",
                "list",
            ]
            with self.subTest(argv=argv):
                self.assertEqual(_usage_error(argv), 2)

    def test_a_dead_control_socket_fails_with_an_io_error(self):
        with tempfile.TemporaryDirectory() as directory:
            endpoint = str(Path(directory, "absent.sock"))
            with contextlib.redirect_stderr(io.StringIO()) as stderr:
                code = cli.run(
                    ["--control-socket", endpoint, "portal", "list"]
                )
        self.assertEqual(code, 1)
        self.assertTrue(
            stderr.getvalue().startswith(f"Error: control: io: {endpoint}: ")
        )

    def test_append_preserves_config_order(self):
        args = cli.parse_args(
            [
                "--config",
                "/etc/riscsi/main.toml",
                "--config",
                "-",
                "daemon",
                "config",
                "show",
            ]
        )
        self.assertEqual(args.config_paths, ["/etc/riscsi/main.toml", "-"])

    def test_a_given_socket_replaces_the_default(self):
        args = cli.parse_args(
            ["--control-socket", "/tmp/a.sock", "portal", "list"]
        )
        self.assertEqual(args.control_socket, "/tmp/a.sock")

    def test_output_format_defaults_to_json_indented(self):
        args = cli.parse_args(["portal", "list"])
        self.assertIs(args.output, OutputFormat.JSON_INDENTED)

    def test_attached_output_flag_before_a_long_flag(self):
        args = cli.parse_args(
            [
                "-Ojson-line",
                "--control-socket",
                "/tmp/a.sock",
                "portal",
                "list",
            ]
        )
        self.assertIs(args.output, OutputFormat.JSON_LINE)

    def test_output_flag_may_follow_the_command(self):
        for flag in (["-O", "json-line"], ["--output=json-line"]):
            with self.subTest(flag):
                args = cli.parse_args(["portal", "list", *flag])
                self.assertIs(args.output, OutputFormat.JSON_LINE)

    def test_output_flag_before_and_after_the_command_is_refused(self):
        argv = ["-O", "toml", "portal", "list", "-O", "toml"]
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaises(SystemExit) as raised:
                cli.parse_args(argv)
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("--output/-O cannot be repeated", stderr.getvalue())

    def test_every_command_takes_the_output_flag_after_it(self):
        for command in manpage.commands(cli._build_parser()):
            if manpage._is_group(command.parser):
                continue
            with self.subTest(command.path):
                flags = {
                    flag
                    for action in command.parser._actions
                    for flag in action.option_strings
                }
                self.assertLessEqual({"--output", "-O"}, flags)

    def test_initiator_acl_flag_takes_any_none_or_names(self):
        cases = (
            ("any", "any"),
            ("none", ()),
            ("iqn.2026-11.example:a", ("iqn.2026-11.example:a",)),
            ("iqn.a,eui.0a", ("iqn.a", "eui.0a")),
        )
        for op in ("add", "set"):
            args = cli.parse_args(["target", op, "--name", "t"])
            self.assertEqual(cli._chosen_initiator_acl(args), "any", op)
            for [text, acl] in cases:
                args = cli.parse_args(
                    ["target", op, "--name", "t", "--initiator-acl", text]
                )
                self.assertEqual(cli._chosen_initiator_acl(args), acl, f"{op} {text}")

    def test_portal_group_flags_take_all_none_or_groups(self):
        for op in ("add", "set"):
            args = cli.parse_args(["target", op, "--name", "t"])
            self.assertIsNone(cli._chosen_portal_groups(args), op)
            for [text, groups] in (("all", "all"), ("none", ())):
                args = cli.parse_args(
                    ["target", op, "--name", "t", "--portal-groups", text]
                )
                self.assertEqual(cli._chosen_portal_groups(args), groups, text)
            args = cli.parse_args(
                [
                    "target",
                    op,
                    "--name",
                    "t",
                    "--portal-group",
                    "2=10.0.0.1:3261,[fd00::1]",
                    "--portal-group",
                    "7=10.0.0.2",
                ]
            )
            self.assertEqual(
                cli._chosen_portal_groups(args),
                (
                    PortalGroupConfig(
                        2,
                        (
                            PortalAddress("10.0.0.1", 3261),
                            PortalAddress("fd00::1", 3260),
                        ),
                    ),
                    PortalGroupConfig(7, (PortalAddress("10.0.0.2", 3260),)),
                ),
            )

    def test_portal_group_flags_refuse_bad_values_and_each_other(self):
        for flags in (
            ("--portal-groups", "some"),
            ("--portal-group", "10.0.0.1"),
            ("--portal-group", "x=10.0.0.1"),
            ("--portal-group", "65536=10.0.0.1"),
            ("--portal-group", "2=host.example"),
            ("--portal-groups", "all", "--portal-group", "2=10.0.0.1"),
        ):
            with self.assertRaises(SystemExit, msg=str(flags)):
                with contextlib.redirect_stderr(io.StringIO()):
                    cli.parse_args(["target", "add", "--name", "t", *flags])

    def test_immediate_data_flag_takes_true_or_false(self):
        for op in ("add", "set"):
            args = cli.parse_args(["target", op, "--name", "t"])
            self.assertIs(cli._chosen_immediate_data(args), True, op)
            for [text, value] in (("true", True), ("false", False)):
                args = cli.parse_args(
                    ["target", op, "--name", "t", "--immediate-data", text]
                )
                self.assertIs(cli._chosen_immediate_data(args), value, f"{op} {text}")

    def test_max_io_workers_flag_takes_an_unsigned_number(self):
        for op in ("add", "set"):
            args = cli.parse_args(["target", op, "--name", "t"])
            self.assertIsNone(args.max_io_workers, op)
            args = cli.parse_args(["target", op, "--name", "t", "--max-io-workers", "16"])
            self.assertEqual(args.max_io_workers, 16, op)

    def test_typed_flags_parse(self):
        args = cli.parse_args(
            ["block_device", "add", "--name", "disk0", "--path", "/tmp/d"]
        )
        self.assertEqual([args.name, args.path], ["disk0", "/tmp/d"])
        args = cli.parse_args(
            ["portal", "set", "--address", "a", "--nop-idle-interval", "5"]
        )
        self.assertEqual(args.nop_idle_interval, 5)
        self.assertIsNone(args.nop_response_timeout)
        args = cli.parse_args(
            ["target", "add", "--name", "t", "--max-burst-length", "65536"]
        )
        self.assertEqual(args.max_burst_length, 65_536)
        args = cli.parse_args(
            [
                "lun",
                "add",
                "--target-name",
                "t",
                "--number",
                "1",
                "--block-device-name",
                "disk0",
            ]
        )
        self.assertEqual([args.number, args.block_device_name], [1, "disk0"])
        args = cli.parse_args(
            ["portal", "destroy", "--address", "a", "--port", "3260"]
        )
        self.assertEqual(args.port, 3260)
        args = cli.parse_args(
            ["portal", "add", "--address", "a", "--interface-name", "eth1"]
        )
        self.assertEqual(args.interface_name, "eth1")

    def test_portal_setting_flags_reach_add_and_set(self):
        for [argv, expected] in (
            (
                ("portal", "add", "--address", "a", "--tcp-keepalive-idle", "0"),
                {"address": "a", "port": 3260, "tcp_keepalive_idle": 0},
            ),
            (
                (
                    "portal",
                    "set",
                    "--address",
                    "a",
                    "--port",
                    "3261",
                    "--tcp-keepalive-interval",
                    "10",
                    "--tcp-keepalive-count",
                    "3",
                    "--tcp-user-timeout",
                    "60",
                ),
                {
                    "address": "a",
                    "port": 3261,
                    "tcp_keepalive_interval": 10,
                    "tcp_keepalive_count": 3,
                    "tcp_user_timeout": 60,
                },
            ),
            (
                (
                    "portal",
                    "add",
                    "--address",
                    "a",
                    "--nop-idle-interval",
                    "5",
                    "--nop-response-timeout",
                    "9",
                ),
                {
                    "address": "a",
                    "port": 3260,
                    "nop_idle_interval": 5,
                    "nop_response_timeout": 9,
                },
            ),
            (
                ("portal", "set", "--address", "a", "--nop-response-timeout", "1"),
                {"address": "a", "port": 3260, "nop_response_timeout": 1},
            ),
        ):
            with self.subTest(argv):
                completed = subprocess.run(
                    [sys.executable, "-m", "riscsi_cmd", "--control-socket", "-", *argv],
                    input=b'{"schema":"riscsi-control/1"}\n',
                    capture_output=True,
                    timeout=10,
                )
                [_hello, request_line, *_] = completed.stdout.splitlines()
                request = json.loads(request_line)
                self.assertEqual(
                    (request["layer"], request["op"]),
                    ("portal", argv[1]),
                )
                self.assertEqual(request["params"], expected)

    def test_portal_set_needs_a_setting(self):
        args = cli.parse_args(["portal", "set", "--address", "a"])
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaises(SystemExit):
                args.handler(args)
        self.assertIn("at least one setting is required", stderr.getvalue())

    def test_target_commands_take_no_nop_settings(self):
        for op in ("add", "set"):
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    cli.parse_args(["target", op, "--name", "t", "--nop-idle-interval", "5"])

    def test_block_device_rescan_needs_a_name(self):
        args = cli.parse_args(["block_device", "rescan", "--name", "disk0"])
        self.assertEqual(args.name, "disk0")
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                cli.parse_args(["block_device", "rescan"])

    def test_lun_removable_takes_true_or_false(self):
        base = ["lun", "add", "--target-name", "t", "--number", "1"]
        self.assertIs(cli._chosen_removable(cli.parse_args(base)), False)
        for [text, value] in (("true", True), ("false", False)):
            with self.subTest(text):
                args = cli.parse_args([*base, "--removable", text])
                self.assertIs(cli._chosen_removable(args), value)

    def test_insert_medium_needs_a_block_device_and_remove_medium_does_not(
        self,
    ):
        base = ["lun", "insert-medium", "--target-name", "t", "--number", "1"]
        args = cli.parse_args([*base, "--block-device-name", "disk0"])
        self.assertEqual([args.number, args.block_device_name], [1, "disk0"])
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                cli.parse_args(base)
        args = cli.parse_args(
            ["lun", "remove-medium", "--target-name", "t", "--number", "1"]
        )
        self.assertEqual([args.target_name, args.number], ["t", 1])

    def test_direct_takes_true_or_false(self):
        base = ["block_device", "add", "--name", "d", "--path", "/p"]
        self.assertIsNone(cli.parse_args(base).direct)
        for [text, value] in (("true", True), ("false", False)):
            with self.subTest(text):
                args = cli.parse_args([*base, "--direct", text])
                self.assertIs(args.direct, value)
        args = cli.parse_args(
            [
                "block_device",
                "add",
                "--direct",
                "true",
                "--name",
                "d",
                "--path",
                "/p",
            ]
        )
        self.assertIs(args.direct, True)

    def test_metadata_cache_sizes_take_bytes(self):
        base = ["block_device", "add", "--name", "d", "--path", "/p"]
        args = cli.parse_args(base)
        self.assertIsNone(args.l2_cache_size)
        self.assertIsNone(args.refcount_cache_size)
        args = cli.parse_args(
            [
                *base,
                "--l2_cache_size",
                "1048576",
                "--refcount_cache_size",
                "262144",
            ]
        )
        self.assertEqual(
            [args.l2_cache_size, args.refcount_cache_size],
            [1_048_576, 262_144],
        )
        for flag in ("--l2_cache_size", "--refcount_cache_size"):
            with self.subTest(flag):
                self.assertEqual(_usage_error([*base, flag, "-1"]), 2)
                self.assertEqual(_usage_error([*base, flag, "1M"]), 2)

    def test_metadata_cache_sizes_need_the_qcow2_backend(self):
        base = ["block_device", "add", "--name", "d", "--path", "/p"]
        for backend in ((), ("--backend", "raw_file"), ("--backend", "host_block_device")):
            for flag in ("--l2_cache_size", "--refcount_cache_size"):
                with self.subTest(backend=backend, flag=flag):
                    self.assertEqual(
                        _usage_error([*base, *backend, flag, "65536"]),
                        2,
                    )

    def test_guess_backing_format_is_sent_only_when_true(self):
        base = [
            "block_device",
            "add",
            "--name",
            "d",
            "--path",
            "/p",
            "--backend",
            "qcow2",
        ]
        for [extra, sent] in (((), False), (("false",), False), (("true",), True)):
            with self.subTest(extra):
                flag = ("--guess_backing_format",) if len(extra) > 0 else ()
                params = cli._block_device_add_command(
                    cli.parse_args([*base, *flag, *extra])
                ).params
                self.assertIs("guess_backing_format" in params, sent)
        self.assertEqual(_usage_error([*base, "--guess_backing_format", "yes"]), 2)

    def test_punch_holes_is_sent_as_given_for_every_backend(self):
        for backend in ("raw_file", "qcow2", "host_block_device"):
            for [layer, leading, build] in (
                ("block_device", "--name", cli._block_device_add_command),
                ("export", "--target-name", cli._export_add_command),
            ):
                base = [layer, "add", leading, "d", "--path", "/p", "--backend", backend]
                with self.subTest(backend=backend, layer=layer):
                    params = build(cli.parse_args(base)).params
                    self.assertNotIn("punch_holes", params)
                    for [text, sent] in (("true", True), ("false", False)):
                        args = cli.parse_args([*base, "--punch_holes", text])
                        self.assertIs(build(args).params["punch_holes"], sent)

    def test_guess_backing_format_needs_the_qcow2_backend(self):
        base = ["block_device", "add", "--name", "d", "--path", "/p"]
        for backend in ((), ("--backend", "raw_file"), ("--backend", "host_block_device")):
            with self.subTest(backend):
                self.assertEqual(
                    _usage_error([*base, *backend, "--guess_backing_format", "false"]),
                    2,
                )

    def test_block_device_add_sends_the_backend_chosen(self):
        base = ["block_device", "add", "--name", "d", "--path", "/p"]
        cases = (
            ((), "raw_file", "thin"),
            (("--backend", "raw_file"), "raw_file", "thin"),
            (("--backend", "qcow2"), "qcow2", "thin"),
            (("--backend", "host_block_device"), "host_block_device", "full"),
        )
        for [backend, sent, provisioning] in cases:
            with self.subTest(backend):
                params = cli._block_device_add_command(
                    cli.parse_args([*base, *backend])
                ).params
                self.assertEqual(params["backend"], sent)
                self.assertEqual(params["provisioning"], provisioning)
                self.assertIs(params["direct"], False)
                self.assertIs(params["read_only"], False)
        params = cli._block_device_add_command(
            cli.parse_args(
                [
                    *base,
                    "--backend",
                    "host_block_device",
                    "--provisioning",
                    "thin",
                    "--direct",
                    "true",
                ]
            )
        ).params
        self.assertEqual(params["provisioning"], "thin")
        self.assertIs(params["direct"], True)

    def test_physical_block_size_takes_bytes(self):
        base = ["block_device", "add", "--name", "d", "--path", "/p"]
        self.assertIsNone(cli.parse_args(base).physical_block_size)
        args = cli.parse_args([*base, "--physical_block_size", "4096"])
        self.assertEqual(args.physical_block_size, 4096)
        for text in ("-1", "4K", ""):
            with self.subTest(text):
                self.assertEqual(
                    _usage_error([*base, "--physical_block_size", text]),
                    2,
                )

    def test_rotation_rate_takes_16_bits(self):
        base = ["block_device", "add", "--name", "d", "--path", "/p"]
        self.assertIsNone(cli.parse_args(base).rotation_rate)
        args = cli.parse_args([*base, "--rotation_rate", "7200"])
        self.assertEqual(args.rotation_rate, 7200)
        for text in ("-1", "65536", "ssd"):
            with self.subTest(text):
                self.assertEqual(
                    _usage_error([*base, "--rotation_rate", text]),
                    2,
                )

    def test_read_only_takes_true_or_false(self):
        base = ["block_device", "add", "--name", "d", "--path", "/p"]
        self.assertIsNone(cli.parse_args(base).read_only)
        for [text, value] in (("true", True), ("false", False)):
            with self.subTest(text):
                args = cli.parse_args([*base, "--read_only", text])
                self.assertIs(args.read_only, value)
        for text in ("yes", "1", ""):
            with self.subTest(text):
                self.assertEqual(_usage_error([*base, "--read_only", text]), 2)

    def test_direct_refuses_other_values(self):
        base = ["block_device", "add", "--name", "d", "--path", "/p"]
        for text in ("yes", "1", "True", ""):
            with self.subTest(text):
                self.assertEqual(_usage_error([*base, "--direct", text]), 2)

    def test_daemon_set_parses_one_flag(self):
        args = cli.parse_args(["daemon", "set", "--task-queue-length", "8"])
        self.assertEqual(args.task_queue_length, 8)
        self.assertIsNone(args.max_tcp_connections)
        self.assertIsNone(args.max_recv_data_segment_length)
        self.assertIsNone(args.login_timeout)

    def test_daemon_set_parses_all_flags(self):
        args = cli.parse_args(
            [
                "daemon",
                "set",
                "--task-queue-length",
                "8",
                "--max-tcp-connections",
                "4",
                "--max-recv-data-segment-length",
                "65536",
                "--login-timeout",
                "5",
            ]
        )
        self.assertEqual(args.task_queue_length, 8)
        self.assertEqual(args.max_tcp_connections, 4)
        self.assertEqual(args.max_recv_data_segment_length, 65_536)
        self.assertEqual(args.login_timeout, 5)

    def test_daemon_set_requires_at_least_one_flag(self):
        self.assertEqual(_usage_error(["daemon", "set"]), 2)

    def test_no_arguments_is_a_usage_error(self):
        self.assertEqual(_usage_error([]), 2)

    def test_a_mistyped_command_gets_a_suggestion_from_python_3_14(self):
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaises(SystemExit) as raised:
                cli.run(["daemon", "shwo"])
        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(
            "maybe you meant 'show'?" in stderr.getvalue(),
            sys.version_info >= (3, 14),
        )

    def test_unserved_layers_are_not_subcommands(self):
        for layer in ("I_T", "I_T_L"):
            self.assertEqual(_usage_error([layer, "list"]), 2)

    def test_abbreviated_flags_are_rejected(self):
        self.assertEqual(_usage_error(["--control", "x", "daemon", "show"]), 2)

    def test_repeated_flags_are_rejected(self):
        self.assertEqual(
            _usage_error(
                ["portal", "add", "--address", "a", "--address", "b"]
            ),
            2,
        )

    def test_a_flag_value_may_not_start_with_a_hyphen(self):
        self.assertEqual(_usage_error(["target", "add", "--name", "-5"]), 2)

    def test_an_attached_flag_value_may_start_with_a_hyphen(self):
        args = cli.parse_args(["target", "add", "--name=-5"])
        self.assertEqual(args.name, "-5")

    def test_integers_use_rust_syntax(self):
        for text in ("5_000", " 5", "٣", "0x10", "-1"):
            argv = ["portal", "add", "--address", "a", f"--port={text}"]
            self.assertEqual(_usage_error(argv), 2)
        args = cli.parse_args(["portal", "add", "--address", "a", "--port=+5"])
        self.assertEqual(args.port, 5)

    def test_integer_ranges(self):
        add = ["portal", "add", "--address", "a", "--port"]
        self.assertEqual(cli.parse_args([*add, "65535"]).port, 65_535)
        self.assertEqual(_usage_error([*add, "65536"]), 2)

    def test_help_subcommand_walks_the_tree(self):
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(cli.run(["help", "lun", "add"]), 0)
        self.assertIn("--block-device-name", stdout.getvalue())
        self.assertEqual(_usage_error(["help", "nope"]), 2)


def _every_parser(
    parser: argparse.ArgumentParser,
) -> Iterator[argparse.ArgumentParser]:
    yield parser
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for child in action.choices.values():
                yield from _every_parser(child)


def _option(
    parser: argparse.ArgumentParser,
    flag: str,
) -> argparse.Action:
    [action] = (
        action for action in parser._actions if flag in action.option_strings
    )
    return action


def _command(path: str) -> argparse.ArgumentParser:
    parser = cli._build_parser()
    for name in path.split():
        [subparsers] = (
            action
            for action in parser._actions
            if isinstance(action, argparse._SubParsersAction)
        )
        parser = subparsers.choices[name]
    return parser


class FlagValuesTest(unittest.TestCase):
    def test_every_option_that_takes_a_value_says_what_it_takes(self):
        for parser in _every_parser(cli._build_parser()):
            for action in parser._actions:
                if len(action.option_strings) == 0 or action.nargs == 0:
                    continue
                with self.subTest(prog=parser.prog, flag=action.option_strings[0]):
                    declared = cli.flag_values(action) is not None
                    self.assertNotEqual(declared, action.choices is not None)

    def test_a_boolean_option_takes_true_or_false(self):
        action = _option(_command("block_device add"), "--direct")
        self.assertEqual(
            cli.flag_values(action),
            cli.FlagValues(cli.ValueKind.WORDS, ("true", "false")),
        )

    def test_config_takes_a_file_or_stdin(self):
        action = _option(cli._build_parser(), "--config")
        self.assertEqual(
            cli.flag_values(action),
            cli.FlagValues(cli.ValueKind.FILE, ("-",)),
        )

    def test_backend_and_provisioning_take_only_their_listed_values(self):
        base = ["block_device", "add", "--name", "d", "--path", "/p"]
        cases = (
            ("--backend", ("raw_file", "qcow2", "host_block_device"), "bogus"),
            ("--provisioning", ("thin", "full"), "thick"),
        )
        for [flag, valid, invalid] in cases:
            with self.subTest(flag=flag):
                action = _option(_command("block_device add"), flag)
                self.assertEqual(tuple(action.choices), valid)
                for value in valid:
                    args = cli.parse_args([*base, flag, value])
                    self.assertEqual(getattr(args, flag[2:]), value)
                self.assertEqual(_usage_error([*base, flag, invalid]), 2)


class _Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


class SecretTest(unittest.TestCase):
    def _read(self, stdin: io.StringIO, argv: Sequence[str]) -> str:
        args = cli.parse_args(argv)
        with unittest.mock.patch.object(sys, "stdin", stdin):
            return cli._read_secret(args)

    def _set_argv(self, *before: str) -> Sequence[str]:
        return (
            *before,
            "target",
            "initiator-credential",
            "set",
            "--name",
            "t",
            "--initiator-name",
            "iqn.example:a",
        )

    def test_a_piped_secret_loses_one_line_ending(self):
        argv = self._set_argv()
        for [piped, secret] in (
            ("secret-of-a-1\n", "secret-of-a-1"),
            ("secret-of-a-1\r\n", "secret-of-a-1"),
            ("secret-of-a-1", "secret-of-a-1"),
            ("secret\n\n", "secret\n"),
        ):
            self.assertEqual(self._read(io.StringIO(piped), argv), secret)

    def test_a_terminal_asks_twice(self):
        argv = self._set_argv()
        same = ["secret-of-a-1", "secret-of-a-1"]
        with unittest.mock.patch("getpass.getpass", side_effect=same) as ask:
            self.assertEqual(self._read(_Terminal(), argv), "secret-of-a-1")
        self.assertEqual(ask.call_count, 2)
        differ = ["secret-of-a-1", "other"]
        with unittest.mock.patch("getpass.getpass", side_effect=differ):
            with self.assertRaisesRegex(cli.Error, "differ"):
                self._read(_Terminal(), argv)

    def test_stdin_taken_by_another_flag_is_refused(self):
        for before in (("--control-socket", "-"), ("--config", "-")):
            with self.assertRaisesRegex(cli.Error, "stdin"):
                self._read(io.StringIO("secret-of-a-1"), self._set_argv(*before))

    def test_credential_commands_parse(self):
        args = cli.parse_args(
            (
                "target",
                "initiator-credential",
                "set",
                "--name",
                "t",
                "--initiator-name",
                "iqn.example:a",
                "--chap-name",
                "alice",
            )
        )
        self.assertEqual(
            [args.name, args.initiator_name, args.chap_name],
            ["t", "iqn.example:a", "alice"],
        )
        args = cli.parse_args(("target", "target-credential", "clear", "--name", "t"))
        self.assertEqual(args.name, "t")
        for argv in (
            ("target", "initiator-credential", "clear", "--name", "t"),
            ("target", "target-credential", "set", "--name", "t", "--secret", "x"),
        ):
            self.assertEqual(_usage_error(argv), 2, argv)

    def test_discovery_commands_parse(self):
        args = cli.parse_args(
            (
                "discovery",
                "initiator-credential",
                "set",
                "--initiator-name",
                "iqn.example:a",
                "--chap-name",
                "alice",
            )
        )
        self.assertEqual([args.initiator_name, args.chap_name], ["iqn.example:a", "alice"])
        args = cli.parse_args(
            ("discovery", "target-credential", "set", "--chap-name", "portal")
        )
        self.assertEqual(args.chap_name, "portal")
        for argv in (
            ("discovery", "show"),
            ("discovery", "initiator-credential", "clear", "--initiator-name", "a"),
            ("discovery", "target-credential", "clear"),
        ):
            cli.parse_args(argv)
        for argv in (
            ("discovery", "initiator-credential", "clear"),
            ("discovery", "target-credential", "set"),
            ("discovery", "target-credential", "clear", "--chap-name", "portal"),
            ("discovery", "initiator-credential", "set", "--name", "t"),
        ):
            self.assertEqual(_usage_error(argv), 2, argv)

    def test_a_discovery_secret_comes_from_stdin(self):
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "riscsi_cmd",
                "--control-socket",
                "-",
                "discovery",
                "target-credential",
                "set",
                "--chap-name",
                "portal",
            ],
            input=b"",
            capture_output=True,
            timeout=10,
        )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn(b"stdin", completed.stderr)

    def test_chap_secret_prints_128_random_bits(self):
        printed = set()
        for _attempt in range(2):
            with contextlib.redirect_stdout(io.TextIOWrapper(io.BytesIO())) as out:
                self.assertEqual(cli.run(["chap", "secret"]), 0)
                out.flush()
                printed.add(out.buffer.getvalue())
        self.assertEqual(len(printed), 2)
        for line in printed:
            secret = line.decode().removesuffix("\n")
            self.assertEqual(len(secret), 22)
            self.assertRegex(secret, r"\A[A-Za-z0-9_-]+\Z")

    def test_clear_sends_its_op(self):
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "riscsi_cmd",
                "--control-socket",
                "-",
                "target",
                "target-credential",
                "clear",
                "--name",
                "t",
            ],
            input=(
                b'{"schema":"riscsi-control/1"}\n'
                b'{"id":"riscsi-cmd-1","ok":{"changed":true}}\n'
            ),
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn(b'"op":"clear_target_credential"', completed.stdout)


_SESSION_REPLY = {
    "target_name": "t",
    "sessions": [
        {
            "tsih": 1,
            "initiator_port": "iqn.example:a,i,0x400000000001",
            "tpgt": 1,
            "ending": False,
            "max_connections": 2,
            "max_burst_length": 262_144,
            "first_burst_length": 65_536,
            "immediate_data": True,
            "iscsi_protocol_level": 1,
            "exp_cmd_sn": 2,
            "max_cmd_sn": 33,
            "commands_in_flight": 0,
            "reinstating": 0,
            "logged_in_at": 1_800_000_000,
            "connections": [
                {
                    "cid": 0,
                    "header_digest": "None",
                    "data_digest": "None",
                    "max_recv_data_segment_length": 8192,
                    "initiator_max_recv_data_segment_length": 8192,
                    "closing": True,
                    "stat_sn": 3,
                    "exp_stat_sn": 3,
                    "commands": 0,
                    "connected_at": 1_800_000_001,
                },
            ],
        },
    ],
}


class SessionListTest(unittest.TestCase):
    def _list(self, output: str, reply: bytes) -> subprocess.CompletedProcess:
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "riscsi_cmd",
                "--control-socket",
                "-",
                "session",
                "list",
                "--target-name",
                "t",
                "-O",
                output,
            ],
            input=b'{"schema":"riscsi-control/1"}\n' + reply,
            capture_output=True,
            timeout=10,
        )

    def _listed(self, output: str) -> str:
        reply = json.dumps({"id": "riscsi-cmd-1", "ok": _SESSION_REPLY})
        completed = self._list(output, reply.encode() + b"\n")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        [hello, sent, *printed] = completed.stdout.decode().split("\n", 2)
        self.assertEqual(json.loads(hello), {"schema": "riscsi-control/1"})
        self.assertEqual(
            json.loads(sent),
            {
                "layer": "session",
                "op": "list",
                "id": "riscsi-cmd-1",
                "params": {"target_name": "t"},
            },
        )
        return printed[0]

    def test_json_prints_times_as_utc_and_leaves_out_absent_fields(self):
        for output in ("json-line", "json-indented"):
            with self.subTest(output):
                printed = json.loads(self._listed(output))
                [session] = printed["ok"]["sessions"]
                self.assertEqual(session["logged_in_at"], "2027-01-15T08:00:00Z")
                self.assertNotIn("chap_name", session)
                [connection] = session["connections"]
                self.assertEqual(
                    connection["connected_at"],
                    "2027-01-15T08:00:01Z",
                )
                self.assertNotIn("peer", connection)
                self.assertNotIn("portal", connection)
                self.assertEqual(printed["ok"]["target_name"], "t")

    def test_toml_prints_times_as_date_times(self):
        printed = tomllib.loads(self._listed("toml"))
        [session] = printed["ok"]["sessions"]
        self.assertEqual(
            session["logged_in_at"],
            datetime(2027, 1, 15, 8, 0, 0, tzinfo=UTC),
        )
        self.assertEqual(session["connections"][0]["cid"], 0)

    def test_toml_prints_no_sessions_as_an_empty_array(self):
        reply = b'{"id":"riscsi-cmd-1","ok":{"target_name":"t","sessions":[]}}\n'
        completed = self._list("toml", reply)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        [*_sent, printed] = completed.stdout.decode().split("\n", 2)
        self.assertEqual(
            tomllib.loads(printed),
            {"id": "riscsi-cmd-1", "ok": {"target_name": "t", "sessions": []}},
        )

    def test_a_refusal_prints_and_exits_one(self):
        reply = (
            b'{"id":"riscsi-cmd-1","error":'
            b'{"code":"not_found","message":"target not found: t"}}\n'
        )
        completed = self._list("json-line", reply)
        self.assertEqual(completed.returncode, 1)
        self.assertIn(b'"code":"not_found"', completed.stdout)
        self.assertIn(b"not_found: target not found: t", completed.stderr)

    def test_a_reply_of_another_shape_exits_one(self):
        reply = b'{"id":"riscsi-cmd-1","ok":{"target_name":"t","sessions":[{}]}}\n'
        completed = self._list("json-line", reply)
        self.assertEqual(completed.returncode, 1)
        self.assertIn(b"sessions[0].tsih is missing", completed.stderr)


_LUN_REPLY = {
    "target_name": "t",
    "number": 1,
    "kind": "data",
    "prgeneration": 2,
    "persistent_reservation": "write_exclusive",
    "registrations": [
        {
            "initiator_port": "iqn.example:a,i,0x400000000001",
            "tpgt": 1,
            "reservation_key": 0x8000_0000_0000_0005,
            "holder": True,
            "newer": "kept",
        },
        {
            "initiator_port": "iqn.example:b,i,0x400000000002",
            "tpgt": 1,
            "reservation_key": 6,
            "holder": False,
        },
    ],
}


class LunShowTest(unittest.TestCase):
    def _show(self, output: str, ok: object) -> subprocess.CompletedProcess:
        reply = json.dumps({"id": "riscsi-cmd-1", "ok": ok})
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "riscsi_cmd",
                "--control-socket",
                "-",
                "lun",
                "show",
                "--target-name",
                "t",
                "--number",
                "1",
                "-O",
                output,
            ],
            input=f'{{"schema":"riscsi-control/1"}}\n{reply}\n'.encode(),
            capture_output=True,
            timeout=10,
        )

    def _shown(self, output: str, ok: object) -> str:
        completed = self._show(output, ok)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        [_hello, _sent, printed] = completed.stdout.decode().split("\n", 2)
        return printed

    def test_json_prints_each_reservation_key_as_an_integer(self):
        for output in ("json-line", "json-indented"):
            with self.subTest(output):
                printed = json.loads(self._shown(output, _LUN_REPLY))
                self.assertEqual(printed["ok"], _LUN_REPLY)

    def test_toml_prints_each_reservation_key_in_hexadecimal(self):
        printed = tomllib.loads(self._shown("toml", _LUN_REPLY))
        [holder, other] = printed["ok"]["registrations"]
        self.assertEqual(holder["reservation_key"], "0x8000000000000005")
        self.assertEqual(holder["newer"], "kept")
        self.assertEqual(other["reservation_key"], "0x0000000000000006")
        self.assertEqual(printed["ok"]["prgeneration"], 2)

    def test_the_administrative_lun_prints_as_sent(self):
        ok = {"target_name": "t", "number": 0, "kind": "administrative"}
        printed = tomllib.loads(self._shown("toml", ok))
        self.assertEqual(printed["ok"], ok)

    def test_a_reservation_key_of_another_shape_exits_one(self):
        cases = (
            ({"registrations": {}}, "registrations is not an array"),
            ({"registrations": [1]}, "registrations[0] is not an object"),
            (
                {"registrations": [{}]},
                "registrations[0].reservation_key is missing",
            ),
            (
                {"registrations": [{"reservation_key": "0x06"}]},
                "registrations[0].reservation_key is not an integer",
            ),
            (
                {"registrations": [{"reservation_key": True}]},
                "registrations[0].reservation_key is not an integer",
            ),
        )
        for [ok, message] in cases:
            with self.subTest(message):
                completed = self._show("json-line", ok)
                self.assertEqual(completed.returncode, 1)
                self.assertIn(f"lun show: {message}".encode(), completed.stderr)


class ConfigCommandTest(unittest.TestCase):
    def setUp(self):
        self._directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)
        self.path = Path(self._directory.name, "config.toml")

    def test_config_show_requires_config_paths(self):
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            self.assertEqual(cli.run(["daemon", "config", "show"]), 1)
        self.assertIn("no config paths", stderr.getvalue())

    def test_config_show_warns_about_a_skipped_file(self):
        Path(self._directory.name, "riscsi.conf").write_text("not toml")
        self.path.write_text("[daemon]\nlogin_timeout = 1\n")
        logger = logging.getLogger("riscsi_cmd")
        handlers = tuple(logger.handlers)
        stdout = io.TextIOWrapper(io.BytesIO())
        with contextlib.redirect_stdout(stdout):
            with contextlib.redirect_stderr(io.StringIO()) as stderr:
                code = cli.run(
                    [
                        "--config",
                        self._directory.name,
                        "-Ojson-line",
                        "daemon",
                        "config",
                        "show",
                    ]
                )
        stdout.flush()
        self.assertEqual(code, 0)
        self.assertEqual(
            stderr.getvalue(),
            f"Warning: skipped {self._directory.name}/riscsi.conf: "
            "a Config directory reads only .toml files\n",
        )
        self.assertEqual(
            json.loads(stdout.buffer.getvalue())["daemon"]["login_timeout"],
            1,
        )
        self.assertEqual(tuple(logger.handlers), handlers)

    def _merge(self, last_reply: bytes) -> subprocess.CompletedProcess:
        self.path.write_text('[[target]]\nname = "t"\n')
        stdin = b"".join(
            (
                b'{"schema":"riscsi-control/1"}\n',
                b'{"id":"riscsi-cmd-1","ok":{"task_queue_length":32,'
                b'"max_tcp_connections":16,'
                b'"max_recv_data_segment_length":262144,'
                b'"login_timeout":10}}\n',
                b'{"id":"riscsi-cmd-2","ok":{"portals":[]}}\n',
                b'{"id":"riscsi-cmd-3","ok":{"block_devices":[]}}\n',
                b'{"id":"riscsi-cmd-4","ok":{"targets":[]}}\n',
                b'{"id":"riscsi-cmd-5","ok":{"initiator_credentials":{},'
                b'"target_credential":null}}\n',
                last_reply,
            )
        )
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "riscsi_cmd",
                "--control-socket",
                "-",
                "--config",
                str(self.path),
                "-Ojson-line",
                "daemon",
                "config",
                "merge",
            ],
            input=stdin,
            capture_output=True,
            timeout=10,
        )

    def test_config_merge_prints_the_step_report(self):
        completed = self._merge(b'{"id":"riscsi-cmd-6","ok":{"name":"t"}}\n')
        self.assertEqual(completed.returncode, 0, completed.stderr)
        [*_sent, report, end] = completed.stdout.decode().split("\n")
        self.assertEqual(end, "")
        self.assertEqual(
            json.loads(report),
            {
                "steps": [
                    {
                        "layer": "target",
                        "op": "add",
                        "params": {
                            "name": "t",
                            "initiator_acl": "any",
                            "immediate_data": True,
                        },
                        "status": "applied",
                    }
                ]
            },
        )

    def test_config_merge_exits_one_and_names_a_refusal(self):
        completed = self._merge(
            b'{"id":"riscsi-cmd-6","error":'
            b'{"code":"busy","message":"held"}}\n'
        )
        self.assertEqual(completed.returncode, 1)
        self.assertIn(b'"status":"refused"', completed.stdout)
        self.assertIn(b"busy: held", completed.stderr)


if __name__ == "__main__":
    unittest.main()
