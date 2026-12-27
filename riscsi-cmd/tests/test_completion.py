import argparse
import contextlib
import io
import re
import shlex
import subprocess
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path

from riscsi_cmd import cli
from riscsi_cmd import completion

_BASH_COMPLETION = "/usr/share/bash-completion/bash_completion"

_HARNESS = """\
source "$1" || exit 3
source "$2" || exit 4
shift 2
COMP_LINE=$1
COMP_POINT=${#COMP_LINE}
shift
COMP_WORDS=("$@")
COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
_comp_cmd_riscsi_cmd riscsi-cmd "${COMP_WORDS[COMP_CWORD]}" "${COMP_WORDS[COMP_CWORD - 1]}"
printf '%s\\n' "${COMPREPLY[@]}"
"""


def _bash_words(line: str) -> list[str]:
    words = []
    for token in line.split(" "):
        words.extend(part for part in re.split(r"([=:])", token) if part != "")
    if line.endswith(" "):
        words.append("")
    return words


def _arrays(script: str) -> dict[str, dict[str, str]]:
    arrays = {}
    pattern = re.compile(r"^declare -gA (\w+)=\(\n(.*?)^\)$", re.M | re.S)
    for match in pattern.finditer(script):
        entries = {}
        for line in match.group(2).splitlines():
            [key, value] = re.fullmatch(r" {4}\[(.*?)\]=(.*)", line).groups()
            [[name], [words]] = (shlex.split(key), shlex.split(value))
            entries[name] = words
        arrays[match.group(1).removeprefix("_comp_cmd_riscsi_cmd__")] = entries
    return arrays


def _paths(parser: argparse.ArgumentParser, path: str) -> list[str]:
    found = [path]
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for [name, child] in action.choices.items():
                found.extend(_paths(child, f"{path} {name}"))
    return found


class RenderTest(unittest.TestCase):
    def setUp(self):
        self.parser = cli._build_parser()
        self.arrays = _arrays(completion.render(self.parser))

    def test_every_command_path_has_its_flags(self):
        paths = _paths(self.parser, "riscsi-cmd")
        self.assertEqual(list(self.arrays["flags"]), paths)
        self.assertEqual(
            self.arrays["flags"]["riscsi-cmd block_device rescan"],
            "-h --help --name --output -O",
        )

    def test_every_group_lists_its_commands(self):
        commands = self.arrays["commands"]
        self.assertEqual(
            commands["riscsi-cmd"],
            "help daemon portal block_device target lun export session discovery chap",
        )
        self.assertEqual(commands["riscsi-cmd daemon config"], "help merge show")
        self.assertNotIn("riscsi-cmd lun add", commands)

    def test_values_come_from_choices_and_declarations(self):
        kind = self.arrays["kind"]
        words = self.arrays["words"]
        add = "riscsi-cmd block_device add"
        self.assertEqual(kind[f"{add}|--backend"], "words")
        self.assertEqual(words[f"{add}|--backend"], "raw_file qcow2 host_block_device")
        self.assertEqual(words[f"{add}|--read_only"], "true false")
        self.assertEqual(kind[f"{add}|--path"], "file")
        self.assertEqual(kind[f"{add}|--name"], "none")
        self.assertNotIn(f"{add}|--help", kind)
        self.assertEqual(kind["riscsi-cmd|--config"], "file")
        self.assertEqual(words["riscsi-cmd|--config"], "-")
        self.assertEqual(words["riscsi-cmd|-O"], "json-line json-indented toml")
        self.assertEqual(kind["riscsi-cmd portal add|--interface-name"], "interface")
        export = "riscsi-cmd export add"
        self.assertEqual(kind[f"{export}|--path"], "file")
        self.assertEqual(words[f"{export}|--backend"], "raw_file qcow2 host_block_device")
        self.assertEqual(kind[f"{export}|--target-name"], "none")

    def test_a_flag_hides_itself_and_its_alternatives(self):
        hides = self.arrays["hides"]
        add = "riscsi-cmd target add"
        self.assertEqual(hides["riscsi-cmd|-O"], "--output -O")
        self.assertNotIn("riscsi-cmd|--config", hides)
        self.assertEqual(
            hides[f"{add}|--portal-groups"],
            "--portal-groups --portal-group",
        )
        self.assertEqual(hides[f"{add}|--portal-group"], "--portal-groups")


class RefusalTest(unittest.TestCase):
    def test_an_option_that_does_not_say_its_values_is_refused(self):
        parser = argparse.ArgumentParser(prog="tool")
        parser.add_argument("--flag", help="A flag.")
        with self.assertRaisesRegex(
            ValueError,
            "tool --flag does not say what values it takes",
        ):
            completion.render(parser)

    def test_a_positional_argument_is_refused(self):
        parser = argparse.ArgumentParser(prog="tool")
        parser.add_argument("thing")
        with self.assertRaisesRegex(ValueError, "tool has a positional argument thing"):
            completion.render(parser)

    def test_main_writes_the_script(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = completion.main([])
        self.assertEqual(code, 0)
        script = stdout.getvalue()
        self.assertTrue(script.startswith("# bash completion for riscsi-cmd"))
        self.assertTrue(
            script.endswith("complete -F _comp_cmd_riscsi_cmd riscsi-cmd\n"),
        )


class BashTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        cls.script = root.joinpath("riscsi-cmd")
        cls.script.write_text(completion.render(cli._build_parser()))
        cls.work = root.joinpath("work")
        cls.work.joinpath("conf.d").mkdir(parents=True)
        cls.work.joinpath("conf.d", "a.toml").touch()
        cls.work.joinpath("conf.d", "b.toml").touch()

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def _complete(self, line: str) -> list[str]:
        completed = subprocess.run(
            [
                "bash",
                "--norc",
                "--noprofile",
                "-c",
                _HARNESS,
                "harness",
                _BASH_COMPLETION,
                str(self.script),
                line,
                *_bash_words(line),
            ],
            cwd=self.work,
            env={"HOME": self.directory.name, "PATH": "/usr/bin:/bin"},
            capture_output=True,
            text=True,
            timeout=10,
        )
        if completed.returncode == 3:
            self.fail(f"bash-completion is not installed: no {_BASH_COMPLETION}")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        return sorted(
            word for word in completed.stdout.splitlines() if word != ""
        )

    def _assert_completes(self, line: str, expected: Sequence[str]):
        with self.subTest(line=line):
            self.assertEqual(self._complete(line), sorted(expected))

    def test_commands_come_before_options(self):
        self._assert_completes(
            "riscsi-cmd ",
            (
                "block_device",
                "chap",
                "daemon",
                "discovery",
                "export",
                "help",
                "lun",
                "portal",
                "session",
                "target",
            ),
        )
        self._assert_completes("riscsi-cmd ta", ("target",))
        self._assert_completes(
            "riscsi-cmd -",
            ("--config", "--control-socket", "-h", "--help", "-O", "--output"),
        )

    def test_a_command_offers_its_flags_without_help(self):
        self._assert_completes(
            "riscsi-cmd lun insert-medium ",
            ("--block-device-name", "--number", "--output", "--target-name", "-O"),
        )
        self._assert_completes(
            "riscsi-cmd lun insert-medium --",
            ("--block-device-name", "--help", "--number", "--output", "--target-name"),
        )

    def test_values_of_a_flag(self):
        self._assert_completes(
            "riscsi-cmd block_device add --backend ",
            ("host_block_device", "qcow2", "raw_file"),
        )
        add = "riscsi-cmd block_device add"
        self._assert_completes(f"{add} --provisioning=t", ("thin",))
        self._assert_completes(f"{add} --direct ", ("false", "true"))
        self._assert_completes(
            "riscsi-cmd -O j",
            ("json-indented", "json-line"),
        )
        self._assert_completes(
            "riscsi-cmd target add --initiator-acl ",
            ("any", "none"),
        )
        self._assert_completes(f"{add} --name ", ())

    def test_files_for_a_path(self):
        self._assert_completes(
            "riscsi-cmd --config=conf.d/",
            ("conf.d/a.toml", "conf.d/b.toml"),
        )
        self._assert_completes("riscsi-cmd --config ", ("-", "conf.d"))
        self._assert_completes(
            "riscsi-cmd block_device add --path conf.d/a",
            ("conf.d/a.toml",),
        )

    def test_interfaces_for_an_interface(self):
        self.assertIn("lo", self._complete("riscsi-cmd portal add --interface-name "))

    def test_portal_set_offers_its_tcp_flags(self):
        self.assertIn("set", self._complete("riscsi-cmd portal "))
        self._assert_completes(
            "riscsi-cmd portal set --tcp-",
            (
                "--tcp-keepalive-count",
                "--tcp-keepalive-idle",
                "--tcp-keepalive-interval",
                "--tcp-user-timeout",
            ),
        )

    def test_a_given_flag_is_offered_no_more(self):
        self._assert_completes(
            "riscsi-cmd lun insert-medium --target-name iqn.2026-01.example:storage --number=1 ",
            ("--block-device-name", "--output", "-O"),
        )
        self._assert_completes(
            "riscsi-cmd -O toml lun insert-medium ",
            ("--block-device-name", "--number", "--target-name"),
        )
        self._assert_completes(
            "riscsi-cmd lun insert-medium -O toml ",
            ("--block-device-name", "--number", "--target-name"),
        )
        self._assert_completes(
            "riscsi-cmd -O json-line --config a.toml -",
            ("--config", "--control-socket", "-h", "--help"),
        )

    def test_portal_groups_exclude_each_other(self):
        line = "riscsi-cmd target set --name t --portal-group 1=192.0.2.1:3260 --p"
        self._assert_completes(line, ("--portal-group",))
        self._assert_completes("riscsi-cmd target set --portal-groups all --p", ())

    def test_help_offers_the_commands_of_its_group(self):
        self._assert_completes(
            "riscsi-cmd target help ",
            (
                "add",
                "destroy",
                "initiator-credential",
                "list",
                "set",
                "show",
                "target-credential",
            ),
        )
        self._assert_completes("riscsi-cmd help daemon config ", ("merge", "show"))
        self._assert_completes("riscsi-cmd help lun add ", ())


if __name__ == "__main__":
    unittest.main()
