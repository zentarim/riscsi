import argparse
import contextlib
import io
import re
import unittest
from collections.abc import Sequence
from pathlib import Path

from riscsi_cmd import cli
from riscsi_cmd import manpage

_TEMPLATE = Path(__file__).parents[2].joinpath("packaging", "man", "riscsi-cmd.8.in")


def _literal(text: str) -> str:
    return text.replace("-", "\\-")


def _sections(page: str) -> dict[str, str]:
    parts = re.split(r'^\.SS "(.*)"\n', page, flags=re.MULTILINE)
    [_head, *rest] = parts
    return dict(zip(rest[::2], rest[1::2], strict=True))


def _paths(parser: argparse.ArgumentParser, path: Sequence[str] = ()) -> list[str]:
    found = []
    for action in parser._actions:
        if not isinstance(action, argparse._SubParsersAction):
            continue
        for [name, child] in action.choices.items():
            child_path = (*path, name)
            found.append(" ".join(child_path))
            found.extend(_paths(child, child_path))
    return found


def _leaf(parser: argparse.ArgumentParser, path: str) -> argparse.ArgumentParser:
    for name in path.split():
        [subparsers] = (
            action
            for action in parser._actions
            if isinstance(action, argparse._SubParsersAction)
        )
        parser = subparsers.choices[name]
    return parser


class RenderTest(unittest.TestCase):
    def setUp(self):
        self.page = manpage.render(_TEMPLATE.read_text(), "2026-12-06", "0.1.0")
        self.parser = cli._build_parser()

    def test_every_command_path_has_a_section(self):
        sections = _sections(self.page)
        expected = [
            _literal(path)
            for path in _paths(self.parser)
            if path.split()[-1] != "help"
        ]
        self.assertEqual(list(sections), expected)

    def test_no_help_command_has_a_section(self):
        for name in _sections(self.page):
            with self.subTest(name=name):
                self.assertNotIn("help", name.split())

    def test_every_option_appears_with_its_help_in_its_section(self):
        sections = _sections(self.page)
        for path in _paths(self.parser):
            if path.split()[-1] == "help":
                continue
            parser = _leaf(self.parser, path)
            for action in parser._actions:
                if len(action.option_strings) == 0 or "--help" in action.option_strings:
                    continue
                with self.subTest(path=path, option=action.option_strings[0]):
                    section = sections[_literal(path)]
                    self.assertRegex(action.help, r"\S")
                    for flag in action.option_strings:
                        self.assertIn(f"\\fB{_literal(flag)}\\fR", section)
                    self.assertIn(f"\n{action.help}\n", section)

    def test_every_global_option_is_in_the_synopsis_and_options(self):
        synopsis = self.page.split(".SH SYNOPSIS\n")[1].split(".SH ")[0]
        options = self.page.split(".SH OPTIONS\n")[1].split(".SH ")[0]
        for action in self.parser._actions:
            if len(action.option_strings) == 0 or "--help" in action.option_strings:
                continue
            with self.subTest(option=action.option_strings[0]):
                flag = f"\\fB{_literal(action.option_strings[0])}\\fR"
                self.assertIn(flag, synopsis)
                self.assertIn(flag, options)
                self.assertIn(action.help, options)

    def test_required_options_are_not_bracketed_in_a_usage_line(self):
        section = _sections(self.page)["portal add"]
        self.assertIn("\n\\fB\\-\\-address\\fR \\fIADDRESS\\fR\n", section)
        self.assertIn("\n[\\fB\\-\\-port\\fR \\fIPORT\\fR]\n", section)

    def test_markers_date_and_version_are_replaced(self):
        for marker in ("@SYNOPSIS@", "@OPTIONS@", "@DATE@", "@VERSION@"):
            with self.subTest(marker=marker):
                self.assertNotIn(marker, self.page)
        self.assertIn('"2026-12-06" "riscsi 0.1.0"', self.page)


class TemplateTest(unittest.TestCase):
    def test_a_missing_marker_is_refused(self):
        with self.assertRaisesRegex(ValueError, "0 @OPTIONS@ lines"):
            manpage.render(".TH X 8\n@SYNOPSIS@\n", "d", "v")

    def test_a_repeated_marker_is_refused(self):
        with self.assertRaisesRegex(ValueError, "2 @SYNOPSIS@ lines"):
            manpage.render("@SYNOPSIS@\n@SYNOPSIS@\n@OPTIONS@\n", "d", "v")

    def test_main_writes_the_page(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = manpage.main([str(_TEMPLATE), "2026-12-06", "0.1.0"])
        self.assertEqual(code, 0)
        self.assertTrue(stdout.getvalue().startswith(".TH RISCSI\\-CMD 8"))


class MissingHelpTest(unittest.TestCase):
    def _parser(
        self,
    ) -> tuple[argparse.ArgumentParser, argparse._SubParsersAction]:
        parser = argparse.ArgumentParser(prog="tool")
        layers = parser.add_subparsers()
        return parser, layers

    def test_a_command_without_help_is_refused(self):
        [parser, layers] = self._parser()
        layers.add_parser("bare")
        with self.assertRaisesRegex(ValueError, "command bare has no help text"):
            manpage.options_and_commands(parser)

    def test_an_option_without_help_is_refused(self):
        [parser, layers] = self._parser()
        leaf = layers.add_parser("leaf", help="A leaf.")
        leaf.add_argument("--flag")
        with self.assertRaisesRegex(ValueError, "tool leaf --flag has no help text"):
            manpage.options_and_commands(parser)


class EscapeTest(unittest.TestCase):
    def test_a_leading_dot_and_a_backslash_are_escaped(self):
        parser = argparse.ArgumentParser(prog="tool")
        parser.add_argument("--flag", help=".a\\b")
        page = manpage.options_and_commands(parser)
        self.assertIn("\n\\&.a\\eb\n", page)


if __name__ == "__main__":
    unittest.main()
