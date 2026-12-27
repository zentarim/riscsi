from __future__ import annotations

import argparse
import sys
from collections.abc import Iterator
from collections.abc import Sequence
from pathlib import Path
from typing import NamedTuple

from riscsi_cmd import cli


class Command(NamedTuple):
    """One command of the page: its words, its help text and its parser."""

    path: tuple[str, ...]
    description: str
    parser: argparse.ArgumentParser


def render(template: str, date: str, version: str) -> str:
    """Fill a riscsi-cmd(8) roff template from the command-line parser.

    Raise `ValueError` unless the template holds one @SYNOPSIS@ and one
    @OPTIONS@ line.
    """
    parser = cli._build_parser()
    sections = {
        "@SYNOPSIS@": synopsis(parser),
        "@OPTIONS@": options_and_commands(parser),
    }
    lines = template.splitlines(keepends=True)
    for marker in sections:
        count = sum(1 for line in lines if line.rstrip("\n") == marker)
        if count != 1:
            raise ValueError(f"the template holds {count} {marker} lines, not 1")
    text = "".join(sections.get(line.rstrip("\n"), line) for line in lines)
    return text.replace("@DATE@", date).replace("@VERSION@", version)


def synopsis(parser: argparse.ArgumentParser) -> str:
    """Return the roff SYNOPSIS section for `parser`."""
    return "".join(
        (
            ".SH SYNOPSIS\n",
            f".B {_literal(parser.prog)}\n",
            *(f"{_usage(action)}\n" for action in _options(parser)),
            ".I COMMAND\n",
            ".RI [ OPTION ...]\n",
        )
    )


def options_and_commands(parser: argparse.ArgumentParser) -> str:
    """Return the roff OPTIONS and COMMANDS sections for `parser`."""
    out = [".SH OPTIONS\n", *_option_items(parser), ".SH COMMANDS\n"]
    for command in commands(parser):
        out.extend(_command_section(parser.prog, command))
    return "".join(out)


def commands(
    parser: argparse.ArgumentParser,
    path: tuple[str, ...] = (),
) -> Iterator[Command]:
    """Yield every command under `parser`, depth first, except `help`.

    Raise `ValueError` for a command without help text.
    """
    for action in parser._actions:
        if not isinstance(action, argparse._SubParsersAction):
            continue
        helps = {choice.dest: choice.help for choice in action._choices_actions}
        for [name, child] in action.choices.items():
            if name == "help":
                continue
            child_path = (*path, name)
            try:
                description = helps[name]
            except KeyError:
                description = ""
            if description is None or description == "":
                raise ValueError(f"command {' '.join(child_path)} has no help text")
            yield Command(child_path, description, child)
            yield from commands(child, child_path)


def _options(parser: argparse.ArgumentParser) -> Iterator[argparse.Action]:
    for action in parser._actions:
        if isinstance(action, argparse._HelpAction):
            continue
        if isinstance(action, argparse._SubParsersAction):
            continue
        if len(action.option_strings) == 0:
            raise ValueError(f"{parser.prog} has a positional argument {action.dest}")
        yield action


def _command_section(prog: str, command: Command) -> Iterator[str]:
    yield f'.SS "{_literal(" ".join(command.path))}"\n'
    if _is_group(command.parser):
        yield f"{_text(command.description)}\n"
        return
    yield f".B {_literal(prog)} {_literal(' '.join(command.path))}\n"
    for action in _options(command.parser):
        yield f"{_usage(action)}\n"
    yield ".PP\n"
    yield f"{_text(command.description)}\n"
    yield from _option_items(command.parser)


def _is_group(parser: argparse.ArgumentParser) -> bool:
    return any(
        isinstance(action, argparse._SubParsersAction) for action in parser._actions
    )


def _option_items(parser: argparse.ArgumentParser) -> Iterator[str]:
    for action in _options(parser):
        if action.help is None or action.help == "":
            flag = action.option_strings[0]
            raise ValueError(f"{parser.prog} {flag} has no help text")
        yield ".TP\n"
        yield f"{_invocation(action)}\n"
        yield f"{_text(action.help)}\n"


def _invocation(action: argparse.Action) -> str:
    flags = ", ".join(f"\\fB{_literal(flag)}\\fR" for flag in action.option_strings)
    if action.nargs == 0:
        return flags
    return f"{flags} \\fI{_literal(_metavar(action))}\\fR"


def _usage(action: argparse.Action) -> str:
    [flag, *_] = action.option_strings
    if action.nargs == 0:
        word = f"\\fB{_literal(flag)}\\fR"
    else:
        word = f"\\fB{_literal(flag)}\\fR \\fI{_literal(_metavar(action))}\\fR"
    if action.required:
        return word
    return f"[{word}]"


def _metavar(action: argparse.Action) -> str:
    if action.choices is not None:
        names = ",".join(str(choice) for choice in action.choices)
        return f"{{{names}}}"
    if isinstance(action.metavar, str):
        return action.metavar
    return action.dest.upper()


def _literal(text: str) -> str:
    return _escape(text).replace("-", "\\-")


def _text(text: str) -> str:
    escaped = _escape(text)
    if escaped.startswith((".", "'")):
        return f"\\&{escaped}"
    return escaped


def _escape(text: str) -> str:
    return text.replace("\\", "\\e")


def main(argv: Sequence[str]) -> int:
    """Write the riscsi-cmd(8) page, filled from a template, to stdout."""
    parser = argparse.ArgumentParser(
        prog="python3 -m riscsi_cmd.manpage",
        description="Write the riscsi-cmd(8) page to stdout.",
    )
    parser.add_argument(
        "template",
        help="The page's roff, with @SYNOPSIS@ and @OPTIONS@ lines.",
    )
    parser.add_argument("date", help="The page's date, such as 2026-12-06.")
    parser.add_argument("version", help="The riscsi version the page is for.")
    args = parser.parse_args(argv)
    template = Path(args.template).read_text(encoding="utf-8")
    sys.stdout.write(render(template, args.date, args.version))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
