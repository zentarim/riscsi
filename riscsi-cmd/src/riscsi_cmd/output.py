from __future__ import annotations

import json
import re
from collections.abc import Mapping
from collections.abc import Sequence
from datetime import UTC
from datetime import datetime
from enum import StrEnum

from riscsi_cmd.errors import OutputError


class OutputFormat(StrEnum):
    """A Show output format: one-line JSON, indented JSON or TOML."""

    JSON_LINE = "json-line"
    JSON_INDENTED = "json-indented"
    TOML = "toml"

    def render(self, value: Mapping[str, object]) -> str:
        """Render a value as text, ending with a newline.

        A datetime prints as RFC 3339 UTC, and a `ReservationKey` as an
        integer in JSON and as `0x` and sixteen hexadecimal digits in TOML;
        raise `OutputError` if TOML cannot hold the value.
        """
        if self is OutputFormat.TOML:
            return f"{_toml_document(value)}\n"
        if self is OutputFormat.JSON_LINE:
            compact = json.dumps(
                value,
                ensure_ascii=False,
                separators=(",", ":"),
                default=_json_value,
            )
            return f"{compact}\n"
        indented = json.dumps(
            value,
            indent=2,
            ensure_ascii=False,
            default=_json_value,
        )
        return f"{indented}\n"


class ReservationKey(int):
    """A Reservation key, which TOML cannot hold as an integer past 2^63."""


_TOML_INTEGERS = range(-(2**63), 2**63)


def _json_value(value: object) -> object:
    if isinstance(value, datetime):
        return _rfc3339(value)
    raise OutputError(f"json: unsupported value {value!r}")


def _rfc3339(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _toml_document(value: Mapping[str, object]) -> str:
    blocks: list[str] = []
    _toml_table(value, (), "", blocks)
    return "\n\n".join(blocks) + "\n"


def _toml_table(
    table: Mapping[str, object],
    path: Sequence[str],
    header: str,
    blocks: list[str],
):
    fields = {
        key: value
        for [key, value] in table.items()
        if value is not None
    }
    inline = {
        key: value
        for [key, value] in fields.items()
        if not _is_table(value) and not _is_table_array(value)
    }
    nested = {
        key: value
        for [key, value] in fields.items()
        if key not in inline
    }
    lines = [
        f"{_toml_key(key)} = {_toml_value(inline[key])}"
        for key in inline
    ]
    if len(lines) > 0 or len(nested) == 0 or header.startswith("[["):
        heading = (header,) if len(header) > 0 else ()
        blocks.append("\n".join((*heading, *lines)))
    for [key, value] in nested.items():
        child = (*path, _toml_key(key))
        name = ".".join(child)
        if _is_table(value):
            _toml_table(value, child, f"[{name}]", blocks)
            continue
        for item in value:
            _toml_table(item, child, f"[[{name}]]", blocks)


def _is_table(value: object) -> bool:
    return isinstance(value, Mapping)


def _is_table_array(value: object) -> bool:
    return (
        isinstance(value, list)
        and len(value) > 0
        and all(isinstance(item, Mapping) for item in value)
    )


def _toml_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, ReservationKey):
        return f'"0x{value:016x}"'
    if isinstance(value, int):
        if value not in _TOML_INTEGERS:
            raise OutputError(f"toml: integer {value} is not 64-bit signed")
        return repr(value)
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, str):
        return _toml_string(value)
    if isinstance(value, datetime):
        return _rfc3339(value)
    if isinstance(value, (list, tuple)):
        return _toml_array(value)
    if isinstance(value, Mapping):
        return _toml_inline_table(value)
    raise OutputError(f"toml: unsupported value {value!r}")


def _toml_array(value: Sequence[object]) -> str:
    if any(item is None for item in value):
        raise OutputError("toml: an array cannot hold null")
    items = [_toml_value(item) for item in value]
    if len(items) < 2:
        return f"[{"".join(items)}]"
    lines = "".join(f"    {item},\n" for item in items)
    return f"[\n{lines}]"


def _toml_inline_table(value: Mapping[str, object]) -> str:
    items = [
        f"{_toml_key(key)} = {_toml_value(field)}"
        for [key, field] in value.items()
        if field is not None
    ]
    if len(items) == 0:
        return "{}"
    return f"{{ {", ".join(items)} }}"


def _toml_key(key: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_-]+", key) is not None:
        return key
    if not _has_control(key) and "\n" not in key:
        if '"' not in key and "\\" not in key:
            return f'"{key}"'
        if "'" not in key:
            return f"'{key}'"
    return f'"{_toml_escaped(key)}"'


def _toml_string(text: str) -> str:
    control = _has_control(text)
    newline = "\n" in text
    plain = '"' not in text and "\\" not in text
    if plain and not control and not newline:
        return f'"{text}"'
    if not control and not newline and "'" not in text:
        return f"'{text}'"
    if not control and "\\" not in text and '"""' not in text:
        return f'"""{"\n" if newline else ""}{text}"""'
    if not control and "'''" not in text:
        return f"'''{"\n" if newline else ""}{text}'''"
    if newline:
        lines = _toml_escaped(text).replace("\\n", "\n")
        return f'"""\n{lines}"""'
    return f'"{_toml_escaped(text)}"'


def _has_control(text: str) -> bool:
    return any(_is_control(char) for char in text)


def _is_control(char: str) -> bool:
    return char != "\n" and (char < " " or char == "\x7f")


def _toml_escaped(text: str) -> str:
    named = {
        "\\": "\\\\",
        '"': '\\"',
        "\b": "\\b",
        "\t": "\\t",
        "\n": "\\n",
        "\f": "\\f",
        "\r": "\\r",
    }
    return "".join(_toml_escaped_char(char, named) for char in text)


def _toml_escaped_char(char: str, named: Mapping[str, str]) -> str:
    try:
        return named[char]
    except KeyError:
        return f"\\u{ord(char):04X}" if _is_control(char) else char
