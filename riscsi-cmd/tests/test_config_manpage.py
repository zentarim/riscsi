import re
import unittest
from collections.abc import Mapping
from collections.abc import Sequence
from pathlib import Path

from riscsi_cmd import config

_TEMPLATE = Path(__file__).parents[2].joinpath(
    "packaging",
    "man",
    "riscsi.toml.5.in",
)

_NESTED_KEYS: Mapping[str, Mapping[str, frozenset[str]]] = {
    "target": {
        "initiator_acl": config._ACL_ENTRY_KEYS,
        "target_credential": config._CREDENTIAL_KEYS,
        "portal_groups": config._PORTAL_GROUP_KEYS,
    },
    "discovery": {
        "initiator_credentials": config._ACL_ENTRY_KEYS,
        "target_credential": config._CREDENTIAL_KEYS,
    },
}


def _plain(roff: str) -> str:
    return roff.replace("\\-", "-").replace("\\(dq", '"').replace("\\e", "\\")


def _section(page: str, title: str) -> str:
    [_head, *rest] = re.split(r"^\.SH (.*)\n", page, flags=re.MULTILINE)
    sections = dict(zip(rest[::2], rest[1::2], strict=True))
    return sections[title]


def _nested_keys(table: str, key: str) -> frozenset[str]:
    try:
        return _NESTED_KEYS[table][key]
    except KeyError:
        return frozenset()


def _documented_keys(body: str) -> Mapping[str, frozenset[str]]:
    keys: dict[str, set[str]] = {}
    lines = body.splitlines()
    depth = 0
    parent = ""
    for [index, line] in enumerate(lines):
        if line == ".RS":
            depth += 1
        elif line == ".RE":
            depth -= 1
        elif line == ".TP" and lines[index + 1].startswith(".B "):
            key = _plain(lines[index + 1].removeprefix(".B "))
            if depth == 0:
                parent = key
                keys.setdefault(key, set())
            else:
                keys[parent].add(key)
    return {key: frozenset(nested) for [key, nested] in keys.items()}


def _tables(page: str) -> Mapping[str, Mapping[str, frozenset[str]]]:
    parts = re.split(
        r'^\.SS "\[{1,2}(\w+)\]{1,2}"\n',
        _section(page, "TABLES"),
        flags=re.MULTILINE,
    )
    [_intro, *rest] = parts
    return {
        name: _documented_keys(body)
        for [name, body] in zip(rest[::2], rest[1::2], strict=True)
    }


def _examples(page: str) -> Sequence[str]:
    blocks = re.findall(
        r"^\.nf\n\.RS\n(.*?)^\.RE\n\.fi$",
        _section(page, "EXAMPLES"),
        flags=re.MULTILINE | re.DOTALL,
    )
    return tuple(_plain(block) for block in blocks)


class ConfigManPageTest(unittest.TestCase):
    def setUp(self):
        self.page = _TEMPLATE.read_text(encoding="utf-8")

    def test_every_table_has_a_subsection(self):
        self.assertEqual(
            sorted(_tables(self.page)),
            sorted(config._TABLE_KEYS),
        )

    def test_every_key_of_a_table_has_an_entry(self):
        for [table, keys] in _tables(self.page).items():
            with self.subTest(table=table):
                self.assertEqual(sorted(keys), sorted(config._TABLE_KEYS[table]))

    def test_every_nested_key_has_an_entry(self):
        for [table, keys] in _tables(self.page).items():
            for [key, documented] in keys.items():
                with self.subTest(table=table, key=key):
                    self.assertEqual(
                        sorted(documented),
                        sorted(_nested_keys(table, key)),
                    )

    def test_every_example_is_a_valid_document(self):
        examples = _examples(self.page)
        self.assertEqual(len(examples), 7)
        for example in examples:
            with self.subTest(example=example):
                config.parse_config_document(example)


if __name__ == "__main__":
    unittest.main()
