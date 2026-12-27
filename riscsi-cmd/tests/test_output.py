import json
import tomllib
import unittest
from datetime import UTC
from datetime import datetime
from datetime import timedelta
from datetime import timezone

from riscsi_cmd import OutputError
from riscsi_cmd import OutputFormat
from riscsi_cmd import Response
from riscsi_cmd import ResponseError
from riscsi_cmd.output import ReservationKey


class OutputTest(unittest.TestCase):
    def test_json_output_is_valid_json(self):
        for output in (OutputFormat.JSON_LINE, OutputFormat.JSON_INDENTED):
            with self.subTest(output):
                text = output.render({"name": "disk0"})
                self.assertEqual(json.loads(text), {"name": "disk0"})

    def test_json_line_output_is_one_compact_line(self):
        value = {"name": "é", "items": [1, {"a": []}], "b": None}
        self.assertEqual(
            OutputFormat.JSON_LINE.render(value),
            '{"name":"é","items":[1,{"a":[]}],"b":null}\n',
        )

    def test_json_line_escapes_a_newline_in_a_string(self):
        text = OutputFormat.JSON_LINE.render({"message": "a\nb"})
        self.assertEqual(text.count("\n"), 1)
        self.assertEqual(json.loads(text), {"message": "a\nb"})

    def test_json_indented_output_indents_by_two(self):
        self.assertEqual(
            OutputFormat.JSON_INDENTED.render({"name": "é", "items": [1]}),
            '{\n  "name": "é",\n  "items": [\n    1\n  ]\n}\n',
        )

    def test_a_datetime_prints_as_rfc_3339_utc(self):
        moment = datetime(2026, 12, 8, 12, 15, 3, 500, timezone(timedelta(hours=2)))
        for output in (OutputFormat.JSON_LINE, OutputFormat.JSON_INDENTED):
            with self.subTest(output):
                text = output.render({"at": moment})
                self.assertEqual(json.loads(text), {"at": "2026-12-08T10:15:03Z"})
        text = OutputFormat.TOML.render({"at": moment})
        self.assertEqual(text, "at = 2026-12-08T10:15:03Z\n\n")
        self.assertEqual(
            tomllib.loads(text),
            {"at": datetime(2026, 12, 8, 10, 15, 3, tzinfo=UTC)},
        )

    def test_json_refuses_a_value_it_cannot_hold(self):
        with self.assertRaisesRegex(OutputError, "json: unsupported value"):
            OutputFormat.JSON_LINE.render({"bytes": b"x"})

    def test_toml_output_is_valid_toml(self):
        text = OutputFormat.TOML.render({"name": "disk0"})
        self.assertEqual(tomllib.loads(text), {"name": "disk0"})

    def test_toml_output_ends_with_a_blank_line(self):
        self.assertEqual(OutputFormat.TOML.render({"a": 1}), "a = 1\n\n")

    def test_toml_scalars_come_before_tables(self):
        text = OutputFormat.TOML.render({"daemon": {"a": 1}, "portal": []})
        self.assertEqual(text, "portal = []\n\n[daemon]\na = 1\n\n")

    def test_toml_implicit_parent_has_no_header(self):
        text = OutputFormat.TOML.render(
            {"ok": {"portals": [{"port": 1}, {"port": 2}]}}
        )
        self.assertEqual(
            text,
            "[[ok.portals]]\nport = 1\n\n[[ok.portals]]\nport = 2\n\n",
        )

    def test_toml_empty_table_keeps_its_header(self):
        self.assertEqual(OutputFormat.TOML.render({"ok": {}}), "[ok]\n\n")

    def test_toml_tuple_is_an_array(self):
        text = OutputFormat.TOML.render(
            {"none": (), "one": ("a",), "two": ("a", "b")}
        )
        self.assertEqual(
            tomllib.loads(text),
            {"none": [], "one": ["a"], "two": ["a", "b"]},
        )

    def test_toml_omits_a_null_field(self):
        for [value, text] in (
            ({"a": None, "b": 1}, "b = 1\n\n"),
            ({"a": {"b": None, "c": 1}}, "[a]\nc = 1\n\n"),
            (
                {"a": [{"b": None, "c": 1}]},
                "[[a]]\nc = 1\n\n",
            ),
            (
                {"a": [1, {"b": None, "c": 2}]},
                "a = [\n    1,\n    { c = 2 },\n]\n\n",
            ),
        ):
            with self.subTest(value):
                self.assertEqual(OutputFormat.TOML.render(value), text)

    def test_toml_table_of_null_fields_keeps_its_header(self):
        for [value, text] in (
            ({"a": {"b": None}}, "[a]\n\n"),
            ({"a": [{"b": None}]}, "[[a]]\n\n"),
            ({"a": [1, {"b": None}]}, "a = [\n    1,\n    {},\n]\n\n"),
        ):
            with self.subTest(value):
                self.assertEqual(OutputFormat.TOML.render(value), text)

    def test_toml_unbound_lun_has_no_block_device(self):
        value = {
            "target_name": "iqn.2026-01.test:t",
            "luns": [
                {"number": 0, "kind": "administrative"},
                {
                    "number": 1,
                    "kind": "data",
                    "block_device_name": None,
                    "removable": False,
                    "medium": "none",
                },
            ],
        }
        self.assertEqual(
            tomllib.loads(OutputFormat.TOML.render(value)),
            {
                "target_name": "iqn.2026-01.test:t",
                "luns": [
                    {"number": 0, "kind": "administrative"},
                    {
                        "number": 1,
                        "kind": "data",
                        "removable": False,
                        "medium": "none",
                    },
                ],
            },
        )

    def test_toml_lun_show_lists_each_registration(self):
        registrations = [
            {
                "initiator_port": "iqn.2026-12.test:a,i,0x400000000001",
                "tpgt": 1,
                "reservation_key": ReservationKey(0x8000_0000_0000_0005),
                "holder": True,
            },
            {
                "initiator_port": "iqn.2026-12.test:b,i,0x400000000002",
                "tpgt": 1,
                "reservation_key": ReservationKey(6),
                "holder": False,
            },
        ]
        value = {
            "target_name": "iqn.2026-01.test:t",
            "number": 1,
            "kind": "data",
            "prgeneration": 2,
            "persistent_reservation": "write_exclusive",
            "registrations": registrations,
        }
        text = OutputFormat.TOML.render(value)
        self.assertIn("[[registrations]]", text)
        self.assertEqual(
            tomllib.loads(text)["registrations"],
            [
                {**registrations[0], "reservation_key": "0x8000000000000005"},
                {**registrations[1], "reservation_key": "0x0000000000000006"},
            ],
        )

    def test_json_prints_a_reservation_key_as_an_integer(self):
        value = {"reservation_key": ReservationKey(0xFFFF_FFFF_FFFF_FFFF)}
        for output in (OutputFormat.JSON_LINE, OutputFormat.JSON_INDENTED):
            with self.subTest(output):
                self.assertEqual(
                    json.loads(output.render(value)),
                    {"reservation_key": 0xFFFF_FFFF_FFFF_FFFF},
                )

    def test_toml_refuses_an_integer_past_64_signed_bits(self):
        for value in (2**63, -(2**63) - 1, 2**64 - 1):
            with self.subTest(value):
                with self.assertRaisesRegex(
                    OutputError,
                    f"toml: integer {value} is not 64-bit signed",
                ):
                    OutputFormat.TOML.render({"a": value})

    def test_toml_holds_the_64_bit_signed_limits(self):
        value = {"low": -(2**63), "high": 2**63 - 1}
        self.assertEqual(
            tomllib.loads(OutputFormat.TOML.render(value)),
            value,
        )

    def test_toml_lun_show_with_no_registration(self):
        value = {
            "number": 1,
            "prgeneration": 0,
            "persistent_reservation": None,
            "registrations": [],
        }
        self.assertEqual(
            tomllib.loads(OutputFormat.TOML.render(value)),
            {"number": 1, "prgeneration": 0, "registrations": []},
        )

    def test_toml_null_in_an_array_is_an_error(self):
        for value in (
            {"a": [None]},
            {"a": [1, None]},
            {"a": {"b": [None]}},
        ):
            with self.subTest(value):
                with self.assertRaisesRegex(
                    OutputError,
                    "array cannot hold null",
                ):
                    OutputFormat.TOML.render(value)

    def test_json_keeps_a_null_field(self):
        text = OutputFormat.JSON_LINE.render({"a": None})
        self.assertEqual(json.loads(text), {"a": None})

    def test_toml_strings_round_trip(self):
        for text in (
            "",
            "plain",
            "it's",
            'quo"te',
            "back\\slash",
            'both"\'',
            "new\nline",
            "\n",
            "tab\there",
            "ctl\x01",
            "del\x7f",
            'a"""b',
            "'''",
            "both'''\"\"\"",
            'nl\n\\"""',
            "é😀",
        ):
            with self.subTest(text):
                rendered = OutputFormat.TOML.render({"value": text})
                self.assertEqual(tomllib.loads(rendered), {"value": text})

    def test_toml_literal_quoting_for_a_backslash_or_quote(self):
        self.assertEqual(
            OutputFormat.TOML.render({"path": 'C:\\odd"path'}),
            "path = 'C:\\odd\"path'\n\n",
        )

    def test_toml_keys_round_trip(self):
        for key in (
            "bare-key_1",
            "a b",
            "é",
            "",
            "a.b",
            'q"',
            "it's",
            "new\nline",
        ):
            with self.subTest(key):
                rendered = OutputFormat.TOML.render({key: {key: 1}})
                self.assertEqual(tomllib.loads(rendered), {key: {key: 1}})

    def test_toml_arrays_round_trip(self):
        value = {
            "a": [1, 2],
            "b": ["x"],
            "c": [],
            "d": [1, {"e": 1}],
            "f": [[1, 2], [3]],
        }
        self.assertEqual(tomllib.loads(OutputFormat.TOML.render(value)), value)


class ResponseValueTest(unittest.TestCase):
    def test_envelope_order_is_id_ok_error(self):
        response = Response("r", {"a": 1}, ResponseError("c", "m"))
        self.assertEqual(list(response.as_value()), ["id", "ok", "error"])

    def test_keys_inside_ok_are_sorted_at_every_depth(self):
        value = Response("r", {"z": 1, "a": [{"y": 1, "b": 2}]}).as_value()
        self.assertEqual(list(value["ok"]), ["a", "z"])
        self.assertEqual(list(value["ok"]["a"][0]), ["b", "y"])

    def test_absent_ok_and_error_are_omitted(self):
        self.assertEqual(Response("r").as_value(), {"id": "r"})


if __name__ == "__main__":
    unittest.main()
