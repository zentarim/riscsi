import unittest

from riscsi_cmd import ControlError
from riscsi_cmd._decode import Fields


def _fields(**values: object) -> Fields:
    return Fields.reply(values, "layer op")


class FieldsTest(unittest.TestCase):
    def test_null_and_absent_are_the_same(self):
        fields = _fields(a=None)
        self.assertIsNone(fields.optional_text("a"))
        self.assertIsNone(fields.optional_text("b"))
        self.assertIsNone(fields.optional_integer("a"))
        self.assertIsNone(fields.optional_table("a"))
        for key in ("a", "b"):
            with self.subTest(key):
                with self.assertRaisesRegex(
                    ControlError,
                    f"layer op: {key} is missing$",
                ):
                    fields.text(key)

    def test_a_false_or_zero_field_is_present(self):
        fields = _fields(flag=False, count=0, name="")
        self.assertFalse(fields.boolean("flag"))
        self.assertEqual(fields.integer("count"), 0)
        self.assertEqual(fields.text("name"), "")

    def test_a_boolean_is_not_an_integer(self):
        with self.assertRaisesRegex(ControlError, "a is not an integer$"):
            _fields(a=True).integer("a")

    def test_the_path_names_each_level(self):
        fields = _fields(groups=[{"portals": [{"port": 1}, {"port": "x"}]}])
        [group] = fields.tables("groups")
        [first, second] = group.tables("portals")
        self.assertEqual(first.integer("port"), 1)
        with self.assertRaisesRegex(
            ControlError,
            r"layer op: groups\[0\]\.portals\[1\]\.port is not an integer$",
        ):
            second.integer("port")
        with self.assertRaisesRegex(
            ControlError,
            r"layer op: a\.b is missing$",
        ):
            _fields(a={}).table("a").text("b")

    def test_arrays_check_their_items(self):
        cases = (
            (_fields(a={}), "tables", "a is not an array$"),
            (_fields(a=[1]), "tables", "a is not an array of objects$"),
            (_fields(a=[1]), "texts", "a is not an array of strings$"),
            (_fields(a=1), "table", "a is not an object$"),
        )
        for [fields, method, message] in cases:
            with self.subTest(method=method, message=message):
                with self.assertRaisesRegex(ControlError, message):
                    getattr(fields, method)("a")

    def test_unknown_fields_are_ignored(self):
        self.assertEqual(_fields(a="x", newer=1).text("a"), "x")


if __name__ == "__main__":
    unittest.main()
