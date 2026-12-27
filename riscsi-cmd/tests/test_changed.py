import unittest

from riscsi_cmd import Changed
from riscsi_cmd import ControlError
from riscsi_cmd._decode import Fields
from riscsi_cmd.changed import decode_changed


def _name(fields: Fields) -> str:
    return fields.text("name")


class DecodeChangedTest(unittest.TestCase):
    def test_a_reply_gives_its_value_and_flag(self):
        reply = {"name": "t", "changed": False}
        self.assertEqual(
            decode_changed(Fields.reply(reply, "target op"), _name),
            Changed("t", False),
        )

    def test_a_missing_flag_is_named(self):
        with self.assertRaisesRegex(ControlError, "target op: changed is missing$"):
            decode_changed(Fields.reply({"name": "t"}, "target op"), _name)


if __name__ == "__main__":
    unittest.main()
