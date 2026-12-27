import unittest
from collections.abc import Mapping

from riscsi_cmd import AdministrativeLun
from riscsi_cmd import ControlError
from riscsi_cmd import DataLun
from riscsi_cmd import DataLunSummary
from riscsi_cmd import Registration
from riscsi_cmd._decode import Fields
from riscsi_cmd.luns import decode_data_lun
from riscsi_cmd.luns import decode_listed_luns
from riscsi_cmd.luns import decode_shown_lun

_KEY = 0x8000_0000_0000_0005


def _shown(**fields: object) -> Mapping[str, object]:
    reply = {
        "target_name": "t",
        "number": 1,
        "kind": "data",
        "block_device_name": "disk1",
        "removable": False,
        "medium": "loaded",
        "prgeneration": 2,
        "persistent_reservation": "write_exclusive",
        "registrations": [
            {
                "initiator_port": "iqn.a,i,0x400000000001",
                "tpgt": 1,
                "reservation_key": _KEY,
                "holder": True,
            },
        ],
    }
    return {**reply, **fields}


def _listed_data(number: int) -> Mapping[str, object]:
    return {
        "number": number,
        "kind": "data",
        "block_device_name": None,
        "removable": False,
        "medium": "none",
    }


class DecodeLunTest(unittest.TestCase):
    def test_a_shown_data_lun_holds_its_registrations(self):
        self.assertEqual(
            decode_shown_lun(Fields.reply(_shown(), "lun show")),
            DataLun(
                target_name="t",
                number=1,
                block_device_name="disk1",
                removable=False,
                medium="loaded",
                prgeneration=2,
                persistent_reservation="write_exclusive",
                registrations=(
                    Registration("iqn.a,i,0x400000000001", 1, _KEY, True),
                ),
            ),
        )

    def test_null_optional_fields_are_none(self):
        lun = decode_shown_lun(
            Fields.reply(
                _shown(block_device_name=None, persistent_reservation=None),
                "lun show",
            )
        )
        self.assertEqual([lun.block_device_name, lun.persistent_reservation], [None, None])

    def test_the_administrative_lun_keeps_only_its_number(self):
        reply = {"target_name": "t", "number": 0, "kind": "administrative"}
        self.assertEqual(
            decode_shown_lun(Fields.reply(reply, "lun show")),
            AdministrativeLun(0),
        )

    def test_a_list_parts_the_administrative_lun_from_the_data_luns(self):
        reply = {
            "target_name": "t",
            "luns": [
                {"number": 0, "kind": "administrative"},
                {
                    "number": 1,
                    "kind": "data",
                    "block_device_name": None,
                    "removable": True,
                    "medium": "none",
                },
            ],
        }
        self.assertEqual(
            decode_listed_luns(Fields.reply(reply, "lun list")),
            (AdministrativeLun(0), (DataLunSummary(1, None, True, "none"),)),
        )

    def test_data_luns_keep_their_order(self):
        reply = {
            "luns": [
                _listed_data(3),
                {"number": 0, "kind": "administrative"},
                _listed_data(1),
            ],
        }
        [_administrative, data_luns] = decode_listed_luns(
            Fields.reply(reply, "lun list")
        )
        self.assertEqual([lun.number for lun in data_luns], [3, 1])

    def test_a_list_without_the_administrative_lun_is_refused(self):
        with self.assertRaisesRegex(
            ControlError,
            r"lun list: luns is not a list with one administrative LUN$",
        ):
            decode_listed_luns(
                Fields.reply({"luns": [_listed_data(1)]}, "lun list")
            )

    def test_a_list_with_two_administrative_luns_is_refused(self):
        administrative = {"number": 0, "kind": "administrative"}
        with self.assertRaisesRegex(
            ControlError,
            r"lun list: luns is not a list with one administrative LUN$",
        ):
            decode_listed_luns(
                Fields.reply({"luns": [administrative, administrative]}, "lun list")
            )

    def test_an_unknown_kind_is_refused(self):
        with self.assertRaisesRegex(
            ControlError,
            r'lun list: luns\[0\]\.kind is not "administrative" or "data"$',
        ):
            decode_listed_luns(
                Fields.reply({"luns": [{"number": 1, "kind": "tape"}]}, "lun list")
            )

    def test_an_added_lun_must_be_data(self):
        reply = {"target_name": "t", "number": 0, "kind": "administrative"}
        with self.assertRaisesRegex(ControlError, 'lun add: kind is not "data"$'):
            decode_data_lun(Fields.reply(reply, "lun add"))

    def test_a_missing_field_is_named(self):
        registration = {"initiator_port": "p", "tpgt": 1, "holder": False}
        with self.assertRaisesRegex(
            ControlError,
            r"lun show: registrations\[0\]\.reservation_key is missing$",
        ):
            decode_shown_lun(
                Fields.reply(_shown(registrations=[registration]), "lun show")
            )


if __name__ == "__main__":
    unittest.main()
