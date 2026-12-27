import unittest

from riscsi_cmd import ControlError
from riscsi_cmd import Export
from riscsi_cmd._decode import Fields
from riscsi_cmd.exports import decode_export

_BLOCK_DEVICE = {
    "name": "3f8e2a1c-9b4d-4e7a-8c21-5d0f6b9e1a34",
    "path": "/tmp/disk.raw",
    "logical_block_size": 512,
    "physical_block_size": 512,
    "rotation_rate": 0,
    "capacity_bytes": 4096,
    "backend": "raw_file",
    "provisioning": "thin",
    "direct": False,
    "read_only": False,
    "lost": False,
}
_LUN = {
    "target_name": "t",
    "number": 2,
    "kind": "data",
    "block_device_name": "3f8e2a1c-9b4d-4e7a-8c21-5d0f6b9e1a34",
    "removable": False,
    "medium": "loaded",
    "prgeneration": 0,
    "persistent_reservation": None,
    "registrations": [],
}


class DecodeExportTest(unittest.TestCase):
    def test_an_export_holds_its_block_device_and_lun(self):
        export = decode_export(
            Fields.reply({"block_device": _BLOCK_DEVICE, "lun": _LUN}, "export add")
        )
        self.assertIsInstance(export, Export)
        [block_device, lun] = export
        self.assertEqual(block_device.name, lun.block_device_name)
        self.assertEqual([lun.number, lun.removable], [2, False])

    def test_a_reply_without_its_lun_names_the_field(self):
        with self.assertRaisesRegex(ControlError, "^control: export add: lun is missing$"):
            decode_export(Fields.reply({"block_device": _BLOCK_DEVICE}, "export add"))

    def test_a_broken_block_device_names_its_path(self):
        broken = {**_BLOCK_DEVICE, "capacity_bytes": "4096"}
        with self.assertRaisesRegex(
            ControlError,
            "^control: export add: block_device.capacity_bytes is not an integer$",
        ):
            decode_export(Fields.reply({"block_device": broken, "lun": _LUN}, "export add"))
