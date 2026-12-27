import unittest
from collections.abc import Mapping

from riscsi_cmd import BlockDevice
from riscsi_cmd import ControlError
from riscsi_cmd._decode import Fields
from riscsi_cmd.block_devices import decode_block_device
from riscsi_cmd.block_devices import decode_block_devices


def _reply(**fields: object) -> Mapping[str, object]:
    reply = {
        "name": "disk1",
        "path": "/images/disk1.qcow2",
        "logical_block_size": 512,
        "physical_block_size": 4096,
        "rotation_rate": 1,
        "capacity_bytes": 1_048_576,
        "backend": "qcow2",
        "provisioning": "thin",
        "direct": True,
        "read_only": False,
        "lost": False,
        "l2_cache_size": 65_536,
        "refcount_cache_size": 32_768,
        "guess_backing_format": False,
        "punch_holes": True,
    }
    return {**reply, **fields}


class DecodeBlockDeviceTest(unittest.TestCase):
    def test_a_reply_becomes_a_block_device(self):
        self.assertEqual(
            decode_block_device(Fields.reply(_reply(), "block_device show")),
            BlockDevice(
                name="disk1",
                path="/images/disk1.qcow2",
                logical_block_size=512,
                physical_block_size=4096,
                rotation_rate=1,
                capacity_bytes=1_048_576,
                backend="qcow2",
                provisioning="thin",
                direct=True,
                read_only=False,
                lost=False,
                l2_cache_size=65_536,
                refcount_cache_size=32_768,
                guess_backing_format=False,
                punch_holes=True,
            ),
        )

    def test_cache_sizes_absent_or_null_are_none(self):
        absent = dict(_reply(backend="raw_file"))
        del absent["l2_cache_size"]
        del absent["refcount_cache_size"]
        null = _reply(l2_cache_size=None, refcount_cache_size=None)
        for reply in (absent, null):
            with self.subTest(reply):
                device = decode_block_device(Fields.reply(reply, "x y"))
                self.assertIsNone(device.l2_cache_size)
                self.assertIsNone(device.refcount_cache_size)

    def test_guess_backing_format_absent_or_null_is_none(self):
        absent = dict(_reply(backend="raw_file"))
        del absent["guess_backing_format"]
        null = _reply(guess_backing_format=None)
        for reply in (absent, null):
            with self.subTest(reply):
                device = decode_block_device(Fields.reply(reply, "x y"))
                self.assertIsNone(device.guess_backing_format)

    def test_a_guess_backing_format_that_is_not_a_boolean_is_named(self):
        with self.assertRaisesRegex(
            ControlError,
            r"block_device show: guess_backing_format is not a boolean$",
        ):
            decode_block_device(
                Fields.reply(_reply(guess_backing_format=1), "block_device show")
            )

    def test_punch_holes_absent_is_none(self):
        full = dict(_reply(provisioning="full"))
        del full["punch_holes"]
        device = decode_block_device(Fields.reply(full, "x y"))
        self.assertIsNone(device.punch_holes)

    def test_a_missing_field_is_named(self):
        reply = dict(_reply())
        del reply["lost"]
        with self.assertRaisesRegex(
            ControlError,
            r"block_device list: block_devices\[0\]\.lost is missing$",
        ):
            decode_block_devices(
                Fields.reply({"block_devices": [reply]}, "block_device list")
            )

    def test_a_closed_set_value_from_a_newer_server_decodes(self):
        device = decode_block_device(
            Fields.reply(_reply(backend="nbd"), "block_device show")
        )
        self.assertEqual(device.backend, "nbd")


if __name__ == "__main__":
    unittest.main()
