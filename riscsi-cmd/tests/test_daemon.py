import unittest

from riscsi_cmd import ControlError
from riscsi_cmd import DaemonSettings
from riscsi_cmd._decode import Fields
from riscsi_cmd.daemon import decode_daemon_settings

_REPLY = {
    "task_queue_length": 32,
    "max_tcp_connections": 16,
    "max_recv_data_segment_length": 262_144,
    "login_timeout": 10,
}


class DecodeDaemonSettingsTest(unittest.TestCase):
    def test_a_reply_becomes_the_settings(self):
        self.assertEqual(
            decode_daemon_settings(Fields.reply(_REPLY, "daemon show")),
            DaemonSettings(32, 16, 262_144, 10),
        )

    def test_a_missing_or_null_field_is_named(self):
        missing = dict(_REPLY)
        del missing["login_timeout"]
        for reply in (missing, {**_REPLY, "login_timeout": None}):
            with self.subTest(reply):
                with self.assertRaisesRegex(
                    ControlError,
                    "daemon set: login_timeout is missing$",
                ):
                    decode_daemon_settings(Fields.reply(reply, "daemon set"))

if __name__ == "__main__":
    unittest.main()
