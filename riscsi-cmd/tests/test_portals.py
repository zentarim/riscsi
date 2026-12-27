import unittest

from riscsi_cmd import ControlError
from riscsi_cmd import NetworkPortal
from riscsi_cmd._decode import Fields
from riscsi_cmd.portals import decode_network_portal
from riscsi_cmd.portals import decode_network_portals

_TCP = {
    "tcp_keepalive_idle": 7200,
    "tcp_keepalive_interval": 75,
    "tcp_keepalive_count": 9,
    "tcp_user_timeout": 0,
    "nop_idle_interval": 0,
    "nop_response_timeout": 30,
}


class DecodeNetworkPortalTest(unittest.TestCase):
    def test_a_list_becomes_portals_in_its_order(self):
        reply = {
            "portals": [
                {
                    "address": "127.0.0.1",
                    "port": 3260,
                    "interface_name": "lo",
                    **_TCP,
                },
                {
                    "address": "::1",
                    "port": 3261,
                    "interface_name": None,
                    **_TCP,
                    "tcp_keepalive_idle": 0,
                    "tcp_user_timeout": 30,
                    "nop_idle_interval": 5,
                },
            ]
        }
        self.assertEqual(
            decode_network_portals(Fields.reply(reply, "portal list")),
            (
                NetworkPortal("127.0.0.1", 3260, "lo", 7200, 75, 9, 0, 0, 30),
                NetworkPortal("::1", 3261, None, 0, 75, 9, 30, 5, 30),
            ),
        )

    def test_an_absent_interface_is_none(self):
        reply = {"address": "127.0.0.1", "port": 3260, **_TCP}
        portal = decode_network_portal(Fields.reply(reply, "portal show"))
        self.assertIsNone(portal.interface_name)

    def test_a_missing_field_is_named(self):
        with self.assertRaisesRegex(
            ControlError,
            r"portal list: portals\[0\]\.port is missing$",
        ):
            decode_network_portals(
                Fields.reply({"portals": [{"address": "a"}]}, "portal list")
            )


if __name__ == "__main__":
    unittest.main()
