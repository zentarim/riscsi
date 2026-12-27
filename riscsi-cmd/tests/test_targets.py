import unittest
from collections.abc import Mapping

from riscsi_cmd import ControlError
from riscsi_cmd import InitiatorCredential
from riscsi_cmd import PortalAddress
from riscsi_cmd import PortalGroupConfig
from riscsi_cmd import Target
from riscsi_cmd import TargetCredential
from riscsi_cmd._decode import Fields
from riscsi_cmd.targets import decode_target
from riscsi_cmd.targets import decode_target_names


def _reply(**fields: object) -> Mapping[str, object]:
    reply = {
        "name": "iqn.2026-12.org.example:t",
        "max_burst_length": 262_144,
        "initiator_acl": ["iqn.b", "iqn.a"],
        "initiator_credentials": {
            "iqn.b": {"chap_name": "bob"},
            "iqn.a": {"chap_name": "iqn.a"},
        },
        "target_credential": {"chap_name": "target"},
        "immediate_data": True,
        "max_io_workers": 4,
        "portal_groups": [
            {
                "tag": 2,
                "portals": [
                    {"address": "127.0.0.1", "port": 3260},
                    {"address": "::1", "port": 3261},
                ],
            },
        ],
    }
    return {**reply, **fields}


def _decoded(reply: Mapping[str, object]) -> Target:
    return decode_target(Fields.reply(reply, "target show"))


class DecodeTargetTest(unittest.TestCase):
    def test_a_reply_becomes_a_target(self):
        self.assertEqual(
            _decoded(_reply()),
            Target(
                name="iqn.2026-12.org.example:t",
                max_burst_length=262_144,
                initiator_acl=("iqn.b", "iqn.a"),
                initiator_credentials=(
                    InitiatorCredential("iqn.b", "bob"),
                    InitiatorCredential("iqn.a", "iqn.a"),
                ),
                target_credential=TargetCredential("target"),
                immediate_data=True,
                max_io_workers=4,
                portal_groups=(
                    PortalGroupConfig(
                        2,
                        (
                            PortalAddress("127.0.0.1", 3260),
                            PortalAddress("::1", 3261),
                        ),
                    ),
                ),
            ),
        )

    def test_any_and_all_stay_as_config_writes_them(self):
        target = _decoded(_reply(initiator_acl="any", portal_groups="all"))
        self.assertEqual([target.initiator_acl, target.portal_groups], ["any", "all"])

    def test_a_null_or_absent_target_credential_is_none(self):
        absent = dict(_reply())
        del absent["target_credential"]
        for reply in (absent, _reply(target_credential=None)):
            with self.subTest(reply):
                self.assertIsNone(_decoded(reply).target_credential)

    def test_a_missing_field_is_named(self):
        cases = (
            (
                _reply(portal_groups=[{"tag": 1, "portals": [{"address": "a"}]}]),
                r"portal_groups\[0\]\.portals\[0\]\.port is missing$",
            ),
            (
                _reply(initiator_credentials={"iqn.a": {}}),
                r"initiator_credentials\.iqn\.a\.chap_name is missing$",
            ),
            (_reply(max_burst_length=None), "max_burst_length is missing$"),
        )
        for [reply, message] in cases:
            with self.subTest(message):
                with self.assertRaisesRegex(ControlError, f"target show: {message}"):
                    _decoded(reply)

    def test_a_wrongly_typed_field_is_named(self):
        cases = (
            (_reply(initiator_acl="none"), 'initiator_acl is not "any" or'),
            (_reply(initiator_acl=[1]), "initiator_acl is not an array of"),
            (_reply(portal_groups="some"), 'portal_groups is not "all" or'),
            (
                _reply(portal_groups=[{"tag": 1, "portals": [{"address": "a", "port": "1"}]}]),
                r"portal_groups\[0\]\.portals\[0\]\.port is not an integer",
            ),
            (_reply(initiator_credentials=[]), "initiator_credentials is not an object"),
        )
        for [reply, message] in cases:
            with self.subTest(message):
                with self.assertRaisesRegex(ControlError, message):
                    _decoded(reply)

    def test_a_list_gives_the_target_names(self):
        reply = {"targets": [{"name": "iqn.a"}, {"name": "iqn.b"}]}
        self.assertEqual(
            decode_target_names(Fields.reply(reply, "target list")),
            ("iqn.a", "iqn.b"),
        )


if __name__ == "__main__":
    unittest.main()
