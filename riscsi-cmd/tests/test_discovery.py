import unittest

from riscsi_cmd import ControlError
from riscsi_cmd import DiscoveryCredentials
from riscsi_cmd import InitiatorCredential
from riscsi_cmd import TargetCredential
from riscsi_cmd._decode import Fields
from riscsi_cmd.discovery import decode_discovery_credentials


def _decoded(reply: dict[str, object]) -> DiscoveryCredentials:
    return decode_discovery_credentials(Fields.reply(reply, "discovery show"))


class DecodeDiscoveryCredentialsTest(unittest.TestCase):
    def test_a_reply_becomes_the_credentials(self):
        reply = {
            "initiator_credentials": {"iqn.a": {"chap_name": "alice"}},
            "target_credential": {"chap_name": "portal"},
        }
        self.assertEqual(
            _decoded(reply),
            DiscoveryCredentials(
                (InitiatorCredential("iqn.a", "alice"),),
                TargetCredential("portal"),
            ),
        )

    def test_a_null_target_credential_is_none(self):
        reply = {"initiator_credentials": {}, "target_credential": None}
        self.assertEqual(_decoded(reply), DiscoveryCredentials((), None))

    def test_missing_initiator_credentials_are_named(self):
        with self.assertRaisesRegex(
            ControlError,
            "discovery show: initiator_credentials is missing$",
        ):
            _decoded({"target_credential": None})


if __name__ == "__main__":
    unittest.main()
