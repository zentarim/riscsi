import unittest
from collections.abc import Mapping

from riscsi_cmd import Connection
from riscsi_cmd import ControlError
from riscsi_cmd import Session
from riscsi_cmd.sessions import decode_sessions


def connection_reply(**fields: object) -> Mapping[str, object]:
    reply = {
        "cid": 0,
        "peer": "127.0.0.1:50000",
        "portal": "127.0.0.1:3260",
        "header_digest": "CRC32C",
        "data_digest": "None",
        "max_recv_data_segment_length": 8192,
        "initiator_max_recv_data_segment_length": 65_536,
        "closing": False,
        "stat_sn": 7,
        "exp_stat_sn": 6,
        "commands": 1,
        "connected_at": 1_800_000_000,
    }
    return {**reply, **fields}


def session_reply(**fields: object) -> Mapping[str, object]:
    reply = {
        "tsih": 1,
        "initiator_port": "iqn.2026-12.com.example:a,i,0x400000000001",
        "tpgt": 1,
        "chap_name": "alice",
        "ending": False,
        "max_connections": 2,
        "max_burst_length": 262_144,
        "first_burst_length": 65_536,
        "immediate_data": True,
        "iscsi_protocol_level": 1,
        "exp_cmd_sn": 10,
        "max_cmd_sn": 41,
        "commands_in_flight": 1,
        "reinstating": 0,
        "logged_in_at": 1_800_000_000,
        "connections": [connection_reply()],
    }
    return {**reply, **fields}


class DecodeSessionsTest(unittest.TestCase):
    def test_a_reply_becomes_sessions_with_their_connections(self):
        ok = {"target_name": "t", "sessions": [session_reply()]}
        self.assertEqual(
            decode_sessions(ok),
            (
                Session(
                    tsih=1,
                    initiator_port="iqn.2026-12.com.example:a,i,0x400000000001",
                    tpgt=1,
                    chap_name="alice",
                    ending=False,
                    max_connections=2,
                    max_burst_length=262_144,
                    first_burst_length=65_536,
                    immediate_data=True,
                    iscsi_protocol_level=1,
                    exp_cmd_sn=10,
                    max_cmd_sn=41,
                    commands_in_flight=1,
                    reinstating=0,
                    logged_in_at=1_800_000_000,
                    connections=(
                        Connection(
                            cid=0,
                            peer="127.0.0.1:50000",
                            portal="127.0.0.1:3260",
                            header_digest="CRC32C",
                            data_digest="None",
                            max_recv_data_segment_length=8192,
                            initiator_max_recv_data_segment_length=65_536,
                            closing=False,
                            stat_sn=7,
                            exp_stat_sn=6,
                            commands=1,
                            connected_at=1_800_000_000,
                        ),
                    ),
                ),
            ),
        )

    def test_no_sessions_is_an_empty_sequence(self):
        self.assertEqual(decode_sessions({"target_name": "t", "sessions": []}), ())

    def test_absent_optional_fields_are_none(self):
        session = session_reply(
            connections=[connection_reply(closing=True)],
        )
        del session["chap_name"]
        del session["connections"][0]["peer"]
        del session["connections"][0]["portal"]
        [decoded] = decode_sessions({"sessions": [session]})
        self.assertIsNone(decoded.chap_name)
        [connection] = decoded.connections
        self.assertEqual([connection.peer, connection.portal], [None, None])

    def test_null_optional_fields_are_none(self):
        session = session_reply(
            chap_name=None,
            connections=[connection_reply(peer=None, portal=None)],
        )
        [decoded] = decode_sessions({"sessions": [session]})
        self.assertIsNone(decoded.chap_name)
        [connection] = decoded.connections
        self.assertEqual([connection.peer, connection.portal], [None, None])

    def test_a_null_required_field_is_missing(self):
        with self.assertRaisesRegex(
            ControlError,
            r"session list: sessions\[0\]\.tsih is missing$",
        ):
            decode_sessions({"sessions": [session_reply(tsih=None)]})

    def test_unknown_fields_are_ignored(self):
        session = session_reply(
            added=1,
            connections=[connection_reply(added=2)],
        )
        [decoded] = decode_sessions({"sessions": [session], "added": 3})
        self.assertEqual(decoded.tsih, 1)

    def test_a_missing_field_is_named(self):
        session = session_reply()
        del session["connections"][0]["stat_sn"]
        with self.assertRaisesRegex(
            ControlError,
            r"sessions\[0\]\.connections\[0\]\.stat_sn is missing",
        ):
            decode_sessions({"sessions": [session]})
        with self.assertRaisesRegex(
            ControlError,
            r"session list: sessions is missing$",
        ):
            decode_sessions({"target_name": "t"})

    def test_a_wrongly_typed_field_is_named(self):
        cases = (
            (session_reply(tsih=True), r"sessions\[0\]\.tsih is not an integer"),
            (session_reply(tsih="1"), r"sessions\[0\]\.tsih is not an integer"),
            (session_reply(ending=0), r"sessions\[0\]\.ending is not a boolean"),
            (session_reply(chap_name=1), r"chap_name is not a string"),
            (session_reply(connections={}), r"connections is not an array"),
            (
                session_reply(connections=[1]),
                r"connections is not an array of objects",
            ),
        )
        for [session, message] in cases:
            with self.subTest(message):
                with self.assertRaisesRegex(ControlError, message):
                    decode_sessions({"sessions": [session]})


if __name__ == "__main__":
    unittest.main()
