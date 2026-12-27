import unittest

from riscsi_cmd import Command
from riscsi_cmd import ControlError
from riscsi_cmd import SCHEMA_ID
from riscsi_cmd.protocol import decode_hello
from riscsi_cmd.protocol import decode_response
from riscsi_cmd.protocol import encode_command
from riscsi_cmd.protocol import encode_hello


class ProtocolTest(unittest.TestCase):
    def test_hello_round_trip(self):
        payload = encode_hello().removesuffix(b"\n")
        self.assertEqual(decode_hello(payload), SCHEMA_ID)

    def test_command_line_is_compact_sorted_and_unescaped(self):
        line = encode_command(
            Command("lun", "show", {"target_name": "é", "number": 1}),
            "c1",
        )
        self.assertEqual(
            line,
            '{"layer":"lun","op":"show","id":"c1",'
            '"params":{"number":1,"target_name":"é"}}\n'.encode(),
        )

    def test_decode_a_success(self):
        response = decode_response(b'{"id":"c1","ok":{"portals":[]}}')
        self.assertEqual(response.id, "c1")
        self.assertEqual(response.ok, {"portals": []})
        self.assertIsNone(response.error)

    def test_decode_a_failure_drops_unknown_fields(self):
        response = decode_response(
            b'{"id":"c1","error":{"code":"c","message":"m","data":{"x":1}},'
            b'"extra":1}'
        )
        self.assertEqual(response.error, ("c", "m"))

    def test_malformed_payloads_fail(self):
        for payload in (
            b"{",
            b"[]",
            b"{}",
            b'{"id":1}',
            b'{"id":"c1","error":1}',
            b'{"id":"c1","error":{"code":"c"}}',
            b"\xff",
        ):
            with self.subTest(payload):
                with self.assertRaisesRegex(ControlError, "json:"):
                    decode_response(payload)

    def test_malformed_hello_fails(self):
        for payload in (b"{}", b'{"schema":1}', b"[]"):
            with self.subTest(payload):
                with self.assertRaises(ControlError):
                    decode_hello(payload)


if __name__ == "__main__":
    unittest.main()
