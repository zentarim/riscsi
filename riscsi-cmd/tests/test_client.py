import asyncio
import json
import tempfile
import unittest
from collections.abc import Awaitable
from collections.abc import Callable
from pathlib import Path

from riscsi_cmd import AlreadyExists
from riscsi_cmd import Busy
from riscsi_cmd import Command
from riscsi_cmd import ControlError
from riscsi_cmd import NetworkPortal
from riscsi_cmd import NotFound
from riscsi_cmd import Refused
from riscsi_cmd import connect

type _Reader = asyncio.StreamReader
type _Writer = asyncio.StreamWriter
type _Handler = Callable[[_Reader, _Writer], Awaitable[None]]

_HELLO = b'{"schema":"riscsi-control/1"}\n'
_PORTAL = {
    "address": "127.0.0.1",
    "port": 3260,
    "interface_name": None,
    "tcp_keepalive_idle": 7200,
    "tcp_keepalive_interval": 75,
    "tcp_keepalive_count": 9,
    "tcp_user_timeout": 0,
    "nop_idle_interval": 0,
    "nop_response_timeout": 30,
}
_BLOCK_DEVICE = {
    "name": "disk1",
    "path": "/tmp/disk.raw",
    "logical_block_size": 512,
    "physical_block_size": 512,
    "rotation_rate": 0,
    "capacity_bytes": 1_048_576,
    "backend": "raw_file",
    "provisioning": "thin",
    "direct": False,
    "read_only": False,
    "lost": False,
}
_DATA_LUN = {
    "target_name": "iqn.2026-01.example:t",
    "number": 1,
    "kind": "data",
    "block_device_name": None,
    "removable": True,
    "medium": "none",
    "prgeneration": 0,
    "persistent_reservation": None,
    "registrations": [],
}


async def _accept_hello(reader: _Reader, writer: _Writer):
    await reader.readline()
    writer.write(_HELLO)
    await writer.drain()


async def _reply(writer: _Writer, line: bytes, ok: object):
    command = json.loads(line)
    reply = json.dumps({"id": command["id"], "ok": ok}).encode()
    writer.write(reply + b"\n")
    await writer.drain()


async def _answer(reader: _Reader, writer: _Writer, ok: object):
    await _reply(writer, await reader.readline(), ok)


class ClientTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)
        self.path = str(Path(self._directory.name, "control.sock"))
        self.lines: list[bytes] = []

    async def _serve(self, handler: _Handler):
        async def connected(reader: _Reader, writer: _Writer):
            try:
                await handler(reader, writer)
            finally:
                writer.close()

        server = await asyncio.start_unix_server(
            connected,
            self.path,
            limit=1 << 22,
        )
        self.addAsyncCleanup(self._stop, server)

    async def _stop(self, server: asyncio.Server):
        server.close()
        server.close_clients()
        await server.wait_closed()

    async def test_hello_proposes_the_schema(self):
        async def handler(reader: _Reader, writer: _Writer):
            self.lines.append(await reader.readline())
            writer.write(_HELLO)
            await writer.drain()
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            self.assertIsNotNone(client)
        self.assertEqual(self.lines, [_HELLO])

    async def test_transact_returns_the_response_and_writes_one_line(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            self.lines.append(await reader.readline())
            writer.write(b'{"id":"riscsi-cmd-1","ok":{"portals":[]}}\n')
            await writer.drain()
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            response = await client.transact(Command("portal", "list", {}))
        self.assertEqual(response.ok, {"portals": []})
        self.assertIsNone(response.error)
        self.assertEqual(
            self.lines,
            [
                b'{"layer":"portal","op":"list","id":"riscsi-cmd-1",'
                b'"params":{}}\n'
            ],
        )

    async def test_each_command_on_a_connection_gets_the_next_id(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            for _command in range(2):
                await _answer(reader, writer, {})
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            first = await client.transact(Command("portal", "list", {}))
            second = await client.transact(Command("portal", "list", {}))
        self.assertEqual(
            [first.id, second.id],
            ["riscsi-cmd-1", "riscsi-cmd-2"],
        )

    async def test_typed_method_returns_ok_and_applies_the_default_port(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            line = await reader.readline()
            self.lines.append(line)
            await _reply(writer, line, _PORTAL)
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            result = await client.portal_add("127.0.0.1")
        self.assertEqual(
            result,
            NetworkPortal("127.0.0.1", 3260, None, 7200, 75, 9, 0, 0, 30),
        )
        self.assertEqual(json.loads(self.lines[0])["params"]["port"], 3260)

    async def test_portal_set_sends_only_the_settings_given(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            line = await reader.readline()
            self.lines.append(line)
            await _reply(
                writer,
                line,
                {**_PORTAL, "tcp_user_timeout": 30, "nop_idle_interval": 5},
            )
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            result = await client.portal_set(
                "127.0.0.1",
                tcp_user_timeout=30,
                nop_idle_interval=5,
            )
        self.assertEqual(
            (result.tcp_user_timeout, result.nop_idle_interval),
            (30, 5),
        )
        request = json.loads(self.lines[0])
        self.assertEqual((request["layer"], request["op"]), ("portal", "set"))
        self.assertEqual(
            request["params"],
            {
                "address": "127.0.0.1",
                "port": 3260,
                "tcp_user_timeout": 30,
                "nop_idle_interval": 5,
            },
        )

    async def test_block_device_add_sends_direct_false_by_default(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            for _request in range(2):
                line = await reader.readline()
                self.lines.append(line)
                await _reply(writer, line, _BLOCK_DEVICE)
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            await client.block_device_add_raw_file("disk1", "/tmp/disk.raw")
            await client.block_device_add_raw_file(
                "disk1",
                "/tmp/disk.raw",
                direct=True,
            )
        sent = [json.loads(line)["params"]["direct"] for line in self.lines]
        self.assertEqual(sent, [False, True])

    async def test_block_device_add_sends_read_only_false_by_default(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            for _request in range(2):
                line = await reader.readline()
                self.lines.append(line)
                await _reply(writer, line, _BLOCK_DEVICE)
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            await client.block_device_add_raw_file("disk1", "/tmp/disk.raw")
            await client.block_device_add_raw_file(
                "disk1",
                "/tmp/disk.raw",
                read_only=True,
            )
        sent = [json.loads(line)["params"]["read_only"] for line in self.lines]
        self.assertEqual(sent, [False, True])

    async def test_block_device_add_methods_send_their_backend(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            for _request in range(3):
                line = await reader.readline()
                self.lines.append(line)
                await _reply(writer, line, _BLOCK_DEVICE)
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            await client.block_device_add_raw_file("disk1", "/tmp/disk.raw")
            await client.block_device_add_qcow2(
                "disk1",
                "/tmp/disk.qcow2",
                l2_cache_size=1_048_576,
                guess_backing_format=True,
            )
            await client.block_device_add_host_block_device("disk1", "/dev/sdb")
        sent = [json.loads(line)["params"] for line in self.lines]
        self.assertEqual(
            [[params["backend"], params["provisioning"]] for params in sent],
            [["raw_file", "thin"], ["qcow2", "thin"], ["host_block_device", "full"]],
        )
        self.assertEqual(sent[1]["l2_cache_size"], 1_048_576)
        self.assertIs(sent[1]["guess_backing_format"], True)

    async def test_lun_add_sends_removable(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            line = await reader.readline()
            self.lines.append(line)
            await _reply(writer, line, _DATA_LUN)
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            added = await client.lun_add("iqn.2026-01.example:t", 1, removable=True)
        self.assertEqual([added.number, added.removable], [1, True])
        self.assertEqual(
            json.loads(self.lines[0])["params"],
            {"target_name": "iqn.2026-01.example:t", "number": 1, "removable": True},
        )

    async def test_export_add_returns_the_export(self):
        lun = {
            **_DATA_LUN,
            "number": 2,
            "block_device_name": "disk1",
            "removable": False,
            "medium": "loaded",
        }

        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            line = await reader.readline()
            self.lines.append(line)
            await _reply(writer, line, {"block_device": _BLOCK_DEVICE, "lun": lun})
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            [block_device, added] = await client.export_add_raw_file(
                "iqn.2026-01.example:t",
                "/tmp/disk.raw",
                read_only=True,
            )
        self.assertEqual(block_device.name, "disk1")
        self.assertEqual([added.number, added.block_device_name], [2, "disk1"])
        sent = json.loads(self.lines[0])
        self.assertEqual([sent["layer"], sent["op"]], ["export", "add"])
        self.assertIs(sent["params"]["read_only"], True)

    async def test_export_destroy_returns_none(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            line = await reader.readline()
            self.lines.append(line)
            await _reply(writer, line, {})
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            self.assertIsNone(await client.export_destroy("t", 2))
        self.assertEqual(
            json.loads(self.lines[0])["params"],
            {"target_name": "t", "number": 2},
        )

    async def test_an_empty_reply_returns_none(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            await _answer(reader, writer, {})
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            self.assertIsNone(await client.lun_destroy("t", 1))

    async def test_a_credential_operation_returns_changed(self):
        target = {
            "name": "t",
            "max_burst_length": 262_144,
            "initiator_acl": "any",
            "initiator_credentials": {},
            "target_credential": None,
            "immediate_data": True,
            "max_io_workers": 4,
            "portal_groups": "all",
        }

        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            await _answer(reader, writer, {**target, "changed": False})
            await _answer(reader, writer, target)
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            cleared = await client.target_clear_target_credential("t")
            self.assertEqual([cleared.value.name, cleared.changed], ["t", False])
            with self.assertRaisesRegex(
                ControlError,
                "target clear_target_credential: changed is missing$",
            ):
                await client.target_clear_target_credential("t")

    async def test_lun_insert_medium_sends_params(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            line = await reader.readline()
            self.lines.append(line)
            await _reply(writer, line, {})
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            await client.lun_insert_medium("iqn.2026-01.example:t", 1, "disk")
        self.assertEqual(
            json.loads(self.lines[0]),
            {
                "id": "riscsi-cmd-1",
                "layer": "lun",
                "op": "insert_medium",
                "params": {
                    "target_name": "iqn.2026-01.example:t",
                    "number": 1,
                    "block_device_name": "disk",
                },
            },
        )

    async def test_lun_remove_medium_sends_params(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            line = await reader.readline()
            self.lines.append(line)
            await _reply(writer, line, {})
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            await client.lun_remove_medium("iqn.2026-01.example:t", 1)
        self.assertEqual(
            json.loads(self.lines[0]),
            {
                "id": "riscsi-cmd-1",
                "layer": "lun",
                "op": "remove_medium",
                "params": {"target_name": "iqn.2026-01.example:t", "number": 1},
            },
        )

    async def test_session_list_returns_sessions(self):
        session = {
            "tsih": 1,
            "initiator_port": "iqn.example:a,i,0x400000000001",
            "tpgt": 1,
            "ending": False,
            "max_connections": 1,
            "max_burst_length": 262_144,
            "first_burst_length": 65_536,
            "immediate_data": True,
            "iscsi_protocol_level": 1,
            "exp_cmd_sn": 2,
            "max_cmd_sn": 33,
            "commands_in_flight": 0,
            "reinstating": 0,
            "logged_in_at": 1_800_000_000,
            "connections": [],
        }

        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            line = await reader.readline()
            self.lines.append(line)
            await _reply(writer, line, {"target_name": "t", "sessions": [session]})
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            [listed] = await client.session_list("t")
        self.assertEqual(
            json.loads(self.lines[0])["params"],
            {"target_name": "t"},
        )
        self.assertEqual([listed.tsih, listed.chap_name], [1, None])
        self.assertEqual(listed.connections, ())

    async def test_session_list_refuses_a_reply_of_another_shape(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            await _answer(reader, writer, {"target_name": "t", "sessions": [{}]})
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            with self.assertRaisesRegex(ControlError, r"tsih is missing"):
                await client.session_list("t")

    async def test_typed_method_raises_refused(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            await reader.readline()
            writer.write(
                b'{"id":"riscsi-cmd-1","error":'
                b'{"code":"not_found","message":"no such LUN"}}\n'
            )
            await writer.drain()
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            with self.assertRaises(NotFound) as caught:
                await client.lun_show("iqn.example:t", 1)
        self.assertEqual(caught.exception.code, "not_found")
        self.assertEqual(caught.exception.message, "no such LUN")
        self.assertEqual(caught.exception.response.id, "riscsi-cmd-1")
        self.assertEqual(str(caught.exception), "not_found: no such LUN")

    async def test_typed_method_raises_already_exists(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            await reader.readline()
            writer.write(
                b'{"id":"riscsi-cmd-1","error":{"code":"already_exists",'
                b'"message":"portal already exists: 127.0.0.1:3260"}}\n'
            )
            await writer.drain()
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            with self.assertRaises(AlreadyExists) as caught:
                await client.portal_add("127.0.0.1", 3260)
        self.assertEqual(caught.exception.code, "already_exists")
        self.assertEqual(
            caught.exception.message,
            "portal already exists: 127.0.0.1:3260",
        )

    async def test_typed_method_raises_busy(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            await reader.readline()
            writer.write(
                b'{"id":"riscsi-cmd-1","error":{"code":"busy",'
                b'"message":"block device is in use: disk0"}}\n'
            )
            await writer.drain()
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            with self.assertRaises(Busy) as caught:
                await client.block_device_destroy("disk0")
        self.assertEqual(caught.exception.code, "busy")

    async def test_refused_command_leaves_the_connection_usable(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            await reader.readline()
            writer.write(
                b'{"id":"riscsi-cmd-1","error":{"code":"c","message":"m"}}\n'
            )
            await writer.drain()
            await _answer(reader, writer, {"targets": []})
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            with self.assertRaises(Refused):
                await client.target_list()
            self.assertEqual(await client.target_list(), ())

    async def test_mismatched_id_fails_and_breaks_the_connection(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            await reader.readline()
            writer.write(b'{"id":"other","ok":{}}\n')
            await writer.drain()
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            with self.assertRaisesRegex(ControlError, "for id other"):
                await client.target_list()
            with self.assertRaisesRegex(ControlError, "broken"):
                await client.target_list()

    async def test_close_during_hello_fails(self):
        async def handler(reader: _Reader, _writer: _Writer):
            await reader.readline()

        await self._serve(handler)
        with self.assertRaisesRegex(ControlError, "control stream closed"):
            async with connect(self.path):
                self.fail("the hello should have failed")

    async def test_close_before_the_response_fails(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            await reader.readline()

        await self._serve(handler)
        async with connect(self.path) as client:
            with self.assertRaisesRegex(ControlError, "control stream closed"):
                await client.target_list()

    async def test_empty_line_closes_the_stream(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            await reader.readline()
            writer.write(b"\n")
            await writer.drain()
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            with self.assertRaisesRegex(ControlError, "control stream closed"):
                await client.target_list()

    async def test_absent_socket_fails(self):
        with self.assertRaisesRegex(ControlError, "io:"):
            async with connect(self.path):
                self.fail("the connection should have failed")

    async def test_response_longer_than_the_default_stream_limit(self):
        targets = [
            {"name": f"iqn.example:{index:06}"}
            for index in range(40_000)
        ]

        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            await _answer(reader, writer, {"targets": targets})
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            result = await client.target_list()
        self.assertEqual(result, tuple(target["name"] for target in targets))

    async def test_concurrent_callers_never_pipeline(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            for _command in range(3):
                line = await reader.readline()
                with self.assertRaises(TimeoutError):
                    await asyncio.wait_for(reader.read(1), 0.05)
                self.lines.append(json.loads(line)["id"].encode())
                await _reply(
                    writer,
                    line,
                    {"targets": [], "portals": [], "block_devices": []},
                )
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            results = await asyncio.gather(
                client.target_list(),
                client.portal_list(),
                client.block_device_list(),
            )
        self.assertEqual(results, [(), (), ()])
        self.assertEqual(
            self.lines,
            [b"riscsi-cmd-1", b"riscsi-cmd-2", b"riscsi-cmd-3"],
        )

    async def test_cancelled_command_breaks_the_connection(self):
        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            await reader.readline()
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            with self.assertRaises(TimeoutError):
                async with asyncio.timeout(0.05):
                    await client.target_list()
            with self.assertRaisesRegex(ControlError, "broken"):
                await client.target_list()

    async def test_cancelled_waiter_leaves_the_connection_usable(self):
        release = asyncio.Event()

        async def handler(reader: _Reader, writer: _Writer):
            await _accept_hello(reader, writer)
            line = await reader.readline()
            await release.wait()
            await _reply(writer, line, {"targets": [{"name": "first"}]})
            await _answer(reader, writer, {"targets": [{"name": "second"}]})
            await reader.read()

        await self._serve(handler)
        async with connect(self.path) as client:
            first = asyncio.create_task(client.target_list())
            await asyncio.sleep(0.01)
            with self.assertRaises(TimeoutError):
                async with asyncio.timeout(0.01):
                    await client.target_list()
            release.set()
            self.assertEqual(await first, ("first",))
            self.assertEqual(await client.target_list(), ("second",))


if __name__ == "__main__":
    unittest.main()
