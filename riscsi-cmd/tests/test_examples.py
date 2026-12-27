import asyncio
import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from collections.abc import Mapping
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType
from typing import Optional

from riscsi_cmd import DataLun
from riscsi_cmd import DataLunSummary
from riscsi_cmd import Refused

type _Reader = asyncio.StreamReader
type _Writer = asyncio.StreamWriter
type _Key = tuple[str, str]

_EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
_TARGET = "iqn.2026-12.org.example:disk1"
_EMPTY_LIVE: Mapping[_Key, object] = {
    ("daemon", "show"): {
        "ok": {
            "task_queue_length": 32,
            "max_tcp_connections": 16,
            "max_recv_data_segment_length": 262_144,
            "login_timeout": 10,
        }
    },
    ("portal", "list"): {"ok": {"portals": []}},
    ("block_device", "list"): {"ok": {"block_devices": []}},
    ("target", "list"): {"ok": {"targets": []}},
    ("discovery", "show"): {
        "ok": {"initiator_credentials": {}, "target_credential": None}
    },
}


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        name,
        _EXAMPLES / f"{name}.py",
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load example {name}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _data_lun(number: int, block_device: Optional[str]) -> Mapping[str, object]:
    return {
        "number": number,
        "kind": "data",
        "block_device_name": block_device,
        "removable": True,
        "medium": "none" if block_device is None else "loaded",
    }


def _shown_lun(number: int, block_device: Optional[str]) -> Mapping[str, object]:
    return {
        **_data_lun(number, block_device),
        "target_name": _TARGET,
        "prgeneration": 0,
        "persistent_reservation": None,
        "registrations": [],
    }


_ADDED: Mapping[_Key, object] = {
    ("portal", "add"): {
        "ok": {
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
    },
    ("block_device", "add"): {
        "ok": {
            "name": "disk1",
            "path": "/images/disk1",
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
    },
    ("target", "add"): {
        "ok": {
            "name": _TARGET,
            "max_burst_length": 262_144,
            "initiator_acl": "any",
            "initiator_credentials": {},
            "target_credential": None,
            "immediate_data": True,
            "max_io_workers": 4,
            "portal_groups": "all",
        }
    },
    ("lun", "add"): {"ok": _shown_lun(1, "disk1")},
}


def _refusal(code: str) -> Mapping[str, object]:
    return {"error": {"code": code, "message": f"refused with {code}"}}


class ExampleTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)
        self.path = str(Path(self._directory.name, "control.sock"))
        self.received: list[tuple[str, str, Mapping[str, object]]] = []

    async def _serve(self, replies: Mapping[_Key, object]):
        async def connected(reader: _Reader, writer: _Writer):
            try:
                await self._answer(reader, writer, replies)
            finally:
                writer.close()

        server = await asyncio.start_unix_server(connected, self.path)
        self.addAsyncCleanup(self._stop, server)

    async def _answer(
        self,
        reader: _Reader,
        writer: _Writer,
        replies: Mapping[_Key, object],
    ):
        await reader.readline()
        writer.write(b'{"schema":"riscsi-control/1"}\n')
        await writer.drain()
        while True:
            line = await reader.readline()
            if line == b"":
                return
            command = json.loads(line)
            key = (command["layer"], command["op"])
            self.received.append((*key, command["params"]))
            body = {"id": command["id"], **self._reply(replies, key)}
            writer.write(json.dumps(body).encode() + b"\n")
            await writer.drain()

    def _reply(
        self,
        replies: Mapping[_Key, object],
        key: _Key,
    ) -> Mapping[str, object]:
        try:
            reply = replies[key]
        except KeyError:
            try:
                return _ADDED[key]
            except KeyError:
                return {"ok": {}}
        if not isinstance(reply, list):
            return reply
        seen = self._sent().count(key)
        return reply[min(seen, len(reply)) - 1]

    async def _stop(self, server: asyncio.Server):
        server.close()
        server.close_clients()
        await server.wait_closed()

    def _sent(self) -> Sequence[_Key]:
        return [(layer, op) for [layer, op, _params] in self.received]

    def _params(self, layer: str, op: str) -> Mapping[str, object]:
        [params] = self._all_params(layer, op)
        return params

    def _all_params(
        self,
        layer: str,
        op: str,
    ) -> Sequence[Mapping[str, object]]:
        return [
            params
            for [sent_layer, sent_op, params] in self.received
            if (sent_layer, sent_op) == (layer, op)
        ]


class ExportQcow2ImageTest(ExampleTest):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.example = _load("export_qcow2_image")

    async def _export(self) -> DataLun:
        return await self.example.export_qcow2_image(
            self.path,
            _TARGET,
            "disk1",
            "/images/disk1.qcow2",
            "127.0.0.1",
            3260,
            True,
        )

    async def test_adds_portal_device_target_and_lun_1(self):
        await self._serve({})
        lun = await self._export()
        self.assertEqual([lun.target_name, lun.number], [_TARGET, 1])
        self.assertEqual(
            self._sent(),
            [
                ("portal", "add"),
                ("block_device", "add"),
                ("target", "add"),
                ("lun", "add"),
            ],
        )
        self.assertEqual(
            self._params("block_device", "add"),
            {
                "backend": "qcow2",
                "direct": True,
                "name": "disk1",
                "path": "/images/disk1.qcow2",
                "provisioning": "thin",
                "read_only": False,
            },
        )
        self.assertEqual(
            self._params("lun", "add"),
            {
                "block_device_name": "disk1",
                "number": 1,
                "removable": False,
                "target_name": _TARGET,
            },
        )

    async def test_an_open_portal_is_not_an_error(self):
        await self._serve({("portal", "add"): _refusal("already_exists")})
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            await self._export()
        self.assertIn(("lun", "add"), self._sent())
        self.assertEqual(
            stderr.getvalue(),
            "portal 127.0.0.1:3260 is already open\n",
        )

    async def test_another_portal_refusal_stops_the_export(self):
        await self._serve({("portal", "add"): _refusal("invalid_params")})
        with self.assertRaises(Refused):
            await self._export()
        self.assertEqual(self._sent(), [("portal", "add")])


class AddDiskToTargetTest(ExampleTest):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.example = _load("add_disk_to_target")

    async def _add(self) -> int:
        return await self.example.add_disk_to_target(
            self.path,
            _TARGET,
            "disk2",
            "/images/disk2.raw",
            "raw_file",
            False,
        )

    async def test_binds_the_first_free_lun(self):
        luns = [
            {"number": 0, "kind": "administrative"},
            _data_lun(1, "disk1"),
            _data_lun(3, "disk3"),
        ]
        await self._serve({("lun", "list"): {"ok": {"luns": luns}}})
        self.assertEqual(await self._add(), 2)
        self.assertEqual(
            self._params("lun", "add"),
            {
                "block_device_name": "disk2",
                "number": 2,
                "removable": False,
                "target_name": _TARGET,
            },
        )

    async def test_a_refused_lun_destroys_the_new_device(self):
        await self._serve(
            {
                ("lun", "list"): {
                    "ok": {"luns": [{"number": 0, "kind": "administrative"}]}
                },
                ("lun", "add"): _refusal("not_found"),
            }
        )
        with self.assertRaises(Refused):
            await self._add()
        self.assertEqual(
            self._sent(),
            [
                ("lun", "list"),
                ("block_device", "add"),
                ("lun", "add"),
                ("block_device", "destroy"),
            ],
        )
        self.assertEqual(
            self._params("block_device", "destroy"),
            {"name": "disk2"},
        )

    def test_a_full_target_has_no_free_lun(self):
        luns = [
            DataLunSummary(number, None, False, "none")
            for number in range(1, 256)
        ]
        with self.assertRaises(RuntimeError):
            self.example.first_free_lun(luns)


class AddDiskWithConfigTest(ExampleTest):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.example = _load("add_disk_with_config")
        self.desired = self.example.desired_disk(
            _TARGET,
            "disk1",
            "/images/disk1.qcow2",
            "qcow2",
            1,
            None,
        )

    async def test_merge_adds_device_target_and_lun(self):
        await self._serve(_EMPTY_LIVE)
        report = await self.example.merge_disk(self.path, self.desired, False)
        self.assertIsNone(report.stopped_at())
        self.assertEqual(
            [(step.command.layer, step.command.op) for step in report.steps],
            [("block_device", "add"), ("target", "add"), ("lun", "add")],
        )

    async def test_dry_run_sends_only_the_live_reads(self):
        await self._serve(_EMPTY_LIVE)
        report = await self.example.merge_disk(self.path, self.desired, True)
        self.assertEqual(
            [step.status for step in report.steps],
            ["not_sent", "not_sent", "not_sent"],
        )
        self.assertEqual(sorted(self._sent()), sorted(_EMPTY_LIVE))

    async def test_a_portal_address_opens_a_portal(self):
        desired = self.example.desired_disk(
            _TARGET,
            "disk1",
            "/images/disk1.qcow2",
            "qcow2",
            1,
            "127.0.0.1",
        )
        await self._serve(_EMPTY_LIVE)
        report = await self.example.merge_disk(self.path, desired, False)
        self.assertEqual(report.steps[0].command.params["address"], "127.0.0.1")


class RemoveDiskTest(ExampleTest):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.example = _load("remove_disk")
        self.replies: dict[_Key, object] = {
            ("target", "list"): {
                "ok": {"targets": [{"name": _TARGET}, {"name": "other"}]}
            },
            ("lun", "list"): [
                {
                    "ok": {
                        "luns": [
                            {"number": 0, "kind": "administrative"},
                            _data_lun(1, "disk1"),
                            _data_lun(2, "disk2"),
                        ]
                    }
                },
                {
                    "ok": {
                        "luns": [
                            {"number": 0, "kind": "administrative"},
                            _data_lun(4, "disk1"),
                        ]
                    }
                },
            ],
        }

    async def _remove(self, wait: float) -> Sequence[tuple[str, int]]:
        return await self.example.remove_disk(self.path, "disk1", wait, 0.01)

    async def test_destroys_every_lun_that_binds_it_then_the_device(self):
        await self._serve(self.replies)
        luns = await self._remove(0.0)
        self.assertEqual(luns, ((_TARGET, 1), ("other", 4)))
        self.assertEqual(
            self._all_params("lun", "destroy"),
            [
                {"target_name": _TARGET, "number": 1},
                {"target_name": "other", "number": 4},
            ],
        )
        self.assertEqual(self._sent()[-1], ("block_device", "destroy"))
        self.assertEqual(
            self._params("block_device", "destroy"),
            {"name": "disk1"},
        )

    async def test_retries_a_busy_lun_until_it_goes(self):
        self.replies[("lun", "destroy")] = [
            _refusal("busy"),
            _refusal("busy"),
            {"ok": {}},
        ]
        await self._serve(self.replies)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            await self._remove(5.0)
        self.assertEqual(len(self._all_params("lun", "destroy")), 4)
        self.assertEqual(stderr.getvalue().count("is busy, retrying"), 2)
        self.assertIn(("block_device", "destroy"), self._sent())

    async def test_a_lun_still_busy_at_the_deadline_stops_the_removal(self):
        self.replies[("lun", "destroy")] = _refusal("busy")
        await self._serve(self.replies)
        with self.assertRaises(Refused) as caught:
            await self._remove(0.0)
        self.assertEqual(caught.exception.code, "busy")
        self.assertNotIn(("block_device", "destroy"), self._sent())

    async def test_another_refusal_is_not_retried(self):
        self.replies[("lun", "destroy")] = _refusal("not_found")
        await self._serve(self.replies)
        with self.assertRaises(Refused):
            await self._remove(5.0)
        self.assertEqual(len(self._all_params("lun", "destroy")), 1)


class SwapMediumTest(ExampleTest):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.example = _load("swap_medium")

    async def test_removes_destroys_and_inserts_another(self):
        await self._serve(
            {("lun", "show"): {"ok": _shown_lun(1, "disk1")}}
        )
        removed = await self.example.swap_medium(
            self.path,
            _TARGET,
            1,
            True,
            "disk2",
        )
        self.assertEqual(removed, "disk1")
        self.assertEqual(
            self._sent(),
            [
                ("lun", "show"),
                ("lun", "remove_medium"),
                ("block_device", "destroy"),
                ("lun", "insert_medium"),
            ],
        )
        self.assertEqual(
            self._params("lun", "insert_medium"),
            {"block_device_name": "disk2", "number": 1, "target_name": _TARGET},
        )

    async def test_an_empty_lun_only_gets_another(self):
        await self._serve(
            {("lun", "show"): {"ok": _shown_lun(1, None)}}
        )
        removed = await self.example.swap_medium(
            self.path,
            _TARGET,
            1,
            True,
            "disk2",
        )
        self.assertIsNone(removed)
        self.assertEqual(self._sent(), [("lun", "show"), ("lun", "insert_medium")])

    async def test_a_fixed_lun_is_refused_by_the_server(self):
        await self._serve(
            {
                ("lun", "show"): {"ok": _shown_lun(1, "disk1")},
                ("lun", "remove_medium"): _refusal("invalid_params"),
            }
        )
        with self.assertRaises(Refused):
            await self.example.swap_medium(self.path, _TARGET, 1, True, None)
        self.assertNotIn(("block_device", "destroy"), self._sent())


class RemoveTargetTest(ExampleTest):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.example = _load("remove_target")
        self.replies: dict[_Key, object] = {
            ("lun", "list"): {
                "ok": {
                    "luns": [
                        {"number": 0, "kind": "administrative"},
                        _data_lun(1, "disk1"),
                        _data_lun(2, None),
                        _data_lun(3, "disk3"),
                    ]
                }
            },
        }

    async def test_destroys_luns_target_and_block_devices(self):
        await self._serve(self.replies)
        destroyed = await self.example.remove_target(self.path, _TARGET, False)
        self.assertEqual(destroyed, ("disk1", "disk3"))
        self.assertEqual(
            self._sent(),
            [
                ("lun", "list"),
                ("lun", "destroy"),
                ("lun", "destroy"),
                ("lun", "destroy"),
                ("target", "destroy"),
                ("block_device", "destroy"),
                ("block_device", "destroy"),
            ],
        )

    async def test_keeps_a_block_device_another_target_binds(self):
        self.replies[("block_device", "destroy")] = [
            _refusal("busy"),
            {"ok": {}},
        ]
        await self._serve(self.replies)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            destroyed = await self.example.remove_target(
                self.path,
                _TARGET,
                False,
            )
        self.assertEqual(destroyed, ("disk3",))
        self.assertEqual(
            stderr.getvalue(),
            "kept disk1, another Target binds it\n",
        )

    async def test_keep_block_devices_destroys_none(self):
        await self._serve(self.replies)
        destroyed = await self.example.remove_target(self.path, _TARGET, True)
        self.assertEqual(destroyed, ())
        self.assertEqual(self._sent()[-1], ("target", "destroy"))
