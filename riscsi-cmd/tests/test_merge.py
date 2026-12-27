import asyncio
import ipaddress
import json
import tempfile
import tomllib
import unittest
from collections.abc import Callable
from collections.abc import Collection
from collections.abc import Mapping
from collections.abc import Sequence
from pathlib import Path
from types import MappingProxyType
from typing import Optional

from riscsi_cmd import Command
from riscsi_cmd import ConfigError
from riscsi_cmd import ControlError
from riscsi_cmd import LiveState
from riscsi_cmd import MergeStep
from riscsi_cmd import OutputFormat
from riscsi_cmd import PortalAddress
from riscsi_cmd import PortalGroupConfig
from riscsi_cmd import apply_merge
from riscsi_cmd import commands
from riscsi_cmd import connect
from riscsi_cmd import gather_live
from riscsi_cmd import parse_config_document
from riscsi_cmd import plan_merge
from riscsi_cmd._decode import Fields
from riscsi_cmd.block_devices import decode_block_device
from riscsi_cmd.daemon import decode_daemon_settings
from riscsi_cmd.discovery import decode_discovery_credentials
from riscsi_cmd.targets import decode_target

_DAEMON = {
    "task_queue_length": 32,
    "max_tcp_connections": 16,
    "max_recv_data_segment_length": 262_144,
    "login_timeout": 10,
}

_FULL = """
[daemon]
task_queue_length = 8

[[portal]]
address = "127.0.0.1"
port = 3260
nop_idle_interval = 5

[[portal]]
address = "10.0.0.1"
operational = false

[[block_device]]
name = "raw0"
path = "/images/raw0.raw"

[[block_device]]
name = "qcow0"
path = "/images/qcow0.qcow2"
backend = "qcow2"
l2_cache_size = 65536
refcount_cache_size = 32768

[[target]]
name = "iqn.2026-01.example:a"

[[lun]]
target_name = "iqn.2026-01.example:a"
number = 1
block_device_name = "raw0"

[[lun]]
target_name = "iqn.2026-01.example:a"
number = 2
block_device_name = "qcow0"
"""


_LUN_2 = '[[lun]]\ntarget_name = "t"\nnumber = 2\n'


def _device(**fields: object) -> Mapping[str, object]:
    device = {
        "logical_block_size": 512,
        "physical_block_size": 512,
        "rotation_rate": 0,
        "capacity_bytes": 1_048_576,
        "provisioning": "thin",
        "direct": False,
        "read_only": False,
        "lost": False,
    }
    return {**device, **fields}


def _raw(name: str, path: str) -> Mapping[str, object]:
    return _device(name=name, path=path, backend="raw_file")


def _host(name: str, path: str) -> Mapping[str, object]:
    return _device(
        name=name,
        path=path,
        logical_block_size=4096,
        physical_block_size=4096,
        rotation_rate=1,
        backend="host_block_device",
        provisioning="full",
    )


def _qcow2(name: str, path: str) -> Mapping[str, object]:
    return _device(
        name=name,
        path=path,
        backend="qcow2",
        l2_cache_size=65_536,
        refcount_cache_size=32_768,
        guess_backing_format=False,
    )


def _target(name: str) -> Mapping[str, object]:
    return {
        "name": name,
        "max_burst_length": 262_144,
        "initiator_acl": "any",
        "initiator_credentials": {},
        "target_credential": None,
        "immediate_data": True,
        "max_io_workers": 4,
        "portal_groups": "all",
    }


_NO_DISCOVERY = {"initiator_credentials": {}, "target_credential": None}


def _decoded[T](
    decode: Callable[[Fields], T],
    shown: Mapping[str, object],
) -> T:
    return decode(Fields.reply(shown, "test"))


def _live(
    portals: Sequence[tuple[str, int]] = (),
    block_devices: Sequence[Mapping[str, object]] = (),
    targets: Sequence[Mapping[str, object]] = (),
    luns: Optional[Mapping[tuple[str, int], Optional[str]]] = None,
    daemon: Mapping[str, object] = _DAEMON,
    removable_luns: Collection[tuple[str, int]] = frozenset(),
    interfaces: Mapping[tuple[str, int], str] = MappingProxyType({}),
    discovery: Mapping[str, object] = _NO_DISCOVERY,
    settings: Mapping[tuple[str, int], Mapping[str, int]] = MappingProxyType({}),
) -> LiveState:
    return LiveState(
        _decoded(decode_daemon_settings, daemon),
        frozenset(
            (ipaddress.ip_address(address), port)
            for [address, port] in portals
        ),
        {
            str(device["name"]): _decoded(decode_block_device, device)
            for device in block_devices
        },
        {
            str(target["name"]): _decoded(decode_target, target)
            for target in targets
        },
        {} if luns is None else luns,
        removable_luns,
        {
            (ipaddress.ip_address(address), port): interface
            for [[address, port], interface] in interfaces.items()
        },
        _decoded(decode_discovery_credentials, discovery),
        {
            (ipaddress.ip_address(address), port): {
                **_PORTAL_DEFAULTS,
                **settings.get((address, port), {}),
            }
            for [address, port] in portals
        },
    )


def _plan(document: str, live: LiveState) -> Sequence[Command]:
    return plan_merge(parse_config_document(document), live)


class PlanTest(unittest.TestCase):
    def test_fresh_server_gets_every_step_in_dependency_order(self):
        steps = _plan(_FULL, _live(portals=[("10.0.0.1", 3260)]))
        self.assertEqual(
            steps,
            (
                commands.portal_destroy("10.0.0.1", 3260),
                commands.daemon_set(task_queue_length=8),
                commands.portal_add("127.0.0.1", 3260, nop_idle_interval=5),
                commands.block_device_add_raw_file("raw0", "/images/raw0.raw"),
                commands.block_device_add_qcow2(
                    "qcow0",
                    "/images/qcow0.qcow2",
                    l2_cache_size=65_536,
                    refcount_cache_size=32_768,
                ),
                commands.target_add("iqn.2026-01.example:a"),
                commands.lun_add("iqn.2026-01.example:a", 1, "raw0"),
                commands.lun_add("iqn.2026-01.example:a", 2, "qcow0"),
            ),
        )

    def test_matching_server_needs_no_step(self):
        live = _live(
            portals=[("127.0.0.1", 3260)],
            block_devices=[
                _raw("raw0", "/images/raw0.raw"),
                _qcow2("qcow0", "/images/qcow0.qcow2"),
            ],
            targets=[_target("iqn.2026-01.example:a")],
            luns={
                ("iqn.2026-01.example:a", 1): "raw0",
                ("iqn.2026-01.example:a", 2): "qcow0",
            },
            daemon={**_DAEMON, "task_queue_length": 8},
            settings={("127.0.0.1", 3260): {"nop_idle_interval": 5}},
        )
        self.assertEqual(_plan(_FULL, live), ())

    def test_objects_the_documents_leave_out_are_left_alone(self):
        live = _live(
            portals=[("0.0.0.0", 3260)],
            block_devices=[_raw("other", "/images/other.raw")],
            targets=[_target("iqn.2026-01.example:other")],
            luns={("iqn.2026-01.example:other", 1): "other"},
        )
        self.assertEqual(_plan("", live), ())

    def test_absent_portal_that_is_not_operational_needs_no_step(self):
        document = '[[portal]]\naddress = "10.0.0.1"\noperational = false\n'
        self.assertEqual(_plan(document, _live()), ())

    def test_portal_addresses_compare_parsed(self):
        live = _live(portals=[("::1", 3260), ("::", 3261)])
        document = (
            '[[portal]]\naddress = "[::1]"\n'
            '[[portal]]\naddress = "::0"\nport = 3261\n'
        )
        self.assertEqual(_plan(document, live), ())

    def test_one_portal_written_two_ways_is_added_once(self):
        document = (
            '[[portal]]\naddress = "[::1]"\n[[portal]]\naddress = "::1"\n'
        )
        self.assertEqual(
            _plan(document, _live()),
            (commands.portal_add("[::1]", 3260),),
        )

    def test_portal_conflicts(self):
        for [document, expected] in (
            ('[[portal]]\naddress = "127.0.0.1"\nport = 0\n', "port 0"),
            ('[[portal]]\naddress = "storage.example"\n', "IPv4 or IPv6"),
            ('[[portal]]\naddress = "fe80::1%eth0"\n', "scoped"),
            (
                '[[portal]]\naddress = "[::1]"\n'
                '[[portal]]\naddress = "::1"\noperational = false\n',
                "both operational and not",
            ),
            (
                '[[portal]]\naddress = "::1"\ninterface_name = "lo"\n'
                '[[portal]]\naddress = "[::1]"\n',
                "on interface 'lo' and none",
            ),
        ):
            with self.subTest(document):
                with self.assertRaisesRegex(ConfigError, expected):
                    _plan(document, _live())

    def test_portal_add_carries_the_tcp_settings_named(self):
        document = (
            '[[portal]]\naddress = "0.0.0.0"\n'
            "tcp_keepalive_idle = 600\ntcp_user_timeout = 30\n"
        )
        self.assertEqual(
            _plan(document, _live()),
            (
                commands.portal_add(
                    "0.0.0.0",
                    3260,
                    tcp_keepalive_idle=600,
                    tcp_user_timeout=30,
                ),
            ),
        )

    def test_a_tcp_setting_that_differs_is_set(self):
        live = _live(
            portals=[("0.0.0.0", 3260)],
            settings={("0.0.0.0", 3260): {"tcp_keepalive_count": 3}},
        )
        document = (
            '[[portal]]\naddress = "0.0.0.0"\n'
            "tcp_keepalive_idle = 7200\ntcp_keepalive_count = 5\n"
        )
        self.assertEqual(
            _plan(document, live),
            (commands.portal_set("0.0.0.0", 3260, tcp_keepalive_count=5),),
        )

    def test_settings_left_out_or_matching_need_no_step(self):
        live = _live(
            portals=[("0.0.0.0", 3260)],
            settings={("0.0.0.0", 3260): {"tcp_user_timeout": 30}},
        )
        for document in (
            '[[portal]]\naddress = "0.0.0.0"\n',
            '[[portal]]\naddress = "0.0.0.0"\ntcp_user_timeout = 30\n',
            '[[portal]]\naddress = "0.0.0.0"\nnop_response_timeout = 30\n',
        ):
            with self.subTest(document):
                self.assertEqual(_plan(document, live), ())

    def test_a_portal_to_destroy_ignores_its_tcp_settings(self):
        live = _live(portals=[("0.0.0.0", 3260)])
        document = (
            '[[portal]]\naddress = "0.0.0.0"\noperational = false\n'
            "tcp_keepalive_idle = 0\n"
        )
        self.assertEqual(
            _plan(document, live),
            (commands.portal_destroy("0.0.0.0", 3260),),
        )

    def test_one_portal_with_two_sets_of_settings_is_a_conflict(self):
        for line in ("tcp_keepalive_idle = 60\n", "nop_idle_interval = 5\n"):
            document = (
                f'[[portal]]\naddress = "::1"\n{line}'
                '[[portal]]\naddress = "[::1]"\n'
            )
            with self.subTest(line):
                with self.assertRaisesRegex(ConfigError, "different settings"):
                    _plan(document, _live())

    def test_a_nop_setting_that_differs_is_set(self):
        live = _live(
            portals=[("0.0.0.0", 3260)],
            settings={("0.0.0.0", 3260): {"nop_idle_interval": 5}},
        )
        document = (
            '[[portal]]\naddress = "0.0.0.0"\n'
            "nop_idle_interval = 5\nnop_response_timeout = 60\n"
        )
        self.assertEqual(
            _plan(document, live),
            (commands.portal_set("0.0.0.0", 3260, nop_response_timeout=60),),
        )

    def test_portal_add_carries_the_nop_settings_named(self):
        document = '[[portal]]\naddress = "0.0.0.0"\nnop_idle_interval = 10\n'
        self.assertEqual(
            _plan(document, _live()),
            (commands.portal_add("0.0.0.0", 3260, nop_idle_interval=10),),
        )

    def test_portal_add_carries_the_interface(self):
        document = '[[portal]]\naddress = "0.0.0.0"\ninterface_name = "eth1"\n'
        self.assertEqual(
            _plan(document, _live()),
            (commands.portal_add("0.0.0.0", 3260, "eth1"),),
        )

    def test_a_matching_interface_needs_no_step(self):
        live = _live(
            portals=[("0.0.0.0", 3260)],
            interfaces={("0.0.0.0", 3260): "eth1"},
        )
        document = '[[portal]]\naddress = "0.0.0.0"\ninterface_name = "eth1"\n'
        self.assertEqual(_plan(document, live), ())

    def test_an_interface_that_differs_is_a_conflict(self):
        bound = _live(
            portals=[("0.0.0.0", 3260)],
            interfaces={("0.0.0.0", 3260): "eth1"},
        )
        unbound = _live(portals=[("0.0.0.0", 3260)])
        for [document, live, expected] in (
            (
                '[[portal]]\naddress = "0.0.0.0"\ninterface_name = "eth2"\n',
                bound,
                "interface_name is 'eth2' in the documents but 'eth1' on the server",
            ),
            (
                '[[portal]]\naddress = "0.0.0.0"\n',
                bound,
                "interface_name is none in the documents but 'eth1' on the server",
            ),
            (
                '[[portal]]\naddress = "0.0.0.0"\ninterface_name = "eth1"\n',
                unbound,
                "interface_name is 'eth1' in the documents but none on the server",
            ),
        ):
            with self.subTest(document):
                with self.assertRaisesRegex(ConfigError, expected):
                    _plan(document, live)

    def test_a_portal_to_destroy_ignores_its_interface(self):
        live = _live(
            portals=[("0.0.0.0", 3260)],
            interfaces={("0.0.0.0", 3260): "eth1"},
        )
        document = '[[portal]]\naddress = "0.0.0.0"\noperational = false\n'
        self.assertEqual(
            _plan(document, live),
            (commands.portal_destroy("0.0.0.0", 3260),),
        )

    def test_daemon_set_sends_only_the_fields_that_differ(self):
        document = "[daemon]\ntask_queue_length = 32\nlogin_timeout = 20\n"
        self.assertEqual(
            _plan(document, _live()),
            (commands.daemon_set(login_timeout=20),),
        )

    def test_daemon_set_keeps_the_live_settings_the_document_omits(self):
        daemon = {
            "task_queue_length": 8,
            "max_tcp_connections": 4,
            "max_recv_data_segment_length": 65_536,
            "login_timeout": 5,
        }
        self.assertEqual(
            _plan("[daemon]\nlogin_timeout = 20\n", _live(daemon=daemon)),
            (commands.daemon_set(8, 4, 65_536, 20),),
        )

    def test_target_set_sends_only_the_fields_that_differ(self):
        live = _live(targets=[_target("t")])
        self.assertEqual(
            _plan(
                '[[target]]\nname = "t"\nmax_io_workers = 16\n',
                live,
            ),
            (commands.target_set("t", max_io_workers=16),),
        )
        self.assertEqual(_plan('[[target]]\nname = "t"\n', live), ())

    def test_a_new_target_is_added_with_its_initiator_acl(self):
        self.assertEqual(
            _plan(
                '[[target]]\nname = "t"\ninitiator_acl = ["iqn.a"]\n',
                _live(),
            ),
            (commands.target_add("t", initiator_acl=("iqn.a",)),),
        )
        self.assertEqual(
            _plan('[[target]]\nname = "t"\n', _live()),
            (commands.target_add("t"),),
        )

    def test_a_new_target_is_added_with_its_immediate_data(self):
        self.assertEqual(
            _plan(
                '[[target]]\nname = "t"\nimmediate_data = false\n',
                _live(),
            ),
            (commands.target_add("t", immediate_data=False),),
        )

    def test_a_live_immediate_data_is_set_only_when_it_differs(self):
        live = _live(targets=[{**_target("t"), "immediate_data": True}])
        for line in ("", "immediate_data = true\n"):
            self.assertEqual(
                _plan(f'[[target]]\nname = "t"\n{line}', live),
                (),
                line,
            )
        self.assertEqual(
            _plan('[[target]]\nname = "t"\nimmediate_data = false\n', live),
            (commands.target_set("t", immediate_data=False),),
        )

    def test_a_target_set_keeps_a_live_immediate_data_the_document_omits(self):
        live = _live(targets=[{**_target("t"), "immediate_data": False}])
        self.assertEqual(
            _plan('[[target]]\nname = "t"\nmax_io_workers = 16\n', live),
            (commands.target_set("t", immediate_data=False, max_io_workers=16),),
        )

    def test_a_new_target_is_added_with_its_max_io_workers(self):
        self.assertEqual(
            _plan('[[target]]\nname = "t"\nmax_io_workers = 16\n', _live()),
            (commands.target_add("t", max_io_workers=16),),
        )

    def test_a_live_max_io_workers_is_set_only_when_it_differs(self):
        live = _live(targets=[{**_target("t"), "max_io_workers": 4}])
        for line in ("", "max_io_workers = 4\n"):
            self.assertEqual(
                _plan(f'[[target]]\nname = "t"\n{line}', live),
                (),
                line,
            )
        self.assertEqual(
            _plan('[[target]]\nname = "t"\nmax_io_workers = 16\n', live),
            (commands.target_set("t", max_io_workers=16),),
        )

    def test_a_live_initiator_acl_is_set_only_when_it_differs(self):
        live = _live(
            targets=[{**_target("t"), "initiator_acl": ["iqn.a", "iqn.b"]}],
        )
        same = (
            "",
            'initiator_acl = ["iqn.a", "iqn.b"]\n',
            'initiator_acl = ["iqn.b", "iqn.a"]\n',
        )
        for line in same:
            self.assertEqual(
                _plan(f'[[target]]\nname = "t"\n{line}', live),
                (),
                line,
            )
        differs = (
            ('initiator_acl = ["iqn.a"]\n', ("iqn.a",)),
            (
                'initiator_acl = ["iqn.a", "iqn.a", "iqn.b"]\n',
                ("iqn.a", "iqn.a", "iqn.b"),
            ),
            ("initiator_acl = []\n", ()),
            ('initiator_acl = "any"\n', "any"),
        )
        for [line, acl] in differs:
            self.assertEqual(
                _plan(f'[[target]]\nname = "t"\n{line}', live),
                (commands.target_set("t", initiator_acl=acl),),
                line,
            )

    def test_a_target_set_keeps_a_live_initiator_acl_the_document_omits(self):
        live = _live(targets=[{**_target("t"), "initiator_acl": ["iqn.b", "iqn.a"]}])
        self.assertEqual(
            _plan('[[target]]\nname = "t"\nmax_io_workers = 16\n', live),
            (
                commands.target_set(
                    "t",
                    initiator_acl=("iqn.b", "iqn.a"),
                    max_io_workers=16,
                ),
            ),
        )

    def test_a_new_target_without_an_initiator_acl_is_added_with_any(self):
        self.assertEqual(
            _plan('[[target]]\nname = "t"\n', _live())[0].params,
            {"name": "t", "initiator_acl": "any", "immediate_data": True},
        )

    def test_a_new_target_is_added_with_its_portal_groups(self):
        document = (
            '[[target]]\nname = "t"\n'
            'portal_groups = [{ tag = 2, portals = ["10.0.0.1:3261"] }]\n'
        )
        self.assertEqual(
            _plan(document, _live()),
            (
                commands.target_add(
                    "t",
                    portal_groups=(
                        PortalGroupConfig(2, (PortalAddress("10.0.0.1", 3261),)),
                    ),
                ),
            ),
        )

    def test_live_portal_groups_are_set_only_when_they_differ(self):
        live = _live(
            targets=[
                {
                    **_target("t"),
                    "portal_groups": [
                        {
                            "tag": 2,
                            "portals": [
                                {"address": "10.0.0.1", "port": 3260},
                                {"address": "::1", "port": 3261},
                            ],
                        },
                    ],
                },
            ],
        )
        same = (
            "",
            'portal_groups = [{ tag = 2, portals = ["10.0.0.1", "[::1]:3261"] }]\n',
            'portal_groups = [{ tag = 2, portals = ["[::1]:3261", "10.0.0.1:3260"] }]\n',
        )
        for line in same:
            self.assertEqual(
                _plan(f'[[target]]\nname = "t"\n{line}', live),
                (),
                line,
            )
        differs = (
            ('portal_groups = "all"\n', "all"),
            ("portal_groups = []\n", ()),
            (
                'portal_groups = [{ tag = 3, portals = ["10.0.0.1", "[::1]:3261"] }]\n',
                (
                    PortalGroupConfig(
                        3,
                        (
                            PortalAddress("10.0.0.1", 3260),
                            PortalAddress("::1", 3261),
                        ),
                    ),
                ),
            ),
        )
        for [line, groups] in differs:
            self.assertEqual(
                _plan(f'[[target]]\nname = "t"\n{line}', live),
                (commands.target_set("t", portal_groups=groups),),
                line,
            )

    def test_a_live_any_initiator_acl_takes_a_list_with_another_field(self):
        live = _live(targets=[{**_target("t"), "initiator_acl": "any"}])
        self.assertEqual(
            _plan('[[target]]\nname = "t"\ninitiator_acl = "any"\n', live),
            (),
        )
        self.assertEqual(
            _plan(
                '[[target]]\nname = "t"\nmax_io_workers = 16\n'
                'initiator_acl = ["iqn.a"]\n',
                live,
            ),
            (
                commands.target_set(
                    "t",
                    initiator_acl=("iqn.a",),
                    max_io_workers=16,
                ),
            ),
        )

    def test_a_new_target_is_added_with_its_max_burst_length(self):
        self.assertEqual(
            _plan(
                '[[target]]\nname = "t"\nmax_burst_length = 65536\n',
                _live(),
            ),
            (commands.target_add("t", max_burst_length=65_536),),
        )

    def test_a_live_targets_max_burst_length_conflicts_and_is_never_set(self):
        live = _live(targets=[{**_target("t"), "max_burst_length": 262_144}])
        self.assertEqual(
            _plan('[[target]]\nname = "t"\nmax_burst_length = 262144\n', live),
            (),
        )
        self.assertEqual(_plan('[[target]]\nname = "t"\n', live), ())
        with self.assertRaises(ConfigError) as caught:
            _plan(
                '[[target]]\nname = "t"\nmax_io_workers = 16\n'
                "max_burst_length = 65536\n",
                live,
            )
        message = str(caught.exception)
        self.assertIn("merge sent nothing", message)
        self.assertIn(
            "target t: max_burst_length is 65536 in the documents but 262144",
            message,
        )

    def test_unset_block_device_fields_are_not_compared(self):
        live = _live(block_devices=[_qcow2("d", "/d")])
        self.assertEqual(
            _plan('[[block_device]]\nname = "d"\npath = "/d"\n', live),
            (),
        )

    def test_block_device_fields_without_set_conflict_and_send_nothing(self):
        live = _live(block_devices=[_raw("d", "/d")])
        document = (
            '[[block_device]]\nname = "d"\npath = "/other"\n'
            'provisioning = "full"\n'
            '[[portal]]\naddress = "127.0.0.1"\n'
        )
        with self.assertRaises(ConfigError) as caught:
            _plan(document, live)
        message = str(caught.exception)
        self.assertIn("merge sent nothing", message)
        self.assertIn("path is '/other' in the documents but '/d'", message)
        self.assertIn("provisioning is 'full'", message)

    def test_block_device_read_only_conflicts_when_it_differs(self):
        live = _live(
            block_devices=[{**_raw("d", "/d"), "read_only": False}],
        )
        document = (
            '[[block_device]]\nname = "d"\npath = "/d"\nread_only = true\n'
        )
        with self.assertRaises(ConfigError) as caught:
            _plan(document, live)
        self.assertIn(
            "read_only is True in the documents but False on the server",
            str(caught.exception),
        )

    def test_new_block_device_is_added_read_only(self):
        self.assertEqual(
            _plan(
                '[[block_device]]\nname = "d"\npath = "/d"\n'
                "read_only = true\n",
                _live(),
            ),
            (commands.block_device_add_raw_file("d", "/d", read_only=True),),
        )

    def test_block_device_guess_backing_format_conflicts_when_it_differs(self):
        live = _live(block_devices=[_qcow2("q", "/q")])
        document = (
            '[[block_device]]\nname = "q"\npath = "/q"\nbackend = "qcow2"\n'
            "guess_backing_format = true\n"
        )
        with self.assertRaises(ConfigError) as caught:
            _plan(document, live)
        self.assertIn(
            "guess_backing_format is True in the documents but False on the server",
            str(caught.exception),
        )

    def test_new_block_device_is_added_guessing_the_backing_format(self):
        self.assertEqual(
            _plan(
                '[[block_device]]\nname = "q"\npath = "/q"\nbackend = "qcow2"\n'
                "guess_backing_format = true\n",
                _live(),
            ),
            (
                commands.block_device_add_qcow2(
                    "q",
                    "/q",
                    guess_backing_format=True,
                ),
            ),
        )

    def test_block_device_punch_holes_is_added_and_then_fixed(self):
        document = (
            '[[block_device]]\nname = "d"\npath = "/d"\npunch_holes = false\n'
        )
        self.assertEqual(
            _plan(document, _live()),
            (commands.block_device_add_raw_file("d", "/d", punch_holes=False),),
        )
        kept = {**_raw("d", "/d"), "punch_holes": False}
        self.assertEqual(_plan(document, _live(block_devices=[kept])), ())
        for [live, shown] in (
            ({"punch_holes": True}, "but True on the server"),
            ({}, "and absent on the server"),
        ):
            with self.subTest(shown):
                device = {**_raw("d", "/d"), **live}
                with self.assertRaisesRegex(
                    ConfigError,
                    f"punch_holes is False in the documents {shown}",
                ):
                    _plan(document, _live(block_devices=[device]))

    def test_paths_compare_as_text(self):
        live = _live(block_devices=[_raw("d", "/images/d.raw")])
        document = (
            '[[block_device]]\nname = "d"\npath = "/images/../images/d.raw"\n'
        )
        with self.assertRaisesRegex(ConfigError, "path is"):
            _plan(document, live)

    def test_lun_conflicts(self):
        live = _live(
            block_devices=[_raw("d", "/d"), _raw("e", "/e")],
            targets=[_target("t")],
            luns={("t", 1): "d", ("t", 2): None},
        )
        for [lun, expected] in (
            ('target_name = "t"\nnumber = 0\n', "LUN 0 is administrative"),
            ('target_name = "u"\nnumber = 1\n', "target_name u is neither"),
            (
                'target_name = "t"\nnumber = 3\nblock_device_name = "x"\n',
                "block_device_name x is neither",
            ),
            (
                'target_name = "t"\nnumber = 1\nblock_device_name = "e"\n',
                "is 'e' in the documents but 'd' on the server",
            ),
            (
                'target_name = "t"\nnumber = 2\nblock_device_name = "e"\n',
                "is 'e' in the documents but unbound on the server",
            ),
        ):
            with self.subTest(lun):
                with self.assertRaisesRegex(ConfigError, expected):
                    _plan(f"[[lun]]\n{lun}", live)

    def test_lun_removable_conflicts_when_it_differs(self):
        live = _live(
            targets=[_target("t")],
            luns={("t", 1): None, ("t", 2): None},
            removable_luns={("t", 1)},
        )
        for [lun, expected] in (
            (
                'number = 1\nremovable = false\n',
                "removable is False in the documents but True on the server",
            ),
            (
                'number = 2\nremovable = true\n',
                "removable is True in the documents but False on the server",
            ),
        ):
            with self.subTest(lun):
                with self.assertRaisesRegex(ConfigError, expected):
                    _plan(f'[[lun]]\ntarget_name = "t"\n{lun}', live)
        matching = (
            '[[lun]]\ntarget_name = "t"\nnumber = 1\nremovable = true\n'
            '[[lun]]\ntarget_name = "t"\nnumber = 2\nremovable = false\n'
            '[[lun]]\ntarget_name = "t"\nnumber = 2\n'
        )
        self.assertEqual(_plan(matching, live), ())

    def test_lun_insert_medium_fills_an_unbound_removable_lun(self):
        live = _live(
            block_devices=[_raw("d", "/d"), _raw("e", "/e")],
            targets=[_target("t")],
            luns={("t", 1): None, ("t", 2): None, ("t", 3): "e"},
            removable_luns={("t", 1), ("t", 3)},
        )
        document = '[[lun]]\ntarget_name = "t"\nnumber = 1\nblock_device_name = "d"\n'
        [step] = _plan(document, live)
        self.assertEqual((step.layer, step.op), ("lun", "insert_medium"))
        self.assertEqual(
            step.params,
            {"target_name": "t", "number": 1, "block_device_name": "d"},
        )
        for [number, expected] in (
            (2, "block_device_name is 'd' in the documents but unbound"),
            (3, "block_device_name is 'd' in the documents but 'e'"),
        ):
            with self.subTest(number):
                with self.assertRaisesRegex(ConfigError, expected):
                    _plan(
                        f'[[lun]]\ntarget_name = "t"\nnumber = {number}\n'
                        f'block_device_name = "d"\n',
                        live,
                    )

    def test_lun_insert_medium_counts_toward_a_qcow2_binding(self):
        live = _live(
            block_devices=[_qcow2("q", "/q")],
            targets=[_target("t")],
            luns={("t", 1): "q", ("t", 2): None},
            removable_luns={("t", 2)},
        )
        document = '[[lun]]\ntarget_name = "t"\nnumber = 2\nblock_device_name = "q"\n'
        with self.assertRaisesRegex(ConfigError, "binds one LUN"):
            _plan(document, live)

    def test_lun_add_carries_removable(self):
        document = '[[lun]]\ntarget_name = "t"\nnumber = 1\nremovable = true\n'
        [step] = _plan(document, _live(targets=[_target("t")]))
        self.assertEqual(
            step.params,
            {"target_name": "t", "number": 1, "removable": True},
        )

    def test_lun_without_block_device_matches_a_bound_lun(self):
        live = _live(
            block_devices=[_raw("d", "/d")],
            targets=[_target("t")],
            luns={("t", 1): "d"},
        )
        document = '[[lun]]\ntarget_name = "t"\nnumber = 1\n'
        self.assertEqual(_plan(document, live), ())

    def test_lun_may_name_a_target_and_device_the_documents_add(self):
        document = (
            '[[block_device]]\nname = "d"\npath = "/d"\n'
            '[[target]]\nname = "t"\n'
            '[[lun]]\ntarget_name = "t"\nnumber = 1\nblock_device_name = "d"\n'
        )
        self.assertEqual(len(_plan(document, _live())), 3)

    def test_qcow2_bound_twice_conflicts(self):
        live = _live(
            block_devices=[_qcow2("q", "/q")],
            targets=[_target("t")],
            luns={("t", 1): "q"},
        )
        with self.assertRaisesRegex(ConfigError, "binds one LUN"):
            _plan(_LUN_2 + 'block_device_name = "q"\n', live)
        document = (
            '[[block_device]]\nname = "n"\npath = "/n"\nbackend = "qcow2"\n'
            '[[lun]]\ntarget_name = "t"\nnumber = 2\nblock_device_name = "n"\n'
            '[[lun]]\ntarget_name = "t"\nnumber = 3\nblock_device_name = "n"\n'
        )
        with self.assertRaisesRegex(ConfigError, "t LUN 2, t LUN 3"):
            _plan(document, live)

    def test_raw_file_may_be_bound_twice(self):
        live = _live(
            block_devices=[_raw("d", "/d")],
            targets=[_target("t")],
            luns={("t", 1): "d"},
        )
        self.assertEqual(
            _plan(_LUN_2 + 'block_device_name = "d"\n', live),
            (commands.lun_add("t", 2, "d"),),
        )


    def test_host_block_device_may_be_bound_twice(self):
        live = _live(
            block_devices=[_host("h", "/dev/sdz")],
            targets=[_target("t")],
            luns={("t", 1): "h"},
        )
        self.assertEqual(
            _plan(_LUN_2 + 'block_device_name = "h"\n', live),
            (commands.lun_add("t", 2, "h"),),
        )

    def test_new_block_device_is_added_with_its_physical_block_size(self):
        self.assertEqual(
            _plan(
                '[[block_device]]\nname = "d"\npath = "/d"\n'
                "physical_block_size = 4096\n",
                _live(),
            ),
            (commands.block_device_add_raw_file("d", "/d", physical_block_size=4096),),
        )

    def test_block_device_physical_block_size_conflicts_when_it_differs(self):
        live = _live(block_devices=[_host("h", "/dev/sdz")])
        document = (
            '[[block_device]]\nname = "h"\npath = "/dev/sdz"\n'
            'backend = "host_block_device"\nphysical_block_size = 32768\n'
        )
        with self.assertRaises(ConfigError) as caught:
            _plan(document, live)
        self.assertIn(
            "physical_block_size is 32768 in the documents but 4096 on the "
            "server",
            str(caught.exception),
        )

    def test_block_device_rotation_rate_conflicts_when_it_differs(self):
        live = _live(block_devices=[_host("h", "/dev/sdz")])
        document = (
            '[[block_device]]\nname = "h"\npath = "/dev/sdz"\n'
            'backend = "host_block_device"\nrotation_rate = 0\n'
        )
        with self.assertRaises(ConfigError) as caught:
            _plan(document, live)
        self.assertIn(
            "rotation_rate is 0 in the documents but 1 on the server",
            str(caught.exception),
        )

    def test_host_block_device_defaults_cause_no_conflict(self):
        live = _live(block_devices=[_host("h", "/dev/sdz")])
        document = (
            '[[block_device]]\nname = "h"\npath = "/dev/sdz"\n'
            'backend = "host_block_device"\n'
        )
        self.assertEqual(_plan(document, live), ())


_PORTAL_DEFAULTS: Mapping[str, int] = MappingProxyType(
    {
        "tcp_keepalive_idle": 7200,
        "tcp_keepalive_interval": 75,
        "tcp_keepalive_count": 9,
        "tcp_user_timeout": 0,
        "nop_idle_interval": 0,
        "nop_response_timeout": 30,
    }
)


class _FakeServer:
    def __init__(self):
        self.daemon = dict(_DAEMON)
        self.portals: list[dict[str, object]] = []
        self.block_devices: dict[str, Mapping[str, object]] = {}
        self.targets: dict[str, dict[str, object]] = {}
        self.luns: dict[str, dict[int, Optional[str]]] = {}
        self.removable: set[tuple[str, int]] = set()
        self.discovery: dict[str, Mapping[str, object]] = {}
        self.discovery_target: Optional[Mapping[str, object]] = None
        self.sent: list[tuple[str, str]] = []
        self.refuse: Optional[tuple[str, str]] = None
        self.drop: Optional[tuple[str, str]] = None

    def answer(
        self,
        layer: str,
        op: str,
        params: Mapping[str, object],
    ) -> Mapping[str, object]:
        if op not in ("show", "list"):
            self.sent.append((layer, op))
        if (layer, op) == self.refuse:
            return {"error": {"code": "busy", "message": f"{layer} {op}"}}
        return {"ok": getattr(self, f"_{layer}_{op}")(params)}

    def _discovery_show(self, _params: Mapping[str, object]) -> object:
        return {
            "initiator_credentials": dict(self.discovery),
            "target_credential": self.discovery_target,
        }

    def _discovery_set_initiator_credential(
        self,
        params: Mapping[str, object],
    ) -> object:
        try:
            chap_name = params["chap_name"]
        except KeyError:
            chap_name = params["initiator_name"]
        self.discovery[str(params["initiator_name"])] = {"chap_name": chap_name}
        return self._discovery_show(params)

    def _discovery_clear_initiator_credential(
        self,
        params: Mapping[str, object],
    ) -> object:
        del self.discovery[str(params["initiator_name"])]
        return self._discovery_show(params)

    def _discovery_set_target_credential(
        self,
        params: Mapping[str, object],
    ) -> object:
        self.discovery_target = {"chap_name": params["chap_name"]}
        return self._discovery_show(params)

    def _daemon_show(self, _params: Mapping[str, object]) -> object:
        return dict(self.daemon)

    def _daemon_set(self, params: Mapping[str, object]) -> object:
        self.daemon.update(params)
        return dict(self.daemon)

    def _portal_list(self, _params: Mapping[str, object]) -> object:
        return {"portals": self.portals}

    def _portal_add(self, params: Mapping[str, object]) -> object:
        address = str(ipaddress.ip_address(str(params["address"]).strip("[]")))
        try:
            interface = params["interface_name"]
        except KeyError:
            interface = None
        portal = {
            "address": address,
            "port": params["port"],
            "interface_name": interface,
            **{
                field: params.get(field, default)
                for [field, default] in _PORTAL_DEFAULTS.items()
            },
        }
        self.portals.append(portal)
        return portal

    def _portal_set(self, params: Mapping[str, object]) -> object:
        address = str(ipaddress.ip_address(str(params["address"]).strip("[]")))
        for portal in self.portals:
            if (portal["address"], portal["port"]) == (address, params["port"]):
                portal.update(
                    {
                        field: value
                        for [field, value] in params.items()
                        if field in _PORTAL_DEFAULTS
                    }
                )
                return portal
        raise AssertionError(f"portal set on a missing portal: {params}")

    def _portal_destroy(self, params: Mapping[str, object]) -> object:
        address = str(ipaddress.ip_address(str(params["address"]).strip("[]")))
        self.portals[:] = [
            portal
            for portal in self.portals
            if (portal["address"], portal["port"]) != (address, params["port"])
        ]
        return {}

    def _block_device_list(self, _params: Mapping[str, object]) -> object:
        return {"block_devices": list(self.block_devices.values())}

    def _block_device_add(self, params: Mapping[str, object]) -> object:
        name = str(params["name"])
        given = {
            field: value
            for [field, value] in params.items()
            if value is not None
        }
        match params.get("backend"):
            case "qcow2":
                shown = {**_qcow2(name, str(params["path"])), **given}
            case "host_block_device":
                shown = {**_host(name, str(params["path"])), **given}
            case _:
                shown = {**_raw(name, str(params["path"])), **given}
        self.block_devices[name] = shown
        return shown

    def _target_list(self, _params: Mapping[str, object]) -> object:
        return {"targets": [{"name": name} for name in self.targets]}

    def _target_show(self, params: Mapping[str, object]) -> object:
        return self.targets[str(params["name"])]

    def _target_add(self, params: Mapping[str, object]) -> object:
        name = str(params["name"])
        self.targets[name] = {**_target(name), **params}
        self.luns[name] = {}
        return self.targets[name]

    def _target_set(self, params: Mapping[str, object]) -> object:
        self.targets[str(params["name"])].update(params)
        return self.targets[str(params["name"])]

    def _lun_list(self, params: Mapping[str, object]) -> object:
        luns: list[Mapping[str, object]] = [
            {"number": 0, "kind": "administrative"}
        ]
        target = str(params["target_name"])
        for [number, bound] in self.luns[target].items():
            luns.append(
                {
                    "number": number,
                    "kind": "data",
                    "block_device_name": bound,
                    "removable": (target, number) in self.removable,
                    "medium": "none" if bound is None else "loaded",
                }
            )
        return {"target_name": params["target_name"], "luns": luns}

    def _lun_insert_medium(self, params: Mapping[str, object]) -> object:
        target = str(params["target_name"])
        self.luns[target][int(params["number"])] = str(params["block_device_name"])
        return {}

    def _lun_add(self, params: Mapping[str, object]) -> object:
        number = int(params["number"])
        bound = params.get("block_device_name")
        self.luns[str(params["target_name"])][number] = (
            None if bound is None else str(bound)
        )
        if params.get("removable") is True:
            self.removable.add((str(params["target_name"]), number))
        return {"target_name": params["target_name"], "number": number}



_CHAP = """
[[target]]
name = "t"
initiator_acl = [
    "iqn.a",
    { initiator_name = "iqn.b", chap_name = "bob", chap_secret = "secret-of-b-1" },
]
target_credential = { chap_secret = "target-secret" }
"""


class CredentialPlanTest(unittest.TestCase):
    def test_a_new_target_gets_its_credentials_after_its_acl(self):
        self.assertEqual(
            _plan(_CHAP, _live()),
            (
                commands.target_add("t", initiator_acl=("iqn.a", "iqn.b")),
                commands.target_set_initiator_credential(
                    "t",
                    "iqn.b",
                    "secret-of-b-1",
                    "bob",
                ),
                commands.target_set_target_credential("t", "target-secret"),
            ),
        )

    def test_secrets_are_sent_again_and_stale_ones_cleared(self):
        live = _live(
            targets=[
                {
                    **_target("t"),
                    "initiator_acl": ["iqn.a", "iqn.b"],
                    "initiator_credentials": {
                        "iqn.a": {"chap_name": "iqn.a"},
                        "iqn.b": {"chap_name": "bob"},
                    },
                },
            ],
        )
        self.assertEqual(
            _plan(_CHAP, live),
            (
                commands.target_clear_initiator_credential("t", "iqn.a"),
                commands.target_set_initiator_credential(
                    "t",
                    "iqn.b",
                    "secret-of-b-1",
                    "bob",
                ),
                commands.target_set_target_credential("t", "target-secret"),
            ),
        )

    def test_a_document_without_an_acl_leaves_credentials_alone(self):
        live = _live(
            targets=[
                {
                    **_target("t"),
                    "initiator_acl": ["iqn.a"],
                    "initiator_credentials": {"iqn.a": {"chap_name": "iqn.a"}},
                    "target_credential": {"chap_name": "t"},
                },
            ],
        )
        self.assertEqual(_plan('[[target]]\nname = "t"\n', live), ())

    def test_the_step_report_hides_secrets(self):
        command = commands.target_set_initiator_credential(
            "t",
            "iqn.b",
            "secret-of-b-1",
        )
        value = MergeStep(command, "applied").as_value()
        self.assertEqual(value["params"]["chap_secret"], "(hidden)")
        self.assertEqual(command.params["chap_secret"], "secret-of-b-1")
        rendered = OutputFormat.JSON_LINE.render({"steps": [value]})
        self.assertNotIn("secret-of-b-1", rendered)

_DISCOVERY = """
[discovery]
initiator_credentials = [
    { initiator_name = "iqn.b", chap_name = "bob", chap_secret = "secret-of-b-1" },
]
target_credential = { chap_name = "portal", chap_secret = "target-secret" }
"""


class DiscoveryPlanTest(unittest.TestCase):
    def test_credentials_are_sent_before_a_portal_opens(self):
        document = f'{_DISCOVERY}\n[[portal]]\naddress = "127.0.0.1"\n'
        self.assertEqual(
            _plan(document, _live()),
            (
                commands.discovery_set_initiator_credential(
                    "iqn.b",
                    "secret-of-b-1",
                    "bob",
                ),
                commands.discovery_set_target_credential(
                    "portal",
                    "target-secret",
                ),
                commands.portal_add("127.0.0.1", 3260),
            ),
        )

    def test_a_listed_set_wins_over_the_live_one(self):
        live = _live(
            discovery={
                "initiator_credentials": {
                    "iqn.a": {"chap_name": "iqn.a"},
                    "iqn.b": {"chap_name": "bob"},
                },
                "target_credential": None,
            },
        )
        self.assertEqual(
            _plan(_DISCOVERY, live),
            (
                commands.discovery_clear_initiator_credential("iqn.a"),
                commands.discovery_set_initiator_credential(
                    "iqn.b",
                    "secret-of-b-1",
                    "bob",
                ),
                commands.discovery_set_target_credential(
                    "portal",
                    "target-secret",
                ),
            ),
        )
        self.assertEqual(
            _plan("[discovery]\ninitiator_credentials = []\n", live),
            (
                commands.discovery_clear_initiator_credential("iqn.a"),
                commands.discovery_clear_initiator_credential("iqn.b"),
            ),
        )

    def test_absent_keys_leave_the_live_credentials_alone(self):
        live = _live(
            discovery={
                "initiator_credentials": {"iqn.a": {"chap_name": "iqn.a"}},
                "target_credential": {"chap_name": "portal"},
            },
        )
        self.assertEqual(_plan("[discovery]\n", live), ())
        self.assertEqual(_plan("", live), ())


class ApplyTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)
        self.path = str(Path(self._directory.name, "control.sock"))
        self.fake = _FakeServer()
        server = await asyncio.start_unix_server(self._connected, self.path)
        self.addAsyncCleanup(self._stop, server)

    async def _stop(self, server: asyncio.Server):
        server.close()
        server.close_clients()
        await server.wait_closed()

    async def _connected(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ):
        try:
            await reader.readline()
            writer.write(b'{"schema":"riscsi-control/1"}\n')
            await writer.drain()
            async for line in reader:
                command = json.loads(line)
                key = (command["layer"], command["op"])
                if key == self.fake.drop:
                    self.fake.sent.append(key)
                    return
                reply = {
                    "id": command["id"],
                    **self.fake.answer(*key, command["params"]),
                }
                writer.write(json.dumps(reply).encode() + b"\n")
                await writer.drain()
        finally:
            writer.close()

    async def _merge(self, document: str) -> Mapping[str, object]:
        async with connect(self.path) as client:
            live = await gather_live(client)
            steps = plan_merge(parse_config_document(document), live)
            report = await apply_merge(client, steps)
        return report.as_value()

    async def test_second_merge_changes_nothing(self):
        first = await self._merge(_FULL)
        self.assertEqual(
            [step["status"] for step in first["steps"]],
            ["applied"] * 7,
        )
        self.assertEqual(
            self.fake.block_devices["qcow0"]["l2_cache_size"],
            65_536,
        )
        self.fake.sent.clear()
        self.assertEqual(await self._merge(_FULL), {"steps": []})
        self.assertEqual(self.fake.sent, [])

    async def test_discovery_credentials_are_sent_on_every_merge(self):
        await self._merge(_DISCOVERY)
        self.assertEqual(self.fake.discovery, {"iqn.b": {"chap_name": "bob"}})
        self.assertEqual(self.fake.discovery_target, {"chap_name": "portal"})
        self.fake.discovery["iqn.a"] = {"chap_name": "iqn.a"}
        self.fake.sent.clear()
        report = await self._merge(_DISCOVERY)
        self.assertEqual(
            self.fake.sent,
            [
                ("discovery", "clear_initiator_credential"),
                ("discovery", "set_initiator_credential"),
                ("discovery", "set_target_credential"),
            ],
        )
        self.assertNotIn("secret-of-b-1", json.dumps(report))

    async def test_a_removable_lun_merges_once(self):
        document = (
            '[[target]]\nname = "t"\n'
            '[[lun]]\ntarget_name = "t"\nnumber = 1\nremovable = true\n'
        )
        await self._merge(document)
        self.assertEqual(self.fake.removable, {("t", 1)})
        self.fake.sent.clear()
        self.assertEqual(await self._merge(document), {"steps": []})

    async def test_portal_settings_merge_once(self):
        document = '[[portal]]\naddress = "127.0.0.1"\ntcp_keepalive_count = 4\n'
        await self._merge(document)
        self.fake.sent.clear()
        changed = document + "tcp_user_timeout = 20\nnop_idle_interval = 5\n"
        await self._merge(changed)
        self.assertEqual(self.fake.sent, [("portal", "set")])
        [portal] = self.fake.portals
        self.assertEqual(
            (
                portal["tcp_keepalive_count"],
                portal["tcp_user_timeout"],
                portal["nop_idle_interval"],
            ),
            (4, 20, 5),
        )
        self.fake.sent.clear()
        self.assertEqual(await self._merge(changed), {"steps": []})

    async def test_a_bound_portal_merges_once(self):
        document = '[[portal]]\naddress = "127.0.0.1"\ninterface_name = "lo"\n'
        await self._merge(document)
        self.assertEqual(
            self.fake.portals,
            [
                {
                    "address": "127.0.0.1",
                    "port": 3260,
                    "interface_name": "lo",
                    **_PORTAL_DEFAULTS,
                }
            ],
        )
        self.fake.sent.clear()
        self.assertEqual(await self._merge(document), {"steps": []})

    async def test_a_removable_lun_gets_its_medium_once(self):
        document = (
            '[[block_device]]\nname = "d"\npath = "/d"\n'
            '[[target]]\nname = "t"\n'
            '[[lun]]\ntarget_name = "t"\nnumber = 1\nremovable = true\n'
        )
        await self._merge(document)
        self.fake.sent.clear()
        bound = document + 'block_device_name = "d"\n'
        await self._merge(bound)
        self.assertEqual(self.fake.sent, [("lun", "insert_medium")])
        self.assertEqual(self.fake.luns["t"], {1: "d"})
        self.fake.sent.clear()
        self.assertEqual(await self._merge(bound), {"steps": []})

    async def test_refusal_stops_the_merge(self):
        self.fake.refuse = ("block_device", "add")
        report = await self._merge(_FULL)
        self.assertEqual(
            [
                (step["layer"], step["op"], step["status"])
                for step in report["steps"]
            ],
            [
                ("daemon", "set", "applied"),
                ("portal", "add", "applied"),
                ("block_device", "add", "refused"),
                ("block_device", "add", "not_sent"),
                ("target", "add", "not_sent"),
                ("lun", "add", "not_sent"),
                ("lun", "add", "not_sent"),
            ],
        )
        [_daemon, _portal, refused, *_] = report["steps"]
        self.assertEqual(
            refused["error"],
            {"code": "busy", "message": "block_device add"},
        )
        self.assertEqual(
            self.fake.sent,
            [("daemon", "set"), ("portal", "add"), ("block_device", "add")],
        )

    async def test_lost_connection_leaves_the_step_unknown(self):
        self.fake.drop = ("portal", "add")
        report = await self._merge(_FULL)
        statuses = [step["status"] for step in report["steps"]]
        self.assertEqual(statuses[:3], ["applied", "unknown", "not_sent"])
        self.assertIn("control stream closed", report["steps"][1]["detail"])

    async def test_malformed_live_state_is_a_control_error(self):
        self.fake.portals.append(
            {
                "address": "bogus",
                "port": 3260,
                "interface_name": None,
                **_PORTAL_DEFAULTS,
            }
        )
        with self.assertRaisesRegex(
            ControlError,
            "portal list: 'bogus' does not appear to be",
        ):
            await self._merge(_FULL)
        self.assertEqual(self.fake.sent, [])

    async def test_a_wrongly_typed_live_field_is_a_control_error(self):
        self.fake.portals.append(
            {"address": "127.0.0.1", "port": "3260", "interface_name": None}
        )
        with self.assertRaisesRegex(
            ControlError,
            r"portal list: portals\[0\]\.port is not an integer",
        ):
            await self._merge(_FULL)
        self.assertEqual(self.fake.sent, [])

    async def test_conflict_sends_nothing(self):
        self.fake.block_devices["raw0"] = _raw("raw0", "/elsewhere")
        with self.assertRaises(ConfigError):
            await self._merge(_FULL)
        self.assertEqual(self.fake.sent, [])

    async def test_report_renders_in_every_output_format(self):
        self.fake.refuse = ("block_device", "add")
        report = await self._merge(_FULL)
        self.assertEqual(
            json.loads(OutputFormat.JSON_LINE.render(report)),
            report,
        )
        self.assertEqual(
            json.loads(OutputFormat.JSON_INDENTED.render(report)),
            report,
        )
        self.assertEqual(
            tomllib.loads(OutputFormat.TOML.render(report)),
            report,
        )
        for output in OutputFormat:
            with self.subTest(output):
                rendered = output.render({"steps": []})
                self.assertEqual(
                    tomllib.loads(rendered)
                    if output is OutputFormat.TOML
                    else json.loads(rendered),
                    {"steps": []},
                )


if __name__ == "__main__":
    unittest.main()
