import os
import tempfile
import unittest
from pathlib import Path

from riscsi_cmd import ConfigError
from riscsi_cmd import CredentialConfig
from riscsi_cmd import DaemonConfig
from riscsi_cmd import DesiredConfig
from riscsi_cmd import DiscoveryConfig
from riscsi_cmd import PortalAddress
from riscsi_cmd import PortalGroupConfig
from riscsi_cmd import load_config_paths
from riscsi_cmd import parse_config_document
from riscsi_cmd import stack_config_documents

_MINIMAL_SAMPLE = """
[daemon]

[[portal]]
address = "127.0.0.1"

[[block_device]]
name = "disk0"
path = "/var/lib/riscsi/disk0.raw"

[[target]]
name = "iqn.2026-01.example:storage"

[[lun]]
target_name = "iqn.2026-01.example:storage"
number = 1
block_device_name = "disk0"
"""


class ParseTest(unittest.TestCase):
    def test_minimal_sample_document_parses(self):
        config = parse_config_document(_MINIMAL_SAMPLE)
        self.assertEqual(config.daemon, DaemonConfig())
        [portal] = config.portal
        self.assertEqual(portal.address, "127.0.0.1")
        self.assertEqual(portal.port, 3260)
        self.assertTrue(portal.operational)
        self.assertIsNone(portal.interface_name)
        [block_device] = config.block_device
        self.assertEqual(block_device.name, "disk0")
        [target] = config.target
        self.assertEqual(target.name, "iqn.2026-01.example:storage")
        [lun] = config.lun
        self.assertEqual(lun.target_name, "iqn.2026-01.example:storage")
        self.assertEqual(lun.number, 1)
        self.assertEqual(lun.block_device_name, "disk0")
        self.assertIsNone(lun.removable)

    def test_lun_removable_is_a_boolean(self):
        lun = '[[lun]]\ntarget_name = "t"\nnumber = 1\nremovable = '
        [parsed] = parse_config_document(lun + "true\n").lun
        self.assertIs(parsed.removable, True)
        with self.assertRaises(ConfigError):
            parse_config_document(lun + '"yes"\n')

    def test_unknown_key_names_its_table(self):
        with self.assertRaises(ConfigError) as caught:
            parse_config_document(
                '[[block_device]]\nname = "d"\npath = "/d"\nbogus = 1\n'
            )
        self.assertEqual(
            str(caught.exception),
            "config: toml: block_device.bogus is not a key of block_device",
        )

    def test_unknown_table_is_an_error(self):
        for [document, name] in (
            ("[other]\n", "other"),
            ('[[targets]]\nname = "t"\n', "targets"),
            ("stray = 1\n", "stray"),
        ):
            with self.subTest(name):
                with self.assertRaises(ConfigError) as caught:
                    parse_config_document(document)
                self.assertEqual(
                    str(caught.exception),
                    f"config: toml: {name} is not a table",
                )

    def test_nested_table_is_an_unknown_key(self):
        with self.assertRaises(ConfigError) as caught:
            parse_config_document("[daemon.cache]\nsize = 1\n")
        self.assertEqual(
            str(caught.exception),
            "config: toml: daemon.cache is not a key of daemon",
        )

    def test_every_unknown_name_is_reported(self):
        with self.assertRaises(ConfigError) as caught:
            parse_config_document(
                "[deamon]\n"
                '[[portal]]\naddress = "::1"\nprot = 1\n'
                '[[portal]]\naddress = "::2"\noperatonal = false\n'
            )
        self.assertEqual(
            str(caught.exception),
            "config: toml: deamon is not a table\n"
            "toml: portal.prot is not a key of portal\n"
            "toml: portal.operatonal is not a key of portal",
        )

    def test_unknown_names_are_checked_before_values(self):
        with self.assertRaises(ConfigError) as caught:
            parse_config_document('[daemon]\nlogin_timeout = "x"\nbogus = 1\n')
        self.assertEqual(
            str(caught.exception),
            "config: toml: daemon.bogus is not a key of daemon",
        )

    def test_unknown_key_stops_a_config_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "10-good.toml").write_text(
                "[daemon]\nlogin_timeout = 5\n"
            )
            Path(directory, "20-bad.toml").write_text(
                "[daemon]\nlogin_timout = 5\n"
            )
            with self.assertRaises(ConfigError) as caught:
                load_config_paths([directory])
        self.assertEqual(
            str(caught.exception),
            "config: toml: daemon.login_timout is not a key of daemon",
        )

    def test_block_device_backend_is_optional(self):
        self.assertIsNone(
            parse_config_document(_MINIMAL_SAMPLE).block_device[0].backend
        )
        for backend in ("raw_file", "qcow2", "host_block_device"):
            with self.subTest(backend):
                [device] = parse_config_document(
                    '[[block_device]]\nname = "d"\npath = "/d"\n'
                    f'backend = "{backend}"\n'
                ).block_device
                self.assertEqual(device.backend, backend)

    def test_block_device_backend_rejects_other_values(self):
        for document in ('backend = "raw"\n', "backend = 1\n"):
            with self.subTest(document):
                with self.assertRaises(ConfigError):
                    parse_config_document(
                        '[[block_device]]\nname = "d"\npath = "/d"\n'
                        + document
                    )

    def test_value_prints_the_backend_last_when_set(self):
        [device] = parse_config_document(
            '[[block_device]]\nname = "d"\npath = "/d"\n'
            'backend = "qcow2"\nprovisioning = "full"\n'
        ).as_value()["block_device"]
        self.assertEqual(
            list(device),
            ["name", "path", "provisioning", "backend"],
        )

    def test_block_device_provisioning_is_optional(self):
        self.assertIsNone(
            parse_config_document(_MINIMAL_SAMPLE).block_device[0].provisioning
        )
        full = parse_config_document(
            '[[block_device]]\nname = "disk0"\npath = "/d"\n'
            'provisioning = "full"\n'
        )
        self.assertEqual(full.block_device[0].provisioning, "full")

    def test_block_device_provisioning_rejects_other_values(self):
        with self.assertRaises(ConfigError):
            parse_config_document(
                '[[block_device]]\nname = "d"\npath = "/d"\n'
                'provisioning = "thick"\n'
            )

    def test_block_device_direct_is_optional(self):
        self.assertIsNone(
            parse_config_document(_MINIMAL_SAMPLE).block_device[0].direct
        )
        direct = parse_config_document(
            '[[block_device]]\nname = "disk0"\npath = "/d"\ndirect = true\n'
        )
        self.assertIs(direct.block_device[0].direct, True)

    def test_block_device_read_only_is_optional(self):
        self.assertIsNone(
            parse_config_document(_MINIMAL_SAMPLE).block_device[0].read_only
        )
        [device] = parse_config_document(
            '[[block_device]]\nname = "d"\npath = "/d"\nread_only = true\n'
        ).block_device
        self.assertIs(device.read_only, True)
        with self.assertRaises(ConfigError):
            parse_config_document(
                '[[block_device]]\nname = "d"\npath = "/d"\n'
                'read_only = "yes"\n'
            )

    def test_block_device_physical_block_size_is_optional_bytes(self):
        [device] = parse_config_document(_MINIMAL_SAMPLE).block_device
        self.assertIsNone(device.physical_block_size)
        [device] = parse_config_document(
            '[[block_device]]\nname = "d"\npath = "/d"\n'
            "physical_block_size = 4096\nlogical_block_size = 512\n"
        ).block_device
        self.assertEqual(device.physical_block_size, 4096)
        for value in ("-1", '"4K"'):
            with self.subTest(value):
                with self.assertRaises(ConfigError):
                    parse_config_document(
                        '[[block_device]]\nname = "d"\npath = "/d"\n'
                        f"physical_block_size = {value}\n"
                    )

    def test_block_device_rotation_rate_is_optional_and_16_bits(self):
        [device] = parse_config_document(_MINIMAL_SAMPLE).block_device
        self.assertIsNone(device.rotation_rate)
        [device] = parse_config_document(
            '[[block_device]]\nname = "d"\npath = "/d"\nrotation_rate = 1\n'
        ).block_device
        self.assertEqual(device.rotation_rate, 1)
        for value in ("-1", "65536", '"ssd"'):
            with self.subTest(value):
                with self.assertRaises(ConfigError):
                    parse_config_document(
                        '[[block_device]]\nname = "d"\npath = "/d"\n'
                        f"rotation_rate = {value}\n"
                    )

    def test_value_prints_physical_after_logical_block_size(self):
        [device] = parse_config_document(
            '[[block_device]]\nname = "d"\npath = "/d"\n'
            "physical_block_size = 4096\nlogical_block_size = 512\n"
        ).as_value()["block_device"]
        self.assertEqual(
            list(device),
            ["name", "path", "logical_block_size", "physical_block_size"],
        )

    def test_value_prints_read_only_before_the_backend(self):
        [device] = parse_config_document(
            '[[block_device]]\nname = "d"\npath = "/d"\n'
            'backend = "qcow2"\nread_only = true\n'
        ).as_value()["block_device"]
        self.assertEqual(list(device), ["name", "path", "read_only", "backend"])

    def test_block_device_metadata_cache_sizes_are_optional_bytes(self):
        [device] = parse_config_document(_MINIMAL_SAMPLE).block_device
        self.assertIsNone(device.l2_cache_size)
        self.assertIsNone(device.refcount_cache_size)
        [device] = parse_config_document(
            '[[block_device]]\nname = "disk0"\npath = "/d"\nbackend = "qcow2"\n'
            "l2_cache_size = 1048576\nrefcount_cache_size = 262144\n"
        ).block_device
        self.assertEqual(device.l2_cache_size, 1_048_576)
        self.assertEqual(device.refcount_cache_size, 262_144)
        for document in (
            "l2_cache_size = -1\n",
            'refcount_cache_size = "1M"\n',
        ):
            with self.subTest(document):
                with self.assertRaises(ConfigError):
                    parse_config_document(
                        '[[block_device]]\nname = "d"\npath = "/d"\n'
                        'backend = "qcow2"\n' + document
                    )

    def test_block_device_metadata_cache_sizes_need_the_qcow2_backend(self):
        for backend in ("", 'backend = "raw_file"\n', 'backend = "host_block_device"\n'):
            for field in ("l2_cache_size", "refcount_cache_size"):
                with self.subTest(backend=backend, field=field):
                    with self.assertRaises(ConfigError) as caught:
                        parse_config_document(
                            '[[block_device]]\nname = "d"\npath = "/d"\n'
                            f"{backend}{field} = 65536\n"
                        )
                    self.assertIn(f"sets {field}", str(caught.exception))

    def test_block_device_guess_backing_format_is_an_optional_boolean(self):
        [device] = parse_config_document(_MINIMAL_SAMPLE).block_device
        self.assertIsNone(device.guess_backing_format)
        qcow2 = '[[block_device]]\nname = "d"\npath = "/d"\nbackend = "qcow2"\n'
        [device] = parse_config_document(
            qcow2 + "guess_backing_format = true\n"
        ).block_device
        self.assertIs(device.guess_backing_format, True)
        with self.assertRaises(ConfigError):
            parse_config_document(qcow2 + 'guess_backing_format = "yes"\n')

    def test_block_device_punch_holes_is_an_optional_boolean(self):
        [device] = parse_config_document(_MINIMAL_SAMPLE).block_device
        self.assertIsNone(device.punch_holes)
        table = '[[block_device]]\nname = "d"\npath = "/d"\n'
        [device] = parse_config_document(table + "punch_holes = false\n").block_device
        self.assertIs(device.punch_holes, False)
        with self.assertRaises(ConfigError):
            parse_config_document(table + "punch_holes = 1\n")

    def test_block_device_guess_backing_format_needs_the_qcow2_backend(self):
        for backend in ("", 'backend = "raw_file"\n', 'backend = "host_block_device"\n'):
            with self.subTest(backend):
                with self.assertRaises(ConfigError) as caught:
                    parse_config_document(
                        '[[block_device]]\nname = "d"\npath = "/d"\n'
                        f"{backend}guess_backing_format = false\n"
                    )
                self.assertIn("sets guess_backing_format", str(caught.exception))

    def test_block_device_direct_must_be_a_boolean(self):
        with self.assertRaises(ConfigError):
            parse_config_document(
                '[[block_device]]\nname = "d"\npath = "/d"\ndirect = "yes"\n'
            )

    def test_integers_are_range_checked(self):
        for document in (
            '[[portal]]\naddress = "a"\nport = 65536\n',
            '[[lun]]\ntarget_name = "t"\nnumber = 65536\n',
            '[[block_device]]\nname = "d"\npath = "/d"\n'
            "logical_block_size = 4294967296\n",
            "[daemon]\nlogin_timeout = -1\n",
            "[daemon]\nlogin_timeout = 18446744073709551616\n",
        ):
            with self.subTest(document):
                with self.assertRaises(ConfigError):
                    parse_config_document(document)

    def test_u64_fields_accept_the_full_range(self):
        config = parse_config_document(
            "[daemon]\nlogin_timeout = 18446744073709551615\n"
        )
        self.assertEqual(config.daemon.login_timeout, (1 << 64) - 1)

    def test_a_boolean_is_not_an_integer(self):
        with self.assertRaises(ConfigError):
            parse_config_document('[[portal]]\naddress = "a"\nport = true\n')

    def test_an_integer_is_not_a_boolean(self):
        with self.assertRaises(ConfigError):
            parse_config_document(
                '[[portal]]\naddress = "a"\noperational = 1\n'
            )

    def test_a_portal_interface_is_a_string(self):
        [portal] = parse_config_document(
            '[[portal]]\naddress = "0.0.0.0"\ninterface_name = "eth1"\n'
        ).portal
        self.assertEqual(portal.interface_name, "eth1")
        with self.assertRaises(ConfigError):
            parse_config_document('[[portal]]\naddress = "a"\ninterface = 1\n')

    def test_portal_settings_are_optional_and_checked(self):
        [portal] = parse_config_document('[[portal]]\naddress = "a"\n').portal
        self.assertEqual(portal.settings(), {})
        [portal] = parse_config_document(
            '[[portal]]\naddress = "a"\ntcp_keepalive_idle = 0\n'
            "tcp_keepalive_interval = 32767\ntcp_keepalive_count = 127\n"
            "tcp_user_timeout = 2147483\nnop_idle_interval = 0\n"
            "nop_response_timeout = 1\n"
        ).portal
        self.assertEqual(
            portal.settings(),
            {
                "tcp_keepalive_idle": 0,
                "tcp_keepalive_interval": 32_767,
                "tcp_keepalive_count": 127,
                "tcp_user_timeout": 2_147_483,
                "nop_idle_interval": 0,
                "nop_response_timeout": 1,
            },
        )
        for [line, expected] in (
            ("tcp_keepalive_idle = 32768", "portal.tcp_keepalive_idle is not in 0..=32767"),
            ("tcp_keepalive_interval = 0", "portal.tcp_keepalive_interval is not in 1..=32767"),
            ("tcp_keepalive_count = 128", "portal.tcp_keepalive_count is not in 1..=127"),
            ("tcp_user_timeout = 2147484", "portal.tcp_user_timeout is not in 0..=2147483"),
            ("tcp_user_timeout = true", "portal.tcp_user_timeout is not an integer"),
            ("nop_idle_interval = -1", "portal.nop_idle_interval is not in 0..="),
            ("nop_response_timeout = 0", "portal.nop_response_timeout is not in 1..="),
        ):
            with self.subTest(line):
                with self.assertRaisesRegex(ConfigError, expected):
                    parse_config_document(f'[[portal]]\naddress = "a"\n{line}\n')

    def test_a_byte_order_mark_is_accepted(self):
        config = parse_config_document("﻿[daemon]\nlogin_timeout = 1\n")
        self.assertEqual(config.daemon.login_timeout, 1)

    def test_syntax_error_is_a_config_error(self):
        with self.assertRaisesRegex(ConfigError, "toml:"):
            parse_config_document("[daemon\n")


class DaemonTest(unittest.TestCase):
    def test_daemon_target_caps_defaults(self):
        self.assertEqual(
            DaemonConfig().target_caps_or_default(),
            (32, 16, 262_144),
        )

    def test_daemon_login_timeout_defaults(self):
        resolved = DaemonConfig().with_resolved_caps()
        self.assertEqual(resolved.login_timeout, 10)

    def test_daemon_login_timeout_keeps_zero(self):
        resolved = DaemonConfig(login_timeout=0).with_resolved_caps()
        self.assertEqual(resolved.login_timeout, 0)

    def test_daemon_capacity_fields_parse_and_stack(self):
        earlier = parse_config_document("[daemon]\ntask_queue_length = 8\n")
        self.assertEqual(earlier.daemon.task_queue_length, 8)
        later = parse_config_document(
            "[daemon]\n"
            "max_tcp_connections = 4\n"
            "max_recv_data_segment_length = 65536\n"
            "login_timeout = 5\n"
        )
        stacked = stack_config_documents(earlier, later)
        self.assertEqual(stacked.daemon.task_queue_length, 8)
        self.assertEqual(stacked.daemon.max_tcp_connections, 4)
        self.assertEqual(stacked.daemon.max_recv_data_segment_length, 65_536)
        self.assertEqual(stacked.daemon.login_timeout, 5)
        self.assertEqual(
            stacked.daemon.target_caps_or_default(),
            (8, 4, 65_536),
        )


class TargetTest(unittest.TestCase):
    def test_a_target_takes_no_nop_settings(self):
        for key in ("nop_idle_interval", "nop_response_timeout"):
            with self.subTest(key):
                with self.assertRaisesRegex(ConfigError, "is not a key of target"):
                    parse_config_document(f'[[target]]\nname = "t"\n{key} = 5\n')

    def test_target_max_burst_length_is_read_and_kept_absent(self):
        config = parse_config_document(
            '[[target]]\nname = "t"\nmax_burst_length = 1048576\n'
        )
        self.assertEqual(config.target[0].max_burst_length, 1_048_576)
        absent = parse_config_document('[[target]]\nname = "t"\n')
        self.assertIsNone(absent.target[0].max_burst_length)

    def test_target_initiator_acl_is_any_or_a_list_and_kept_absent(self):
        cases = (
            ('initiator_acl = "any"\n', "any"),
            (
                'initiator_acl = ["iqn.2026-11.example:b", "eui.0a"]\n',
                ("iqn.2026-11.example:b", "eui.0a"),
            ),
            ("initiator_acl = []\n", ()),
            ("", None),
        )
        for [line, acl] in cases:
            config = parse_config_document(f'[[target]]\nname = "t"\n{line}')
            self.assertEqual(config.target[0].initiator_acl, acl, line)

    def test_target_portal_groups_are_all_or_tables_and_kept_absent(self):
        cases = (
            ('portal_groups = "all"\n', "all"),
            ("portal_groups = []\n", ()),
            (
                'portal_groups = [{ tag = 2, portals = ["10.0.0.1", "[fd00::1]:3261"] }]\n',
                (
                    PortalGroupConfig(
                        2,
                        (
                            PortalAddress("10.0.0.1", 3260),
                            PortalAddress("fd00::1", 3261),
                        ),
                    ),
                ),
            ),
            ("", None),
        )
        for [line, groups] in cases:
            config = parse_config_document(f'[[target]]\nname = "t"\n{line}')
            self.assertEqual(config.target[0].portal_groups, groups, line)

    def test_target_portal_groups_reject_another_shape(self):
        for [value, message] in (
            ('"none"', 'neither "all" nor'),
            ("[{ tag = 2 }]", "missing field portals"),
            ('[{ tag = 2, portals = "10.0.0.1" }]', "not a list of portals"),
            ('[{ tag = 2, portals = ["host.example:3260"] }]', "no IP address"),
            ('[{ tag = 2, portals = ["10.0.0.1:0"] }]', "no port"),
            ('[{ tag = 2, portals = ["fd00::1]:3260"] }]', "no IP address"),
            ('[{ tag = 70000, portals = ["10.0.0.1"] }]', "not in 0..="),
            ('[{ tag = 2, portals = ["10.0.0.1"], name = "x" }]', "name is not a key"),
        ):
            with self.assertRaisesRegex(ConfigError, message):
                parse_config_document(
                    f'[[target]]\nname = "t"\nportal_groups = {value}\n'
                )

    def test_target_portal_groups_are_shown_as_written(self):
        config = parse_config_document(
            '[[target]]\nname = "t"\n'
            'portal_groups = [{ tag = 2, portals = ["[fd00::1]:3261", "10.0.0.1"] }]\n'
        )
        self.assertEqual(
            config.target[0].shown()["portal_groups"],
            [{"tag": 2, "portals": ["[fd00::1]:3261", "10.0.0.1:3260"]}],
        )

    def test_target_immediate_data_is_a_boolean_and_kept_absent(self):
        cases = (
            ("immediate_data = true\n", True),
            ("immediate_data = false\n", False),
            ("", None),
        )
        for [line, value] in cases:
            config = parse_config_document(f'[[target]]\nname = "t"\n{line}')
            self.assertIs(config.target[0].immediate_data, value, line)
        with self.assertRaises(ConfigError):
            parse_config_document(
                '[[target]]\nname = "t"\nimmediate_data = "yes"\n'
            )

    def test_target_max_io_workers_is_unsigned_and_kept_absent(self):
        for [line, value] in (("max_io_workers = 16\n", 16), ("", None)):
            config = parse_config_document(f'[[target]]\nname = "t"\n{line}')
            self.assertEqual(config.target[0].max_io_workers, value, line)
        for value in ("-1", '"4"'):
            with self.assertRaises(ConfigError):
                parse_config_document(
                    f'[[target]]\nname = "t"\nmax_io_workers = {value}\n'
                )

    def test_target_initiator_acl_rejects_another_shape(self):
        for value in ('"none"', '"iqn.2026-11.example:a"', "7", "[1]"):
            with self.assertRaisesRegex(ConfigError, "neither \"any\" nor"):
                parse_config_document(
                    f'[[target]]\nname = "t"\ninitiator_acl = {value}\n'
                )

    def test_a_later_target_initiator_acl_replaces_it_whole(self):
        earlier = parse_config_document(
            '[[target]]\nname = "t"\ninitiator_acl = ["iqn.a", "iqn.b"]\n'
        )
        kept = stack_config_documents(
            earlier,
            parse_config_document('[[target]]\nname = "t"\n'),
        )
        self.assertEqual(kept.target[0].initiator_acl, ("iqn.a", "iqn.b"))
        replaced = stack_config_documents(
            earlier,
            parse_config_document(
                '[[target]]\nname = "t"\ninitiator_acl = ["iqn.c"]\n'
            ),
        )
        self.assertEqual(replaced.target[0].initiator_acl, ("iqn.c",))



class StackingTest(unittest.TestCase):
    def test_stacking_overrides_matching_keys(self):
        earlier = parse_config_document(
            '[[block_device]]\nname = "disk0"\npath = "/old.raw"\n'
        )
        later = parse_config_document(
            '[[block_device]]\nname = "disk0"\npath = "/new.raw"\n'
        )
        self.assertEqual(
            stack_config_documents(earlier, later).block_device[0].path,
            "/new.raw",
        )

    def test_block_device_stacking_replaces_the_whole_entry(self):
        earlier = parse_config_document(
            '[[block_device]]\nname = "d"\npath = "/a"\n'
            'provisioning = "full"\n'
        )
        later = parse_config_document(
            '[[block_device]]\nname = "d"\npath = "/b"\n'
        )
        stacked = stack_config_documents(earlier, later)
        self.assertIsNone(stacked.block_device[0].provisioning)

    def test_stacking_appends_new_keys_in_order(self):
        earlier = parse_config_document('[[portal]]\naddress = "a"\n')
        later = parse_config_document(
            '[[portal]]\naddress = "b"\n'
            '[[portal]]\naddress = "a"\nport = 1\n'
        )
        stacked = stack_config_documents(earlier, later)
        self.assertEqual(
            [(item.address, item.port) for item in stacked.portal],
            [("a", 3260), ("b", 3260), ("a", 1)],
        )


class LoadTest(unittest.TestCase):
    def setUp(self):
        self._directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)

    def _write(self, name: str, data: bytes) -> str:
        path = Path(self._directory.name, name)
        path.write_bytes(data)
        return str(path)

    def test_no_paths_is_an_error(self):
        with self.assertRaisesRegex(ConfigError, "no config paths provided"):
            load_config_paths([])

    def test_paths_stack_in_order(self):
        first = self._write("a.toml", b"[daemon]\nlogin_timeout = 1\n")
        second = self._write("b.toml", b"[daemon]\nlogin_timeout = 2\n")
        stacked = load_config_paths([first, second])
        self.assertEqual(stacked.daemon.login_timeout, 2)

    def test_directory_documents_stack_in_name_order(self):
        directory = Path(self._directory.name, "riscsi.d")
        directory.mkdir()
        for [name, timeout] in (("b.toml", 2), ("a.toml", 1), ("C.toml", 3)):
            directory.joinpath(name).write_text(
                f"[[target]]\nname = \"t\"\nmax_io_workers = {timeout}\n"
                f"[[portal]]\naddress = \"10.0.0.{timeout}\"\n"
            )
        config = load_config_paths([str(directory)])
        self.assertEqual(
            [portal.address for portal in config.portal],
            ["10.0.0.3", "10.0.0.1", "10.0.0.2"],
        )
        self.assertEqual(config.target[0].max_io_workers, 2)

    def test_directory_reads_only_visible_toml_files(self):
        directory = Path(self._directory.name, "riscsi.d")
        directory.mkdir()
        directory.joinpath("disk.toml").write_text(
            "[daemon]\nlogin_timeout = 1\n"
        )
        directory.joinpath(".hidden.toml").write_text(
            "[daemon]\nlogin_timeout = 2\n"
        )
        directory.joinpath(".hidden.conf").write_text("not toml")
        directory.joinpath("sub.toml").mkdir()
        directory.joinpath("sub.toml", "deep.toml").write_text(
            "[daemon]\nlogin_timeout = 3\n"
        )
        directory.joinpath("subdir").mkdir()
        directory.joinpath("linked-dir").symlink_to(directory / "subdir")
        directory.joinpath("link.toml").symlink_to(
            self._write("target.txt", b"[daemon]\ntask_queue_length = 4\n")
        )
        with self.assertNoLogs("riscsi_cmd"):
            config = load_config_paths([str(directory)])
        self.assertEqual(config.daemon.login_timeout, 1)
        self.assertEqual(config.daemon.task_queue_length, 4)

    def test_directory_warns_about_each_skipped_entry_in_name_order(self):
        directory = Path(self._directory.name, "riscsi.d")
        directory.mkdir()
        directory.joinpath("disk.toml").write_text(
            "[daemon]\nlogin_timeout = 1\n"
        )
        for name in ("riscsi.conf", "disk.toml.bak", "disk.toml~"):
            directory.joinpath(name).write_text(
                "[daemon]\nlogin_timeout = 2\n"
            )
        directory.joinpath("broken.toml").symlink_to(directory / "absent")
        directory.joinpath("broken.conf").symlink_to(directory / "absent")
        directory.joinpath("loop.toml").symlink_to(directory / "loop.toml")
        os.mkfifo(directory / "pipe.toml")
        with self.assertLogs("riscsi_cmd", "WARNING") as logs:
            config = load_config_paths([str(directory)])
        self.assertEqual(config.daemon.login_timeout, 1)
        only_toml = "a Config directory reads only .toml files"
        self.assertEqual(
            [record.getMessage() for record in logs.records],
            [
                f"skipped {directory}/broken.conf: {only_toml}",
                f"skipped {directory}/broken.toml: a broken symbolic link",
                f"skipped {directory}/disk.toml.bak: {only_toml}",
                f"skipped {directory}/disk.toml~: {only_toml}",
                f"skipped {directory}/loop.toml: a broken symbolic link",
                f"skipped {directory}/pipe.toml: not a regular file",
                f"skipped {directory}/riscsi.conf: {only_toml}",
            ],
        )

    def test_directory_warnings_come_before_a_bad_document(self):
        directory = Path(self._directory.name, "riscsi.d")
        directory.mkdir()
        directory.joinpath("a.toml").write_bytes(b"\xff")
        directory.joinpath("z.conf").write_text("not toml")
        with self.assertLogs("riscsi_cmd", "WARNING") as logs:
            with self.assertRaisesRegex(ConfigError, "a.toml is not valid"):
                load_config_paths([str(directory)])
        self.assertEqual(len(logs.records), 1)

    def test_a_named_file_needs_no_toml_name(self):
        path = self._write("riscsi.conf", b"[daemon]\nlogin_timeout = 1\n")
        with self.assertNoLogs("riscsi_cmd"):
            config = load_config_paths([path])
        self.assertEqual(config.daemon.login_timeout, 1)

    def test_empty_directory_adds_no_documents(self):
        self.assertEqual(
            load_config_paths([self._directory.name]),
            DesiredConfig(),
        )

    def test_directory_stacks_in_place_between_files(self):
        directory = Path(self._directory.name, "riscsi.d")
        directory.mkdir()
        directory.joinpath("x.toml").write_text(
            "[daemon]\nlogin_timeout = 2\n"
        )
        first = self._write("first.toml", b"[daemon]\nlogin_timeout = 1\n")
        last = self._write("last.toml", b"[daemon]\ntask_queue_length = 3\n")
        config = load_config_paths([first, str(directory), last])
        self.assertEqual(config.daemon.login_timeout, 2)
        self.assertEqual(config.daemon.task_queue_length, 3)
        config = load_config_paths([str(directory), first])
        self.assertEqual(config.daemon.login_timeout, 1)

    def test_bad_document_in_a_directory_is_a_config_error(self):
        directory = Path(self._directory.name, "riscsi.d")
        directory.mkdir()
        directory.joinpath("bad.toml").write_bytes(b"\xff")
        with self.assertRaisesRegex(ConfigError, "bad.toml is not valid"):
            load_config_paths([str(directory)])

    def test_missing_file_is_a_config_error(self):
        with self.assertRaisesRegex(ConfigError, "io:"):
            load_config_paths(
                [str(Path(self._directory.name, "absent.toml"))]
            )

    def test_invalid_utf8_is_a_config_error(self):
        with self.assertRaisesRegex(ConfigError, "not valid UTF-8"):
            load_config_paths([self._write("bad.toml", b"\xff")])

    def test_value_keeps_field_order_and_omits_absent_fields(self):
        config = stack_config_documents(
            DesiredConfig(),
            parse_config_document(_MINIMAL_SAMPLE),
        )
        value = config.as_value()
        self.assertEqual(
            list(value),
            ["daemon", "portal", "block_device", "target", "lun"],
        )
        self.assertEqual(value["daemon"], {})
        self.assertEqual(
            list(value["portal"][0]),
            ["address", "port", "operational"],
        )
        self.assertEqual(list(value["block_device"][0]), ["name", "path"])


if __name__ == "__main__":
    unittest.main()


_CHAP_TARGET = """
[[target]]
name = "t"
initiator_acl = [
    "iqn.a",
    { initiator_name = "iqn.b", chap_secret = "secret-of-b-1" },
    { initiator_name = "iqn.c", chap_name = "carol", chap_secret = "secret-of-c-1" },
]
target_credential = { chap_secret = "target-secret" }
"""


class CredentialTest(unittest.TestCase):
    def test_acl_entries_carry_credentials(self):
        [target] = parse_config_document(_CHAP_TARGET).target
        self.assertEqual(target.initiator_acl, ("iqn.a", "iqn.b", "iqn.c"))
        self.assertEqual(
            target.initiator_credentials,
            {
                "iqn.b": CredentialConfig("secret-of-b-1"),
                "iqn.c": CredentialConfig("secret-of-c-1", "carol"),
            },
        )
        self.assertEqual(
            target.target_credential,
            CredentialConfig("target-secret"),
        )

    def test_an_acl_of_names_has_no_credentials(self):
        [target] = parse_config_document(
            '[[target]]\nname = "t"\ninitiator_acl = ["iqn.a"]\n'
        ).target
        self.assertEqual(target.initiator_credentials, {})
        [target] = parse_config_document('[[target]]\nname = "t"\n').target
        self.assertIsNone(target.initiator_credentials)
        self.assertIsNone(target.target_credential)

    def test_a_table_of_entries_is_an_acl_too(self):
        [target] = parse_config_document(
            '[[target]]\nname = "t"\n'
            '[[target.initiator_acl]]\ninitiator_name = "iqn.b"\n'
            'chap_secret = "secret-of-b-1"\n'
        ).target
        self.assertEqual(target.initiator_acl, ("iqn.b",))
        self.assertEqual(
            target.initiator_credentials,
            {"iqn.b": CredentialConfig("secret-of-b-1")},
        )

    def test_a_bad_credential_is_refused_without_its_secret(self):
        cases = (
            '{ initiator_name = "iqn.b", chap_secret = "short-11ch" }',
            '{ initiator_name = "iqn.b", chap_secret = "has a space!" }',
            '{ initiator_name = "iqn.b", chap_secret = "café-secret-1" }',
            '{ initiator_name = "iqn.b", chap_secret = "secret-of-b-1", pass = 1 }',
            '{ initiator_name = "iqn.b", chap_name = "bob" }',
            '{ chap_secret = "secret-of-b-1" }',
        )
        for entry in cases:
            with self.assertRaises(ConfigError) as caught:
                parse_config_document(
                    f'[[target]]\nname = "t"\ninitiator_acl = [{entry}]\n'
                )
            message = str(caught.exception)
            for secret in ("short-11ch", "has a space!", "secret-of-b-1"):
                self.assertNotIn(secret, message, entry)
        for line in (
            'target_credential = { chap_secret = "secret-of-t-1", x = 1 }\n',
            'initiator_acl = { chap_secret = "secret-of-t-1" }\n',
        ):
            with self.assertRaises(ConfigError) as caught:
                parse_config_document(f'[[target]]\nname = "t"\n{line}')
            self.assertNotIn("secret-of-t-1", str(caught.exception), line)

    def test_show_hides_every_secret(self):
        shown = parse_config_document(_CHAP_TARGET).as_value()
        self.assertEqual(
            shown["target"][0]["initiator_acl"],
            [
                "iqn.a",
                {"initiator_name": "iqn.b", "chap": True},
                {"initiator_name": "iqn.c", "chap_name": "carol", "chap": True},
            ],
        )
        self.assertEqual(shown["target"][0]["target_credential"], {"chap": True})
        self.assertNotIn("initiator_credentials", shown["target"][0])
        self.assertNotIn("secret", repr(shown))
        self.assertNotIn("secret-of", repr(parse_config_document(_CHAP_TARGET)))

    def test_a_later_acl_replaces_its_credentials(self):
        earlier = parse_config_document(_CHAP_TARGET)
        later = parse_config_document(
            '[[target]]\nname = "t"\ninitiator_acl = ["iqn.b"]\n'
        )
        [target] = stack_config_documents(earlier, later).target
        self.assertEqual(target.initiator_acl, ("iqn.b",))
        self.assertEqual(target.initiator_credentials, {})
        self.assertEqual(target.target_credential, CredentialConfig("target-secret"))
        untouched = parse_config_document(
            '[[target]]\nname = "t"\nimmediate_data = false\n'
        )
        [target] = stack_config_documents(earlier, untouched).target
        self.assertEqual(len(target.initiator_credentials), 2)


_CHAP_DISCOVERY = """
[discovery]
initiator_credentials = [
    { initiator_name = "iqn.a", chap_secret = "secret-of-a-1" },
    { initiator_name = "iqn.b", chap_name = "bob", chap_secret = "secret-of-b-1" },
]
target_credential = { chap_name = "portal", chap_secret = "target-secret" }
"""


class DiscoveryTest(unittest.TestCase):
    def test_discovery_carries_credentials(self):
        discovery = parse_config_document(_CHAP_DISCOVERY).discovery
        self.assertEqual(
            discovery,
            DiscoveryConfig(
                {
                    "iqn.a": CredentialConfig("secret-of-a-1"),
                    "iqn.b": CredentialConfig("secret-of-b-1", "bob"),
                },
                CredentialConfig("target-secret", "portal"),
            ),
        )
        self.assertEqual(parse_config_document("").discovery, DiscoveryConfig())
        empty = parse_config_document("[discovery]\ninitiator_credentials = []\n")
        self.assertEqual(empty.discovery.initiator_credentials, {})

    def test_a_bad_discovery_table_is_refused_without_its_secret(self):
        cases = (
            'initiator_credentials = [{ initiator_name = "iqn.a", chap_secret = "short-11ch" }]',
            'initiator_credentials = [{ initiator_name = "iqn.a", chap_secret = "secret-of-a-1", x = 1 }]',
            'initiator_credentials = [{ chap_secret = "secret-of-a-1" }]',
            'initiator_credentials = [{ initiator_name = "iqn.a", chap_name = "alice" }]',
            'initiator_credentials = [{ initiator_name = "iqn.a", chap_secret = "secret-of-a-1" }, '
            '{ initiator_name = "iqn.a", chap_secret = "secret-of-a-2" }]',
            'initiator_credentials = "iqn.a"',
            'initiator_credentials = ["iqn.a"]',
            'target_credential = { chap_secret = "secret-of-a-1" }',
            'target_credential = { chap_name = "portal", chap_secret = "secret-of-a-1", x = 1 }',
            'initiator_acl = "any"',
        )
        for line in cases:
            with self.assertRaises(ConfigError) as caught:
                parse_config_document(f"[discovery]\n{line}\n")
            message = str(caught.exception)
            for secret in ("short-11ch", "secret-of-a-1", "secret-of-a-2"):
                self.assertNotIn(secret, message, line)

    def test_show_hides_every_discovery_secret(self):
        shown = parse_config_document(_CHAP_DISCOVERY).as_value()
        self.assertEqual(
            shown["discovery"],
            {
                "initiator_credentials": [
                    {"initiator_name": "iqn.a", "chap": True},
                    {"initiator_name": "iqn.b", "chap_name": "bob", "chap": True},
                ],
                "target_credential": {"chap_name": "portal", "chap": True},
            },
        )
        self.assertNotIn("secret", repr(shown))
        self.assertNotIn("discovery", parse_config_document("").as_value())

    def test_a_later_document_replaces_each_discovery_key_whole(self):
        earlier = parse_config_document(_CHAP_DISCOVERY)
        later = parse_config_document(
            '[discovery]\ninitiator_credentials = '
            '[{ initiator_name = "iqn.c", chap_secret = "secret-of-c-1" }]\n'
        )
        stacked = stack_config_documents(earlier, later).discovery
        self.assertEqual(
            stacked.initiator_credentials,
            {"iqn.c": CredentialConfig("secret-of-c-1")},
        )
        self.assertEqual(
            stacked.target_credential,
            CredentialConfig("target-secret", "portal"),
        )
        untouched = stack_config_documents(earlier, parse_config_document("[daemon]\n"))
        self.assertEqual(untouched.discovery, earlier.discovery)


class SecretFileTest(unittest.TestCase):
    def setUp(self):
        self._directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)

    def _write(self, text: str, mode: int) -> str:
        path = Path(self._directory.name, "chap.toml")
        path.write_text(text)
        path.chmod(mode)
        return str(path)

    def test_a_secret_in_a_shared_file_is_refused(self):
        for mode in (0o644, 0o640, 0o604):
            for text in (_CHAP_TARGET, _CHAP_DISCOVERY):
                path = self._write(text, mode)
                with self.assertRaisesRegex(ConfigError, "chmod go="):
                    load_config_paths([path])

    def test_a_private_file_or_one_without_secrets_loads(self):
        self.assertEqual(
            len(load_config_paths([self._write(_CHAP_TARGET, 0o600)]).target),
            1,
        )
        plain = '[[target]]\nname = "t"\ninitiator_acl = ["iqn.a"]\n'
        self.assertEqual(len(load_config_paths([self._write(plain, 0o644)]).target), 1)


class DistinctSecretsTest(unittest.TestCase):
    def setUp(self):
        self._directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)

    def _write(self, name: str, text: str) -> str:
        path = Path(self._directory.name, name)
        path.write_text(text)
        path.chmod(0o600)
        return str(path)

    def _refused(self, holders: str, *texts: str):
        paths = [
            self._write(f"{index}.toml", text)
            for [index, text] in enumerate(texts)
        ]
        with self.assertRaises(ConfigError) as caught:
            load_config_paths(paths)
        message = str(caught.exception)
        self.assertTrue(
            message.endswith(f"{holders} hold the same one"),
            message,
        )
        self.assertNotIn("shared-secret", message)

    def test_a_target_may_not_hold_one_secret_for_both_directions(self):
        self._refused(
            "the Initiator credential of iqn.b on target t and the Target "
            "credential of target t",
            '[[target]]\nname = "t"\n'
            'initiator_acl = [{ initiator_name = "iqn.b", chap_secret = "shared-secret" }]\n'
            'target_credential = { chap_secret = "shared-secret" }\n',
        )

    def test_secrets_clash_across_two_targets(self):
        self._refused(
            "the Initiator credential of iqn.b on target t and the Target "
            "credential of target u",
            '[[target]]\nname = "t"\n'
            'initiator_acl = [{ initiator_name = "iqn.b", chap_secret = "shared-secret" }]\n',
            '[[target]]\nname = "u"\n'
            'target_credential = { chap_secret = "shared-secret" }\n',
        )

    def test_secrets_clash_between_a_target_and_discovery(self):
        self._refused(
            "the Discovery credential of iqn.b and the Target credential of "
            "target t",
            '[[target]]\nname = "t"\n'
            'target_credential = { chap_secret = "shared-secret" }\n'
            "[discovery]\n"
            'initiator_credentials = [{ initiator_name = "iqn.b", chap_secret = "shared-secret" }]\n',
        )
        self._refused(
            "the Initiator credential of iqn.b on target t and the Discovery "
            "Target credential",
            '[[target]]\nname = "t"\n'
            'initiator_acl = [{ initiator_name = "iqn.b", chap_secret = "shared-secret" }]\n'
            "[discovery]\n"
            'target_credential = { chap_name = "portal", chap_secret = "shared-secret" }\n',
        )

    def test_a_replaced_credential_does_not_clash(self):
        lower = (
            '[[target]]\nname = "t"\n'
            'initiator_acl = [{ initiator_name = "iqn.b", chap_secret = "shared-secret" }]\n'
        )
        upper = (
            '[[target]]\nname = "t"\n'
            'initiator_acl = [{ initiator_name = "iqn.b", chap_secret = "secret-of-b-1" }]\n'
            '[[target]]\nname = "u"\n'
            'target_credential = { chap_secret = "shared-secret" }\n'
        )
        config = load_config_paths(
            [self._write("0.toml", lower), self._write("1.toml", upper)],
        )
        self.assertEqual(len(config.target), 2)

    def test_one_direction_may_share_a_secret(self):
        config = load_config_paths(
            [
                self._write(
                    "0.toml",
                    '[[target]]\nname = "t"\n'
                    'initiator_acl = [{ initiator_name = "iqn.b", chap_secret = "shared-secret" }]\n'
                    'target_credential = { chap_secret = "target-secret" }\n'
                    '[[target]]\nname = "u"\n'
                    'initiator_acl = [{ initiator_name = "iqn.c", chap_secret = "shared-secret" }]\n'
                    'target_credential = { chap_secret = "target-secret" }\n'
                    "[discovery]\n"
                    'initiator_credentials = [{ initiator_name = "iqn.b", chap_secret = "shared-secret" }]\n'
                    'target_credential = { chap_name = "portal", chap_secret = "target-secret" }\n',
                ),
            ],
        )
        self.assertEqual(len(config.target), 2)
