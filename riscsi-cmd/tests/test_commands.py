import unittest

from riscsi_cmd import DEFAULT_PORTAL_PORT
from riscsi_cmd import PortalAddress
from riscsi_cmd import PortalGroupConfig
from riscsi_cmd import commands


class CommandsTest(unittest.TestCase):
    def test_block_device_rescan_names_the_device(self):
        command = commands.block_device_rescan("disk0")
        self.assertEqual(
            [command.layer, command.op, command.params],
            ["block_device", "rescan", {"name": "disk0"}],
        )

    def test_session_list_names_the_target(self):
        command = commands.session_list("iqn.example:t")
        self.assertEqual(
            [command.layer, command.op, command.params],
            ["session", "list", {"target_name": "iqn.example:t"}],
        )

    def test_initiator_credential_commands(self):
        command = commands.target_set_initiator_credential(
            "t",
            "iqn.example:a",
            "secret-of-a-1",
        )
        self.assertEqual(
            [command.layer, command.op],
            ["target", "set_initiator_credential"],
        )
        self.assertEqual(
            command.params,
            {
                "name": "t",
                "initiator_name": "iqn.example:a",
                "chap_secret": "secret-of-a-1",
            },
        )
        named = commands.target_set_initiator_credential(
            "t",
            "iqn.example:a",
            "secret-of-a-1",
            "alice",
        )
        self.assertEqual(named.params["chap_name"], "alice")
        cleared = commands.target_clear_initiator_credential("t", "iqn.example:a")
        self.assertEqual(cleared.op, "clear_initiator_credential")
        self.assertEqual(cleared.params, {"name": "t", "initiator_name": "iqn.example:a"})

    def test_target_credential_commands(self):
        command = commands.target_set_target_credential("t", "target-secret")
        self.assertEqual(command.op, "set_target_credential")
        self.assertEqual(command.params, {"name": "t", "chap_secret": "target-secret"})
        named = commands.target_set_target_credential("t", "target-secret", "disk")
        self.assertEqual(named.params["chap_name"], "disk")
        cleared = commands.target_clear_target_credential("t")
        self.assertEqual(
            [cleared.op, cleared.params],
            ["clear_target_credential", {"name": "t"}],
        )

    def test_discovery_credential_commands(self):
        self.assertEqual(
            [
                commands.discovery_show().layer,
                commands.discovery_show().op,
                commands.discovery_show().params,
            ],
            ["discovery", "show", {}],
        )
        command = commands.discovery_set_initiator_credential(
            "iqn.example:a",
            "secret-of-a-1",
        )
        self.assertEqual(
            [command.layer, command.op, command.params],
            [
                "discovery",
                "set_initiator_credential",
                {"initiator_name": "iqn.example:a", "chap_secret": "secret-of-a-1"},
            ],
        )
        named = commands.discovery_set_initiator_credential(
            "iqn.example:a",
            "secret-of-a-1",
            "alice",
        )
        self.assertEqual(named.params["chap_name"], "alice")
        cleared = commands.discovery_clear_initiator_credential("iqn.example:a")
        self.assertEqual(
            [cleared.op, cleared.params],
            ["clear_initiator_credential", {"initiator_name": "iqn.example:a"}],
        )
        target = commands.discovery_set_target_credential("portal", "target-secret")
        self.assertEqual(
            [target.op, target.params],
            [
                "set_target_credential",
                {"chap_name": "portal", "chap_secret": "target-secret"},
            ],
        )
        cleared = commands.discovery_clear_target_credential()
        self.assertEqual(
            [cleared.op, cleared.params],
            ["clear_target_credential", {}],
        )

    def test_portal_params_include_the_default_port(self):
        self.assertEqual(DEFAULT_PORTAL_PORT, 3260)
        self.assertEqual(
            commands.portal_add("127.0.0.1").params,
            {"address": "127.0.0.1", "port": 3260},
        )
        self.assertEqual(commands.portal_destroy("a").params["port"], 3260)
        self.assertEqual(commands.portal_show("a").params["port"], 3260)

    def test_portal_add_keeps_an_explicit_port_of_zero(self):
        self.assertEqual(commands.portal_add("127.0.0.1", 0).params["port"], 0)

    def test_portal_add_carries_an_interface_only_when_given(self):
        self.assertEqual(
            commands.portal_add("0.0.0.0", 3260, "eth1").params,
            {"address": "0.0.0.0", "port": 3260, "interface_name": "eth1"},
        )
        self.assertNotIn("interface", commands.portal_add("0.0.0.0").params)

    def test_block_device_add_sends_each_backend_with_its_defaults(self):
        cases = (
            (commands.block_device_add_raw_file, "raw_file", "thin"),
            (commands.block_device_add_qcow2, "qcow2", "thin"),
            (commands.block_device_add_host_block_device, "host_block_device", "full"),
        )
        for [add, backend, provisioning] in cases:
            with self.subTest(backend):
                command = add("disk1", "/tmp/disk")
                self.assertEqual([command.layer, command.op], ["block_device", "add"])
                self.assertEqual(
                    command.params,
                    {
                        "name": "disk1",
                        "path": "/tmp/disk",
                        "backend": backend,
                        "provisioning": provisioning,
                        "direct": False,
                        "read_only": False,
                    },
                )

    def test_block_device_add_sends_the_options_given(self):
        adds = (
            commands.block_device_add_raw_file,
            commands.block_device_add_qcow2,
            commands.block_device_add_host_block_device,
        )
        for add in adds:
            with self.subTest(add.__name__):
                params = add(
                    "disk1",
                    "/tmp/disk",
                    logical_block_size=4096,
                    physical_block_size=8192,
                    rotation_rate=1,
                    provisioning="full",
                    direct=True,
                    read_only=True,
                ).params
                self.assertEqual(params["logical_block_size"], 4096)
                self.assertEqual(params["physical_block_size"], 8192)
                self.assertEqual(params["rotation_rate"], 1)
                self.assertEqual(params["provisioning"], "full")
                self.assertIs(params["direct"], True)
                self.assertIs(params["read_only"], True)

    def test_block_device_add_takes_options_by_keyword_only(self):
        with self.assertRaises(TypeError):
            commands.block_device_add_raw_file("disk1", "/tmp/disk", 4096)

    def test_qcow2_block_device_add_sends_metadata_cache_sizes_given(self):
        params = commands.block_device_add_qcow2("disk1", "/tmp/disk.qcow2").params
        self.assertNotIn("l2_cache_size", params)
        self.assertNotIn("refcount_cache_size", params)
        params = commands.block_device_add_qcow2(
            "disk1",
            "/tmp/disk.qcow2",
            l2_cache_size=1_048_576,
            refcount_cache_size=262_144,
        ).params
        self.assertEqual(params["l2_cache_size"], 1_048_576)
        self.assertEqual(params["refcount_cache_size"], 262_144)

    def test_qcow2_block_device_add_sends_guess_backing_format_only_when_true(self):
        params = commands.block_device_add_qcow2("disk1", "/tmp/disk.qcow2").params
        self.assertNotIn("guess_backing_format", params)
        params = commands.block_device_add_qcow2(
            "disk1",
            "/tmp/disk.qcow2",
            guess_backing_format=False,
        ).params
        self.assertNotIn("guess_backing_format", params)
        params = commands.block_device_add_qcow2(
            "disk1",
            "/tmp/disk.qcow2",
            guess_backing_format=True,
        ).params
        self.assertIs(params["guess_backing_format"], True)

    def test_punch_holes_is_sent_for_every_backend_when_given(self):
        for add in (
            commands.block_device_add_raw_file,
            commands.block_device_add_qcow2,
            commands.block_device_add_host_block_device,
            commands.export_add_raw_file,
            commands.export_add_qcow2,
            commands.export_add_host_block_device,
        ):
            with self.subTest(add.__name__):
                self.assertNotIn("punch_holes", add("d", "/d").params)
                for punch_holes in (True, False):
                    params = add("d", "/d", punch_holes=punch_holes).params
                    self.assertIs(params["punch_holes"], punch_holes)

    def test_export_add_sends_each_backend_with_its_defaults(self):
        cases = (
            (commands.export_add_raw_file, "raw_file", "thin"),
            (commands.export_add_qcow2, "qcow2", "thin"),
            (commands.export_add_host_block_device, "host_block_device", "full"),
        )
        for [add, backend, provisioning] in cases:
            with self.subTest(backend):
                command = add("iqn.example:t", "/tmp/disk")
                self.assertEqual([command.layer, command.op], ["export", "add"])
                self.assertEqual(
                    command.params,
                    {
                        "target_name": "iqn.example:t",
                        "path": "/tmp/disk",
                        "backend": backend,
                        "provisioning": provisioning,
                        "direct": False,
                        "read_only": False,
                    },
                )

    def test_export_add_sends_the_options_given(self):
        params = commands.export_add_qcow2(
            "iqn.example:t",
            "/tmp/disk.qcow2",
            logical_block_size=4096,
            read_only=True,
            l2_cache_size=1_048_576,
            guess_backing_format=True,
        ).params
        self.assertEqual(params["logical_block_size"], 4096)
        self.assertIs(params["read_only"], True)
        self.assertEqual(params["l2_cache_size"], 1_048_576)
        self.assertIs(params["guess_backing_format"], True)
        self.assertNotIn("refcount_cache_size", params)
        with self.assertRaises(TypeError):
            commands.export_add_raw_file("iqn.example:t", "/tmp/disk", 4096)

    def test_export_destroy_names_the_target_and_lun(self):
        command = commands.export_destroy("iqn.example:t", 2)
        self.assertEqual(
            [command.layer, command.op, command.params],
            ["export", "destroy", {"target_name": "iqn.example:t", "number": 2}],
        )

    def test_lun_add_params_carry_block_device(self):
        command = commands.lun_add("iqn.example:t", 1, "disk0")
        self.assertEqual([command.layer, command.op], ["lun", "add"])
        self.assertEqual(
            command.params,
            {
                "target_name": "iqn.example:t",
                "number": 1,
                "block_device_name": "disk0",
                "removable": False,
            },
        )

    def test_lun_add_params_omit_an_absent_block_device(self):
        self.assertNotIn("block_device", commands.lun_add("t", 1).params)

    def test_lun_add_params_send_removable_false_by_default(self):
        self.assertIs(commands.lun_add("t", 1).params["removable"], False)
        params = commands.lun_add("t", 1, removable=True).params
        self.assertIs(params["removable"], True)

    def test_lun_insert_and_remove_medium_params(self):
        insert = commands.lun_insert_medium("t", 1, "disk0")
        self.assertEqual(
            [insert.layer, insert.op],
            ["lun", "insert_medium"],
        )
        self.assertEqual(
            insert.params,
            {"target_name": "t", "number": 1, "block_device_name": "disk0"},
        )
        remove = commands.lun_remove_medium("t", 1)
        self.assertEqual(
            [remove.layer, remove.op],
            ["lun", "remove_medium"],
        )
        self.assertEqual(remove.params, {"target_name": "t", "number": 1})

    def test_portal_params_omit_absent_nop_fields(self):
        omitted = commands.portal_add("127.0.0.1").params
        self.assertEqual(omitted, {"address": "127.0.0.1", "port": 3260})
        present = commands.portal_add(
            "127.0.0.1",
            nop_idle_interval=5,
            nop_response_timeout=8,
        ).params
        self.assertEqual(present["nop_idle_interval"], 5)
        self.assertEqual(present["nop_response_timeout"], 8)

    def test_target_add_sends_a_present_max_burst_length(self):
        command = commands.target_add("t", max_burst_length=65_536)
        self.assertEqual(
            command.params,
            {
                "name": "t",
                "max_burst_length": 65_536,
                "initiator_acl": "any",
                "immediate_data": True,
            },
        )

    def test_target_immediate_data_is_always_sent_and_true_by_default(self):
        self.assertIs(commands.target_add("t").params["immediate_data"], True)
        self.assertIs(commands.target_set("t").params["immediate_data"], True)
        self.assertEqual(
            commands.target_add("t", immediate_data=False).params,
            {"name": "t", "initiator_acl": "any", "immediate_data": False},
        )
        self.assertEqual(
            commands.target_set("t", immediate_data=False).params,
            {"name": "t", "initiator_acl": "any", "immediate_data": False},
        )

    def test_target_max_io_workers_is_sent_only_when_given(self):
        self.assertNotIn("max_io_workers", commands.target_add("t").params)
        self.assertNotIn("max_io_workers", commands.target_set("t").params)
        self.assertEqual(
            commands.target_add("t", max_io_workers=16).params,
            {
                "name": "t",
                "initiator_acl": "any",
                "immediate_data": True,
                "max_io_workers": 16,
            },
        )
        self.assertEqual(
            commands.target_set("t", max_io_workers=2).params,
            {
                "name": "t",
                "initiator_acl": "any",
                "immediate_data": True,
                "max_io_workers": 2,
            },
        )

    def test_target_portal_groups_are_sent_as_the_server_reads_them(self):
        self.assertNotIn("portal_groups", commands.target_add("t").params)
        self.assertEqual(
            commands.target_set("t", portal_groups="all").params,
            {
                "name": "t",
                "initiator_acl": "any",
                "immediate_data": True,
                "portal_groups": "all",
            },
        )
        self.assertEqual(
            commands.target_set("t", portal_groups=()).params,
            {
                "name": "t",
                "initiator_acl": "any",
                "immediate_data": True,
                "portal_groups": [],
            },
        )
        groups = (
            PortalGroupConfig(
                2,
                (PortalAddress("10.0.0.1", 3261), PortalAddress("fd00::1", 3260)),
            ),
        )
        self.assertEqual(
            commands.target_add("t", portal_groups=groups).params["portal_groups"],
            [
                {
                    "tag": 2,
                    "portals": [
                        {"address": "10.0.0.1", "port": 3261},
                        {"address": "fd00::1", "port": 3260},
                    ],
                },
            ],
        )

    def test_target_initiator_acl_is_always_sent_and_any_by_default(self):
        self.assertEqual(commands.target_add("t").params["initiator_acl"], "any")
        self.assertEqual(commands.target_set("t").params["initiator_acl"], "any")
        self.assertEqual(
            commands.target_add("t", initiator_acl=("iqn.a",)).params,
            {"name": "t", "initiator_acl": ("iqn.a",), "immediate_data": True},
        )
        self.assertEqual(
            commands.target_set("t", initiator_acl=()).params,
            {"name": "t", "initiator_acl": (), "immediate_data": True},
        )
        command = commands.target_set("t", initiator_acl=("iqn.a", "iqn.b"))
        self.assertEqual(command.params["initiator_acl"], ("iqn.a", "iqn.b"))

    def test_portal_set_keeps_a_zero_interval(self):
        command = commands.portal_set("127.0.0.1", nop_idle_interval=0)
        self.assertEqual(command.op, "set")
        self.assertEqual(
            command.params,
            {"address": "127.0.0.1", "port": 3260, "nop_idle_interval": 0},
        )

    def test_daemon_set_sends_every_field_with_its_default(self):
        self.assertEqual(
            commands.daemon_set(task_queue_length=8).params,
            {
                "task_queue_length": 8,
                "max_tcp_connections": 16,
                "max_recv_data_segment_length": 262_144,
                "login_timeout": 10,
            },
        )
        self.assertEqual(
            commands.daemon_set(login_timeout=5).params,
            {
                "task_queue_length": 32,
                "max_tcp_connections": 16,
                "max_recv_data_segment_length": 262_144,
                "login_timeout": 5,
            },
        )
        self.assertEqual(
            commands.daemon_set(8, 4, 65_536, 5).params,
            {
                "task_queue_length": 8,
                "max_tcp_connections": 4,
                "max_recv_data_segment_length": 65_536,
                "login_timeout": 5,
            },
        )


if __name__ == "__main__":
    unittest.main()
