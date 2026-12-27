from __future__ import annotations

from collections.abc import Mapping
from typing import Optional

from riscsi_cmd.config import ALL_PORTALS
from riscsi_cmd.config import DEFAULT_LOGIN_TIMEOUT
from riscsi_cmd.config import DEFAULT_MAX_RECV_DATA_SEGMENT_LENGTH
from riscsi_cmd.config import DEFAULT_MAX_TCP_CONNECTIONS
from riscsi_cmd.config import DEFAULT_TASK_QUEUE_LENGTH
from riscsi_cmd.config import InitiatorAcl
from riscsi_cmd.config import PortalGroups
from riscsi_cmd.protocol import Command

DEFAULT_PORTAL_PORT = 3260


def daemon_show() -> Command:
    """Build a `daemon show` request."""
    return Command("daemon", "show", {})


def daemon_set(
    task_queue_length: int = DEFAULT_TASK_QUEUE_LENGTH,
    max_tcp_connections: int = DEFAULT_MAX_TCP_CONNECTIONS,
    max_recv_data_segment_length: int = DEFAULT_MAX_RECV_DATA_SEGMENT_LENGTH,
    login_timeout: int = DEFAULT_LOGIN_TIMEOUT,
) -> Command:
    """Build a `daemon set` request."""
    return Command(
        "daemon",
        "set",
        _present(
            task_queue_length=task_queue_length,
            max_tcp_connections=max_tcp_connections,
            max_recv_data_segment_length=max_recv_data_segment_length,
            login_timeout=login_timeout,
        ),
    )


def portal_add(
    address: str,
    port: int = DEFAULT_PORTAL_PORT,
    interface_name: Optional[str] = None,
    tcp_keepalive_idle: Optional[int] = None,
    tcp_keepalive_interval: Optional[int] = None,
    tcp_keepalive_count: Optional[int] = None,
    tcp_user_timeout: Optional[int] = None,
    nop_idle_interval: Optional[int] = None,
    nop_response_timeout: Optional[int] = None,
) -> Command:
    """Build a `portal add` request.

    A TCP or NOP-In setting left as None takes the server's default.
    """
    return Command(
        "portal",
        "add",
        {
            **_portal_params(address, port),
            **_present(
                interface_name=interface_name,
                tcp_keepalive_idle=tcp_keepalive_idle,
                tcp_keepalive_interval=tcp_keepalive_interval,
                tcp_keepalive_count=tcp_keepalive_count,
                tcp_user_timeout=tcp_user_timeout,
                nop_idle_interval=nop_idle_interval,
                nop_response_timeout=nop_response_timeout,
            ),
        },
    )


def portal_set(
    address: str,
    port: int = DEFAULT_PORTAL_PORT,
    tcp_keepalive_idle: Optional[int] = None,
    tcp_keepalive_interval: Optional[int] = None,
    tcp_keepalive_count: Optional[int] = None,
    tcp_user_timeout: Optional[int] = None,
    nop_idle_interval: Optional[int] = None,
    nop_response_timeout: Optional[int] = None,
) -> Command:
    """Build a `portal set` request.

    A TCP or NOP-In setting left as None stays as it is.
    """
    return Command(
        "portal",
        "set",
        {
            **_portal_params(address, port),
            **_present(
                tcp_keepalive_idle=tcp_keepalive_idle,
                tcp_keepalive_interval=tcp_keepalive_interval,
                tcp_keepalive_count=tcp_keepalive_count,
                tcp_user_timeout=tcp_user_timeout,
                nop_idle_interval=nop_idle_interval,
                nop_response_timeout=nop_response_timeout,
            ),
        },
    )


def portal_destroy(address: str, port: int = DEFAULT_PORTAL_PORT) -> Command:
    """Build a `portal destroy` request."""
    return Command("portal", "destroy", _portal_params(address, port))


def portal_show(address: str, port: int = DEFAULT_PORTAL_PORT) -> Command:
    """Build a `portal show` request."""
    return Command("portal", "show", _portal_params(address, port))


def portal_list() -> Command:
    """Build a `portal list` request."""
    return Command("portal", "list", {})


def block_device_add_raw_file(
    name: str,
    path: str,
    *,
    logical_block_size: Optional[int] = None,
    physical_block_size: Optional[int] = None,
    rotation_rate: Optional[int] = None,
    provisioning: str = "thin",
    punch_holes: Optional[bool] = None,
    direct: bool = False,
    read_only: bool = False,
) -> Command:
    """Build a `block_device add` request for a Raw File.

    `punch_holes` is sent only when it is not None, because the server refuses
    it on a fully provisioned Block Device.
    """
    return _block_device_add(
        name=name,
        path=path,
        backend="raw_file",
        logical_block_size=logical_block_size,
        physical_block_size=physical_block_size,
        rotation_rate=rotation_rate,
        provisioning=provisioning,
        punch_holes=punch_holes,
        direct=direct,
        read_only=read_only,
    )


def block_device_add_qcow2(
    name: str,
    path: str,
    *,
    logical_block_size: Optional[int] = None,
    physical_block_size: Optional[int] = None,
    rotation_rate: Optional[int] = None,
    provisioning: str = "thin",
    punch_holes: Optional[bool] = None,
    direct: bool = False,
    read_only: bool = False,
    l2_cache_size: Optional[int] = None,
    refcount_cache_size: Optional[int] = None,
    guess_backing_format: bool = False,
) -> Command:
    """Build a `block_device add` request for a QCOW2 image.

    `guess_backing_format` is sent only when true, the server's default being
    to refuse a Layer that records no Backing format.
    """
    return _block_device_add(
        name=name,
        path=path,
        backend="qcow2",
        logical_block_size=logical_block_size,
        physical_block_size=physical_block_size,
        rotation_rate=rotation_rate,
        provisioning=provisioning,
        punch_holes=punch_holes,
        direct=direct,
        read_only=read_only,
        l2_cache_size=l2_cache_size,
        refcount_cache_size=refcount_cache_size,
        guess_backing_format=True if guess_backing_format else None,
    )


def block_device_add_host_block_device(
    name: str,
    path: str,
    *,
    logical_block_size: Optional[int] = None,
    physical_block_size: Optional[int] = None,
    rotation_rate: Optional[int] = None,
    provisioning: str = "full",
    punch_holes: Optional[bool] = None,
    direct: bool = False,
    read_only: bool = False,
) -> Command:
    """Build a `block_device add` request for a Host Block Device."""
    return _block_device_add(
        name=name,
        path=path,
        backend="host_block_device",
        logical_block_size=logical_block_size,
        physical_block_size=physical_block_size,
        rotation_rate=rotation_rate,
        provisioning=provisioning,
        punch_holes=punch_holes,
        direct=direct,
        read_only=read_only,
    )


def _block_device_add(**fields: object) -> Command:
    return Command("block_device", "add", _present(**fields))


def block_device_destroy(name: str) -> Command:
    """Build a `block_device destroy` request."""
    return Command("block_device", "destroy", {"name": name})


def block_device_rescan(name: str) -> Command:
    """Build a `block_device rescan` request."""
    return Command("block_device", "rescan", {"name": name})


def block_device_show(name: str) -> Command:
    """Build a `block_device show` request."""
    return Command("block_device", "show", {"name": name})


def block_device_list() -> Command:
    """Build a `block_device list` request."""
    return Command("block_device", "list", {})


def target_add(
    name: str,
    max_burst_length: Optional[int] = None,
    initiator_acl: InitiatorAcl = "any",
    immediate_data: bool = True,
    max_io_workers: Optional[int] = None,
    portal_groups: Optional[PortalGroups] = None,
) -> Command:
    """Build a `target add` request."""
    return Command(
        "target",
        "add",
        _present(
            name=name,
            max_burst_length=max_burst_length,
            initiator_acl=initiator_acl,
            immediate_data=immediate_data,
            max_io_workers=max_io_workers,
            portal_groups=_wire_portal_groups(portal_groups),
        ),
    )


def target_set(
    name: str,
    initiator_acl: InitiatorAcl = "any",
    immediate_data: bool = True,
    max_io_workers: Optional[int] = None,
    portal_groups: Optional[PortalGroups] = None,
) -> Command:
    """Build a `target set` request."""
    return Command(
        "target",
        "set",
        _present(
            name=name,
            initiator_acl=initiator_acl,
            immediate_data=immediate_data,
            max_io_workers=max_io_workers,
            portal_groups=_wire_portal_groups(portal_groups),
        ),
    )


def target_set_initiator_credential(
    name: str,
    initiator_name: str,
    chap_secret: str,
    chap_name: Optional[str] = None,
) -> Command:
    """Build a `target set_initiator_credential` request."""
    return Command(
        "target",
        "set_initiator_credential",
        _present(
            name=name,
            initiator_name=initiator_name,
            chap_name=chap_name,
            chap_secret=chap_secret,
        ),
    )


def target_clear_initiator_credential(name: str, initiator_name: str) -> Command:
    """Build a `target clear_initiator_credential` request."""
    return Command(
        "target",
        "clear_initiator_credential",
        {"name": name, "initiator_name": initiator_name},
    )


def target_set_target_credential(
    name: str,
    chap_secret: str,
    chap_name: Optional[str] = None,
) -> Command:
    """Build a `target set_target_credential` request."""
    return Command(
        "target",
        "set_target_credential",
        _present(name=name, chap_name=chap_name, chap_secret=chap_secret),
    )


def target_clear_target_credential(name: str) -> Command:
    """Build a `target clear_target_credential` request."""
    return Command("target", "clear_target_credential", {"name": name})


def discovery_show() -> Command:
    """Build a `discovery show` request."""
    return Command("discovery", "show", {})


def discovery_set_initiator_credential(
    initiator_name: str,
    chap_secret: str,
    chap_name: Optional[str] = None,
) -> Command:
    """Build a `discovery set_initiator_credential` request."""
    return Command(
        "discovery",
        "set_initiator_credential",
        _present(
            initiator_name=initiator_name,
            chap_name=chap_name,
            chap_secret=chap_secret,
        ),
    )


def discovery_clear_initiator_credential(initiator_name: str) -> Command:
    """Build a `discovery clear_initiator_credential` request."""
    return Command(
        "discovery",
        "clear_initiator_credential",
        {"initiator_name": initiator_name},
    )


def discovery_set_target_credential(chap_name: str, chap_secret: str) -> Command:
    """Build a `discovery set_target_credential` request."""
    return Command(
        "discovery",
        "set_target_credential",
        {"chap_name": chap_name, "chap_secret": chap_secret},
    )


def discovery_clear_target_credential() -> Command:
    """Build a `discovery clear_target_credential` request."""
    return Command("discovery", "clear_target_credential", {})


def target_destroy(name: str) -> Command:
    """Build a `target destroy` request."""
    return Command("target", "destroy", {"name": name})


def target_show(name: str) -> Command:
    """Build a `target show` request."""
    return Command("target", "show", {"name": name})


def target_list() -> Command:
    """Build a `target list` request."""
    return Command("target", "list", {})


def lun_add(
    target_name: str,
    number: int,
    block_device_name: Optional[str] = None,
    removable: bool = False,
) -> Command:
    """Build a `lun add` request."""
    return Command(
        "lun",
        "add",
        _present(
            target_name=target_name,
            number=number,
            block_device_name=block_device_name,
            removable=removable,
        ),
    )


def lun_destroy(target_name: str, number: int) -> Command:
    """Build a `lun destroy` request."""
    return Command(
        "lun",
        "destroy",
        {"target_name": target_name, "number": number},
    )


def lun_insert_medium(
    target_name: str,
    number: int,
    block_device_name: str,
) -> Command:
    """Build a `lun insert_medium` request.

    It loads a Block Device into an empty removable LUN.
    """
    return Command(
        "lun",
        "insert_medium",
        {
            "target_name": target_name,
            "number": number,
            "block_device_name": block_device_name,
        },
    )


def lun_remove_medium(target_name: str, number: int) -> Command:
    """Build a `lun remove_medium` request.

    It takes the Block Device out of a removable LUN, which stays.
    """
    return Command(
        "lun",
        "remove_medium",
        {"target_name": target_name, "number": number},
    )


def lun_show(target_name: str, number: int) -> Command:
    """Build a `lun show` request."""
    return Command(
        "lun",
        "show",
        {"target_name": target_name, "number": number},
    )


def lun_list(target_name: str) -> Command:
    """Build a `lun list` request."""
    return Command("lun", "list", {"target_name": target_name})


def export_add_raw_file(
    target_name: str,
    path: str,
    *,
    logical_block_size: Optional[int] = None,
    physical_block_size: Optional[int] = None,
    rotation_rate: Optional[int] = None,
    provisioning: str = "thin",
    punch_holes: Optional[bool] = None,
    direct: bool = False,
    read_only: bool = False,
) -> Command:
    """Build an `export add` request for a Raw File."""
    return _export_add(
        target_name=target_name,
        path=path,
        backend="raw_file",
        logical_block_size=logical_block_size,
        physical_block_size=physical_block_size,
        rotation_rate=rotation_rate,
        provisioning=provisioning,
        punch_holes=punch_holes,
        direct=direct,
        read_only=read_only,
    )


def export_add_qcow2(
    target_name: str,
    path: str,
    *,
    logical_block_size: Optional[int] = None,
    physical_block_size: Optional[int] = None,
    rotation_rate: Optional[int] = None,
    provisioning: str = "thin",
    punch_holes: Optional[bool] = None,
    direct: bool = False,
    read_only: bool = False,
    l2_cache_size: Optional[int] = None,
    refcount_cache_size: Optional[int] = None,
    guess_backing_format: bool = False,
) -> Command:
    """Build an `export add` request for a QCOW2 image.

    `guess_backing_format` is sent only when true, as for
    `block_device_add_qcow2`.
    """
    return _export_add(
        target_name=target_name,
        path=path,
        backend="qcow2",
        logical_block_size=logical_block_size,
        physical_block_size=physical_block_size,
        rotation_rate=rotation_rate,
        provisioning=provisioning,
        punch_holes=punch_holes,
        direct=direct,
        read_only=read_only,
        l2_cache_size=l2_cache_size,
        refcount_cache_size=refcount_cache_size,
        guess_backing_format=True if guess_backing_format else None,
    )


def export_add_host_block_device(
    target_name: str,
    path: str,
    *,
    logical_block_size: Optional[int] = None,
    physical_block_size: Optional[int] = None,
    rotation_rate: Optional[int] = None,
    provisioning: str = "full",
    punch_holes: Optional[bool] = None,
    direct: bool = False,
    read_only: bool = False,
) -> Command:
    """Build an `export add` request for a Host Block Device."""
    return _export_add(
        target_name=target_name,
        path=path,
        backend="host_block_device",
        logical_block_size=logical_block_size,
        physical_block_size=physical_block_size,
        rotation_rate=rotation_rate,
        provisioning=provisioning,
        punch_holes=punch_holes,
        direct=direct,
        read_only=read_only,
    )


def _export_add(**fields: object) -> Command:
    return Command("export", "add", _present(**fields))


def export_destroy(target_name: str, number: int) -> Command:
    """Build an `export destroy` request."""
    return Command(
        "export",
        "destroy",
        {"target_name": target_name, "number": number},
    )


def session_list(target_name: str) -> Command:
    """Build a `session list` request.

    The reply lists Normal Sessions only, since a Discovery Session belongs
    to no Target.
    """
    return Command("session", "list", {"target_name": target_name})


def _present(**fields: object) -> Mapping[str, object]:
    return {key: value for [key, value] in fields.items() if value is not None}


def _portal_params(address: str, port: int) -> Mapping[str, object]:
    return {"address": address, "port": port}


def _wire_portal_groups(groups: Optional[PortalGroups]) -> object:
    if groups is None or groups == ALL_PORTALS:
        return groups
    return [
        {
            "tag": group.tag,
            "portals": [
                {"address": portal.address, "port": portal.port}
                for portal in group.portals
            ],
        }
        for group in groups
    ]
