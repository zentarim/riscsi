from __future__ import annotations

from collections.abc import Sequence
from typing import NamedTuple
from typing import Optional

from riscsi_cmd._decode import Fields


class NetworkPortal(NamedTuple):
    """A Network Portal the daemon listens on.

    `interface_name` is None when the portal is bound to no network interface,
    a `tcp_keepalive_idle` of 0 means TCP keepalive is off, and a
    `nop_idle_interval` of 0 means no NOP-In pings.
    """

    address: str
    port: int
    interface_name: Optional[str]
    tcp_keepalive_idle: int
    tcp_keepalive_interval: int
    tcp_keepalive_count: int
    tcp_user_timeout: int
    nop_idle_interval: int
    nop_response_timeout: int


def decode_network_portal(fields: Fields) -> NetworkPortal:
    """Return the Network Portal of a reply or of a list entry.

    A missing or wrongly typed field raises `ControlError`.
    """
    return NetworkPortal(
        address=fields.text("address"),
        port=fields.integer("port"),
        interface_name=fields.optional_text("interface_name"),
        tcp_keepalive_idle=fields.integer("tcp_keepalive_idle"),
        tcp_keepalive_interval=fields.integer("tcp_keepalive_interval"),
        tcp_keepalive_count=fields.integer("tcp_keepalive_count"),
        tcp_user_timeout=fields.integer("tcp_user_timeout"),
        nop_idle_interval=fields.integer("nop_idle_interval"),
        nop_response_timeout=fields.integer("nop_response_timeout"),
    )


def decode_network_portals(fields: Fields) -> Sequence[NetworkPortal]:
    """Return every Network Portal of a `portal list` reply, in its order.

    A missing or wrongly typed field raises `ControlError`.
    """
    return tuple(
        decode_network_portal(portal) for portal in fields.tables("portals")
    )
