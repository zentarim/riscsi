from __future__ import annotations

from typing import NamedTuple

from riscsi_cmd._decode import Fields


class DaemonSettings(NamedTuple):
    """The daemon-wide settings, as `daemon show` and `daemon set` answer.

    `login_timeout` is in seconds.
    """

    task_queue_length: int
    max_tcp_connections: int
    max_recv_data_segment_length: int
    login_timeout: int


def decode_daemon_settings(fields: Fields) -> DaemonSettings:
    """Return the daemon settings of a reply.

    A missing or wrongly typed field raises `ControlError`.
    """
    return DaemonSettings(
        task_queue_length=fields.integer("task_queue_length"),
        max_tcp_connections=fields.integer("max_tcp_connections"),
        max_recv_data_segment_length=fields.integer(
            "max_recv_data_segment_length"
        ),
        login_timeout=fields.integer("login_timeout"),
    )
