from __future__ import annotations

from collections.abc import Mapping
from collections.abc import Sequence
from typing import NamedTuple
from typing import Optional

from riscsi_cmd._decode import Fields


class Connection(NamedTuple):
    """One Connection of a Session, as `session list` reports it.

    `peer` and `portal` are None once its socket is gone; times are Unix
    seconds.
    """

    cid: int
    peer: Optional[str]
    portal: Optional[str]
    header_digest: str
    data_digest: str
    max_recv_data_segment_length: int
    initiator_max_recv_data_segment_length: int
    closing: bool
    stat_sn: int
    exp_stat_sn: int
    commands: int
    connected_at: int


class Session(NamedTuple):
    """One live Normal Session of a Target, with its Connections by CID.

    `chap_name` is None for a login with AuthMethod=None; times are Unix
    seconds.
    """

    tsih: int
    initiator_port: str
    tpgt: int
    chap_name: Optional[str]
    ending: bool
    max_connections: int
    max_burst_length: int
    first_burst_length: int
    immediate_data: bool
    iscsi_protocol_level: int
    exp_cmd_sn: int
    max_cmd_sn: int
    commands_in_flight: int
    reinstating: int
    logged_in_at: int
    connections: Sequence[Connection]


def decode_sessions(ok: Mapping[str, object]) -> Sequence[Session]:
    """Return the Sessions of a `session list` reply, in its order.

    A missing or wrongly typed field raises `ControlError`; unknown fields
    are ignored.
    """
    fields = Fields.reply(ok, "session list")
    return tuple(_session(entry) for entry in fields.tables("sessions"))


def _session(fields: Fields) -> Session:
    return Session(
        tsih=fields.integer("tsih"),
        initiator_port=fields.text("initiator_port"),
        tpgt=fields.integer("tpgt"),
        chap_name=fields.optional_text("chap_name"),
        ending=fields.boolean("ending"),
        max_connections=fields.integer("max_connections"),
        max_burst_length=fields.integer("max_burst_length"),
        first_burst_length=fields.integer("first_burst_length"),
        immediate_data=fields.boolean("immediate_data"),
        iscsi_protocol_level=fields.integer("iscsi_protocol_level"),
        exp_cmd_sn=fields.integer("exp_cmd_sn"),
        max_cmd_sn=fields.integer("max_cmd_sn"),
        commands_in_flight=fields.integer("commands_in_flight"),
        reinstating=fields.integer("reinstating"),
        logged_in_at=fields.integer("logged_in_at"),
        connections=tuple(
            _connection(connection)
            for connection in fields.tables("connections")
        ),
    )


def _connection(fields: Fields) -> Connection:
    return Connection(
        cid=fields.integer("cid"),
        peer=fields.optional_text("peer"),
        portal=fields.optional_text("portal"),
        header_digest=fields.text("header_digest"),
        data_digest=fields.text("data_digest"),
        max_recv_data_segment_length=fields.integer(
            "max_recv_data_segment_length"
        ),
        initiator_max_recv_data_segment_length=fields.integer(
            "initiator_max_recv_data_segment_length"
        ),
        closing=fields.boolean("closing"),
        stat_sn=fields.integer("stat_sn"),
        exp_stat_sn=fields.integer("exp_stat_sn"),
        commands=fields.integer("commands"),
        connected_at=fields.integer("connected_at"),
    )
