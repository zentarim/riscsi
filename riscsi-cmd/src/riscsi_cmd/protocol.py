from __future__ import annotations

import json
from collections.abc import Mapping
from typing import NamedTuple
from typing import Optional

from riscsi_cmd.errors import ControlError

SCHEMA_ID = "riscsi-control/1"


class Command(NamedTuple):
    """One Control message to send: its layer, op and params."""

    layer: str
    op: str
    params: Mapping[str, object]


class ResponseError(NamedTuple):
    """The `error` field of a reply: a machine-readable code and a message."""

    code: str
    message: str


class Response(NamedTuple):
    """One reply from the server, carrying either `ok` or `error`."""

    id: str
    ok: object = None
    error: Optional[ResponseError] = None

    def as_value(self) -> Mapping[str, object]:
        """Return the reply as it is printed, with the keys of `ok` sorted."""
        value: dict[str, object] = {"id": self.id}
        if self.ok is not None:
            value["ok"] = _sort_keys(self.ok)
        if self.error is not None:
            value["error"] = self.error._asdict()
        return value


def encode_hello() -> bytes:
    """Encode the hello line, which names the Control protocol schema id."""
    return _encode_line({"schema": SCHEMA_ID})


def encode_command(command: Command, command_id: str) -> bytes:
    """Encode a command as one JSON line with `command_id` as its id.

    Its params are sorted by key, at every depth.
    """
    return _encode_line(
        {
            "layer": command.layer,
            "op": command.op,
            "id": command_id,
            "params": _sort_keys(command.params),
        }
    )


def decode_hello(payload: bytes) -> str:
    """Return the schema id from the server's hello line.

    Raise `ControlError` if the line is not a hello.
    """
    return _text_field(_decode_object(payload), "schema")


def decode_response(payload: bytes) -> Response:
    """Decode one reply line.

    Raise `ControlError` if the line is not a reply.
    """
    value = _decode_object(payload)
    return Response(
        _text_field(value, "id"),
        _ok_field(value),
        _error_field(value),
    )


def _encode_line(value: Mapping[str, object]) -> bytes:
    line = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return f"{line}\n".encode("utf-8")


def _sort_keys(value: object) -> object:
    if isinstance(value, Mapping):
        return {key: _sort_keys(value[key]) for key in sorted(value)}
    if isinstance(value, list):
        return [_sort_keys(item) for item in value]
    return value


def _decode_object(payload: bytes) -> Mapping[str, object]:
    try:
        value = json.loads(payload.decode("utf-8"))
    except ValueError as error:
        raise ControlError(f"json: {error}") from error
    if not isinstance(value, dict):
        raise ControlError(f"json: expected an object, got {payload!r}")
    return value


def _text_field(value: Mapping[str, object], key: str) -> str:
    try:
        field = value[key]
    except KeyError:
        raise ControlError(f"json: missing field {key}") from None
    if not isinstance(field, str):
        raise ControlError(f"json: field {key} is not a string: {field!r}")
    return field


def _ok_field(value: Mapping[str, object]) -> object:
    try:
        return value["ok"]
    except KeyError:
        return None


def _error_field(value: Mapping[str, object]) -> Optional[ResponseError]:
    try:
        field = value["error"]
    except KeyError:
        return None
    if field is None:
        return None
    if not isinstance(field, dict):
        raise ControlError(f"json: field error is not an object: {field!r}")
    return ResponseError(
        _text_field(field, "code"),
        _text_field(field, "message"),
    )
