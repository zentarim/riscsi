from __future__ import annotations

from collections.abc import Callable
from typing import NamedTuple

from riscsi_cmd._decode import Fields


class Changed[T](NamedTuple):
    """What a credential operation leaves, and whether it changed anything.

    `changed` is false when the operation found the state it asked for.
    """

    value: T
    changed: bool


def decode_changed[T](
    fields: Fields,
    decode: Callable[[Fields], T],
) -> Changed[T]:
    """Return the value of a reply and its `changed` flag.

    A missing or wrongly typed field raises `ControlError`.
    """
    return Changed(decode(fields), fields.boolean("changed"))
