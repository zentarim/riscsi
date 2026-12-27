from __future__ import annotations

from collections.abc import Sequence
from typing import NamedTuple
from typing import Optional

from riscsi_cmd._decode import Fields


class BlockDevice(NamedTuple):
    """A Block Device, as `block_device show` reports it.

    `backend` is `raw_file`, `qcow2` or `host_block_device`, and
    `provisioning` is `thin` or `full`; the two cache sizes and
    `guess_backing_format` are None but for QCOW2, and `punch_holes` is None
    for a full one.
    """

    name: str
    path: str
    logical_block_size: int
    physical_block_size: int
    rotation_rate: int
    capacity_bytes: int
    backend: str
    provisioning: str
    direct: bool
    read_only: bool
    lost: bool
    l2_cache_size: Optional[int]
    refcount_cache_size: Optional[int]
    guess_backing_format: Optional[bool]
    punch_holes: Optional[bool]


def decode_block_device(fields: Fields) -> BlockDevice:
    """Return the Block Device of a reply or of a list entry.

    A missing or wrongly typed field raises `ControlError`.
    """
    return BlockDevice(
        name=fields.text("name"),
        path=fields.text("path"),
        logical_block_size=fields.integer("logical_block_size"),
        physical_block_size=fields.integer("physical_block_size"),
        rotation_rate=fields.integer("rotation_rate"),
        capacity_bytes=fields.integer("capacity_bytes"),
        backend=fields.text("backend"),
        provisioning=fields.text("provisioning"),
        direct=fields.boolean("direct"),
        read_only=fields.boolean("read_only"),
        lost=fields.boolean("lost"),
        l2_cache_size=fields.optional_integer("l2_cache_size"),
        refcount_cache_size=fields.optional_integer("refcount_cache_size"),
        guess_backing_format=fields.optional_boolean("guess_backing_format"),
        punch_holes=fields.optional_boolean("punch_holes"),
    )


def decode_block_devices(fields: Fields) -> Sequence[BlockDevice]:
    """Return every Block Device of a `block_device list` reply, in its order.

    A missing or wrongly typed field raises `ControlError`.
    """
    return tuple(
        decode_block_device(device)
        for device in fields.tables("block_devices")
    )
