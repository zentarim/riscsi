from __future__ import annotations

from typing import NamedTuple

from riscsi_cmd._decode import Fields
from riscsi_cmd.block_devices import BlockDevice
from riscsi_cmd.block_devices import decode_block_device
from riscsi_cmd.luns import DataLun
from riscsi_cmd.luns import decode_data_lun


class Export(NamedTuple):
    """An Export: a fixed data LUN and the Block Device that only it binds.

    It unpacks as `[block_device, lun] = export`.
    """

    block_device: BlockDevice
    lun: DataLun


def decode_export(fields: Fields) -> Export:
    """Return the Export of an `export add` reply.

    A missing or wrongly typed field raises `ControlError`.
    """
    return Export(
        block_device=decode_block_device(fields.table("block_device")),
        lun=decode_data_lun(fields.table("lun")),
    )
