from __future__ import annotations

from collections.abc import Sequence
from typing import NamedTuple
from typing import Optional
from typing import Union

from riscsi_cmd._decode import Fields


class Registration(NamedTuple):
    """The Reservation key one I_T nexus holds on a LUN.

    `initiator_port` reads `InitiatorName,i,0x<ISID>`; `holder` tells whether
    the nexus is a Reservation holder.
    """

    initiator_port: str
    tpgt: int
    reservation_key: int
    holder: bool


class AdministrativeLun(NamedTuple):
    """LUN 0 of a Target, which holds no Block Device."""

    number: int


class DataLunSummary(NamedTuple):
    """A data LUN, as `lun list` reports it.

    `block_device_name` is None when the LUN holds none; `medium` is `loaded`,
    `ejected`, `lost` or `none`.
    """

    number: int
    block_device_name: Optional[str]
    removable: bool
    medium: str


class DataLun(NamedTuple):
    """A data LUN, as `lun show` reports it, with its Registrations.

    `persistent_reservation` is the type of its Persistent reservation, such
    as `write_exclusive`, or None when it has none.
    """

    target_name: str
    number: int
    block_device_name: Optional[str]
    removable: bool
    medium: str
    prgeneration: int
    persistent_reservation: Optional[str]
    registrations: Sequence[Registration]


type ShownLun = Union[AdministrativeLun, DataLun]


def decode_listed_luns(
    fields: Fields,
) -> tuple[AdministrativeLun, Sequence[DataLunSummary]]:
    """Return the administrative LUN and the data LUNs of a `lun list` reply.

    A reply without exactly one administrative LUN, a missing or wrongly typed
    field, or an unknown `kind` raises `ControlError`.
    """
    administrative: list[AdministrativeLun] = []
    data: list[DataLunSummary] = []
    for lun in fields.tables("luns"):
        if _is_administrative(lun):
            administrative.append(_administrative(lun))
        else:
            data.append(
                DataLunSummary(
                    number=lun.integer("number"),
                    block_device_name=lun.optional_text("block_device_name"),
                    removable=lun.boolean("removable"),
                    medium=lun.text("medium"),
                )
            )
    if len(administrative) != 1:
        raise fields.wrong("luns", "a list with one administrative LUN")
    return administrative[0], tuple(data)


def decode_shown_lun(fields: Fields) -> ShownLun:
    """Return the LUN of a `lun show` reply.

    A missing or wrongly typed field, or an unknown `kind`, raises
    `ControlError`.
    """
    if _is_administrative(fields):
        return _administrative(fields)
    return decode_data_lun(fields)


def decode_data_lun(fields: Fields) -> DataLun:
    """Return the data LUN of a `lun add` or `lun show` reply.

    A missing or wrongly typed field, or a `kind` other than `data`, raises
    `ControlError`.
    """
    if _is_administrative(fields):
        raise fields.wrong("kind", '"data"')
    return DataLun(
        target_name=fields.text("target_name"),
        number=fields.integer("number"),
        block_device_name=fields.optional_text("block_device_name"),
        removable=fields.boolean("removable"),
        medium=fields.text("medium"),
        prgeneration=fields.integer("prgeneration"),
        persistent_reservation=fields.optional_text("persistent_reservation"),
        registrations=tuple(
            Registration(
                initiator_port=registration.text("initiator_port"),
                tpgt=registration.integer("tpgt"),
                reservation_key=registration.integer("reservation_key"),
                holder=registration.boolean("holder"),
            )
            for registration in fields.tables("registrations")
        ),
    )


def _is_administrative(fields: Fields) -> bool:
    match fields.text("kind"):
        case "administrative":
            return True
        case "data":
            return False
        case _:
            raise fields.wrong("kind", '"administrative" or "data"')


def _administrative(fields: Fields) -> AdministrativeLun:
    return AdministrativeLun(fields.integer("number"))
