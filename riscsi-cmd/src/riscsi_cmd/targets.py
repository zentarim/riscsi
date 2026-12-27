from __future__ import annotations

from collections.abc import Sequence
from typing import NamedTuple
from typing import Optional

from riscsi_cmd._decode import Fields
from riscsi_cmd.config import ALL_PORTALS
from riscsi_cmd.config import ANY_INITIATOR
from riscsi_cmd.config import InitiatorAcl
from riscsi_cmd.config import PortalAddress
from riscsi_cmd.config import PortalGroupConfig
from riscsi_cmd.config import PortalGroups


class InitiatorCredential(NamedTuple):
    """The CHAP name an Initiator logs in with; its secret is never shown."""

    initiator_name: str
    chap_name: str


class TargetCredential(NamedTuple):
    """The CHAP name a Target answers mutual CHAP with, without its secret."""

    chap_name: str


class Target(NamedTuple):
    """A Target, as `target show` reports it.

    `initiator_acl` is `any` or the InitiatorNames, `portal_groups` is `all`
    or the groups, and `target_credential` is None when none is set.
    """

    name: str
    max_burst_length: int
    initiator_acl: InitiatorAcl
    initiator_credentials: Sequence[InitiatorCredential]
    target_credential: Optional[TargetCredential]
    immediate_data: bool
    max_io_workers: int
    portal_groups: PortalGroups


def decode_target(fields: Fields) -> Target:
    """Return the Target of a reply.

    A missing or wrongly typed field raises `ControlError`.
    """
    return Target(
        name=fields.text("name"),
        max_burst_length=fields.integer("max_burst_length"),
        initiator_acl=_initiator_acl(fields),
        initiator_credentials=decode_initiator_credentials(fields),
        target_credential=decode_target_credential(fields),
        immediate_data=fields.boolean("immediate_data"),
        max_io_workers=fields.integer("max_io_workers"),
        portal_groups=_portal_groups(fields),
    )


def decode_target_names(fields: Fields) -> Sequence[str]:
    """Return the TargetName of every Target of a `target list` reply.

    A missing or wrongly typed field raises `ControlError`.
    """
    return tuple(target.text("name") for target in fields.tables("targets"))


def decode_initiator_credentials(
    fields: Fields,
) -> Sequence[InitiatorCredential]:
    """Return each Initiator credential of a reply, in the server's order.

    A missing or wrongly typed field raises `ControlError`.
    """
    credentials = fields.table("initiator_credentials")
    return tuple(
        InitiatorCredential(
            initiator,
            credentials.table(initiator).text("chap_name"),
        )
        for initiator in credentials.values
    )


def decode_target_credential(fields: Fields) -> Optional[TargetCredential]:
    """Return the Target credential of a reply, or None if none is set.

    A wrongly typed field raises `ControlError`.
    """
    credential = fields.optional_table("target_credential")
    if credential is None:
        return None
    return TargetCredential(credential.text("chap_name"))


def _initiator_acl(fields: Fields) -> InitiatorAcl:
    value = fields.required("initiator_acl")
    if value == ANY_INITIATOR:
        return ANY_INITIATOR
    if isinstance(value, str):
        raise fields.wrong("initiator_acl", '"any" or an array of strings')
    return fields.texts("initiator_acl")


def _portal_groups(fields: Fields) -> PortalGroups:
    value = fields.required("portal_groups")
    if value == ALL_PORTALS:
        return ALL_PORTALS
    if isinstance(value, str):
        raise fields.wrong("portal_groups", '"all" or an array of objects')
    return tuple(
        PortalGroupConfig(
            group.integer("tag"),
            tuple(
                PortalAddress(portal.text("address"), portal.integer("port"))
                for portal in group.tables("portals")
            ),
        )
        for group in fields.tables("portal_groups")
    )
