from __future__ import annotations

from collections.abc import Sequence
from typing import NamedTuple
from typing import Optional

from riscsi_cmd._decode import Fields
from riscsi_cmd.targets import InitiatorCredential
from riscsi_cmd.targets import TargetCredential
from riscsi_cmd.targets import decode_initiator_credentials
from riscsi_cmd.targets import decode_target_credential


class DiscoveryCredentials(NamedTuple):
    """The daemon-wide CHAP credentials of Discovery logins.

    `target_credential` is None when none is set; no secret is ever shown.
    """

    initiator_credentials: Sequence[InitiatorCredential]
    target_credential: Optional[TargetCredential]


def decode_discovery_credentials(fields: Fields) -> DiscoveryCredentials:
    """Return the Discovery credentials of a reply.

    A missing or wrongly typed field raises `ControlError`.
    """
    return DiscoveryCredentials(
        initiator_credentials=decode_initiator_credentials(fields),
        target_credential=decode_target_credential(fields),
    )
