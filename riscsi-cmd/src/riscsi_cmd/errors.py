from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from riscsi_cmd.protocol import Response


class Error(Exception):
    """The base of every error riscsi-cmd raises."""


class ConfigError(Error):
    """A Config document that cannot be read, parsed or merged."""

    def __init__(self, detail: object):
        super().__init__(f"config: {detail}")


class ControlError(Error):
    """A Control endpoint that fails, or a reply that breaks the protocol."""

    def __init__(self, detail: object):
        super().__init__(f"control: {detail}")


class OutputError(Error):
    """A value that the chosen Show output format cannot render."""

    def __init__(self, detail: object):
        super().__init__(f"output: {detail}")


class Refused(Error):
    """A request the server answered with an error.

    `code` and `message` are the error's fields, and `response` is the whole reply.
    """

    def __init__(self, response: Response):
        if response.error is None:
            raise ValueError(f"response {response.id} is not an error")
        super().__init__(f"{response.error.code}: {response.error.message}")
        self.response = response
        self.code = response.error.code
        self.message = response.error.message


class AlreadyExists(Refused):
    """A refusal with code `already_exists`: the object is already there."""


class NotFound(Refused):
    """A refusal with code `not_found`: the server holds no such object."""


class Busy(Refused):
    """A refusal with code `busy`: the object is in use and cannot change now."""


_REFUSALS: Mapping[str, type[Refused]] = {
    "already_exists": AlreadyExists,
    "not_found": NotFound,
    "busy": Busy,
}


def refusal(response: Response) -> Refused:
    """Return the `Refused` subclass that matches an error reply's code.

    Raise `ValueError` if the reply is not an error.
    """
    if response.error is None:
        raise ValueError(f"response {response.id} is not an error")
    try:
        refused = _REFUSALS[response.error.code]
    except KeyError:
        return Refused(response)
    return refused(response)
