from __future__ import annotations

from collections.abc import Mapping
from collections.abc import Sequence
from typing import NamedTuple
from typing import Optional

from riscsi_cmd.errors import ControlError


class Fields(NamedTuple):
    """An object of a Control reply, read one typed field at a time.

    A missing or wrongly typed field raises `ControlError` that names the
    operation and the field's path from the `ok` object.
    """

    values: Mapping[str, object]
    path: str
    operation: str

    @classmethod
    def reply(cls, ok: Mapping[str, object], operation: str) -> Fields:
        """Return the `ok` object of a reply to `operation`, as `lun show`."""
        return cls(ok, "", operation)

    def required(self, key: str) -> object:
        """Return a field as sent; raise `ControlError` if missing or null."""
        value = self.optional(key)
        if value is None:
            raise ControlError(f"{self.operation}: {self.at(key)} is missing")
        return value

    def optional(self, key: str) -> object:
        """Return a field as sent, or None if it is missing or `null`."""
        try:
            return self.values[key]
        except KeyError:
            return None

    def at(self, key: str) -> str:
        """Return the path of a field of this object."""
        if len(self.path) == 0:
            return key
        return f"{self.path}.{key}"

    def wrong(self, key: str, kind: str) -> ControlError:
        """Return the error for a field that is not of `kind`."""
        return ControlError(f"{self.operation}: {self.at(key)} is not {kind}")

    def integer(self, key: str) -> int:
        """Return an integer field, never a boolean."""
        return self._integer(key, self.required(key))

    def optional_integer(self, key: str) -> Optional[int]:
        """Return an integer field, or None if it is missing or `null`."""
        value = self.optional(key)
        if value is None:
            return None
        return self._integer(key, value)

    def boolean(self, key: str) -> bool:
        """Return a boolean field."""
        value = self.required(key)
        if not isinstance(value, bool):
            raise self.wrong(key, "a boolean")
        return value

    def optional_boolean(self, key: str) -> Optional[bool]:
        """Return a boolean field, or None if it is missing or `null`."""
        value = self.optional(key)
        if value is None:
            return None
        if not isinstance(value, bool):
            raise self.wrong(key, "a boolean")
        return value

    def text(self, key: str) -> str:
        """Return a string field."""
        return self._text(key, self.required(key))

    def optional_text(self, key: str) -> Optional[str]:
        """Return a string field, or None if it is missing or `null`."""
        value = self.optional(key)
        if value is None:
            return None
        return self._text(key, value)

    def table(self, key: str) -> Fields:
        """Return an object field, read as its own `Fields`."""
        return self._table(key, self.required(key))

    def optional_table(self, key: str) -> Optional[Fields]:
        """Return an object field, or None if it is missing or `null`."""
        value = self.optional(key)
        if value is None:
            return None
        return self._table(key, value)

    def tables(self, key: str) -> Sequence[Fields]:
        """Return each object of an array field, in its order."""
        return tuple(
            Fields(item, f"{self.at(key)}[{index}]", self.operation)
            for [index, item] in enumerate(
                self._items(key, Mapping, "an array of objects")
            )
        )

    def texts(self, key: str) -> Sequence[str]:
        """Return each string of an array field, in its order."""
        return tuple(self._items(key, str, "an array of strings"))

    def _integer(self, key: str, value: object) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise self.wrong(key, "an integer")
        return value

    def _text(self, key: str, value: object) -> str:
        if not isinstance(value, str):
            raise self.wrong(key, "a string")
        return value

    def _table(self, key: str, value: object) -> Fields:
        if not isinstance(value, Mapping):
            raise self.wrong(key, "an object")
        return Fields(value, self.at(key), self.operation)

    def _items(self, key: str, item_type: type, kind: str) -> list:
        value = self.required(key)
        if not isinstance(value, list):
            raise self.wrong(key, "an array")
        if not all(isinstance(item, item_type) for item in value):
            raise self.wrong(key, kind)
        return value
