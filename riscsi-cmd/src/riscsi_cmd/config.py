from __future__ import annotations

import errno
import ipaddress
import logging
import os
import stat
import sys
import tomllib
from collections.abc import Callable
from collections.abc import Mapping
from collections.abc import Sequence
from pathlib import Path
from typing import Literal
from typing import NamedTuple
from typing import Optional
from typing import Union
from typing import get_args

from riscsi_cmd.errors import ConfigError

DEFAULT_TASK_QUEUE_LENGTH = 32
DEFAULT_MAX_TCP_CONNECTIONS = 16
DEFAULT_MAX_RECV_DATA_SEGMENT_LENGTH = 262_144
DEFAULT_LOGIN_TIMEOUT = 10
DEFAULT_NOP_IDLE_INTERVAL_SECS = 0
DEFAULT_NOP_RESPONSE_TIMEOUT_SECS = 30
DEFAULT_TCP_KEEPALIVE_IDLE = 7200
DEFAULT_TCP_KEEPALIVE_INTERVAL = 75
DEFAULT_TCP_KEEPALIVE_COUNT = 9
DEFAULT_TCP_USER_TIMEOUT = 0
MAX_TCP_KEEPALIVE_SECS = 32_767
MAX_TCP_KEEPALIVE_COUNT = 127
MAX_TCP_USER_TIMEOUT = 2_147_483
ANY_INITIATOR = "any"
ALL_PORTALS = "all"
PROVISIONING = ("thin", "full")

_LOG = logging.getLogger(__name__)

_U64_MAX = (1 << 64) - 1
_U32_MAX = (1 << 32) - 1
_U16_MAX = (1 << 16) - 1

_SECRET_LENGTHS = range(12, 256)
_ACL_ENTRY_KEYS = frozenset({"initiator_name", "chap_name", "chap_secret"})
_CREDENTIAL_KEYS = frozenset({"chap_name", "chap_secret"})
_PORTAL_GROUP_KEYS = frozenset({"tag", "portals"})

type _Check[T] = Callable[[object, str], T]
type InitiatorAcl = Union[str, tuple[str, ...]]
type Backend = Literal["raw_file", "qcow2", "host_block_device"]

BACKENDS: tuple[Backend, ...] = get_args(Backend.__value__)


class PortalAddress(NamedTuple):
    """A Network Portal's IP address and TCP port, in a Portal Group."""

    address: str
    port: int

    def shown(self) -> str:
        """Return ADDRESS:PORT, with an IPv6 address in brackets."""
        if ":" in self.address:
            return f"[{self.address}]:{self.port}"
        return f"{self.address}:{self.port}"


class PortalGroupConfig(NamedTuple):
    """A Portal Group of a Target: its tag and its Network Portals."""

    tag: int
    portals: tuple[PortalAddress, ...]

    def shown(self) -> Mapping[str, object]:
        """Return the group as a Config document writes it."""
        return {
            "tag": self.tag,
            "portals": [portal.shown() for portal in self.portals],
        }


type PortalGroups = Union[str, tuple[PortalGroupConfig, ...]]


def portal_address(text: str) -> PortalAddress:
    """Parse ADDRESS[:PORT], with an IPv6 address in brackets.

    The port is 3260 if none is given; raise `ValueError` if the text is not
    a portal.
    """
    if text.startswith("["):
        [address, bracket, rest] = text[1:].partition("]")
        if bracket == "" or (rest != "" and not rest.startswith(":")):
            raise ValueError(f"portal {text!r} is not ADDRESS[:PORT]")
        port_text = rest[1:]
    else:
        try:
            ipaddress.ip_address(text)
        except ValueError:
            [address, colon, port_text] = text.rpartition(":")
            if colon == "":
                raise ValueError(f"portal {text!r} is not ADDRESS[:PORT]") from None
        else:
            [address, port_text] = [text, ""]
    try:
        ipaddress.ip_address(address)
    except ValueError:
        raise ValueError(f"portal {text!r} has no IP address") from None
    if port_text == "":
        return PortalAddress(address, 3260)
    if not port_text.isdigit() or not 1 <= int(port_text) <= _U16_MAX:
        raise ValueError(f"portal {text!r} has no port in 1..={_U16_MAX}")
    return PortalAddress(address, int(port_text))


class CredentialConfig(NamedTuple):
    """A CHAP secret and, if given, its CHAP name.

    Neither its repr nor `shown` reveals the secret.
    """

    chap_secret: str
    chap_name: Optional[str] = None

    def __repr__(self) -> str:
        return f"CredentialConfig(chap_name={self.chap_name!r})"

    def shown(self) -> Mapping[str, object]:
        """Return the credential with `chap = true` in place of its secret."""
        if self.chap_name is None:
            return {"chap": True}
        return {"chap_name": self.chap_name, "chap": True}


class DaemonConfig(NamedTuple):
    """The `[daemon]` table: the daemon-wide settings, None where left out."""

    task_queue_length: Optional[int] = None
    max_tcp_connections: Optional[int] = None
    max_recv_data_segment_length: Optional[int] = None
    login_timeout: Optional[int] = None

    def with_resolved_caps(self) -> DaemonConfig:
        """Return a copy with every setting left out set to its default."""
        return DaemonConfig(
            *self.target_caps_or_default(),
            _or_default(self.login_timeout, DEFAULT_LOGIN_TIMEOUT),
        )

    def target_caps_or_default(self) -> tuple[int, int, int]:
        """Return the three settings that cap each Target, or their defaults.

        They are the task queue length, TCP connections and MRDSL, in order.
        """
        queue_length = _or_default(self.task_queue_length, DEFAULT_TASK_QUEUE_LENGTH)
        connections = _or_default(self.max_tcp_connections, DEFAULT_MAX_TCP_CONNECTIONS)
        segment = _or_default(
            self.max_recv_data_segment_length,
            DEFAULT_MAX_RECV_DATA_SEGMENT_LENGTH,
        )
        return queue_length, connections, segment


class PortalConfig(NamedTuple):
    """A `[[portal]]` table: a Network Portal.

    Config merge removes the portal if `operational` is false.
    """

    address: str
    port: int = 3260
    operational: bool = True
    interface_name: Optional[str] = None
    tcp_keepalive_idle: Optional[int] = None
    tcp_keepalive_interval: Optional[int] = None
    tcp_keepalive_count: Optional[int] = None
    tcp_user_timeout: Optional[int] = None
    nop_idle_interval: Optional[int] = None
    nop_response_timeout: Optional[int] = None

    def settings(self) -> Mapping[str, int]:
        """Return the TCP and NOP-In settings the table names, by key.

        A key the table leaves out is not in the result.
        """
        values = {field: getattr(self, field) for field in PORTAL_SETTING_FIELDS}
        return {
            field: value
            for [field, value] in values.items()
            if value is not None
        }


PORTAL_SETTING_FIELDS = (
    "tcp_keepalive_idle",
    "tcp_keepalive_interval",
    "tcp_keepalive_count",
    "tcp_user_timeout",
    "nop_idle_interval",
    "nop_response_timeout",
)


class BlockDeviceConfig(NamedTuple):
    """A `[[block_device]]` table: a Block Device, None where left out."""

    name: str
    path: str
    logical_block_size: Optional[int] = None
    physical_block_size: Optional[int] = None
    rotation_rate: Optional[int] = None
    provisioning: Optional[str] = None
    direct: Optional[bool] = None
    l2_cache_size: Optional[int] = None
    refcount_cache_size: Optional[int] = None
    read_only: Optional[bool] = None
    backend: Optional[Backend] = None
    guess_backing_format: Optional[bool] = None
    punch_holes: Optional[bool] = None


class TargetConfig(NamedTuple):
    """A `[[target]]` table: a Target, None where left out."""

    name: str
    max_burst_length: Optional[int] = None
    initiator_acl: Optional[InitiatorAcl] = None
    immediate_data: Optional[bool] = None
    max_io_workers: Optional[int] = None
    initiator_credentials: Optional[Mapping[str, CredentialConfig]] = None
    target_credential: Optional[CredentialConfig] = None
    portal_groups: Optional[PortalGroups] = None

    def shown(self) -> Mapping[str, object]:
        """Return the Target in Config document form, without secrets."""
        value = dict(_present(self))
        value.pop("initiator_credentials", None)
        if self.initiator_acl is not None and self.initiator_acl != ANY_INITIATOR:
            value["initiator_acl"] = [
                _shown_acl_entry(name, self.initiator_credentials)
                for name in self.initiator_acl
            ]
        if self.portal_groups is not None and self.portal_groups != ALL_PORTALS:
            value["portal_groups"] = [
                group.shown() for group in self.portal_groups
            ]
        if self.target_credential is not None:
            value["target_credential"] = self.target_credential.shown()
        return value

    def holds_secret(self) -> bool:
        """Return whether the Target holds any CHAP secret."""
        credentials = self.initiator_credentials
        return self.target_credential is not None or (
            credentials is not None and len(credentials) > 0
        )



class DiscoveryConfig(NamedTuple):
    """The `[discovery]` table: the CHAP credentials of Discovery logins."""

    initiator_credentials: Optional[Mapping[str, CredentialConfig]] = None
    target_credential: Optional[CredentialConfig] = None

    def shown(self) -> Mapping[str, object]:
        """Return the table as a Config document writes it, without secrets."""
        value: dict[str, object] = {}
        if self.initiator_credentials is not None:
            value["initiator_credentials"] = [
                {"initiator_name": name, **credential.shown()}
                for [name, credential] in self.initiator_credentials.items()
            ]
        if self.target_credential is not None:
            value["target_credential"] = self.target_credential.shown()
        return value

    def holds_secret(self) -> bool:
        """Return whether the table holds any CHAP secret."""
        credentials = self.initiator_credentials
        return self.target_credential is not None or (
            credentials is not None and len(credentials) > 0
        )


class LunConfig(NamedTuple):
    """A `[[lun]]` table: a LUN of a Target, None where left out."""

    target_name: str
    number: int
    block_device_name: Optional[str] = None
    removable: Optional[bool] = None


class DesiredConfig(NamedTuple):
    """A whole Config document, or several stacked into one."""

    daemon: DaemonConfig = DaemonConfig()
    portal: Sequence[PortalConfig] = ()
    block_device: Sequence[BlockDeviceConfig] = ()
    target: Sequence[TargetConfig] = ()
    lun: Sequence[LunConfig] = ()
    discovery: DiscoveryConfig = DiscoveryConfig()

    def as_value(self) -> Mapping[str, object]:
        """Return the document as `daemon config show` prints it.

        No CHAP secret is in it.
        """
        value: dict[str, object] = {
            "daemon": _present(self.daemon),
            "portal": [_present(item) for item in self.portal],
            "block_device": [_present(item) for item in self.block_device],
            "target": [item.shown() for item in self.target],
            "lun": [_present(item) for item in self.lun],
        }
        discovery = self.discovery.shown()
        if len(discovery) > 0:
            value["discovery"] = discovery
        return value

    def holds_secret(self) -> bool:
        """Return whether the document holds any CHAP secret."""
        return self.discovery.holds_secret() or any(
            target.holds_secret() for target in self.target
        )


_TABLE_KEYS: Mapping[str, frozenset[str]] = {
    "daemon": frozenset(DaemonConfig._fields),
    "portal": frozenset(PortalConfig._fields),
    "block_device": frozenset(BlockDeviceConfig._fields),
    "target": frozenset(TargetConfig._fields) - {"initiator_credentials"},
    "lun": frozenset(LunConfig._fields),
    "discovery": frozenset(DiscoveryConfig._fields),
}


def parse_config_document(text: str) -> DesiredConfig:
    """Parse the text of one Config document.

    Raise `ConfigError` for bad TOML, an unknown key, or a value it refuses.
    """
    try:
        document = tomllib.loads(text.removeprefix("\ufeff"))
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(f"toml: {error}") from error
    _reject_unknown(document)
    config = DesiredConfig(
        _parse_daemon(_section(document, "daemon")),
        tuple(_parse_portal(table) for table in _sections(document, "portal")),
        tuple(
            _parse_block_device(table)
            for table in _sections(document, "block_device")
        ),
        tuple(_parse_target(table) for table in _sections(document, "target")),
        tuple(_parse_lun(table) for table in _sections(document, "lun")),
        _parse_discovery(_section(document, "discovery")),
    )
    return config


def load_config_paths(paths: Sequence[str]) -> DesiredConfig:
    """Read and stack Config documents: files, Config directories, or `-`.

    Log a warning for each entry a Config directory skips, and raise
    `ConfigError` if a document is bad, or if one that others may read holds
    a CHAP secret.
    """
    if len(paths) == 0:
        raise ConfigError("no config paths provided")
    stacked = DesiredConfig()
    for path in _config_sources(paths):
        [text, shared] = _read_config_source(path)
        document = parse_config_document(text)
        if shared and document.holds_secret():
            raise ConfigError(
                f"{path} holds a CHAP secret and others may read it: "
                f"chmod go= {path}"
            )
        stacked = stack_config_documents(stacked, document)
    _check_distinct_secrets(stacked)
    return stacked


def _check_distinct_secrets(config: DesiredConfig) -> None:
    initiator_holders: dict[str, str] = {}
    for target in config.target:
        for [name, credential] in _items(target.initiator_credentials):
            initiator_holders.setdefault(
                credential.chap_secret,
                f"the Initiator credential of {name} on target {target.name}",
            )
    for [name, credential] in _items(config.discovery.initiator_credentials):
        initiator_holders.setdefault(
            credential.chap_secret,
            f"the Discovery credential of {name}",
        )
    target_holders = (
        *(
            (target.target_credential, f"the Target credential of target {target.name}")
            for target in config.target
        ),
        (config.discovery.target_credential, "the Discovery Target credential"),
    )
    for [credential, holder] in target_holders:
        if credential is None:
            continue
        try:
            initiator_holder = initiator_holders[credential.chap_secret]
        except KeyError:
            continue
        raise ConfigError(
            f"an Initiator secret and a Target secret must differ: "
            f"{initiator_holder} and {holder} hold the same one"
        )


def _items(
    credentials: Optional[Mapping[str, CredentialConfig]],
) -> Sequence[tuple[str, CredentialConfig]]:
    if credentials is None:
        return ()
    return tuple(credentials.items())


def stack_config_documents(
    earlier: DesiredConfig,
    later: DesiredConfig,
) -> DesiredConfig:
    """Stack `later` on `earlier`: a later object wins for the same key.

    A Target and the `[daemon]` and `[discovery]` tables stack field by field.
    """
    return DesiredConfig(
        _stack_fields(earlier.daemon, later.daemon),
        _stack_by_key(
            earlier.portal,
            later.portal,
            lambda item: (item.address, item.port),
        ),
        _stack_by_key(
            earlier.block_device,
            later.block_device,
            lambda item: item.name,
        ),
        _stack_by_key(
            earlier.target,
            later.target,
            lambda item: item.name,
            _stack_fields,
        ),
        _stack_by_key(
            earlier.lun,
            later.lun,
            lambda item: (item.target_name, item.number),
        ),
        _stack_fields(earlier.discovery, later.discovery),
    )


def _config_sources(paths: Sequence[str]) -> Sequence[str]:
    sources: list[str] = []
    for path in paths:
        if path == "-":
            sources.append(path)
            continue
        sources.extend(_directory_documents(path))
    return tuple(sources)


def _directory_documents(path: str) -> Sequence[str]:
    try:
        with os.scandir(path) as listing:
            entries = sorted(
                listing,
                key=lambda entry: os.fsencode(entry.name),
            )
    except (NotADirectoryError, FileNotFoundError):
        return (path,)
    except OSError as error:
        raise ConfigError(f"io: {error}") from error
    try:
        return tuple(entry.path for entry in entries if _is_document(entry))
    except OSError as error:
        raise ConfigError(f"io: {error}") from error


def _is_document(entry: os.DirEntry[str]) -> bool:
    if entry.name.startswith("."):
        return False
    mode = _followed_mode(entry)
    if mode is not None and stat.S_ISDIR(mode):
        return False
    if not entry.name.endswith(".toml"):
        reason = "a Config directory reads only .toml files"
    elif mode is None:
        reason = "a broken symbolic link"
    elif stat.S_ISREG(mode):
        return True
    else:
        reason = "not a regular file"
    _LOG.warning("skipped %s: %s", entry.path, reason)
    return False


def _followed_mode(entry: os.DirEntry[str]) -> Optional[int]:
    try:
        return entry.stat().st_mode
    except OSError as error:
        if error.errno not in (errno.ENOENT, errno.ELOOP):
            raise
        return None


def _read_config_source(path: str) -> tuple[str, bool]:
    shared = False
    try:
        if path == "-":
            data = sys.stdin.buffer.read()
        else:
            with Path(path).open("rb") as document:
                shared = os.fstat(document.fileno()).st_mode & 0o077 != 0
                data = document.read()
    except OSError as error:
        raise ConfigError(f"io: {error}") from error
    try:
        return data.decode("utf-8"), shared
    except UnicodeDecodeError as error:
        raise ConfigError(f"io: {path} is not valid UTF-8: {error}") from error


def _or_default(value: Optional[int], default: int) -> int:
    return default if value is None else value


def _present(item: NamedTuple) -> Mapping[str, object]:
    return {
        key: value
        for [key, value] in item._asdict().items()
        if value is not None
    }


def _stack_fields[T: NamedTuple](earlier: T, later: T) -> T:
    return type(earlier)(
        *(
            kept if replacement is None else replacement
            for [kept, replacement] in zip(earlier, later)
        )
    )


def _stack_by_key[T](
    earlier: Sequence[T],
    later: Sequence[T],
    key: Callable[[T], object],
    combine: Callable[[T, T], T] = lambda _kept, replacement: replacement,
) -> Sequence[T]:
    stacked = list(earlier)
    for item in later:
        matches = [
            index
            for [index, entry] in enumerate(stacked)
            if key(entry) == key(item)
        ]
        if len(matches) == 0:
            stacked.append(item)
            continue
        [first, *_] = matches
        stacked[first] = combine(stacked[first], item)
    return tuple(stacked)


def _reject_unknown(document: Mapping[str, object]):
    unknown: list[str] = []
    for [name, value] in document.items():
        try:
            keys = _TABLE_KEYS[name]
        except KeyError:
            unknown.append(f"toml: {name} is not a table")
            continue
        tables = value if isinstance(value, list) else (value,)
        unknown.extend(
            f"toml: {name}.{key} is not a key of {name}"
            for table in tables
            if isinstance(table, dict)
            for key in table
            if key not in keys
        )
    if len(unknown) > 0:
        raise ConfigError("\n".join(unknown))


def _section(document: Mapping[str, object], key: str) -> Mapping[str, object]:
    try:
        table = document[key]
    except KeyError:
        return {}
    if not isinstance(table, dict):
        raise ConfigError(f"toml: {key} is not a table: {table!r}")
    return table


def _sections(
    document: Mapping[str, object],
    key: str,
) -> Sequence[Mapping[str, object]]:
    try:
        tables = document[key]
    except KeyError:
        return ()
    if not isinstance(tables, list):
        raise ConfigError(f"toml: {key} is not an array of tables: {tables!r}")
    for table in tables:
        if not isinstance(table, dict):
            raise ConfigError(f"toml: {key} entry is not a table: {table!r}")
    return tables


def _parse_daemon(table: Mapping[str, object]) -> DaemonConfig:
    unsigned = _unsigned(_U64_MAX)
    return DaemonConfig(
        _optional(table, "task_queue_length", unsigned, "daemon"),
        _optional(table, "max_tcp_connections", unsigned, "daemon"),
        _optional(table, "max_recv_data_segment_length", unsigned, "daemon"),
        _optional(table, "login_timeout", unsigned, "daemon"),
    )


def _parse_portal(table: Mapping[str, object]) -> PortalConfig:
    return PortalConfig(
        _required(table, "address", _string, "portal"),
        _optional(table, "port", _unsigned(_U16_MAX), "portal", 3260),
        _optional(table, "operational", _boolean, "portal", True),
        _optional(table, "interface_name", _string, "portal"),
        _optional(
            table,
            "tcp_keepalive_idle",
            _in_range(0, MAX_TCP_KEEPALIVE_SECS),
            "portal",
        ),
        _optional(
            table,
            "tcp_keepalive_interval",
            _in_range(1, MAX_TCP_KEEPALIVE_SECS),
            "portal",
        ),
        _optional(
            table,
            "tcp_keepalive_count",
            _in_range(1, MAX_TCP_KEEPALIVE_COUNT),
            "portal",
        ),
        _optional(
            table,
            "tcp_user_timeout",
            _in_range(0, MAX_TCP_USER_TIMEOUT),
            "portal",
        ),
        _optional(table, "nop_idle_interval", _unsigned(_U64_MAX), "portal"),
        _optional(
            table,
            "nop_response_timeout",
            _in_range(1, _U64_MAX),
            "portal",
        ),
    )


def _parse_block_device(table: Mapping[str, object]) -> BlockDeviceConfig:
    device = BlockDeviceConfig(
        _required(table, "name", _string, "block_device"),
        _required(table, "path", _string, "block_device"),
        _optional(
            table,
            "logical_block_size",
            _unsigned(_U32_MAX),
            "block_device",
        ),
        _optional(
            table,
            "physical_block_size",
            _unsigned(_U64_MAX),
            "block_device",
        ),
        _optional(
            table,
            "rotation_rate",
            _unsigned(_U16_MAX),
            "block_device",
        ),
        _optional(table, "provisioning", _provisioning, "block_device"),
        _optional(table, "direct", _boolean, "block_device"),
        _optional(
            table,
            "l2_cache_size",
            _unsigned(_U64_MAX),
            "block_device",
        ),
        _optional(
            table,
            "refcount_cache_size",
            _unsigned(_U64_MAX),
            "block_device",
        ),
        _optional(table, "read_only", _boolean, "block_device"),
        _optional(table, "backend", _backend, "block_device"),
        _optional(table, "guess_backing_format", _boolean, "block_device"),
        _optional(table, "punch_holes", _boolean, "block_device"),
    )
    if device.backend == "qcow2":
        return device
    for [field, value] in (
        ("l2_cache_size", device.l2_cache_size),
        ("refcount_cache_size", device.refcount_cache_size),
        ("guess_backing_format", device.guess_backing_format),
    ):
        if value is not None:
            raise ConfigError(
                f"toml: block_device {device.name!r} sets {field}, "
                f"which needs backend = \"qcow2\""
            )
    return device


def _parse_target(table: Mapping[str, object]) -> TargetConfig:
    acl = _optional(table, "initiator_acl", _acl_entries, "target")
    [names, credentials] = (None, None) if acl is None else acl
    return TargetConfig(
        _required(table, "name", _string, "target"),
        _optional(table, "max_burst_length", _unsigned(_U32_MAX), "target"),
        names,
        _optional(table, "immediate_data", _boolean, "target"),
        _optional(table, "max_io_workers", _unsigned(_U32_MAX), "target"),
        credentials,
        _optional(table, "target_credential", _target_credential, "target"),
        _optional(table, "portal_groups", _portal_groups, "target"),
    )


def _parse_lun(table: Mapping[str, object]) -> LunConfig:
    return LunConfig(
        _required(table, "target_name", _string, "lun"),
        _required(table, "number", _unsigned(_U16_MAX), "lun"),
        _optional(table, "block_device_name", _string, "lun"),
        _optional(table, "removable", _boolean, "lun"),
    )


def _parse_discovery(table: Mapping[str, object]) -> DiscoveryConfig:
    return DiscoveryConfig(
        _optional(
            table,
            "initiator_credentials",
            _discovery_credentials,
            "discovery",
        ),
        _optional(
            table,
            "target_credential",
            _discovery_target_credential,
            "discovery",
        ),
    )


def _discovery_credentials(
    value: object,
    field: str,
) -> Mapping[str, CredentialConfig]:
    if not isinstance(value, list):
        raise ConfigError(f"toml: {field} is not a list of tables")
    credentials: dict[str, CredentialConfig] = {}
    for entry in value:
        if not isinstance(entry, dict):
            raise ConfigError(f"toml: {field} entry is not a table: {entry!r}")
        name = _required(entry, "initiator_name", _string, field)
        _reject_keys(entry, _ACL_ENTRY_KEYS, f"{field} entry {name}")
        if name in credentials:
            raise ConfigError(f"toml: {field} lists {name} twice")
        credentials[name] = _credential(entry, f"{field} entry {name}")
    return credentials


def _discovery_target_credential(value: object, field: str) -> CredentialConfig:
    credential = _target_credential(value, field)
    if credential.chap_name is None:
        raise ConfigError(f"toml: {field}: missing field chap_name")
    return credential


def _required[T](
    table: Mapping[str, object],
    key: str,
    check: _Check[T],
    section: str,
) -> T:
    try:
        value = table[key]
    except KeyError:
        raise ConfigError(f"toml: {section}: missing field {key}") from None
    return check(value, f"{section}.{key}")


def _optional[T](
    table: Mapping[str, object],
    key: str,
    check: _Check[T],
    section: str,
    default: Optional[T] = None,
) -> Optional[T]:
    try:
        value = table[key]
    except KeyError:
        return default
    return check(value, f"{section}.{key}")


def _string(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"toml: {field} is not a string: {value!r}")
    return value


def _boolean(value: object, field: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"toml: {field} is not a boolean: {value!r}")
    return value


def _provisioning(value: object, field: str) -> str:
    text = _string(value, field)
    if text not in PROVISIONING:
        raise ConfigError(f"toml: {field} is neither thin nor full: {text!r}")
    return text


def _backend(value: object, field: str) -> Backend:
    text = _string(value, field)
    for backend in BACKENDS:
        if text == backend:
            return backend
    raise ConfigError(
        f"toml: {field} is not raw_file, qcow2 or host_block_device: "
        f"{text!r}"
    )


def _acl_entries(
    value: object,
    field: str,
) -> tuple[InitiatorAcl, Mapping[str, CredentialConfig]]:
    if value == ANY_INITIATOR:
        return ANY_INITIATOR, {}
    if not isinstance(value, list):
        shown = "a table" if isinstance(value, dict) else repr(value)
        raise ConfigError(
            f'toml: {field} is neither "any" nor a list of names and '
            f"tables: {shown}"
        )
    names: list[str] = []
    credentials: dict[str, CredentialConfig] = {}
    for entry in value:
        if isinstance(entry, str):
            names.append(entry)
            continue
        if not isinstance(entry, dict):
            raise ConfigError(
                f'toml: {field} is neither "any" nor a list of names and '
                f"tables: entry {entry!r}"
            )
        name = _required(entry, "initiator_name", _string, field)
        _reject_keys(entry, _ACL_ENTRY_KEYS, f"{field} entry {name}")
        names.append(name)
        if "chap_secret" not in entry:
            if "chap_name" in entry:
                raise ConfigError(
                    f"toml: {field} entry {name}: chap_name needs chap_secret"
                )
            continue
        credentials[name] = _credential(entry, f"{field} entry {name}")
    return tuple(names), credentials


def _portal_groups(value: object, field: str) -> PortalGroups:
    if value == ALL_PORTALS:
        return ALL_PORTALS
    if not isinstance(value, list):
        raise ConfigError(
            f'toml: {field} is neither "all" nor a list of tables: {value!r}'
        )
    groups: list[PortalGroupConfig] = []
    for entry in value:
        if not isinstance(entry, dict):
            raise ConfigError(f"toml: {field} entry is not a table: {entry!r}")
        _reject_keys(entry, _PORTAL_GROUP_KEYS, f"{field} entry")
        tag = _required(entry, "tag", _unsigned(_U16_MAX), field)
        portals = _required(entry, "portals", _portal_list, f"{field} entry {tag}")
        groups.append(PortalGroupConfig(tag, portals))
    return tuple(groups)


def _portal_list(value: object, field: str) -> tuple[PortalAddress, ...]:
    if not isinstance(value, list):
        raise ConfigError(f"toml: {field} is not a list of portals: {value!r}")
    portals: list[PortalAddress] = []
    for entry in value:
        try:
            portals.append(portal_address(_string(entry, field)))
        except ValueError as error:
            raise ConfigError(f"toml: {field}: {error}") from None
    return tuple(portals)


def _target_credential(value: object, field: str) -> CredentialConfig:
    if not isinstance(value, dict):
        raise ConfigError(f"toml: {field} is not a table")
    _reject_keys(value, _CREDENTIAL_KEYS, field)
    return _credential(value, field)


def _credential(table: Mapping[str, object], field: str) -> CredentialConfig:
    try:
        secret = table["chap_secret"]
    except KeyError:
        raise ConfigError(f"toml: {field}: missing field chap_secret") from None
    if not isinstance(secret, str):
        raise ConfigError(f"toml: {field}.chap_secret is not a string")
    valid = (
        len(secret.encode("utf-8")) in _SECRET_LENGTHS
        and secret.isascii()
        and secret.isprintable()
        and " " not in secret
    )
    if not valid:
        raise ConfigError(
            f"toml: {field}.chap_secret must be 12 to 255 printable ASCII "
            f"characters without spaces"
        )
    chap_name = _optional(table, "chap_name", _string, field)
    return CredentialConfig(secret, chap_name)


def _reject_keys(
    table: Mapping[str, object],
    allowed: frozenset[str],
    field: str,
):
    unknown = sorted(key for key in table if key not in allowed)
    if len(unknown) > 0:
        raise ConfigError(f"toml: {field}: {', '.join(unknown)} is not a key")


def _shown_acl_entry(
    name: str,
    credentials: Optional[Mapping[str, CredentialConfig]],
) -> object:
    if credentials is None:
        return name
    try:
        credential = credentials[name]
    except KeyError:
        return name
    return {"initiator_name": name, **credential.shown()}


def _unsigned(upper: int) -> _Check[int]:
    return _in_range(0, upper)


def _in_range(lower: int, upper: int) -> _Check[int]:
    def check(value: object, field: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ConfigError(f"toml: {field} is not an integer: {value!r}")
        if value < lower or value > upper:
            raise ConfigError(f"toml: {field} is not in {lower}..={upper}: {value}")
        return value

    return check
