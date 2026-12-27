from __future__ import annotations

import argparse
import asyncio
import getpass
import itertools
import logging
import os
import re
import secrets
import signal
import sys
from collections.abc import Callable
from collections.abc import Mapping
from collections.abc import Sequence
from datetime import UTC
from datetime import datetime
from enum import StrEnum
from typing import NamedTuple
from typing import NoReturn
from typing import Optional

from riscsi_cmd import commands
from riscsi_cmd.client import DEFAULT_CONTROL_SOCKET
from riscsi_cmd.client import connect
from riscsi_cmd.commands import DEFAULT_PORTAL_PORT
from riscsi_cmd.config import ALL_PORTALS
from riscsi_cmd.config import ANY_INITIATOR
from riscsi_cmd.config import BACKENDS
from riscsi_cmd.config import PROVISIONING
from riscsi_cmd.config import DEFAULT_LOGIN_TIMEOUT
from riscsi_cmd.config import DEFAULT_MAX_RECV_DATA_SEGMENT_LENGTH
from riscsi_cmd.config import DEFAULT_MAX_TCP_CONNECTIONS
from riscsi_cmd.config import DEFAULT_TASK_QUEUE_LENGTH
from riscsi_cmd.config import DesiredConfig
from riscsi_cmd.config import InitiatorAcl
from riscsi_cmd.config import PortalGroupConfig
from riscsi_cmd.config import PortalGroups
from riscsi_cmd.config import portal_address
from riscsi_cmd.config import load_config_paths
from riscsi_cmd.errors import ControlError
from riscsi_cmd.errors import Error
from riscsi_cmd.errors import OutputError
from riscsi_cmd.errors import refusal
from riscsi_cmd.merge import MergeReport
from riscsi_cmd.merge import apply_merge
from riscsi_cmd.merge import gather_live
from riscsi_cmd.merge import plan_merge
from riscsi_cmd.output import OutputFormat
from riscsi_cmd.output import ReservationKey
from riscsi_cmd.protocol import Command
from riscsi_cmd.sessions import Connection
from riscsi_cmd.sessions import Session
from riscsi_cmd.sessions import decode_sessions

_U16 = 16
_U32 = 32
_U64 = 64

_PORTAL_SETTING_FIELDS = (
    "tcp_keepalive_idle",
    "tcp_keepalive_interval",
    "tcp_keepalive_count",
    "tcp_user_timeout",
    "nop_idle_interval",
    "nop_response_timeout",
)

_DAEMON_SET_FIELDS = (
    "task_queue_length",
    "max_tcp_connections",
    "max_recv_data_segment_length",
    "login_timeout",
)

# argparse takes suggest_on_error from Python 3.14, and riscsi-cmd runs on 3.13.
# See: https://docs.python.org/3/library/argparse.html#suggest-on-error
_SUGGEST_ON_ERROR: Mapping[str, bool] = (
    {"suggest_on_error": True} if sys.version_info >= (3, 14) else {}
)

# argparse colors its help and errors from Python 3.14; riscsi-cmd prints plain
# text. Python 3.13 has no color setting and prints plain text already.
_NO_COLOR: Mapping[str, bool] = (
    {"color": False} if sys.version_info >= (3, 14) else {}
)


class ValueKind(StrEnum):
    """What bash completion offers for a flag's value."""

    NONE = "none"
    FILE = "file"
    INTERFACE = "interface"
    WORDS = "words"


class FlagValues(NamedTuple):
    """The values bash completion offers for a flag: their kind, and words.

    Words are the whole choice for `WORDS`, and extra choices for `FILE`.
    """

    kind: ValueKind
    words: tuple[str, ...] = ()


NO_VALUES = FlagValues(ValueKind.NONE)
FILES = FlagValues(ValueKind.FILE)
INTERFACES = FlagValues(ValueKind.INTERFACE)
_TRUE_FALSE = FlagValues(ValueKind.WORDS, ("true", "false"))
_VALUES_ATTRIBUTE = "riscsi_values"

type _BuildCommand = Callable[[argparse.Namespace], Command]
type _Present = Callable[[object], object]
type _SubParsers = argparse._SubParsersAction[argparse.ArgumentParser]
type _Groups = dict[argparse.ArgumentParser, _SubParsers]


class _Once(argparse.Action):
    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: object,
        option_string: Optional[str] = None,
    ):
        if getattr(namespace, self.dest) is not None:
            parser.error(f"the argument {option_string} cannot be repeated")
        setattr(namespace, self.dest, values)


def flag_values(action: argparse.Action) -> Optional[FlagValues]:
    """Return the values a flag declared for completion, or None."""
    try:
        return getattr(action, _VALUES_ATTRIBUTE)
    except AttributeError:
        return None


def _declare_values(action: argparse.Action, values: FlagValues):
    setattr(action, _VALUES_ATTRIBUTE, values)


def main() -> NoReturn:
    """Run the `riscsi-cmd` command on this process's arguments and exit."""
    sys.exit(run(sys.argv[1:]))


def run(argv: Sequence[str]) -> int:
    """Run one `riscsi-cmd` command line and return its exit code.

    A warning or an error prints to stderr, an error returns 1, and Ctrl-C
    returns 130.
    """
    args = parse_args(argv)
    warnings = logging.StreamHandler(sys.stderr)
    warnings.setLevel(logging.WARNING)
    warnings.setFormatter(logging.Formatter("Warning: %(message)s"))
    logger = logging.getLogger("riscsi_cmd")
    logger.addHandler(warnings)
    try:
        args.handler(args)
    except KeyboardInterrupt:
        return 130
    except Error as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    finally:
        logger.removeHandler(warnings)
    return 0


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    """Parse a command line, filling in the defaults of the global options.

    A command line that does not parse prints usage and exits with code 2.
    """
    parser = _build_parser()
    if len(argv) == 0:
        parser.print_help(sys.stderr)
        sys.exit(2)
    _reject_hyphen_values(parser, argv)
    args = parser.parse_args(argv)
    if args.control_socket is None:
        args.control_socket = DEFAULT_CONTROL_SOCKET
    if args.config_paths is None:
        args.config_paths = []
    trailing_output = args.trailing_output
    del args.trailing_output
    if trailing_output is not None:
        if args.output is not None:
            parser.error("the argument --output/-O cannot be repeated")
        args.output = trailing_output
    if args.output is None:
        args.output = OutputFormat.JSON_INDENTED
    return args


def _reject_hyphen_values(
    parser: argparse.ArgumentParser,
    argv: Sequence[str],
):
    for [flag, value] in itertools.pairwise(argv):
        long_flag = flag.startswith("--") and "=" not in flag
        takes_value = flag == "-O" or (
            long_flag and flag not in ("--", "--help")
        )
        if takes_value and value.startswith("-") and value != "-":
            parser.error(f"unexpected argument {value} found")


def _unsigned(bits: int) -> Callable[[str], int]:
    def parse(text: str) -> int:
        if re.fullmatch(r"\+?[0-9]+", text) is None:
            raise argparse.ArgumentTypeError(f"{text} is not a number")
        value = int(text)
        if value >= 1 << bits:
            raise argparse.ArgumentTypeError(
                f"{value} is not in 0..{1 << bits}"
            )
        return value

    return parse


def _boolean(text: str) -> bool:
    if text == "true":
        return True
    if text == "false":
        return False
    raise argparse.ArgumentTypeError(f"{text} is neither true nor false")


def _initiator_acl(text: str) -> InitiatorAcl:
    if text == ANY_INITIATOR:
        return ANY_INITIATOR
    if text == "none":
        return ()
    return tuple(text.split(","))


def _portal_groups(text: str) -> PortalGroups:
    if text == ALL_PORTALS:
        return ALL_PORTALS
    if text == "none":
        return ()
    raise argparse.ArgumentTypeError(f"{text} is neither all nor none")


def _portal_group(text: str) -> PortalGroupConfig:
    [tag, equals, portals] = text.partition("=")
    if equals == "" or not tag.isdigit() or int(tag) >= 1 << _U16:
        raise argparse.ArgumentTypeError(f"{text} is not TAG=PORTAL[,PORTAL...]")
    try:
        return PortalGroupConfig(
            int(tag),
            tuple(portal_address(portal) for portal in portals.split(",")),
        )
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def _chosen_immediate_data(args: argparse.Namespace) -> bool:
    if args.immediate_data is None:
        return True
    return args.immediate_data


def _chosen_removable(args: argparse.Namespace) -> bool:
    if args.removable is None:
        return False
    return args.removable


def _chosen_initiator_acl(args: argparse.Namespace) -> InitiatorAcl:
    if args.initiator_acl is None:
        return ANY_INITIATOR
    return args.initiator_acl


def _chosen_portal_groups(args: argparse.Namespace) -> Optional[PortalGroups]:
    if args.portal_group is not None:
        return tuple(args.portal_group)
    return args.portal_groups


def _new_parser(
    subparsers: Optional[_SubParsers] = None,
    name: str = "riscsi-cmd",
    description: Optional[str] = None,
) -> argparse.ArgumentParser:
    settings: Mapping[str, object] = {
        "allow_abbrev": False,
        "description": description,
        **_SUGGEST_ON_ERROR,
        **_NO_COLOR,
    }
    if subparsers is None:
        return argparse.ArgumentParser(prog=name, **settings)
    return subparsers.add_parser(name, help=description, **settings)


def _add_group(
    parent: argparse.ArgumentParser,
    groups: _Groups,
) -> _SubParsers:
    subparsers = parent.add_subparsers(required=True, metavar="COMMAND")
    groups[parent] = subparsers
    topic = subparsers.add_parser("help", help="Print help for a command")
    topic.add_argument("topic", nargs="*")
    topic.set_defaults(handler=_help_handler(parent, groups))
    return subparsers


def _help_handler(
    root: argparse.ArgumentParser,
    groups: _Groups,
) -> Callable[[argparse.Namespace], None]:
    def handler(args: argparse.Namespace):
        parser = root
        for name in args.topic:
            try:
                parser = groups[parser].choices[name]
            except KeyError:
                root.error(f"unrecognized subcommand {name}")
        parser.print_help()

    return handler


def _add_leaf(
    subparsers: _SubParsers,
    name: str,
    description: str,
    build: _BuildCommand,
    present: Optional[_Present] = None,
) -> argparse.ArgumentParser:
    parser = _new_parser(subparsers, name, description)
    parser.set_defaults(handler=_transact_handler(build, present))
    return parser


def _flag(
    parser: argparse.ArgumentParser,
    flag: str,
    kind: Optional[Callable[[str], object]] = None,
    required: bool = False,
    description: Optional[str] = None,
    values: Optional[FlagValues] = None,
    choices: Optional[Sequence[str]] = None,
):
    action = parser.add_argument(
        flag,
        action=_Once,
        type=kind,
        choices=choices,
        required=required,
        help=description,
    )
    if kind is _boolean:
        values = _TRUE_FALSE
    if values is not None:
        _declare_values(action, values)


def _build_parser() -> argparse.ArgumentParser:
    parser = _new_parser(description="riscsi control client and config tool")
    control_socket = parser.add_argument(
        "--control-socket",
        action=_Once,
        dest="control_socket",
        help=(
            "Control endpoint to connect to: a Unix socket path, or - for "
            "stdin/stdout (testing). Defaults to "
            f"{DEFAULT_CONTROL_SOCKET} when omitted."
        ),
    )
    _declare_values(control_socket, FILES)
    config = parser.add_argument(
        "--config",
        action="append",
        dest="config_paths",
        help=(
            "Config document path, or a directory whose .toml files are "
            "read in name order; other files there get a warning. "
            "Repeat to stack documents in order. Use - for stdin."
        ),
    )
    _declare_values(config, FlagValues(ValueKind.FILE, ("-",)))
    parser.add_argument(
        "--output",
        "-O",
        action=_Once,
        type=OutputFormat,
        choices=tuple(OutputFormat),
        help=(
            "Output format for gathered state: json-line prints each "
            "JSON document on one line, json-indented indents it, and "
            "toml prints TOML. Defaults to json-indented when omitted. "
            "It may follow the command instead."
        ),
    )
    parser.set_defaults(trailing_output=None)
    groups: _Groups = {}
    layers = _add_group(parser, groups)
    _add_daemon(layers, groups)
    _add_portal(layers, groups)
    _add_block_device(layers, groups)
    _add_target(layers, groups)
    _add_lun(layers, groups)
    _add_export(layers, groups)
    _add_session(layers, groups)
    _add_discovery(layers, groups)
    _add_chap(layers, groups)
    _add_trailing_output(groups)
    return parser


def _add_trailing_output(groups: _Groups):
    for subparsers in groups.values():
        for [name, command] in subparsers.choices.items():
            if name == "help" or command in groups:
                continue
            command.add_argument(
                "--output",
                "-O",
                action=_Once,
                dest="trailing_output",
                type=OutputFormat,
                choices=tuple(OutputFormat),
                help=(
                    "Output format for gathered state, as --output before "
                    "the command. Give it once, in either place."
                ),
            )


def _add_chap(layers: _SubParsers, groups: _Groups):
    chap = _add_group(_new_parser(layers, "chap", "CHAP secrets."), groups)
    _new_parser(
        chap,
        "secret",
        "Print a new CHAP secret of 128 random bits.",
    ).set_defaults(handler=_chap_secret)


def _chap_secret(_args: argparse.Namespace):
    _write_stdout(f"{secrets.token_urlsafe(16)}\n")


def _add_daemon(layers: _SubParsers, groups: _Groups):
    daemon = _add_group(
        _new_parser(layers, "daemon", "Daemon-wide settings and Config documents."),
        groups,
    )
    config = _add_group(
        _new_parser(daemon, "config", "The Config documents named by --config."),
        groups,
    )
    _new_parser(
        config,
        "merge",
        "Add and change on the server what the Config documents name, and "
        "print what was sent.",
    ).set_defaults(handler=_config_merge)
    _new_parser(
        config,
        "show",
        "Print the Config documents stacked into one, without the server.",
    ).set_defaults(handler=_config_show)
    _add_leaf(
        daemon,
        "show",
        "Print the daemon-wide settings.",
        lambda _args: commands.daemon_show(),
    )
    daemon_set = _new_parser(
        daemon,
        "set",
        (
            "Set the daemon-wide settings; one not given goes back to its"
            " default, and at least one is required."
        ),
    )
    _flag(
        daemon_set,
        "--task-queue-length",
        _unsigned(_U64),
        description=(
            f"Concurrent iSCSI tasks per Target (default {DEFAULT_TASK_QUEUE_LENGTH})."
        ),
        values=NO_VALUES,
    )
    _flag(
        daemon_set,
        "--max-tcp-connections",
        _unsigned(_U64),
        description=(
            "Concurrent Normal Session TCP Connections per Target"
            f" (default {DEFAULT_MAX_TCP_CONNECTIONS})."
        ),
        values=NO_VALUES,
    )
    _flag(
        daemon_set,
        "--max-recv-data-segment-length",
        _unsigned(_U64),
        description=(
            "Target-side advertised MaxRecvDataSegmentLength"
            f" (default {DEFAULT_MAX_RECV_DATA_SEGMENT_LENGTH})."
        ),
        values=NO_VALUES,
    )
    _flag(
        daemon_set,
        "--login-timeout",
        _unsigned(_U64),
        description=(
            f"Login timeout in seconds (default {DEFAULT_LOGIN_TIMEOUT})."
        ),
        values=NO_VALUES,
    )
    daemon_set.set_defaults(handler=_daemon_set_handler(daemon_set))


def _backend_add_handler(
    parser: argparse.ArgumentParser,
    build: _BuildCommand,
) -> Callable[[argparse.Namespace], None]:
    transact = _transact_handler(build)

    def handler(args: argparse.Namespace):
        if args.backend != "qcow2":
            for field in (
                "l2_cache_size",
                "refcount_cache_size",
                "guess_backing_format",
            ):
                if getattr(args, field) is not None:
                    parser.error(f"--{field} needs --backend qcow2")
        transact(args)

    return handler


def _block_device_add_command(args: argparse.Namespace) -> Command:
    return _by_backend(
        args,
        args.name,
        commands.block_device_add_raw_file,
        commands.block_device_add_qcow2,
        commands.block_device_add_host_block_device,
    )


def _export_add_command(args: argparse.Namespace) -> Command:
    return _by_backend(
        args,
        args.target_name,
        commands.export_add_raw_file,
        commands.export_add_qcow2,
        commands.export_add_host_block_device,
    )


def _by_backend(
    args: argparse.Namespace,
    leading: str,
    raw_file: Callable[..., Command],
    qcow2: Callable[..., Command],
    host_block_device: Callable[..., Command],
) -> Command:
    options: dict[str, object] = {
        "logical_block_size": args.logical_block_size,
        "physical_block_size": args.physical_block_size,
        "rotation_rate": args.rotation_rate,
    }
    for field in ("provisioning", "punch_holes", "direct", "read_only"):
        value = getattr(args, field)
        if value is not None:
            options[field] = value
    match args.backend:
        case "qcow2":
            return qcow2(
                leading,
                args.path,
                l2_cache_size=args.l2_cache_size,
                refcount_cache_size=args.refcount_cache_size,
                guess_backing_format=args.guess_backing_format is True,
                **options,
            )
        case "host_block_device":
            return host_block_device(leading, args.path, **options)
        case _:
            return raw_file(leading, args.path, **options)


def _or_default(value: Optional[int], default: int) -> int:
    if value is None:
        return default
    return value


def _daemon_set_handler(
    parser: argparse.ArgumentParser,
) -> Callable[[argparse.Namespace], None]:
    transact = _transact_handler(
        lambda args: commands.daemon_set(
            _or_default(args.task_queue_length, DEFAULT_TASK_QUEUE_LENGTH),
            _or_default(args.max_tcp_connections, DEFAULT_MAX_TCP_CONNECTIONS),
            _or_default(
                args.max_recv_data_segment_length,
                DEFAULT_MAX_RECV_DATA_SEGMENT_LENGTH,
            ),
            _or_default(args.login_timeout, DEFAULT_LOGIN_TIMEOUT),
        )
    )

    def handler(args: argparse.Namespace):
        if all(getattr(args, field) is None for field in _DAEMON_SET_FIELDS):
            parser.error("at least one daemon setting is required")
        transact(args)

    return handler


def _add_portal(layers: _SubParsers, groups: _Groups):
    portal = _add_group(
        _new_parser(layers, "portal", "Network Portals, which listen for iSCSI logins."),
        groups,
    )
    add = _add_leaf(
        portal,
        "add",
        "Listen on a Network Portal.",
        lambda args: commands.portal_add(
            args.address,
            _or_default(args.port, DEFAULT_PORTAL_PORT),
            args.interface_name,
            *_portal_settings(args),
        ),
    )
    _flag(
        add,
        "--address",
        required=True,
        description="IP address to listen on.",
        values=NO_VALUES,
    )
    _flag(
        add,
        "--port",
        _unsigned(_U16),
        description=(
            "TCP port, 3260 by default. 0 asks the kernel for an unused port; "
            "the response reports it."
        ),
        values=NO_VALUES,
    )
    _flag(
        add,
        "--interface-name",
        description=(
            "Network interface to bind to, such as eth0. The portal then "
            "accepts only connections that arrive on it."
        ),
        values=INTERFACES,
    )
    portal_set = _new_parser(
        portal,
        "set",
        (
            "Change a Network Portal's settings; connections it accepts"
            " later get them. A setting not given stays as it is."
        ),
    )
    portal_set.set_defaults(handler=_portal_set_handler(portal_set))
    destroy = _add_leaf(
        portal,
        "destroy",
        "Stop listening on a Network Portal.",
        lambda args: commands.portal_destroy(
            args.address,
            _or_default(args.port, DEFAULT_PORTAL_PORT),
        ),
    )
    show = _add_leaf(
        portal,
        "show",
        "Print a Network Portal.",
        lambda args: commands.portal_show(
            args.address,
            _or_default(args.port, DEFAULT_PORTAL_PORT),
        ),
    )
    for parser in (portal_set, destroy, show):
        _flag(
            parser,
            "--address",
            required=True,
            description="IP address of the Network Portal.",
            values=NO_VALUES,
        )
        _flag(
            parser,
            "--port",
            _unsigned(_U16),
            description="TCP port of the Network Portal, 3260 by default.",
            values=NO_VALUES,
        )
    for parser in (add, portal_set):
        _portal_setting_flags(parser)
    _add_leaf(
        portal,
        "list",
        "Print every Network Portal.",
        lambda _args: commands.portal_list(),
    )


def _portal_setting_flags(parser: argparse.ArgumentParser):
    _flag(
        parser,
        "--tcp-keepalive-idle",
        _unsigned(_U32),
        description=(
            "Seconds a connection is idle before the first TCP keepalive"
            " probe, 1 to 32767 (default 7200); 0 turns keepalive off."
        ),
        values=NO_VALUES,
    )
    _flag(
        parser,
        "--tcp-keepalive-interval",
        _unsigned(_U32),
        description="Seconds between TCP keepalive probes, 1 to 32767 (default 75).",
        values=NO_VALUES,
    )
    _flag(
        parser,
        "--tcp-keepalive-count",
        _unsigned(_U32),
        description=(
            "Unanswered TCP keepalive probes that close a connection, 1 to"
            " 127 (default 9)."
        ),
        values=NO_VALUES,
    )
    _flag(
        parser,
        "--tcp-user-timeout",
        _unsigned(_U32),
        description=(
            "Seconds sent data may stay unacknowledged before the connection"
            " is closed, up to 2147483; 0 (default) leaves it to the host."
        ),
        values=NO_VALUES,
    )
    _flag(
        parser,
        "--nop-idle-interval",
        _unsigned(_U64),
        description=(
            "Seconds a Connection may stay quiet, with no send or receive"
            " completing, before a ping; 0 (default) sends none."
        ),
        values=NO_VALUES,
    )
    _flag(
        parser,
        "--nop-response-timeout",
        _unsigned(_U64),
        description=(
            "Seconds a ping waits for its answer while the Connection stays"
            " quiet, 1 or more (default 30)."
        ),
        values=NO_VALUES,
    )


def _portal_settings(args: argparse.Namespace) -> Sequence[Optional[int]]:
    return tuple(getattr(args, field) for field in _PORTAL_SETTING_FIELDS)


def _portal_set_handler(
    parser: argparse.ArgumentParser,
) -> Callable[[argparse.Namespace], None]:
    transact = _transact_handler(
        lambda args: commands.portal_set(
            args.address,
            _or_default(args.port, DEFAULT_PORTAL_PORT),
            *_portal_settings(args),
        )
    )

    def handler(args: argparse.Namespace):
        if all(getattr(args, field) is None for field in _PORTAL_SETTING_FIELDS):
            parser.error("at least one setting is required")
        transact(args)

    return handler


def _add_block_device(layers: _SubParsers, groups: _Groups):
    block_device = _add_group(
        _new_parser(
            layers,
            "block_device",
            "Block Devices: the images and host devices that LUNs present.",
        ),
        groups,
    )
    add = _new_parser(
        block_device,
        "add",
        "Open an image or a host block device as a Block Device.",
    )
    add.set_defaults(
        handler=_backend_add_handler(add, _block_device_add_command),
    )
    _flag(
        add,
        "--name",
        required=True,
        description="Name of the Block Device.",
        values=NO_VALUES,
    )
    _flag(
        add,
        "--path",
        required=True,
        description="Path of the image file or the host block device.",
        values=FILES,
    )
    _block_device_option_flags(add)
    destroy = _add_leaf(
        block_device,
        "destroy",
        "Close a Block Device that no LUN binds.",
        lambda args: commands.block_device_destroy(args.name),
    )
    rescan = _add_leaf(
        block_device,
        "rescan",
        "Serve the new capacity of a grown or shrunk raw_file or "
        "host_block_device.",
        lambda args: commands.block_device_rescan(args.name),
    )
    show = _add_leaf(
        block_device,
        "show",
        "Print a Block Device.",
        lambda args: commands.block_device_show(args.name),
    )
    for parser in (destroy, rescan, show):
        _flag(
            parser,
            "--name",
            required=True,
            description="Name of the Block Device.",
            values=NO_VALUES,
        )
    _add_leaf(
        block_device,
        "list",
        "Print every Block Device.",
        lambda _args: commands.block_device_list(),
    )


def _block_device_option_flags(parser: argparse.ArgumentParser):
    _flag(
        parser,
        "--logical_block_size",
        _unsigned(_U32),
        description=(
            "bytes: 512 by default, or the device's own for host_block_device."
        ),
        values=NO_VALUES,
    )
    _flag(
        parser,
        "--physical_block_size",
        _unsigned(_U64),
        description=(
            "bytes: the logical block size times a power of two; the "
            "device's own by default for host_block_device."
        ),
        values=NO_VALUES,
    )
    _flag(
        parser,
        "--rotation_rate",
        _unsigned(_U16),
        description=(
            "0 (not reported), 1 (non-rotating) or 1025 to 65534 rpm; "
            "1 by default for a host_block_device that does not rotate."
        ),
        values=NO_VALUES,
    )
    _flag(
        parser,
        "--backend",
        description="raw_file (default), qcow2 or host_block_device.",
        choices=BACKENDS,
    )
    _flag(
        parser,
        "--provisioning",
        description="thin or full; full by default for host_block_device.",
        choices=PROVISIONING,
    )
    _flag(
        parser,
        "--punch_holes",
        _boolean,
        description=(
            "thin: true (default) or false: give the host back the space of "
            "unmapped blocks."
        ),
    )
    _flag(
        parser,
        "--direct",
        _boolean,
        description="true or false (default): bypass the host page cache.",
    )
    _flag(
        parser,
        "--read_only",
        _boolean,
        description="true or false (default): never alter the medium.",
    )
    _flag(
        parser,
        "--l2_cache_size",
        _unsigned(_U64),
        description="qcow2: bytes of L2 tables to cache.",
        values=NO_VALUES,
    )
    _flag(
        parser,
        "--refcount_cache_size",
        _unsigned(_U64),
        description="qcow2: bytes of refcount blocks to cache.",
        values=NO_VALUES,
    )
    _flag(
        parser,
        "--guess_backing_format",
        _boolean,
        description=(
            "qcow2: true or false (default): take the format of a backing "
            "file whose layer records none from its name's extension."
        ),
    )


def _add_export(layers: _SubParsers, groups: _Groups):
    export = _add_group(
        _new_parser(
            layers,
            "export",
            "Exports: a Block Device and the fixed LUN that alone binds it.",
        ),
        groups,
    )
    add = _new_parser(
        export,
        "add",
        "Open an image or a host block device under a random name and bind "
        "it to the lowest free LUN of a Target.",
    )
    add.set_defaults(handler=_backend_add_handler(add, _export_add_command))
    _flag(
        add,
        "--target-name",
        required=True,
        description="TargetName.",
        values=NO_VALUES,
    )
    _flag(
        add,
        "--path",
        required=True,
        description="Path of the image file or the host block device.",
        values=FILES,
    )
    _block_device_option_flags(add)
    destroy = _add_leaf(
        export,
        "destroy",
        "Remove an Export's LUN and close its Block Device, unless an "
        "initiator uses the LUN.",
        lambda args: commands.export_destroy(args.target_name, args.number),
    )
    _lun_flags(destroy)


def _add_target(layers: _SubParsers, groups: _Groups):
    target = _add_group(
        _new_parser(layers, "target", "iSCSI Targets and their settings."),
        groups,
    )
    add = _add_leaf(
        target,
        "add",
        "Add an iSCSI Target.",
        lambda args: commands.target_add(
            args.name,
            args.max_burst_length,
            _chosen_initiator_acl(args),
            _chosen_immediate_data(args),
            args.max_io_workers,
            _chosen_portal_groups(args),
        ),
    )
    target_set = _add_leaf(
        target,
        "set",
        (
            "Change a Target's settings; later logins use them. A setting not"
            " given stays as it is, except the Initiator ACL, which goes back"
            " to any and clears every Initiator credential, and immediate"
            " data, which goes back to true."
        ),
        lambda args: commands.target_set(
            args.name,
            _chosen_initiator_acl(args),
            _chosen_immediate_data(args),
            args.max_io_workers,
            _chosen_portal_groups(args),
        ),
    )
    for parser in (add, target_set):
        _flag(
            parser,
            "--name",
            required=True,
            description="TargetName, an iqn., eui. or naa. iSCSI name.",
            values=NO_VALUES,
        )
        _flag(
            parser,
            "--initiator-acl",
            _initiator_acl,
            description=(
                "InitiatorNames that may log in: any (default), none,"
                " or NAME[,NAME...]."
            ),
            values=FlagValues(ValueKind.WORDS, (ANY_INITIATOR, "none")),
        )
        _flag(
            parser,
            "--immediate-data",
            _boolean,
            description="true (default) or false: let logins agree ImmediateData=Yes.",
        )
        _flag(
            parser,
            "--max-io-workers",
            _unsigned(_U32),
            description="Kernel threads that may issue the Target's medium I/O, 1 to 256 (default 4).",
            values=NO_VALUES,
        )
        portal_groups = parser.add_mutually_exclusive_group()
        every_portal = portal_groups.add_argument(
            "--portal-groups",
            action=_Once,
            type=_portal_groups,
            help="all (default): every portal, in group 1; none: no portal.",
        )
        _declare_values(
            every_portal,
            FlagValues(ValueKind.WORDS, (ALL_PORTALS, "none")),
        )
        one_group = portal_groups.add_argument(
            "--portal-group",
            action="append",
            type=_portal_group,
            help=(
                "TAG=ADDRESS[:PORT][,ADDRESS[:PORT]...]: a portal group, 1 to "
                "65535, and the portals that reach the Target; repeat for more."
            ),
        )
        _declare_values(one_group, NO_VALUES)
    _flag(
        add,
        "--max-burst-length",
        _unsigned(_U32),
        description="bytes: the most one command carries, 65536 to 16777215 (default 262144).",
        values=NO_VALUES,
    )
    destroy = _add_leaf(
        target,
        "destroy",
        "Remove a Target whose LUNs hold no Block Device.",
        lambda args: commands.target_destroy(args.name),
    )
    show = _add_leaf(
        target,
        "show",
        "Print a Target.",
        lambda args: commands.target_show(args.name),
    )
    for parser in (destroy, show):
        _flag(
            parser,
            "--name",
            required=True,
            description="TargetName.",
            values=NO_VALUES,
        )
    _add_leaf(
        target,
        "list",
        "Print every Target.",
        lambda _args: commands.target_list(),
    )
    _add_initiator_credential(target, groups)
    _add_target_credential(target, groups)


def _add_initiator_credential(target: _SubParsers, groups: _Groups):
    credential = _add_group(
        _new_parser(
            target,
            "initiator-credential",
            "The CHAP credential of one InitiatorName in the Target's Initiator ACL.",
        ),
        groups,
    )
    credential_set = _add_leaf(
        credential,
        "set",
        "Set the InitiatorName's credential, "
        "reading its CHAP secret from stdin: a prompt on a terminal, else all of stdin.",
        lambda args: commands.target_set_initiator_credential(
            args.name,
            args.initiator_name,
            _read_secret(args),
            args.chap_name,
        ),
    )
    clear = _add_leaf(
        credential,
        "clear",
        "Remove the InitiatorName's credential.",
        lambda args: commands.target_clear_initiator_credential(
            args.name,
            args.initiator_name,
        ),
    )
    for parser in (credential_set, clear):
        _flag(
            parser,
            "--name",
            required=True,
            description="TargetName.",
            values=NO_VALUES,
        )
        _flag(
            parser,
            "--initiator-name",
            required=True,
            description="InitiatorName in the Target's Initiator ACL.",
            values=NO_VALUES,
        )
    _flag(
        credential_set,
        "--chap-name",
        description="The CHAP_N the initiator sends (default: its InitiatorName).",
        values=NO_VALUES,
    )


def _add_target_credential(target: _SubParsers, groups: _Groups):
    credential = _add_group(
        _new_parser(
            target,
            "target-credential",
            "The CHAP credential the Target answers target authentication with.",
        ),
        groups,
    )
    credential_set = _add_leaf(
        credential,
        "set",
        "Set the Target credential, "
        "reading its CHAP secret from stdin: a prompt on a terminal, else all of stdin.",
        lambda args: commands.target_set_target_credential(
            args.name,
            _read_secret(args),
            args.chap_name,
        ),
    )
    clear = _add_leaf(
        credential,
        "clear",
        "Remove the Target credential.",
        lambda args: commands.target_clear_target_credential(args.name),
    )
    for parser in (credential_set, clear):
        _flag(
            parser,
            "--name",
            required=True,
            description="TargetName.",
            values=NO_VALUES,
        )
    _flag(
        credential_set,
        "--chap-name",
        description="The CHAP_N the Target sends (default: its TargetName).",
        values=NO_VALUES,
    )


def _add_discovery(layers: _SubParsers, groups: _Groups):
    discovery = _add_group(
        _new_parser(
            layers,
            "discovery",
            "The CHAP credentials of Discovery logins.",
        ),
        groups,
    )
    _add_leaf(
        discovery,
        "show",
        "Print the Discovery credentials, without their secrets.",
        lambda _args: commands.discovery_show(),
    )
    initiator = _add_group(
        _new_parser(
            discovery,
            "initiator-credential",
            "The CHAP credential of one InitiatorName on Discovery logins.",
        ),
        groups,
    )
    initiator_set = _add_leaf(
        initiator,
        "set",
        "Set the InitiatorName's Discovery credential, "
        "reading its CHAP secret from stdin: a prompt on a terminal, else all of stdin.",
        lambda args: commands.discovery_set_initiator_credential(
            args.initiator_name,
            _read_secret(args),
            args.chap_name,
        ),
    )
    initiator_clear = _add_leaf(
        initiator,
        "clear",
        "Remove the InitiatorName's Discovery credential.",
        lambda args: commands.discovery_clear_initiator_credential(args.initiator_name),
    )
    for parser in (initiator_set, initiator_clear):
        _flag(
            parser,
            "--initiator-name",
            required=True,
            description="InitiatorName.",
            values=NO_VALUES,
        )
    _flag(
        initiator_set,
        "--chap-name",
        description="The CHAP_N the initiator sends (default: its InitiatorName).",
        values=NO_VALUES,
    )
    target = _add_group(
        _new_parser(
            discovery,
            "target-credential",
            "The CHAP credential Discovery logins answer target authentication with.",
        ),
        groups,
    )
    target_set = _add_leaf(
        target,
        "set",
        "Set the Discovery Target credential, "
        "reading its CHAP secret from stdin: a prompt on a terminal, else all of stdin.",
        lambda args: commands.discovery_set_target_credential(
            args.chap_name,
            _read_secret(args),
        ),
    )
    _flag(
        target_set,
        "--chap-name",
        required=True,
        description="The CHAP_N the Target side sends.",
        values=NO_VALUES,
    )
    _add_leaf(
        target,
        "clear",
        "Remove the Discovery Target credential.",
        lambda _args: commands.discovery_clear_target_credential(),
    )


def _read_secret(args: argparse.Namespace) -> str:
    if args.control_socket == "-" or "-" in args.config_paths:
        raise Error(
            "a CHAP secret is read from stdin, which --control-socket - "
            "or --config - already takes"
        )
    if sys.stdin.isatty():
        secret = getpass.getpass("CHAP secret: ")
        if getpass.getpass("CHAP secret again: ") != secret:
            raise Error("the two CHAP secrets differ")
        return secret
    try:
        text = sys.stdin.read()
    except UnicodeDecodeError as error:
        raise Error("the CHAP secret on stdin is not UTF-8") from error
    for ending in ("\r\n", "\n"):
        if text.endswith(ending):
            return text.removesuffix(ending)
    return text


def _add_lun(layers: _SubParsers, groups: _Groups):
    lun = _add_group(
        _new_parser(layers, "lun", "Logical units of a Target."),
        groups,
    )
    add = _add_leaf(
        lun,
        "add",
        "Add a LUN to a Target, bound to a Block Device or, if removable, empty.",
        lambda args: commands.lun_add(
            args.target_name,
            args.number,
            args.block_device_name,
            _chosen_removable(args),
        ),
    )
    _lun_flags(add)
    _flag(
        add,
        "--block-device-name",
        description="Name of the Block Device to bind; a removable LUN may go without.",
        values=NO_VALUES,
    )
    _flag(
        add,
        "--removable",
        _boolean,
        description="true or false (default): an initiator may eject the "
        "medium.",
    )
    destroy = _add_leaf(
        lun,
        "destroy",
        "Remove a LUN from its Target.",
        lambda args: commands.lun_destroy(args.target_name, args.number),
    )
    insert = _add_leaf(
        lun,
        "insert-medium",
        "Load a Block Device into an empty removable LUN.",
        lambda args: commands.lun_insert_medium(
            args.target_name,
            args.number,
            args.block_device_name,
        ),
    )
    _flag(
        insert,
        "--block-device-name",
        required=True,
        description="Name of the Block Device to load.",
        values=NO_VALUES,
    )
    remove = _add_leaf(
        lun,
        "remove-medium",
        "Take the Block Device out of a removable LUN, which stays.",
        lambda args: commands.lun_remove_medium(args.target_name, args.number),
    )
    show = _add_leaf(
        lun,
        "show",
        "Print a LUN and its Registrations.",
        lambda args: commands.lun_show(args.target_name, args.number),
        _shown_lun,
    )
    for parser in (destroy, insert, remove, show):
        _lun_flags(parser)
    listing = _add_leaf(
        lun,
        "list",
        "Print every LUN of a Target.",
        lambda args: commands.lun_list(args.target_name),
    )
    _flag(
        listing,
        "--target-name",
        required=True,
        description="TargetName.",
        values=NO_VALUES,
    )


def _lun_flags(parser: argparse.ArgumentParser):
    _flag(
        parser,
        "--target-name",
        required=True,
        description="TargetName.",
        values=NO_VALUES,
    )
    _flag(
        parser,
        "--number",
        _unsigned(_U64),
        required=True,
        description="LUN number, 1 to 255; LUN 0 is administrative.",
        values=NO_VALUES,
    )


def _shown_lun(ok: object) -> object:
    if not isinstance(ok, dict):
        raise ControlError("lun show reply has no ok object")
    if "registrations" not in ok:
        return ok
    registrations = ok["registrations"]
    if not isinstance(registrations, list):
        raise ControlError("lun show: registrations is not an array")
    return {
        **ok,
        "registrations": [
            _shown_registration(registration, f"registrations[{index}]")
            for [index, registration] in enumerate(registrations)
        ],
    }


def _shown_registration(registration: object, where: str) -> object:
    if not isinstance(registration, dict):
        raise ControlError(f"lun show: {where} is not an object")
    try:
        key = registration["reservation_key"]
    except KeyError:
        raise ControlError(
            f"lun show: {where}.reservation_key is missing"
        ) from None
    if isinstance(key, bool) or not isinstance(key, int):
        raise ControlError(
            f"lun show: {where}.reservation_key is not an integer"
        )
    return {**registration, "reservation_key": ReservationKey(key)}


def _add_session(layers: _SubParsers, groups: _Groups):
    session = _add_group(
        _new_parser(layers, "session", "Sessions logged in to a Target."),
        groups,
    )
    listing = _add_leaf(
        session,
        "list",
        "Print every Normal Session of a Target and its Connections.",
        lambda args: commands.session_list(args.target_name),
        _shown_sessions,
    )
    _flag(
        listing,
        "--target-name",
        required=True,
        description="TargetName.",
        values=NO_VALUES,
    )


def _shown_sessions(ok: object) -> object:
    if not isinstance(ok, dict):
        raise ControlError("session list reply has no ok object")
    return {
        **ok,
        "sessions": [_shown_session(session) for session in decode_sessions(ok)],
    }


def _shown_session(session: Session) -> Mapping[str, object]:
    return _shown_fields(
        {
            **session._asdict(),
            "logged_in_at": _utc(session.logged_in_at),
            "connections": [
                _shown_connection(connection)
                for connection in session.connections
            ],
        }
    )


def _shown_connection(connection: Connection) -> Mapping[str, object]:
    return _shown_fields(
        {
            **connection._asdict(),
            "connected_at": _utc(connection.connected_at),
        }
    )


def _shown_fields(fields: Mapping[str, object]) -> Mapping[str, object]:
    return {
        key: value
        for [key, value] in fields.items()
        if value is not None
    }


def _utc(unix_seconds: int) -> datetime:
    return datetime.fromtimestamp(unix_seconds, UTC)


def _transact_handler(
    build: _BuildCommand,
    present: Optional[_Present] = None,
) -> Callable[[argparse.Namespace], None]:
    def handler(args: argparse.Namespace):
        if args.control_socket == "-":
            signal.signal(signal.SIGINT, _exit_interrupted)
        asyncio.run(
            _transact(build(args), args.control_socket, args.output, present)
        )

    return handler


def _exit_interrupted(_signal_number: int, _frame: object):
    os._exit(130)


async def _transact(
    command: Command,
    endpoint: str,
    output: OutputFormat,
    present: Optional[_Present],
):
    async with connect(endpoint) as client:
        response = await client.transact(command)
    if response.error is None and present is not None:
        response = response._replace(ok=present(response.ok))
    _write_stdout(output.render(response.as_value()))
    if response.error is not None:
        raise refusal(response)


def _config_merge(args: argparse.Namespace):
    desired = load_config_paths(args.config_paths)
    if args.control_socket == "-":
        signal.signal(signal.SIGINT, _exit_interrupted)
    report = asyncio.run(_merge(desired, args.control_socket))
    _write_stdout(args.output.render(report.as_value()))
    stopped = report.stopped_at()
    if stopped is None:
        return
    if stopped.response is not None:
        raise refusal(stopped.response)
    raise Error(
        f"{stopped.command.layer} {stopped.command.op} may or may not have "
        f"applied: {stopped.detail}"
    )


async def _merge(desired: DesiredConfig, endpoint: str) -> MergeReport:
    async with connect(endpoint) as client:
        live = await gather_live(client)
        return await apply_merge(client, plan_merge(desired, live))


def _config_show(args: argparse.Namespace):
    desired = load_config_paths(args.config_paths)
    resolved = desired._replace(daemon=desired.daemon.with_resolved_caps())
    _write_stdout(args.output.render(resolved.as_value()))


def _write_stdout(text: str):
    try:
        sys.stdout.buffer.write(text.encode("utf-8"))
        sys.stdout.buffer.flush()
    except BrokenPipeError as error:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        raise OutputError(f"io: {error}") from error
    except OSError as error:
        raise OutputError(f"io: {error}") from error
