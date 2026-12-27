from __future__ import annotations

import asyncio
import logging
import sys
from collections.abc import AsyncIterator
from collections.abc import Callable
from collections.abc import Mapping
from collections.abc import Sequence
from contextlib import asynccontextmanager
from typing import Optional
from typing import Union

from riscsi_cmd import commands
from riscsi_cmd._decode import Fields
from riscsi_cmd.block_devices import BlockDevice
from riscsi_cmd.block_devices import decode_block_device
from riscsi_cmd.block_devices import decode_block_devices
from riscsi_cmd.changed import Changed
from riscsi_cmd.changed import decode_changed
from riscsi_cmd.commands import DEFAULT_PORTAL_PORT
from riscsi_cmd.config import DEFAULT_LOGIN_TIMEOUT
from riscsi_cmd.config import DEFAULT_MAX_RECV_DATA_SEGMENT_LENGTH
from riscsi_cmd.config import DEFAULT_MAX_TCP_CONNECTIONS
from riscsi_cmd.config import DEFAULT_TASK_QUEUE_LENGTH
from riscsi_cmd.config import InitiatorAcl
from riscsi_cmd.config import PortalGroups
from riscsi_cmd.daemon import DaemonSettings
from riscsi_cmd.daemon import decode_daemon_settings
from riscsi_cmd.discovery import DiscoveryCredentials
from riscsi_cmd.discovery import decode_discovery_credentials
from riscsi_cmd.errors import ControlError
from riscsi_cmd.errors import refusal
from riscsi_cmd.exports import Export
from riscsi_cmd.exports import decode_export
from riscsi_cmd.luns import AdministrativeLun
from riscsi_cmd.luns import DataLun
from riscsi_cmd.luns import DataLunSummary
from riscsi_cmd.luns import ShownLun
from riscsi_cmd.luns import decode_data_lun
from riscsi_cmd.luns import decode_listed_luns
from riscsi_cmd.luns import decode_shown_lun
from riscsi_cmd.portals import NetworkPortal
from riscsi_cmd.portals import decode_network_portal
from riscsi_cmd.portals import decode_network_portals
from riscsi_cmd.protocol import Command
from riscsi_cmd.protocol import Response
from riscsi_cmd.protocol import decode_hello
from riscsi_cmd.protocol import decode_response
from riscsi_cmd.protocol import encode_command
from riscsi_cmd.protocol import encode_hello
from riscsi_cmd.sessions import Session
from riscsi_cmd.sessions import decode_sessions
from riscsi_cmd.targets import Target
from riscsi_cmd.targets import decode_target
from riscsi_cmd.targets import decode_target_names

DEFAULT_CONTROL_SOCKET = "/var/run/riscsi/control.sock"

_LOG = logging.getLogger(__name__)


class _SocketStream:
    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ):
        self._reader = reader
        self._writer = writer

    async def read_line(self) -> bytes:
        try:
            return await self._reader.readline()
        except (OSError, ValueError) as error:
            raise ControlError(f"io: {error}") from error

    async def write_line(self, line: bytes):
        try:
            self._writer.write(line)
            await self._writer.drain()
        except OSError as error:
            raise ControlError(f"io: {error}") from error

    def abort(self):
        self._writer.close()

    async def close(self):
        self._writer.close()
        try:
            await self._writer.wait_closed()
        except OSError as error:
            _LOG.debug("Ignoring a close error, the peer left: %s", error)


class _StdioStream:
    async def read_line(self) -> bytes:
        try:
            return await asyncio.to_thread(sys.stdin.buffer.readline)
        except OSError as error:
            raise ControlError(f"io: {error}") from error

    async def write_line(self, line: bytes):
        try:
            await asyncio.to_thread(self._write_stdout, line)
        except OSError as error:
            raise ControlError(f"io: {error}") from error

    def abort(self):
        return

    async def close(self):
        return

    def _write_stdout(self, line: bytes):
        sys.stdout.buffer.write(line)
        sys.stdout.buffer.flush()


type _Stream = Union[_SocketStream, _StdioStream]


class Client:
    """A connection to a Control endpoint, opened by `connect`.

    Each method sends one request and returns its reply as a record, or None
    when the reply is empty; a reply that breaks the record raises
    `ControlError`.
    """

    def __init__(self, stream: _Stream):
        self._stream = stream
        self._lock = asyncio.Lock()
        self._next_id = 1
        self._broken = False

    async def transact(self, command: Command) -> Response:
        """Send a command and return the server's reply, error or not.

        An I/O or protocol failure, or a cancellation, raises `ControlError`
        and closes the connection, so every later call raises it too.
        """
        async with self._lock:
            if self._broken:
                raise ControlError("control connection is broken")
            command_id = f"riscsi-cmd-{self._next_id}"
            self._next_id += 1
            try:
                return await self._exchange(command, command_id)
            except (asyncio.CancelledError, ControlError):
                self._broken = True
                self._stream.abort()
                raise

    async def call(self, command: Command) -> Mapping[str, object]:
        """Send a command and return the `ok` object of its reply.

        A refusal raises `Refused`, or the subclass that matches its code.
        """
        response = await self.transact(command)
        if response.error is not None:
            raise refusal(response)
        if not isinstance(response.ok, dict):
            raise ControlError(f"response {response.id} has no ok object")
        return response.ok

    async def daemon_show(self) -> DaemonSettings:
        """Return the daemon-wide settings."""
        return await self._record(
            commands.daemon_show(),
            decode_daemon_settings,
        )

    async def daemon_set(
        self,
        task_queue_length: int = DEFAULT_TASK_QUEUE_LENGTH,
        max_tcp_connections: int = DEFAULT_MAX_TCP_CONNECTIONS,
        max_recv_data_segment_length: int = DEFAULT_MAX_RECV_DATA_SEGMENT_LENGTH,
        login_timeout: int = DEFAULT_LOGIN_TIMEOUT,
    ) -> DaemonSettings:
        """Set the four daemon-wide settings, any not given to its default."""
        return await self._record(
            commands.daemon_set(
                task_queue_length,
                max_tcp_connections,
                max_recv_data_segment_length,
                login_timeout,
            ),
            decode_daemon_settings,
        )

    async def portal_add(
        self,
        address: str,
        port: int = DEFAULT_PORTAL_PORT,
        interface_name: Optional[str] = None,
        *,
        tcp_keepalive_idle: Optional[int] = None,
        tcp_keepalive_interval: Optional[int] = None,
        tcp_keepalive_count: Optional[int] = None,
        tcp_user_timeout: Optional[int] = None,
        nop_idle_interval: Optional[int] = None,
        nop_response_timeout: Optional[int] = None,
    ) -> NetworkPortal:
        """Listen on a Network Portal.

        Port 0 asks the kernel for an unused port, which the reply reports,
        and a TCP or NOP-In setting left as None takes the server's default.
        """
        return await self._record(
            commands.portal_add(
                address,
                port,
                interface_name,
                tcp_keepalive_idle,
                tcp_keepalive_interval,
                tcp_keepalive_count,
                tcp_user_timeout,
                nop_idle_interval,
                nop_response_timeout,
            ),
            decode_network_portal,
        )

    async def portal_set(
        self,
        address: str,
        port: int = DEFAULT_PORTAL_PORT,
        *,
        tcp_keepalive_idle: Optional[int] = None,
        tcp_keepalive_interval: Optional[int] = None,
        tcp_keepalive_count: Optional[int] = None,
        tcp_user_timeout: Optional[int] = None,
        nop_idle_interval: Optional[int] = None,
        nop_response_timeout: Optional[int] = None,
    ) -> NetworkPortal:
        """Change a Network Portal's settings, which later connections get.

        A setting left as None stays as it is, and the server refuses a call
        that gives none.
        """
        return await self._record(
            commands.portal_set(
                address,
                port,
                tcp_keepalive_idle,
                tcp_keepalive_interval,
                tcp_keepalive_count,
                tcp_user_timeout,
                nop_idle_interval,
                nop_response_timeout,
            ),
            decode_network_portal,
        )

    async def portal_destroy(
        self,
        address: str,
        port: int = DEFAULT_PORTAL_PORT,
    ) :
        """Stop listening on a Network Portal."""
        await self.call(commands.portal_destroy(address, port))

    async def portal_show(
        self,
        address: str,
        port: int = DEFAULT_PORTAL_PORT,
    ) -> NetworkPortal:
        """Return a Network Portal."""
        return await self._record(
            commands.portal_show(address, port),
            decode_network_portal,
        )

    async def portal_list(self) -> Sequence[NetworkPortal]:
        """Return every Network Portal."""
        return await self._record(
            commands.portal_list(),
            decode_network_portals,
        )

    async def block_device_add_raw_file(
        self,
        name: str,
        path: str,
        *,
        logical_block_size: Optional[int] = None,
        physical_block_size: Optional[int] = None,
        rotation_rate: Optional[int] = None,
        provisioning: str = "thin",
        punch_holes: Optional[bool] = None,
        direct: bool = False,
        read_only: bool = False,
    ) -> BlockDevice:
        """Open a Raw File as a Block Device.

        A block size or rotation rate left as None takes the server's default.
        `punch_holes` False keeps the host space of what an initiator unmaps;
        naming it at all needs `provisioning` thin.
        """
        return await self._record(
            commands.block_device_add_raw_file(
                name,
                path,
                logical_block_size=logical_block_size,
                physical_block_size=physical_block_size,
                rotation_rate=rotation_rate,
                provisioning=provisioning,
                punch_holes=punch_holes,
                direct=direct,
                read_only=read_only,
            ),
            decode_block_device,
        )

    async def block_device_add_qcow2(
        self,
        name: str,
        path: str,
        *,
        logical_block_size: Optional[int] = None,
        physical_block_size: Optional[int] = None,
        rotation_rate: Optional[int] = None,
        provisioning: str = "thin",
        punch_holes: Optional[bool] = None,
        direct: bool = False,
        read_only: bool = False,
        l2_cache_size: Optional[int] = None,
        refcount_cache_size: Optional[int] = None,
        guess_backing_format: bool = False,
    ) -> BlockDevice:
        """Open a QCOW2 image as a Block Device.

        An option left as None takes the server's default; the two cache sizes
        cap, in bytes, the L2 tables and refcount blocks held in memory, and
        `guess_backing_format` takes the Backing format of a Layer that
        records none from the extension of the Backing file's name.
        """
        return await self._record(
            commands.block_device_add_qcow2(
                name,
                path,
                logical_block_size=logical_block_size,
                physical_block_size=physical_block_size,
                rotation_rate=rotation_rate,
                provisioning=provisioning,
                punch_holes=punch_holes,
                direct=direct,
                read_only=read_only,
                l2_cache_size=l2_cache_size,
                refcount_cache_size=refcount_cache_size,
                guess_backing_format=guess_backing_format,
            ),
            decode_block_device,
        )

    async def block_device_add_host_block_device(
        self,
        name: str,
        path: str,
        *,
        logical_block_size: Optional[int] = None,
        physical_block_size: Optional[int] = None,
        rotation_rate: Optional[int] = None,
        provisioning: str = "full",
        punch_holes: Optional[bool] = None,
        direct: bool = False,
        read_only: bool = False,
    ) -> BlockDevice:
        """Open a Host Block Device, which the server holds exclusively.

        A block size or rotation rate left as None is the device's own.
        """
        return await self._record(
            commands.block_device_add_host_block_device(
                name,
                path,
                logical_block_size=logical_block_size,
                physical_block_size=physical_block_size,
                rotation_rate=rotation_rate,
                provisioning=provisioning,
                punch_holes=punch_holes,
                direct=direct,
                read_only=read_only,
            ),
            decode_block_device,
        )

    async def block_device_destroy(self, name: str) :
        """Close a Block Device that no LUN binds."""
        await self.call(commands.block_device_destroy(name))

    async def block_device_rescan(self, name: str) -> BlockDevice:
        """Serve the new capacity of a grown or shrunk Block Device.

        A QCOW2 Block Device refuses it.
        """
        return await self._record(
            commands.block_device_rescan(name),
            decode_block_device,
        )

    async def block_device_show(self, name: str) -> BlockDevice:
        """Return a Block Device."""
        return await self._record(
            commands.block_device_show(name),
            decode_block_device,
        )

    async def block_device_list(self) -> Sequence[BlockDevice]:
        """Return every Block Device."""
        return await self._record(
            commands.block_device_list(),
            decode_block_devices,
        )

    async def target_add(
        self,
        name: str,
        max_burst_length: Optional[int] = None,
        initiator_acl: InitiatorAcl = "any",
        immediate_data: bool = True,
        max_io_workers: Optional[int] = None,
        portal_groups: Optional[PortalGroups] = None,
    ) -> Target:
        """Add a Target, named by its TargetName.

        An option left as None takes the server's default, and `portal_groups`
        left as None gives the Target one Portal Group of every Running portal.
        """
        return await self._record(
            commands.target_add(
                name,
                max_burst_length,
                initiator_acl,
                immediate_data,
                max_io_workers,
                portal_groups,
            ),
            decode_target,
        )

    async def target_set(
        self,
        name: str,
        initiator_acl: InitiatorAcl = "any",
        immediate_data: bool = True,
        max_io_workers: Optional[int] = None,
        portal_groups: Optional[PortalGroups] = None,
    ) -> Target:
        """Change a Target's settings, which later logins use.

        An option left as None stays as it is, but the Initiator ACL and
        `immediate_data` are always sent, and the ACL `any` clears every
        Initiator credential.
        """
        return await self._record(
            commands.target_set(
                name,
                initiator_acl,
                immediate_data,
                max_io_workers,
                portal_groups,
            ),
            decode_target,
        )

    async def target_set_initiator_credential(
        self,
        name: str,
        initiator_name: str,
        chap_secret: str,
        chap_name: Optional[str] = None,
    ) -> Changed[Target]:
        """Set the Initiator credential of a name in a Target's Initiator ACL.

        `chap_name` defaults to the InitiatorName.
        """
        return await self._record(
            commands.target_set_initiator_credential(
                name,
                initiator_name,
                chap_secret,
                chap_name,
            ),
            _changed_target,
        )

    async def target_clear_initiator_credential(
        self,
        name: str,
        initiator_name: str,
    ) -> Changed[Target]:
        """Remove the Initiator credential of an InitiatorName on a Target."""
        return await self._record(
            commands.target_clear_initiator_credential(name, initiator_name),
            _changed_target,
        )

    async def target_set_target_credential(
        self,
        name: str,
        chap_secret: str,
        chap_name: Optional[str] = None,
    ) -> Changed[Target]:
        """Set a Target's Target credential.

        `chap_name` defaults to the TargetName.
        """
        return await self._record(
            commands.target_set_target_credential(
                name,
                chap_secret,
                chap_name,
            ),
            _changed_target,
        )

    async def target_clear_target_credential(
        self,
        name: str,
    ) -> Changed[Target]:
        """Remove a Target's Target credential."""
        return await self._record(
            commands.target_clear_target_credential(name),
            _changed_target,
        )

    async def discovery_show(self) -> DiscoveryCredentials:
        """Return the Discovery credentials, without their secrets."""
        return await self._record(
            commands.discovery_show(),
            decode_discovery_credentials,
        )

    async def discovery_set_initiator_credential(
        self,
        initiator_name: str,
        chap_secret: str,
        chap_name: Optional[str] = None,
    ) -> Changed[DiscoveryCredentials]:
        """Set the Discovery credential of an InitiatorName.

        `chap_name` defaults to the InitiatorName.
        """
        return await self._record(
            commands.discovery_set_initiator_credential(
                initiator_name,
                chap_secret,
                chap_name,
            ),
            _changed_discovery,
        )

    async def discovery_clear_initiator_credential(
        self,
        initiator_name: str,
    ) -> Changed[DiscoveryCredentials]:
        """Remove the Discovery credential of an InitiatorName."""
        return await self._record(
            commands.discovery_clear_initiator_credential(initiator_name),
            _changed_discovery,
        )

    async def discovery_set_target_credential(
        self,
        chap_name: str,
        chap_secret: str,
    ) -> Changed[DiscoveryCredentials]:
        """Set the Discovery Target credential."""
        return await self._record(
            commands.discovery_set_target_credential(chap_name, chap_secret),
            _changed_discovery,
        )

    async def discovery_clear_target_credential(
        self,
    ) -> Changed[DiscoveryCredentials]:
        """Remove the Discovery Target credential."""
        return await self._record(
            commands.discovery_clear_target_credential(),
            _changed_discovery,
        )

    async def target_destroy(self, name: str) :
        """Remove a Target whose LUNs hold no Block Device."""
        await self.call(commands.target_destroy(name))

    async def target_show(self, name: str) -> Target:
        """Return a Target."""
        return await self._record(commands.target_show(name), decode_target)

    async def target_list(self) -> Sequence[str]:
        """Return every Target."""
        return await self._record(commands.target_list(), decode_target_names)

    async def lun_add(
        self,
        target_name: str,
        number: int,
        block_device_name: Optional[str] = None,
        removable: bool = False,
    ) -> DataLun:
        """Add a LUN to a Target, bound to a Block Device.

        A removable LUN may leave `block_device_name` as None and start with no
        medium.
        """
        return await self._record(
            commands.lun_add(target_name, number, block_device_name, removable),
            decode_data_lun,
        )

    async def lun_destroy(
        self,
        target_name: str,
        number: int,
    ) :
        """Remove a LUN from its Target."""
        await self.call(commands.lun_destroy(target_name, number))

    async def lun_insert_medium(
        self,
        target_name: str,
        number: int,
        block_device_name: str,
    ) :
        """Load a Block Device into an empty removable LUN, as a disc goes into
        a CD-ROM tray.

        It raises `Refused` for a fixed LUN and for one that already holds a
        Block Device.
        """
        await self.call(
            commands.lun_insert_medium(target_name, number, block_device_name),
        )

    async def lun_remove_medium(self, target_name: str, number: int):
        """Take the Block Device out of a removable LUN, as a disc comes out of
        a CD-ROM tray, and leave the LUN with no medium.

        It raises `Refused` for a fixed LUN, which only `lun_destroy` takes
        away, and `Busy` while a format or a prevention of medium removal holds
        the LUN.
        """
        await self.call(commands.lun_remove_medium(target_name, number))

    async def lun_show(self, target_name: str, number: int) -> ShownLun:
        """Return a LUN and its Registrations."""
        return await self._record(
            commands.lun_show(target_name, number),
            decode_shown_lun,
        )

    async def lun_list(
        self,
        target_name: str,
    ) -> tuple[AdministrativeLun, Sequence[DataLunSummary]]:
        """Return the administrative LUN of a Target and its data LUNs.

        The data LUNs keep the order of the reply.
        """
        return await self._record(
            commands.lun_list(target_name),
            decode_listed_luns,
        )

    async def export_add_raw_file(
        self,
        target_name: str,
        path: str,
        *,
        logical_block_size: Optional[int] = None,
        physical_block_size: Optional[int] = None,
        rotation_rate: Optional[int] = None,
        provisioning: str = "thin",
        punch_holes: Optional[bool] = None,
        direct: bool = False,
        read_only: bool = False,
    ) -> Export:
        """Open a Raw File and bind it to the lowest free LUN of a Target.

        It raises `Busy` for a Target with no free LUN number, and then opens
        nothing.
        """
        return await self._record(
            commands.export_add_raw_file(
                target_name,
                path,
                logical_block_size=logical_block_size,
                physical_block_size=physical_block_size,
                rotation_rate=rotation_rate,
                provisioning=provisioning,
                punch_holes=punch_holes,
                direct=direct,
                read_only=read_only,
            ),
            decode_export,
        )

    async def export_add_qcow2(
        self,
        target_name: str,
        path: str,
        *,
        logical_block_size: Optional[int] = None,
        physical_block_size: Optional[int] = None,
        rotation_rate: Optional[int] = None,
        provisioning: str = "thin",
        punch_holes: Optional[bool] = None,
        direct: bool = False,
        read_only: bool = False,
        l2_cache_size: Optional[int] = None,
        refcount_cache_size: Optional[int] = None,
        guess_backing_format: bool = False,
    ) -> Export:
        """Open a QCOW2 image and bind it to the lowest free LUN of a Target.

        The options are those of `block_device_add_qcow2`; a Target with no
        free LUN number raises `Busy`.
        """
        return await self._record(
            commands.export_add_qcow2(
                target_name,
                path,
                logical_block_size=logical_block_size,
                physical_block_size=physical_block_size,
                rotation_rate=rotation_rate,
                provisioning=provisioning,
                punch_holes=punch_holes,
                direct=direct,
                read_only=read_only,
                l2_cache_size=l2_cache_size,
                refcount_cache_size=refcount_cache_size,
                guess_backing_format=guess_backing_format,
            ),
            decode_export,
        )

    async def export_add_host_block_device(
        self,
        target_name: str,
        path: str,
        *,
        logical_block_size: Optional[int] = None,
        physical_block_size: Optional[int] = None,
        rotation_rate: Optional[int] = None,
        provisioning: str = "full",
        punch_holes: Optional[bool] = None,
        direct: bool = False,
        read_only: bool = False,
    ) -> Export:
        """Claim a Host Block Device and bind it to the lowest free LUN of a
        Target.

        A Target with no free LUN number raises `Busy`.
        """
        return await self._record(
            commands.export_add_host_block_device(
                target_name,
                path,
                logical_block_size=logical_block_size,
                physical_block_size=physical_block_size,
                rotation_rate=rotation_rate,
                provisioning=provisioning,
                punch_holes=punch_holes,
                direct=direct,
                read_only=read_only,
            ),
            decode_export,
        )

    async def export_destroy(self, target_name: str, number: int):
        """Remove an Export's LUN and close its Block Device together.

        It raises `Busy`, changing nothing, while an initiator uses the LUN or
        another LUN binds the Block Device.
        """
        await self.call(commands.export_destroy(target_name, number))

    async def session_list(self, target_name: str) -> Sequence[Session]:
        """Return the live Normal Sessions of a Target, sorted by TSIH.

        A reply that breaks the Session shape raises `ControlError`.
        """
        return decode_sessions(await self.call(commands.session_list(target_name)))

    async def _record[T](
        self,
        command: Command,
        decode: Callable[[Fields], T],
    ) -> T:
        ok = await self.call(command)
        return decode(Fields.reply(ok, f"{command.layer} {command.op}"))

    async def _exchange(self, command: Command, command_id: str) -> Response:
        await self._stream.write_line(encode_command(command, command_id))
        response = decode_response(await _read_payload(self._stream))
        if response.id != command_id:
            raise ControlError(
                f"unexpected control response for id {response.id}"
            )
        return response


def _changed_target(fields: Fields) -> Changed[Target]:
    return decode_changed(fields, decode_target)


def _changed_discovery(fields: Fields) -> Changed[DiscoveryCredentials]:
    return decode_changed(fields, decode_discovery_credentials)


@asynccontextmanager
async def connect(
    endpoint: str = DEFAULT_CONTROL_SOCKET,
) -> AsyncIterator[Client]:
    """Open a Client on a Control endpoint and close it on leaving the block.

    The endpoint is a Unix socket path, or `-` for stdin and stdout; raise
    `ControlError` if it cannot be reached or answers no hello.
    """
    stream = await _open_stream(endpoint)
    try:
        await stream.write_line(encode_hello())
        decode_hello(await _read_payload(stream))
        yield Client(stream)
    finally:
        await stream.close()


async def _open_stream(endpoint: str) -> _Stream:
    if endpoint == "-":
        return _StdioStream()
    try:
        [reader, writer] = await asyncio.open_unix_connection(
            endpoint,
            limit=1 << 30,
        )
    except OSError as error:
        raise ControlError(f"io: {endpoint}: {error}") from error
    return _SocketStream(reader, writer)


async def _read_payload(stream: _Stream) -> bytes:
    payload = (await stream.read_line()).removesuffix(b"\n")
    if not payload:
        raise ControlError("control stream closed")
    return payload
