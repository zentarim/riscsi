from __future__ import annotations

import ipaddress
from types import MappingProxyType
from collections.abc import Collection
from collections.abc import Mapping
from collections.abc import Sequence
from typing import NamedTuple
from typing import Optional
from typing import Union

from riscsi_cmd import commands
from riscsi_cmd.block_devices import BlockDevice
from riscsi_cmd.client import Client
from riscsi_cmd.config import ALL_PORTALS
from riscsi_cmd.config import ANY_INITIATOR
from riscsi_cmd.config import BlockDeviceConfig
from riscsi_cmd.config import DaemonConfig
from riscsi_cmd.config import DesiredConfig
from riscsi_cmd.config import DiscoveryConfig
from riscsi_cmd.config import InitiatorAcl
from riscsi_cmd.config import LunConfig
from riscsi_cmd.config import PortalConfig
from riscsi_cmd.config import PortalGroups
from riscsi_cmd.config import PORTAL_SETTING_FIELDS
from riscsi_cmd.config import TargetConfig
from riscsi_cmd.daemon import DaemonSettings
from riscsi_cmd.discovery import DiscoveryCredentials
from riscsi_cmd.errors import ConfigError
from riscsi_cmd.errors import ControlError
from riscsi_cmd.portals import NetworkPortal
from riscsi_cmd.protocol import Command
from riscsi_cmd.protocol import Response
from riscsi_cmd.targets import Target

type _Address = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
type _PortalKey = tuple[_Address, int]

_BLOCK_DEVICE_FIELDS = (
    "path",
    "logical_block_size",
    "physical_block_size",
    "rotation_rate",
    "backend",
    "provisioning",
    "direct",
    "l2_cache_size",
    "refcount_cache_size",
    "read_only",
    "guess_backing_format",
    "punch_holes",
)
_TARGET_SET_FIELDS = (
    "immediate_data",
    "max_io_workers",
)


class LiveState(NamedTuple):
    """What a live riscsi-server holds, as Config merge compares it."""

    daemon: DaemonSettings
    portals: Collection[_PortalKey]
    block_devices: Mapping[str, BlockDevice]
    targets: Mapping[str, Target]
    luns: Mapping[tuple[str, int], Optional[str]]
    removable_luns: Collection[tuple[str, int]] = frozenset()
    portal_interfaces: Mapping[_PortalKey, str] = MappingProxyType({})
    discovery: DiscoveryCredentials = DiscoveryCredentials((), None)
    portal_settings: Mapping[_PortalKey, Mapping[str, int]] = MappingProxyType({})


class MergeStep(NamedTuple):
    """One command of a Config merge and what became of it.

    Its status is `applied`, `refused`, `unknown` after a Control failure, or
    `not_sent`.
    """

    command: Command
    status: str
    response: Optional[Response] = None
    detail: Optional[str] = None

    def as_value(self) -> Mapping[str, object]:
        """Return the step as it is printed, with any CHAP secret hidden."""
        params = dict(self.command.params)
        if "chap_secret" in params:
            params["chap_secret"] = "(hidden)"
        value: dict[str, object] = {
            "layer": self.command.layer,
            "op": self.command.op,
            "params": params,
            "status": self.status,
        }
        if self.response is not None and self.response.error is not None:
            value["error"] = self.response.error._asdict()
        if self.detail is not None:
            value["detail"] = self.detail
        return value


class MergeReport(NamedTuple):
    """Every step of a Config merge, in the order they were planned."""

    steps: Sequence[MergeStep]

    def as_value(self) -> Mapping[str, object]:
        """Return the report as it is printed."""
        return {"steps": [step.as_value() for step in self.steps]}

    def stopped_at(self) -> Optional[MergeStep]:
        """Return the first step that was not applied, or None if all were."""
        for step in self.steps:
            if step.status != "applied":
                return step
        return None


async def gather_live(client: Client) -> LiveState:
    """Read from the server everything Config merge compares.

    Raise `ControlError` if a reply does not have the shape merge expects.
    """
    daemon = await client.daemon_show()
    listed_portals = await client.portal_list()
    portals = frozenset(_live_portal_key(portal) for portal in listed_portals)
    portal_interfaces = {
        _live_portal_key(portal): portal.interface_name
        for portal in listed_portals
        if portal.interface_name is not None
    }
    portal_settings = {
        _live_portal_key(portal): MappingProxyType(
            {field: getattr(portal, field) for field in PORTAL_SETTING_FIELDS}
        )
        for portal in listed_portals
    }
    block_devices = {
        device.name: device for device in await client.block_device_list()
    }
    targets: dict[str, Target] = {}
    luns: dict[tuple[str, int], Optional[str]] = {}
    removable_luns: set[tuple[str, int]] = set()
    for name in await client.target_list():
        targets[name] = await client.target_show(name)
        [_administrative, data_luns] = await client.lun_list(name)
        for lun in data_luns:
            key = (name, lun.number)
            luns[key] = lun.block_device_name
            if lun.removable:
                removable_luns.add(key)
    return LiveState(
        daemon,
        portals,
        block_devices,
        targets,
        luns,
        frozenset(removable_luns),
        MappingProxyType(portal_interfaces),
        await client.discovery_show(),
        MappingProxyType(portal_settings),
    )


def plan_merge(desired: DesiredConfig, live: LiveState) -> Sequence[Command]:
    """Return the commands that make the server hold what the documents name.

    Raise `ConfigError`, naming every conflict, if any field cannot change.
    """
    conflicts: list[str] = []
    [destroys, adds] = _plan_portals(desired.portal, live, conflicts)
    steps = [
        *destroys,
        *_plan_daemon(desired.daemon, live),
        *_plan_discovery(desired.discovery, live),
        *adds,
        *_plan_block_devices(desired.block_device, live, conflicts),
        *_plan_targets(desired.target, live, conflicts),
        *_plan_luns(desired, live, conflicts),
    ]
    if len(conflicts) > 0:
        listed = "".join(f"\n  {conflict}" for conflict in conflicts)
        raise ConfigError(
            f"merge sent nothing; the documents conflict with the server:"
            f"{listed}"
        )
    return tuple(steps)


async def apply_merge(
    client: Client,
    steps: Sequence[Command],
) -> MergeReport:
    """Send the planned commands in order, stopping at the first that fails.

    The report marks the commands after it `not_sent`.
    """
    done: list[MergeStep] = []
    for [index, command] in enumerate(steps):
        try:
            response = await client.transact(command)
        except ControlError as error:
            done.append(MergeStep(command, "unknown", detail=str(error)))
            return _report_rest(done, steps[index + 1 :])
        if response.error is not None:
            done.append(MergeStep(command, "refused", response))
            return _report_rest(done, steps[index + 1 :])
        done.append(MergeStep(command, "applied", response))
    return MergeReport(tuple(done))


def _report_rest(
    done: Sequence[MergeStep],
    rest: Sequence[Command],
) -> MergeReport:
    return MergeReport(
        (*done, *(MergeStep(command, "not_sent") for command in rest))
    )


def _plan_portals(
    portals: Sequence[PortalConfig],
    live: LiveState,
    conflicts: list[str],
) -> tuple[Sequence[Command], Sequence[Command]]:
    wanted: dict[_PortalKey, PortalConfig] = {}
    for portal in portals:
        label = f"portal {portal.address} port {portal.port}"
        if portal.port == 0:
            conflicts.append(f"{label}: port 0 never matches a live portal")
            continue
        try:
            key = (_parse_address(portal.address), portal.port)
        except ValueError as error:
            conflicts.append(f"{label}: {error}")
            continue
        try:
            kept = wanted[key]
        except KeyError:
            wanted[key] = portal
            continue
        if kept.operational != portal.operational:
            conflicts.append(
                f"{label}: the documents ask for it both operational "
                f"and not"
            )
        if kept.interface_name != portal.interface_name:
            conflicts.append(
                f"{label}: the documents ask for it on interface "
                f"{_interface_text(kept.interface_name)} and "
                f"{_interface_text(portal.interface_name)}"
            )
        if kept.settings() != portal.settings():
            conflicts.append(
                f"{label}: the documents give it different settings"
            )
    for [key, portal] in wanted.items():
        if not portal.operational or key not in live.portals:
            continue
        try:
            current: Optional[str] = live.portal_interfaces[key]
        except KeyError:
            current = None
        if current != portal.interface_name:
            conflicts.append(
                f"portal {portal.address} port {portal.port}: interface_name is "
                f"{_interface_text(portal.interface_name)} in the documents but "
                f"{_interface_text(current)} on the server"
            )
    destroys = tuple(
        commands.portal_destroy(portal.address, portal.port)
        for [key, portal] in wanted.items()
        if not portal.operational and key in live.portals
    )
    adds = tuple(
        commands.portal_add(
            portal.address,
            portal.port,
            portal.interface_name,
            **portal.settings(),
        )
        for [key, portal] in wanted.items()
        if portal.operational and key not in live.portals
    )
    sets: list[Command] = []
    for [key, portal] in wanted.items():
        named = portal.settings()
        if not portal.operational or key not in live.portals or len(named) == 0:
            continue
        changed = _changed_fields(named, live.portal_settings[key])
        if len(changed) > 0:
            sets.append(commands.portal_set(portal.address, portal.port, **changed))
    return destroys, (*adds, *sets)


def _plan_daemon(daemon: DaemonConfig, live: LiveState) -> Sequence[Command]:
    shown = live.daemon._asdict()
    changed = _changed_fields(daemon._asdict(), shown)
    if len(changed) == 0:
        return ()
    kept = {field: shown[field] for field in daemon._fields}
    return (commands.daemon_set(**{**kept, **changed}),)


def _plan_discovery(
    discovery: DiscoveryConfig,
    live: LiveState,
) -> Sequence[Command]:
    steps: list[Command] = []
    credentials = discovery.initiator_credentials
    if credentials is not None:
        current = live.discovery.initiator_credentials
        steps.extend(
            commands.discovery_clear_initiator_credential(initiator)
            for initiator in sorted(
                credential.initiator_name for credential in current
            )
            if initiator not in credentials
        )
        steps.extend(
            commands.discovery_set_initiator_credential(
                initiator,
                credential.chap_secret,
                credential.chap_name,
            )
            for [initiator, credential] in credentials.items()
        )
    wanted = discovery.target_credential
    if wanted is None:
        return tuple(steps)
    if wanted.chap_name is None:
        raise RuntimeError("a Discovery Target credential without a chap_name")
    steps.append(
        commands.discovery_set_target_credential(
            wanted.chap_name,
            wanted.chap_secret,
        )
    )
    return tuple(steps)


def _plan_block_devices(
    devices: Sequence[BlockDeviceConfig],
    live: LiveState,
    conflicts: list[str],
) -> Sequence[Command]:
    steps: list[Command] = []
    for device in devices:
        try:
            shown = live.block_devices[device.name]
        except KeyError:
            steps.append(_block_device_add(device))
            continue
        fields = device._asdict()
        for field in _BLOCK_DEVICE_FIELDS:
            _conflict_on_change(
                f"block_device {device.name}",
                field,
                fields[field],
                shown._asdict(),
                conflicts,
            )
    return tuple(steps)


def _block_device_add(device: BlockDeviceConfig) -> Command:
    options: dict[str, object] = {
        "logical_block_size": device.logical_block_size,
        "physical_block_size": device.physical_block_size,
        "rotation_rate": device.rotation_rate,
    }
    for [field, value] in (
        ("provisioning", device.provisioning),
        ("punch_holes", device.punch_holes),
        ("direct", device.direct),
        ("read_only", device.read_only),
    ):
        if value is not None:
            options[field] = value
    match device.backend:
        case "qcow2":
            return commands.block_device_add_qcow2(
                device.name,
                device.path,
                l2_cache_size=device.l2_cache_size,
                refcount_cache_size=device.refcount_cache_size,
                guess_backing_format=device.guess_backing_format is True,
                **options,
            )
        case "host_block_device":
            return commands.block_device_add_host_block_device(
                device.name,
                device.path,
                **options,
            )
        case _:
            return commands.block_device_add_raw_file(
                device.name,
                device.path,
                **options,
            )


def _plan_targets(
    targets: Sequence[TargetConfig],
    live: LiveState,
    conflicts: list[str],
) -> Sequence[Command]:
    steps: list[Command] = []
    for target in targets:
        acl = target.initiator_acl
        try:
            shown = live.targets[target.name]
        except KeyError:
            steps.append(
                commands.target_add(
                    target.name,
                    target.max_burst_length,
                    ANY_INITIATOR if acl is None else acl,
                    True if target.immediate_data is None else target.immediate_data,
                    target.max_io_workers,
                    target.portal_groups,
                )
            )
            steps.extend(_plan_credentials(target, ()))
            continue
        shown_fields = shown._asdict()
        _conflict_on_change(
            f"target {target.name}",
            "max_burst_length",
            target.max_burst_length,
            shown_fields,
            conflicts,
        )
        fields = target._asdict()
        changed = _changed_fields(
            {field: fields[field] for field in _TARGET_SET_FIELDS},
            shown_fields,
        )
        if acl is not None and not _same_initiator_acl(
            acl,
            shown.initiator_acl,
        ):
            changed = {**changed, "initiator_acl": acl}
        groups = target.portal_groups
        live_groups = _portal_group_keys(shown.portal_groups)
        if groups is not None and _portal_group_keys(groups) != live_groups:
            changed = {**changed, "portal_groups": groups}
        if len(changed) > 0:
            if acl is None:
                acl = shown.initiator_acl
            changed = {**changed, "initiator_acl": acl}
            if "immediate_data" not in changed:
                changed = {**changed, "immediate_data": shown.immediate_data}
            steps.append(commands.target_set(target.name, **changed))
        steps.extend(
            _plan_credentials(
                target,
                tuple(
                    credential.initiator_name
                    for credential in shown.initiator_credentials
                ),
            )
        )
    return tuple(steps)


def _plan_credentials(
    target: TargetConfig,
    live: Collection[str],
) -> Sequence[Command]:
    steps: list[Command] = []
    credentials = target.initiator_credentials
    if target.initiator_acl is not None and credentials is not None:
        listed = () if target.initiator_acl == ANY_INITIATOR else target.initiator_acl
        steps.extend(
            commands.target_clear_initiator_credential(target.name, initiator)
            for initiator in sorted(live)
            if initiator in listed and initiator not in credentials
        )
        steps.extend(
            commands.target_set_initiator_credential(
                target.name,
                initiator,
                credential.chap_secret,
                credential.chap_name,
            )
            for [initiator, credential] in credentials.items()
        )
    wanted = target.target_credential
    if wanted is not None:
        steps.append(
            commands.target_set_target_credential(
                target.name,
                wanted.chap_secret,
                wanted.chap_name,
            )
        )
    return tuple(steps)


def _same_initiator_acl(wanted: InitiatorAcl, current: InitiatorAcl) -> bool:
    if wanted == ANY_INITIATOR or current == ANY_INITIATOR:
        return wanted == current
    return sorted(wanted) == sorted(current)


def _portal_group_keys(groups: PortalGroups) -> object:
    if groups == ALL_PORTALS:
        return ALL_PORTALS
    return frozenset(
        (
            group.tag,
            frozenset(
                (_parse_address(portal.address), portal.port)
                for portal in group.portals
            ),
        )
        for group in groups
    )


def _plan_luns(
    desired: DesiredConfig,
    live: LiveState,
    conflicts: list[str],
) -> Sequence[Command]:
    targets = {target.name for target in desired.target} | set(live.targets)
    backends = _known_backends(desired.block_device, live)
    bindings: dict[str, list[str]] = {}
    for [[target, number], bound] in live.luns.items():
        if bound is not None:
            bindings.setdefault(bound, []).append(f"{target} LUN {number}")
    steps: list[Command] = []
    for lun in desired.lun:
        label = f"lun {lun.target_name} {lun.number}"
        if lun.number == 0:
            conflicts.append(f"{label}: LUN 0 is administrative")
            continue
        if lun.target_name not in targets:
            conflicts.append(
                f"{label}: target_name {lun.target_name} is neither in the documents "
                f"nor on the server"
            )
            continue
        if lun.block_device_name is not None and lun.block_device_name not in backends:
            conflicts.append(
                f"{label}: block_device_name {lun.block_device_name} is neither in the "
                f"documents nor on the server"
            )
            continue
        try:
            bound = live.luns[(lun.target_name, lun.number)]
        except KeyError:
            steps.append(_lun_add(lun, bindings))
            continue
        live_removable = (lun.target_name, lun.number) in live.removable_luns
        if lun.removable is not None and lun.removable != live_removable:
            conflicts.append(
                f"{label}: removable is {lun.removable!r} in the documents "
                f"but {live_removable!r} on the server"
            )
        elif lun.block_device_name is not None and bound is None and live_removable:
            steps.append(_lun_insert_medium(lun, lun.block_device_name, bindings))
        elif lun.block_device_name is not None and lun.block_device_name != bound:
            shown = "unbound" if bound is None else repr(bound)
            conflicts.append(
                f"{label}: block_device_name is {lun.block_device_name!r} in the "
                f"documents but {shown} on the server"
            )
    for [device, luns] in bindings.items():
        if backends[device] == "qcow2" and len(luns) > 1:
            conflicts.append(
                f"block_device {device}: a QCOW2 Block Device binds one LUN, "
                f"not {', '.join(luns)}"
            )
    return tuple(steps)


def _lun_add(lun: LunConfig, bindings: dict[str, list[str]]) -> Command:
    if lun.block_device_name is not None:
        bindings.setdefault(lun.block_device_name, []).append(
            f"{lun.target_name} LUN {lun.number}"
        )
    return commands.lun_add(
        lun.target_name,
        lun.number,
        lun.block_device_name,
        False if lun.removable is None else lun.removable,
    )


def _lun_insert_medium(
    lun: LunConfig,
    block_device: str,
    bindings: dict[str, list[str]],
) -> Command:
    bindings.setdefault(block_device, []).append(
        f"{lun.target_name} LUN {lun.number}"
    )
    return commands.lun_insert_medium(lun.target_name, lun.number, block_device)


def _known_backends(
    devices: Sequence[BlockDeviceConfig],
    live: LiveState,
) -> Mapping[str, Optional[str]]:
    backends: dict[str, Optional[str]] = {
        device.name: device.backend for device in devices
    }
    for [name, shown] in live.block_devices.items():
        backends[name] = shown.backend
    return backends


def _changed_fields(
    wanted: Mapping[str, object],
    shown: Mapping[str, object],
) -> Mapping[str, object]:
    return {
        field: value
        for [field, value] in wanted.items()
        if value is not None and shown[field] != value
    }


def _conflict_on_change(
    label: str,
    field: str,
    value: object,
    shown: Mapping[str, object],
    conflicts: list[str],
):
    if value is None:
        return
    current = shown[field]
    if current is None:
        conflicts.append(
            f"{label}: {field} is {value!r} in the documents and absent on "
            f"the server"
        )
        return
    if current != value:
        conflicts.append(
            f"{label}: {field} is {value!r} in the documents but "
            f"{current!r} on the server"
        )


def _parse_address(text: str) -> _Address:
    if text.startswith("[") and text.endswith("]"):
        address: _Address = ipaddress.IPv6Address(text[1:-1])
    else:
        address = ipaddress.ip_address(text)
    if isinstance(address, ipaddress.IPv6Address) and (
        address.scope_id is not None
    ):
        raise ValueError(f"{text} is a scoped address")
    return address


def _interface_text(interface: Optional[str]) -> str:
    if interface is None:
        return "none"
    return repr(interface)


def _live_portal_key(portal: NetworkPortal) -> _PortalKey:
    try:
        return _parse_address(portal.address), portal.port
    except ValueError as error:
        raise ControlError(f"portal list: {error}") from error
