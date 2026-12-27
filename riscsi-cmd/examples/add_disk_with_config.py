from __future__ import annotations

import argparse
import asyncio
import json
import sys
from typing import Optional

from riscsi_cmd import DEFAULT_CONTROL_SOCKET
from riscsi_cmd import BlockDeviceConfig
from riscsi_cmd import DesiredConfig
from riscsi_cmd import Error
from riscsi_cmd import LunConfig
from riscsi_cmd import MergeReport
from riscsi_cmd import MergeStep
from riscsi_cmd import PortalConfig
from riscsi_cmd import TargetConfig
from riscsi_cmd import apply_merge
from riscsi_cmd import connect
from riscsi_cmd import gather_live
from riscsi_cmd import plan_merge
from riscsi_cmd.config import BACKENDS
from riscsi_cmd.config import Backend


def desired_disk(
    target: str,
    block_device: str,
    path: str,
    backend: Backend,
    number: int,
    address: Optional[str],
) -> DesiredConfig:
    portals = () if address is None else (PortalConfig(address),)
    return DesiredConfig(
        portal=portals,
        block_device=(BlockDeviceConfig(block_device, path, backend=backend),),
        target=(TargetConfig(target),),
        lun=(LunConfig(target, number, block_device),),
    )


async def merge_disk(
    endpoint: str,
    desired: DesiredConfig,
    dry_run: bool,
) -> MergeReport:
    async with connect(endpoint) as client:
        steps = plan_merge(desired, await gather_live(client))
        if dry_run:
            return MergeReport(
                tuple(MergeStep(command, "not_sent") for command in steps)
            )
        return await apply_merge(client, steps)


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Bring a disk on a Target into being by merge: running it again "
            "sends nothing."
        ),
    )
    parser.add_argument("--control-socket", default=DEFAULT_CONTROL_SOCKET)
    parser.add_argument("--target-name", required=True)
    parser.add_argument("--block-device-name", required=True)
    parser.add_argument("--path", required=True)
    parser.add_argument(
        "--backend",
        choices=BACKENDS,
        default="raw_file",
    )
    parser.add_argument("--lun", type=int, default=1)
    parser.add_argument("--address", help="a portal to open, port 3260")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print the planned commands and send none",
    )
    args = parser.parse_args()
    desired = desired_disk(
        args.target_name,
        args.block_device_name,
        args.path,
        args.backend,
        args.lun,
        args.address,
    )
    try:
        report = asyncio.run(
            merge_disk(args.control_socket, desired, args.dry_run)
        )
    except Error as error:
        sys.exit(str(error))
    print(json.dumps(report.as_value(), indent=2, sort_keys=True))
    if not args.dry_run and report.stopped_at() is not None:
        sys.exit(1)


if __name__ == "__main__":
    main()
