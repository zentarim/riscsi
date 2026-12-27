from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Sequence

from riscsi_cmd import DEFAULT_CONTROL_SOCKET
from riscsi_cmd import Busy
from riscsi_cmd import Error
from riscsi_cmd import connect


async def remove_target(
    endpoint: str,
    target: str,
    keep_block_devices: bool,
) -> Sequence[str]:
    async with connect(endpoint) as client:
        bound: list[str] = []
        [_administrative, data_luns] = await client.lun_list(target)
        for lun in data_luns:
            await client.lun_destroy(target, lun.number)
            if lun.block_device_name is not None:
                bound.append(lun.block_device_name)
        await client.target_destroy(target)
        if keep_block_devices:
            return ()
        destroyed: list[str] = []
        for block_device in dict.fromkeys(bound):
            try:
                await client.block_device_destroy(block_device)
            except Busy:
                print(
                    f"kept {block_device}, another Target binds it",
                    file=sys.stderr,
                )
                continue
            destroyed.append(block_device)
        return tuple(destroyed)


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Remove a Target with its disks: destroy its LUNs, the Target, "
            "which ends its Sessions, and the Block Devices its LUNs bound."
        ),
    )
    parser.add_argument("--control-socket", default=DEFAULT_CONTROL_SOCKET)
    parser.add_argument("--target-name", required=True)
    parser.add_argument(
        "--keep-block-devices",
        action="store_true",
        help="leave the Block Devices on the server for another Target",
    )
    args = parser.parse_args()
    try:
        destroyed = asyncio.run(
            remove_target(
                args.control_socket,
                args.target_name,
                args.keep_block_devices,
            )
        )
    except Error as error:
        sys.exit(str(error))
    print(f"destroyed Target {args.target_name}")
    for block_device in destroyed:
        print(f"destroyed Block Device {block_device}")


if __name__ == "__main__":
    main()
