from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Sequence

from riscsi_cmd import DEFAULT_CONTROL_SOCKET
from riscsi_cmd import Error
from riscsi_cmd import DataLunSummary
from riscsi_cmd import Refused
from riscsi_cmd import connect
from riscsi_cmd.config import BACKENDS
from riscsi_cmd.config import Backend

HIGHEST_LUN = 255


async def add_disk_to_target(
    endpoint: str,
    target: str,
    block_device: str,
    path: str,
    backend: Backend,
    read_only: bool,
) -> int:
    async with connect(endpoint) as client:
        [_administrative, data_luns] = await client.lun_list(target)
        number = first_free_lun(data_luns)
        match backend:
            case "raw_file":
                await client.block_device_add_raw_file(
                    block_device,
                    path,
                    read_only=read_only,
                )
            case "qcow2":
                await client.block_device_add_qcow2(
                    block_device,
                    path,
                    read_only=read_only,
                )
            case "host_block_device":
                await client.block_device_add_host_block_device(
                    block_device,
                    path,
                    read_only=read_only,
                )
        try:
            await client.lun_add(target, number, block_device_name=block_device)
        except Refused:
            await client.block_device_destroy(block_device)
            raise
        return number


def first_free_lun(luns: Sequence[DataLunSummary]) -> int:
    taken = frozenset(lun.number for lun in luns)
    for number in range(1, HIGHEST_LUN + 1):
        if number not in taken:
            return number
    raise RuntimeError(f"every LUN from 1 to {HIGHEST_LUN} is taken")


def main():
    parser = argparse.ArgumentParser(
        description="Add a disk to a Target at its first free LUN.",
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
    parser.add_argument("--read-only", action="store_true")
    args = parser.parse_args()
    try:
        number = asyncio.run(
            add_disk_to_target(
                args.control_socket,
                args.target_name,
                args.block_device_name,
                args.path,
                args.backend,
                args.read_only,
            )
        )
    except Error as error:
        sys.exit(str(error))
    print(f"{args.block_device_name} is LUN {number} of {args.target_name}")


if __name__ == "__main__":
    main()
