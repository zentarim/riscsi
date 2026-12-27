from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Sequence

from riscsi_cmd import DEFAULT_CONTROL_SOCKET
from riscsi_cmd import Busy
from riscsi_cmd import Client
from riscsi_cmd import Error
from riscsi_cmd import connect


async def remove_disk(
    endpoint: str,
    block_device: str,
    wait: float,
    interval: float,
) -> Sequence[tuple[str, int]]:
    async with connect(endpoint) as client:
        luns = await luns_binding(client, block_device)
        for [target, number] in luns:
            await destroy_lun(client, target, number, wait, interval)
        await client.block_device_destroy(block_device)
        return luns


async def luns_binding(
    client: Client,
    block_device: str,
) -> Sequence[tuple[str, int]]:
    found: list[tuple[str, int]] = []
    for target in await client.target_list():
        [_administrative, data_luns] = await client.lun_list(target)
        for lun in data_luns:
            if lun.block_device_name == block_device:
                found.append((target, lun.number))
    return tuple(found)


async def destroy_lun(
    client: Client,
    target: str,
    number: int,
    wait: float,
    interval: float,
):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + wait
    while True:
        try:
            await client.lun_destroy(target, number)
            return
        except Busy as error:
            if loop.time() + interval > deadline:
                raise
            print(
                f"{target} LUN {number} is busy, retrying: {error.message}",
                file=sys.stderr,
            )
        await asyncio.sleep(interval)


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Remove a disk: destroy every LUN that binds the Block Device, "
            "then the Block Device. Commands still running on those LUNs end "
            "with an error, so have initiators stop using the disk first."
        ),
    )
    parser.add_argument("--control-socket", default=DEFAULT_CONTROL_SOCKET)
    parser.add_argument("--block-device-name", required=True)
    parser.add_argument(
        "--wait",
        type=float,
        default=30.0,
        help=(
            "seconds to keep retrying a LUN that is busy, held by a format "
            "or by an initiator's PREVENT MEDIUM REMOVAL"
        ),
    )
    args = parser.parse_args()
    try:
        luns = asyncio.run(
            remove_disk(args.control_socket, args.block_device_name, args.wait, 1.0)
        )
    except Error as error:
        sys.exit(str(error))
    for [target, number] in luns:
        print(f"destroyed {target} LUN {number}")
    print(f"destroyed Block Device {args.block_device_name}")


if __name__ == "__main__":
    main()
