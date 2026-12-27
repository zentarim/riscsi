from __future__ import annotations

import argparse
import asyncio
import json
import sys

from riscsi_cmd import AlreadyExists
from riscsi_cmd import DEFAULT_CONTROL_SOCKET
from riscsi_cmd import DEFAULT_PORTAL_PORT
from riscsi_cmd import Client
from riscsi_cmd import DataLun
from riscsi_cmd import Error
from riscsi_cmd import connect


async def export_qcow2_image(
    endpoint: str,
    target: str,
    block_device: str,
    path: str,
    address: str,
    port: int,
    direct: bool,
) -> DataLun:
    async with connect(endpoint) as client:
        await _add_portal(client, address, port)
        await client.block_device_add_qcow2(block_device, path, direct=direct)
        await client.target_add(target)
        return await client.lun_add(target, 1, block_device_name=block_device)


async def _add_portal(client: Client, address: str, port: int):
    try:
        await client.portal_add(address, port)
    except AlreadyExists:
        print(f"portal {address}:{port} is already open", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(
        description="Export a QCOW2 image as LUN 1 of a new Target.",
    )
    parser.add_argument("--control-socket", default=DEFAULT_CONTROL_SOCKET)
    parser.add_argument(
        "--target-name",
        required=True,
        help="the new Target's name, such as iqn.2026-12.org.example:disk1",
    )
    parser.add_argument("--block-device-name", required=True)
    parser.add_argument("--path", required=True, help="the QCOW2 Overlay")
    parser.add_argument("--address", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_PORTAL_PORT)
    parser.add_argument(
        "--direct",
        action="store_true",
        help="open every file of the chain with O_DIRECT, past the page cache",
    )
    args = parser.parse_args()
    try:
        lun = asyncio.run(
            export_qcow2_image(
                args.control_socket,
                args.target_name,
                args.block_device_name,
                args.path,
                args.address,
                args.port,
                args.direct,
            )
        )
    except Error as error:
        sys.exit(str(error))
    print(json.dumps(lun._asdict(), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
