from __future__ import annotations

import argparse
import asyncio
import sys
from typing import Optional

from riscsi_cmd import DEFAULT_CONTROL_SOCKET
from riscsi_cmd import DataLun
from riscsi_cmd import Error
from riscsi_cmd import connect


async def swap_medium(
    endpoint: str,
    target: str,
    number: int,
    destroy: bool,
    insert: Optional[str],
) -> Optional[str]:
    async with connect(endpoint) as client:
        shown = await client.lun_show(target, number)
        removed = shown.block_device_name if isinstance(shown, DataLun) else None
        if removed is not None:
            await client.lun_remove_medium(target, number)
        if destroy and removed is not None:
            await client.block_device_destroy(removed)
        if insert is not None:
            await client.lun_insert_medium(target, number, insert)
        return removed


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Take the Block Device out of a removable LUN, which stays on the "
            "Target and reports MEDIUM NOT PRESENT, and optionally insert "
            "another."
        ),
    )
    parser.add_argument("--control-socket", default=DEFAULT_CONTROL_SOCKET)
    parser.add_argument("--target-name", required=True)
    parser.add_argument("--lun", type=int, required=True)
    parser.add_argument(
        "--destroy",
        action="store_true",
        help="destroy the removed Block Device as well",
    )
    parser.add_argument(
        "--insert",
        metavar="BLOCK_DEVICE",
        help="an existing Block Device to insert into the LUN afterwards",
    )
    args = parser.parse_args()
    try:
        removed = asyncio.run(
            swap_medium(
                args.control_socket,
                args.target_name,
                args.lun,
                args.destroy,
                args.insert,
            )
        )
    except Error as error:
        sys.exit(str(error))
    if removed is None:
        print(f"{args.target_name} LUN {args.lun} held no medium")
    else:
        print(f"removed {removed} from {args.target_name} LUN {args.lun}")
    if args.insert is not None:
        print(f"inserted {args.insert} into {args.target_name} LUN {args.lun}")


if __name__ == "__main__":
    main()
