#!/bin/bash
# Install the riscsi .deb named by $1, run its two commands and purge it
# (ADR-0108). Runs as root in a debian:trixie container that is thrown away.
set -euo pipefail

deb=${1:?}
export DEBIAN_FRONTEND=noninteractive

apt-get update
apt-get install -y --no-install-recommends "$deb"

getent passwd riscsi
riscsi-server --help
riscsi-cmd --help

apt-get purge -y riscsi

for path in /usr/sbin/riscsi-server /usr/bin/riscsi-cmd \
	/usr/lib/python3/dist-packages/riscsi_cmd; do
	if [[ -e "$path" ]]; then
		echo "$path is left after the purge" >&2
		exit 1
	fi
done
