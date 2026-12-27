#!/bin/sh
# Runs one root test inside a virtme-ng guest, as root: the make targets of
# the root tests start the guest and call this. The guest sees the host's
# file system through overlays, and the host's open-iscsi state is root-only,
# so iscsid gets an empty state and an InitiatorName of its own on tmpfs.
#
# Usage: root-test-guest.sh VARIABLE TEST-BINARY [TEST-ARGUMENT...]
# Sets VARIABLE=1, the opt-in of the test, and runs TEST-BINARY.
set -eu

if [ "$#" -lt 2 ]; then
	echo "usage: $0 VARIABLE TEST-BINARY [TEST-ARGUMENT...]" >&2
	exit 2
fi
variable=$1
binary=$2
shift 2

echo "guest kernel $(uname -r)"

mount -t tmpfs tmpfs /etc/iscsi
mount -t tmpfs tmpfs /var/lib/iscsi
echo 'InitiatorName=iqn.2026-12.org.riscsi:root-test' > /etc/iscsi/initiatorname.iscsi
echo 'node.startup = manual' > /etc/iscsi/iscsid.conf
iscsid

# Debian builds loop as a module, so /dev/loop-control needs it loaded.
modprobe loop

exec env "$variable=1" "$binary" "$@"
