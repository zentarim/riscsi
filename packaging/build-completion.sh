#!/bin/bash
# Write the riscsi-cmd bash completion script into the directory named by $1.
# Runs from the repository root; `make completion` and build-deb.sh call it.
set -euo pipefail

out=${1:?}

mkdir -p "$out"
PYTHONPATH=riscsi-cmd/src PYTHONDONTWRITEBYTECODE=1 "${PYTHON:-python3}" -m riscsi_cmd.completion \
	>"$out/riscsi-cmd.tmp"
mv "$out/riscsi-cmd.tmp" "$out/riscsi-cmd"
