#!/bin/bash
# Write riscsi-server.8, riscsi-cmd.8 and riscsi.toml.5 into the directory
# named by $1, dated $2 and for version $3. Runs from the repository root;
# `make man` and build-deb.sh call it.
set -euo pipefail

out=${1:?}
date=${2:?}
version=${3:?}

mkdir -p "$out"
cargo run --quiet --locked -p riscsi-server --example man -- \
	packaging/man/riscsi-server.8.in "$date" "$version" >"$out/riscsi-server.8.tmp"
PYTHONPATH=riscsi-cmd/src PYTHONDONTWRITEBYTECODE=1 "${PYTHON:-python3}" -m riscsi_cmd.manpage \
	packaging/man/riscsi-cmd.8.in "$date" "$version" >"$out/riscsi-cmd.8.tmp"
sed -e "s/@DATE@/$date/" -e "s/@VERSION@/$version/" \
	packaging/man/riscsi.toml.5.in >"$out/riscsi.toml.5.tmp"
mv "$out/riscsi-server.8.tmp" "$out/riscsi-server.8"
mv "$out/riscsi-cmd.8.tmp" "$out/riscsi-cmd.8"
mv "$out/riscsi.toml.5.tmp" "$out/riscsi.toml.5"
