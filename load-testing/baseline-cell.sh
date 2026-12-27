#!/usr/bin/env bash
# Fixed fio cell for the hot-path baseline.
#
# Six jobs per image, on a 1 GiB Raw File and a 1 GiB QCOW2 image:
#   4 KiB randread  queue depth 1 and 32
#   4 KiB randwrite queue depth 1 and 32
#   256 KiB sequential read and write at queue depth 32
# numjobs=1, runtime=20s, ramp_time=5s, time_based.
#
# Does not build. Set RISCSI_SERVER and RISCSI_CMD to override the release
# binaries, and RISCSI_FIO to override /usr/local/bin/fio.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/.." && pwd)
FIO=${RISCSI_FIO:-/usr/local/bin/fio}
SERVER=${RISCSI_SERVER:-$REPO/target/release/riscsi-server}
CMD=${RISCSI_CMD:-$REPO/target/release/riscsi-cmd}
ADDR=${RISCSI_ADDRESS:-127.0.0.1}
PORT=${RISCSI_PORT:-0}
TARGET=${RISCSI_TARGET:-iqn.2026-01.com.example:data}
BD=${RISCSI_BLOCK_DEVICE:-disk0}
BYTES=${RISCSI_IMAGE_BYTES:-1073741824}
STAMP=$(date -u +%Y-%m-%d)
RESULTS=${RISCSI_RESULTS:-$HERE/results/baseline-$STAMP}

SERVER_PID=
WORK=
SOCK=

CELLS=(
	randread-4k-qd1
	randread-4k-qd32
	randwrite-4k-qd1
	randwrite-4k-qd32
	read-256k-qd32
	write-256k-qd32
)

# shellcheck disable=SC2329  # main installs this as the EXIT trap
cleanup() {
	if [[ -n ${SERVER_PID} ]]; then
		kill "$SERVER_PID" 2>/dev/null || true
		wait "$SERVER_PID" 2>/dev/null || true
	fi
	if [[ -n ${WORK} ]]; then
		rm -rf "$WORK"
	fi
}
trap cleanup EXIT

require_tools() {
	if [[ ! -x $FIO ]]; then
		echo "fio is not executable: $FIO" >&2
		exit 1
	fi
	if [[ ! -x $SERVER || ! -x $CMD ]]; then
		echo "need executable riscsi-server and riscsi-cmd ($SERVER, $CMD)" >&2
		exit 1
	fi
	if ! command -v qemu-img >/dev/null 2>&1; then
		echo "qemu-img is not installed; a 1 GiB QCOW2 image needs qemu-img create -f qcow2" >&2
		exit 1
	fi
	if ! command -v iscsi-inq >/dev/null 2>&1; then
		echo "iscsi-inq is not on PATH" >&2
		exit 1
	fi
	if ! command -v python3 >/dev/null 2>&1; then
		echo "python3 is not on PATH" >&2
		exit 1
	fi
	if [[ $ADDR == *:* ]]; then
		echo "address must not contain a colon; set the port with RISCSI_PORT" >&2
		exit 1
	fi
	if (( BYTES < 512 || BYTES % 512 != 0 )); then
		echo "image size ${BYTES} must be a multiple of 512" >&2
		exit 1
	fi
}

start_server() {
	WORK=$(mktemp -d "${TMPDIR:-/tmp}/riscsi-baseline.XXXXXX")
	SOCK=$WORK/control.sock
	env -u RUST_LOG "$SERVER" --control-socket "$SOCK" >"$RESULTS/server.log" 2>&1 &
	SERVER_PID=$!
	local i
	for ((i = 0; i < 150; i++)); do
		if [[ -S $SOCK ]] && "$CMD" --control-socket "$SOCK" daemon show >/dev/null 2>&1; then
			return 0
		fi
		if ! kill -0 "$SERVER_PID" 2>/dev/null; then
			echo "riscsi-server exited" >&2
			cat "$RESULTS/server.log" >&2
			exit 1
		fi
		sleep 0.1
	done
	echo "riscsi-server did not become ready" >&2
	cat "$RESULTS/server.log" >&2
	exit 1
}

riscsi_cmd() {
	local output status=0
	output=$("$CMD" --control-socket "$SOCK" "$@" 2>&1) || status=$?
	if (( status != 0 )); then
		echo "riscsi-cmd $* failed: $output" >&2
		echo "--- server log ---" >&2
		tail -n 40 "$RESULTS/server.log" >&2 || true
		exit 1
	fi
}

server_alive() {
	if ! kill -0 "$SERVER_PID" 2>/dev/null; then
		echo "riscsi-server exited" >&2
		cat "$RESULTS/server.log" >&2
		exit 1
	fi
}

render_job() {
	local src=$1
	local dest=$2
	local url=$3
	python3 - "$src" "$dest" "$url" "$BYTES" <<'PY'
import pathlib
import sys

src, dest, url, nbytes = sys.argv[1:]

def escape(text: str) -> str:
    out = []
    for char in text:
        if char == "\\":
            out.append("\\\\")
        elif char == ":":
            out.append("\\:")
        else:
            out.append(char)
    return "".join(out)

text = pathlib.Path(src).read_text()
text = text.replace("__ISCSI_FILENAME__", escape(url))
text = text.replace("__FILL_BYTES__", nbytes)
if "__" in text:
    raise SystemExit(f"unsubstituted placeholder in {src}")
pathlib.Path(dest).write_text(text)
PY
}

run_fio() {
	local id=$1
	local url=$2
	local dest_dir=$3
	local limit=$4
	local src=$HERE/baseline/$id.fio
	local status=0
	server_alive
	mkdir -p "$dest_dir"
	render_job "$src" "$dest_dir/$id.fio" "$url"
	env -u LIBISCSI_CHAP_USERNAME -u LIBISCSI_CHAP_PASSWORD \
		timeout --kill-after=15 "$limit" \
		"$FIO" --output-format=json --output="$dest_dir/$id.json" "$dest_dir/$id.fio" \
		>"$dest_dir/$id.stdout" 2>"$dest_dir/$id.stderr" || status=$?
	if (( status != 0 )); then
		echo "fio ${id} exited ${status}" >&2
		cat "$dest_dir/$id.stderr" >&2 || true
		echo "--- server log ---" >&2
		tail -n 40 "$RESULTS/server.log" >&2 || true
		exit 1
	fi
	python3 - "$dest_dir/$id.json" <<'PY'
import json
import sys

job = json.load(open(sys.argv[1]))["jobs"][0]
if job.get("error"):
    raise SystemExit(f"fio job error {job['error']}")
ios = job["read"]["total_ios"] + job["write"]["total_ios"]
if ios == 0:
    raise SystemExit("fio recorded no I/O")
PY
}

write_summary() {
	local fio_version memlock
	fio_version=$("$FIO" --version)
	memlock=$(ulimit -l)
	python3 - "$RESULTS" "$fio_version" "$memlock" "$STAMP" "$BYTES" <<'PY'
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
fio_version, memlock, stamp, nbytes = sys.argv[2:]
order = [
    "randread-4k-qd1",
    "randread-4k-qd32",
    "randwrite-4k-qd1",
    "randwrite-4k-qd32",
    "read-256k-qd32",
    "write-256k-qd32",
]
kinds = (("raw", "Raw File"), ("qcow2", "QCOW2"))
lines = [
    f"# fio baseline {stamp}",
    "",
    f"fio `{fio_version}`, libiscsi engine. Image size {int(nbytes)} bytes.",
    "Each measured job is `numjobs=1`, `runtime=20s`, `ramp_time=5s`, `time_based`.",
    f"Daemon caps: `task_queue_length=32`, `max_tcp_connections=1`, `nop_idle_interval=0`. Locked memory ulimit: {memlock} KiB.",
    "",
    "Each image is filled once with a sequential 256 KiB write before the measured jobs so reads hit allocated data. The fill is not in the table.",
    "",
    "| Job | Image | IOPS | MiB/s | Mean clat (us) | p99 clat (us) |",
    "| --- | --- | ---: | ---: | ---: | ---: |",
]
for kind, label in kinds:
    for name in order:
        path = root / kind / f"{name}.json"
        job = json.loads(path.read_text())["jobs"][0]
        direction = "read" if job["read"]["total_ios"] else "write"
        stats = job[direction]
        clat = stats["clat_ns"]
        p99 = clat["percentile"]["99.000000"]
        iops = stats["iops"]
        mib = stats["bw_bytes"] / (1024 * 1024)
        mean_us = clat["mean"] / 1000
        p99_us = p99 / 1000
        lines.append(
            f"| {name} | {label} | {iops:.1f} | {mib:.2f} | {mean_us:.1f} | {p99_us:.1f} |"
        )
lines.append("")
(root / "summary.md").write_text("\n".join(lines))
PY
}

# KiB of locked memory the cell registers: 32 x 256 KiB medium buffers,
# a 66-deep 256 KiB data-segment region, a 32-deep 64 KiB QCOW2 scratch
# region, and slack for the io_uring.
memlock_need_kib() {
	local queue=32
	local burst_kib=256
	local medium_kib=$((queue * burst_kib))
	local data_kib=$((2 * (queue + 1) * burst_kib))
	local scratch_kib=$((queue * 64))
	local ring_kib=1024
	echo $((medium_kib + data_kib + scratch_kib + ring_kib))
}

require_memlock() {
	ulimit -l unlimited 2>/dev/null || true
	local have need
	have=$(ulimit -l)
	need=$(memlock_need_kib)
	if [[ $have == unlimited ]]; then
		return 0
	fi
	if (( have >= need )); then
		return 0
	fi
	echo "locked memory is ${have} KiB; this cell needs about ${need} KiB." >&2
	echo "task_queue_length 32 registers 32 x 256 KiB medium buffers plus PDU regions." >&2
	echo "The hard RLIMIT_MEMLOCK cannot be raised from this process." >&2
	exit 1
}

main() {
	require_tools
	require_memlock
	mkdir -p "$RESULTS"
	local port
	port=$(python3 "$HERE/lib/suite.py" port "$ADDR" "$PORT")
	start_server
	local url="iscsi://${ADDR}:${port}/${TARGET}/1"
	riscsi_cmd daemon set --task-queue-length 32 --max-tcp-connections 1
	riscsi_cmd portal add --address "$ADDR" --port "$port"

	local spec kind backend path dest
	for spec in "raw:raw_file:${WORK}/disk.raw" "qcow2:qcow2:${WORK}/disk.qcow2"; do
		IFS=: read -r kind backend path <<<"$spec"
		if [[ $kind == raw ]]; then
			truncate -s "$BYTES" "$path"
		else
			qemu-img create -f qcow2 "$path" "$BYTES"
		fi
		riscsi_cmd block_device add --name "$BD" --path "$path" \
			--logical_block_size 512 --backend "$backend"
		riscsi_cmd target add --name "$TARGET"
		riscsi_cmd lun add --target-name "$TARGET" --number 1 --block-device-name "$BD"
		dest=$RESULTS/$kind
		mkdir -p "$dest"
		if ! timeout 30 iscsi-inq -d 1 "$url" >"$dest/login.txt" 2>&1; then
			echo "iscsi-inq failed for ${kind}" >&2
			cat "$dest/login.txt" >&2
			exit 1
		fi
		run_fio fill-256k "$url" "$dest" 900
		local id
		for id in "${CELLS[@]}"; do
			run_fio "$id" "$url" "$dest" 145
		done
		riscsi_cmd lun destroy --target-name "$TARGET" --number 1
		riscsi_cmd target destroy --name "$TARGET"
		riscsi_cmd block_device destroy --name "$BD"
	done
	write_summary
	echo "baseline written to $RESULTS"
}

main "$@"
