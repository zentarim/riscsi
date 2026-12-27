#!/usr/bin/env bash
# Run one riscsi load-test cell.
#
# Not part of `make test` or `make integration-test`. fio is the initiator
# (ioengine=libiscsi). This script does not call open-iscsi or iscsiadm and
# does not set CHAP variables.
#
# task_queue_length is threads x queue depth, at most 256. The server copies
# that value when the Target is spawned, so a change destroys LUN 1 and the
# Target, sets the daemon caps, and adds them again. max_tcp_connections is
# the thread count: each fio numjobs clone is its own session.
#
# Every ':' in the iSCSI URL, including the IQN colon, is written as '\:'
# in the job fio actually reads.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/.." && pwd)
JOBS=$HERE/jobs
PY=$HERE/lib/suite.py

RESULTS=${RISCSI_RESULTS:-$HERE/results}
BYTES=${RISCSI_IMAGE_BYTES:-1073741824}
IMAGE=${RISCSI_IMAGE:-}
ADDR=${RISCSI_ADDRESS:-127.0.0.1}
PORT=${RISCSI_PORT:-0}
TARGET=${RISCSI_TARGET:-iqn.2026-01.com.example:data}
PEER=${RISCSI_PEER:-127.0.0.1}
IPERF_PORT=${RISCSI_IPERF_PORT:-5201}
KNEE=${RISCSI_KNEE:-$HERE/knee.env}
BD=${RISCSI_BLOCK_DEVICE:-disk0}
SERVER=${RISCSI_SERVER:-}
CMD=${RISCSI_CMD:-}

SERVER_PID=
IPERF_PID=
WORK=
SOCK=
ISCSI_URL=
ISCSI_READY=0
IMAGE_READY=0
SPAWNED=0
SPAWN_THREADS=
SPAWN_DEPTH=
LOCAL_ENGINE=
ONCE=0
LOCAL_MODE=0
LIST_ONLY=0
SELF_TEST=0
FIO_RAN=0
CELLS=()
REPLAYS=()

usage() {
	cat <<'EOF'
Usage: load-testing/run-cell.sh --cell ID [--cell ID ...]

  --cell ID       Job id under load-testing/jobs (repeatable)
  --once          Do not repeat a steady-state tracking cell
  --local         Run a fio cell against the Raw File (io_uring or libaio)
  --replay ID     With baseline-local, replay only this fio cell (repeatable)
  --results DIR   Output directory (default: load-testing/results)
  --image PATH    Raw File path
  --bytes N       Raw File size, multiple of 512 and under 2 TiB
  --address ADDR  Portal address (no colon; default 127.0.0.1)
  --port PORT     Portal port; 0 picks a free one (default 0)
  --target IQN    Target iSCSI Name
  --peer HOST     iperf3 and ping peer (default 127.0.0.1)
  --knee FILE     max= and mid= dirth ids for cbw-max and cbw-mid
  --server PATH   riscsi-server binary
  --cmd PATH      riscsi-cmd binary
  --list          Print cell ids
  --help          Show this text

Tracking cells repeat until the five-round rule holds or 25 rounds.
cbw-max and cbw-mid read knee.env. CBW bssplit is every Table 13-1
row that fits in one IoBuf, including the 1% sizes from 1 KiB to
3.5 KiB. After a fio cell, gnuplot draws the figures under plots/.
EOF
}

# shellcheck disable=SC2329  # main installs this as the EXIT trap
cleanup() {
	if [[ -n $SERVER_PID ]]; then
		kill "$SERVER_PID" 2>/dev/null || true
		wait "$SERVER_PID" 2>/dev/null || true
	fi
	if [[ -n $IPERF_PID ]]; then
		kill "$IPERF_PID" 2>/dev/null || true
		wait "$IPERF_PID" 2>/dev/null || true
	fi
	if [[ -n $WORK ]]; then
		rm -rf "$WORK"
	fi
}

need_value() {
	if [[ $# -lt 2 || -z ${2:-} ]]; then
		echo "$1 needs a value" >&2
		exit 2
	fi
	if [[ ${2:0:2} == -- ]]; then
		echo "$1 needs a value" >&2
		exit 2
	fi
}

parse_args() {
	while [[ $# -gt 0 ]]; do
		case $1 in
		--cell)
			need_value "$@"
			CELLS+=("$2")
			shift 2
			;;
		--replay)
			need_value "$@"
			REPLAYS+=("$2")
			shift 2
			;;
		--results)
			need_value "$@"
			RESULTS=$2
			shift 2
			;;
		--image)
			need_value "$@"
			IMAGE=$2
			shift 2
			;;
		--bytes)
			need_value "$@"
			BYTES=$2
			shift 2
			;;
		--address)
			need_value "$@"
			ADDR=$2
			shift 2
			;;
		--port)
			need_value "$@"
			PORT=$2
			shift 2
			;;
		--target)
			need_value "$@"
			TARGET=$2
			shift 2
			;;
		--peer)
			need_value "$@"
			PEER=$2
			shift 2
			;;
		--knee)
			need_value "$@"
			KNEE=$2
			shift 2
			;;
		--server)
			need_value "$@"
			SERVER=$2
			shift 2
			;;
		--cmd)
			need_value "$@"
			CMD=$2
			shift 2
			;;
		--once) ONCE=1; shift ;;
		--local) LOCAL_MODE=1; shift ;;
		--list) LIST_ONLY=1; shift ;;
		--self-test) SELF_TEST=1; shift ;;
		--help|-h) usage; exit 0 ;;
		*)
			echo "unknown argument $1" >&2
			usage >&2
			exit 2
			;;
		esac
	done
}

validate_bytes() {
	local bytes=$1
	local two_tib=$((2 ** 41))
	if (( bytes < 512 || bytes >= two_tib || bytes % 512 != 0 )); then
		echo "image size ${bytes} must be a multiple of 512 and under 2 TiB" >&2
		exit 1
	fi
}

ensure_image() {
	if [[ $IMAGE_READY == 1 ]]; then
		return
	fi
	mkdir -p "$(dirname "$IMAGE")"
	if [[ -f $IMAGE ]]; then
		local actual
		actual=$(stat -c %s "$IMAGE")
		validate_bytes "$actual"
		if (( actual != BYTES )); then
			echo "image is ${actual} bytes; pass --bytes ${actual} or remove ${IMAGE}" >&2
			exit 1
		fi
	else
		validate_bytes "$BYTES"
		truncate -s "$BYTES" "$IMAGE" || exit 1
	fi
	IMAGE_READY=1
}

job_path() {
	local id=$1
	if [[ -f $JOBS/$id.fio ]]; then
		echo "$JOBS/$id.fio"
	elif [[ -f $JOBS/$id.cell ]]; then
		echo "$JOBS/$id.cell"
	else
		echo "unknown cell $id" >&2
		return 1
	fi
}

require_fio() {
	if ! command -v fio >/dev/null 2>&1; then
		echo "fio is not on PATH" >&2
		exit 1
	fi
}

local_engine() {
	if [[ -n $LOCAL_ENGINE ]]; then
		echo "$LOCAL_ENGINE"
		return
	fi
	require_fio
	local have
	have=$(fio --enghelp | sed -n 's/^[[:space:]]*//p')
	if grep -qx io_uring <<<"$have"; then
		LOCAL_ENGINE=io_uring
	elif grep -qx libaio <<<"$have"; then
		LOCAL_ENGINE=libaio
	else
		echo "fio has neither io_uring nor libaio" >&2
		exit 1
	fi
	echo "$LOCAL_ENGINE"
}

find_server() {
	if [[ -z $SERVER ]]; then
		if [[ -x $REPO/target/release/riscsi-server ]]; then
			SERVER=$REPO/target/release/riscsi-server
		elif [[ -x $REPO/target/debug/riscsi-server ]]; then
			SERVER=$REPO/target/debug/riscsi-server
		else
			echo "riscsi-server not found; make debug" >&2
			exit 1
		fi
	fi
	if [[ -z $CMD ]]; then
		CMD=$(dirname "$SERVER")/riscsi-cmd
	fi
	if [[ ! -x $SERVER || ! -x $CMD ]]; then
		echo "need executable riscsi-server and riscsi-cmd" >&2
		exit 1
	fi
}

start_server() {
	if [[ -n $SERVER_PID ]]; then
		return
	fi
	find_server
	WORK=$(mktemp -d "${TMPDIR:-/tmp}/riscsi-load.XXXXXX")
	SOCK=$WORK/control.sock
	"$SERVER" --control-socket "$SOCK" >"$RESULTS/server.log" 2>&1 &
	SERVER_PID=$!
	local i
	for ((i = 0; i < 100; i++)); do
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
	exit 1
}

riscsi_cmd() {
	local output status=0
	output=$("$CMD" --control-socket "$SOCK" "$@" 2>&1) || status=$?
	if (( status != 0 )); then
		echo "riscsi-cmd $* failed: $output" >&2
		exit 1
	fi
}

ensure_iscsi() {
	if [[ $ISCSI_READY == 1 ]]; then
		return
	fi
	if [[ $ADDR == *:* ]]; then
		echo "address must not contain a colon; set the port with --port" >&2
		exit 2
	fi
	local port
	port=$(python3 "$PY" port "$ADDR" "$PORT")
	start_server
	riscsi_cmd block_device add --name "$BD" --path "$IMAGE" --logical_block_size 512
	riscsi_cmd portal add --address "$ADDR" --port "$port"
	ISCSI_URL="iscsi://${ADDR}:${port}/${TARGET}/1"
	ISCSI_READY=1
}

# Caps are copied onto a Target at spawn. Recreate LUN 1 and the Target when
# the cell's threads or queue depth differ from the Target already running.
apply_caps() {
	local threads=$1
	local depth=$2
	local queue
	queue=$(python3 "$PY" queue "$threads" "$depth") || return 1
	if [[ $SPAWNED == 1 && $SPAWN_THREADS == "$threads" && $SPAWN_DEPTH == "$depth" ]]; then
		return
	fi
	if [[ $SPAWNED == 1 ]]; then
		riscsi_cmd lun destroy --target-name "$TARGET" --number 1
		riscsi_cmd target destroy --name "$TARGET"
		SPAWNED=0
	fi
	riscsi_cmd daemon set --task-queue-length "$queue" --max-tcp-connections "$threads"
	riscsi_cmd target add --name "$TARGET"
	riscsi_cmd lun add --target-name "$TARGET" --number 1 --block-device-name "$BD"
	SPAWNED=1
	SPAWN_THREADS=$threads
	SPAWN_DEPTH=$depth
}

resolve_concurrency() {
	local job=$1
	local spec id source
	spec=$(python3 "$PY" meta "$job" depth-from) || return 1
	source=$job
	if [[ -n $spec ]]; then
		id=$spec
		if [[ $spec == knee:* ]]; then
			id=$(python3 "$PY" knee "$KNEE" "${spec#knee:}") || return 1
		fi
		source=$JOBS/$id.fio
		if [[ ! -f $source ]]; then
			echo "depth source $id is not a job" >&2
			return 1
		fi
	fi
	THREADS=$(python3 "$PY" meta "$source" numjobs) || return 1
	DEPTH=$(python3 "$PY" meta "$source" iodepth) || return 1
}

ensure_iperf() {
	if timeout 2 bash -c "echo >/dev/tcp/${PEER}/${IPERF_PORT}" 2>/dev/null; then
		return
	fi
	case $PEER in
	127.0.0.1 | localhost | ::1)
		if ! command -v iperf3 >/dev/null 2>&1; then
			echo "iperf3 is not on PATH" >&2
			exit 1
		fi
		iperf3 -s -p "$IPERF_PORT" >"$RESULTS/iperf-server.log" 2>&1 &
		IPERF_PID=$!
		sleep 0.3
		;;
	*)
		echo "no iperf3 server on ${PEER}:${IPERF_PORT}" >&2
		exit 1
		;;
	esac
}

run_iperf() {
	local kind=$1
	local path=$2
	local seconds reverse=() dest status=0
	seconds=$(python3 "$PY" meta "$path" seconds)
	if [[ -z $seconds ]]; then
		seconds=10
	fi
	if ! command -v iperf3 >/dev/null 2>&1; then
		echo "iperf3 is not on PATH" >&2
		return 1
	fi
	ensure_iperf
	if [[ $kind == iperf-s2c ]]; then
		reverse=(-R)
	fi
	dest=$RESULTS/$kind
	mkdir -p "$dest"
	iperf3 -c "$PEER" -p "$IPERF_PORT" -t "$seconds" "${reverse[@]}" \
		>"$dest/iperf.txt" 2>&1 || status=$?
	if (( status != 0 )); then
		cat "$dest/iperf.txt" >&2
		return 1
	fi
}

run_ping() {
	local kind=$1
	local path=$2
	local count payload dest status=0
	local -a args
	count=$(python3 "$PY" meta "$path" count)
	if [[ -z $count ]]; then
		count=10
	fi
	if [[ $kind == jumbo ]]; then
		payload=$(python3 "$PY" meta "$path" size)
		args=(-M "do" -s "$payload" -c "$count" "$PEER")
	else
		args=(-c "$count" "$PEER")
	fi
	if ! command -v ping >/dev/null 2>&1; then
		echo "ping is not on PATH" >&2
		return 1
	fi
	dest=$RESULTS/$kind
	mkdir -p "$dest"
	ping "${args[@]}" >"$dest/ping.txt" 2>&1 || status=$?
	if (( status != 0 )); then
		cat "$dest/ping.txt" >&2
		return 1
	fi
}

record_nic() {
	local host=$1
	local route dev
	echo "# nic $host"
	route=$(ip -o route get "$host") || return 1
	dev=$(awk '{
		for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit }
	}' <<<"$route")
	if [[ -z $dev ]]; then
		echo "no device on the route to $host" >&2
		return 1
	fi
	echo "address=$host"
	echo "device=$dev"
	echo "route=$route"
	ip link show dev "$dev" 2>&1
	ethtool "$dev" 2>&1
	ethtool -k "$dev" 2>&1
}

run_host() {
	local dest=$RESULTS/baseline-host
	local cmd
	mkdir -p "$dest"
	for cmd in uname lscpu fio ip ethtool; do
		if ! command -v "$cmd" >/dev/null 2>&1; then
			echo "$cmd is not on PATH" >&2
			return 1
		fi
	done
	(
		echo "uname=$(uname -srmo)"
		echo "fio=$(fio --version)"
		if text=$(dpkg-query -W -f '${Version}' libiscsi7 2>/dev/null); then
			echo "libiscsi=$text"
		else
			text=$(ldd "$(command -v fio)" | awk '/libiscsi/ { print $1; exit }')
			echo "libiscsi=${text:-unknown}"
		fi
		echo
		echo "# cpu"
		lscpu
		echo
		record_nic "$ADDR" || exit 1
		if [[ $PEER != "$ADDR" ]]; then
			record_nic "$PEER" || exit 1
		fi
	) >"$dest/host.txt" || return 1
}

run_login() {
	local dest=$RESULTS/baseline-login
	local status=0
	if ! command -v iscsi-inq >/dev/null 2>&1; then
		echo "iscsi-inq is not on PATH" >&2
		return 1
	fi
	ensure_image
	ensure_iscsi
	apply_caps 1 1 || return 1
	mkdir -p "$dest"
	# Level 6 prints each target login key as "TargetLoginReply: Key=value".
	# Level 2 only says that the login succeeded.
	iscsi-inq -d 6 "$ISCSI_URL" >"$dest/login.txt" 2>&1 || status=$?
	if ! grep -q 'HeaderDigest' "$dest/login.txt"; then
		cat "$dest/login.txt" >&2
		return 1
	fi
	{
		echo
		echo "# daemon"
		"$CMD" --control-socket "$SOCK" daemon show
	} >>"$dest/login.txt" || return 1
	if (( status != 0 )); then
		echo "iscsi-inq exited $status; login keys are in $dest/login.txt" >&2
	fi
}

run_fio() {
	local id=$1
	local mode=$2
	local dest=$3
	local job=$JOBS/$id.fio
	local role min_bytes track max_rounds round round_count=0 steady=no
	local engine=- direct=0 filename actual count fio_status placeholder
	local -a window

	if [[ ! -f $job ]]; then
		echo "unknown fio cell $id" >&2
		return 1
	fi
	placeholder=$(python3 "$PY" meta "$job" placeholder) || return 1
	if [[ $placeholder == 1 ]]; then
		echo "PLACEHOLDER: $id has no bssplit. Table 13-1 weights for the suite sizes sum to 94 and were not redistributed." >&2
		return 1
	fi
	require_fio
	ensure_image
	role=$(python3 "$PY" meta "$job" role) || return 1
	min_bytes=$(python3 "$PY" meta "$job" min-bytes) || return 1
	if [[ $role == unwritten && -f ${IMAGE}.initialized ]]; then
		echo "baseline-unwritten must run before init-128k; ${IMAGE} is already filled" >&2
		return 1
	fi
	if [[ -n $min_bytes ]]; then
		actual=$(stat -c %s "$IMAGE") || return 1
		if (( actual < min_bytes )); then
			echo "image is ${actual} bytes; baseline-unwritten reads ${min_bytes}" >&2
			return 1
		fi
	fi
	resolve_concurrency "$job" || return 1
	if [[ $mode == local ]]; then
		engine=$(local_engine) || return 1
		direct=1
		filename=$IMAGE
	else
		ensure_iscsi
		apply_caps "$THREADS" "$DEPTH" || return 1
		filename=$ISCSI_URL
	fi
	track=$(python3 "$PY" meta "$job" track) || return 1
	max_rounds=1
	if [[ -n $track && $ONCE == 0 ]]; then
		max_rounds=25
	fi
	mkdir -p "$dest"
	: >"$dest/rounds.txt"
	for ((round = 1; round <= max_rounds; round++)); do
		local rdir
		rdir=$(printf '%s/round-%02d' "$dest" "$round")
		mkdir -p "$rdir" || return 1
		python3 "$PY" prepare "$job" "$rdir/job.fio" "$filename" \
			"$THREADS" "$DEPTH" "$engine" "$direct" || return 1
		fio_status=0
		FIO_RAN=1
		(
			cd "$rdir"
			env -u LIBISCSI_CHAP_USERNAME -u LIBISCSI_CHAP_PASSWORD \
				fio --output-format=json --output="$rdir/result.json" "$rdir/job.fio"
		) >"$rdir/fio.stdout" 2>"$rdir/fio.stderr" || fio_status=$?
		if (( fio_status != 0 )); then
			echo "fio failed for $id round $round" >&2
			cat "$rdir/fio.stderr" >&2
			return 1
		fi
		round_count=$round
		if [[ -n $track ]]; then
			python3 "$PY" metric "$track" "$rdir/result.json" | tee -a "$dest/rounds.txt" || return 1
			count=$(wc -l <"$dest/rounds.txt") || return 1
			if (( count >= 5 )); then
				mapfile -t window < <(tail -n 5 "$dest/rounds.txt")
				if python3 "$PY" steady "${window[@]}"; then
					steady=yes
					break
				fi
			fi
		fi
	done
	if [[ $role == init ]]; then
		touch "${IMAGE}.initialized"
	fi
	{
		echo "cell=$id"
		echo "mode=$mode"
		echo "rounds=$round_count"
		if [[ -n $track ]]; then
			echo "track=$track"
			echo "steady=$steady"
		fi
	} >"$dest/summary.txt"
	if [[ -n $track && $steady == no ]]; then
		echo "$id: steady state not reached after ${round_count} rounds; last five are in $dest/rounds.txt" >&2
	fi
}

run_local_batch() {
	local -a ids=()
	local id status=0
	if [[ ${#REPLAYS[@]} -gt 0 ]]; then
		ids=("${REPLAYS[@]}")
	else
		while IFS= read -r id; do
			if [[ -f $JOBS/$id.fio ]]; then
				ids+=("$id")
			fi
		done < <(python3 "$PY" list "$JOBS")
	fi
	for id in "${ids[@]}"; do
		echo "baseline-local $id"
		run_fio "$id" local "$RESULTS/baseline-local/$id" || status=1
	done
	return "$status"
}

run_cell() {
	local id=$1
	local path kind
	path=$(job_path "$id") || return 1
	kind=$(python3 "$PY" meta "$path" kind) || return 1
	if [[ $LOCAL_MODE == 1 && $kind != fio && $kind != local && $kind != host ]]; then
		echo "--local does not apply to $id" >&2
		return 1
	fi
	case $kind in
	fio)
		if [[ $LOCAL_MODE == 1 ]]; then
			run_fio "$id" local "$RESULTS/$id"
		else
			run_fio "$id" iscsi "$RESULTS/$id"
		fi
		;;
	local)
		run_local_batch
		;;
	iperf-c2s | iperf-s2c)
		run_iperf "$kind" "$path"
		;;
	ping | jumbo)
		run_ping "$kind" "$path"
		;;
	host)
		run_host
		;;
	login)
		run_login
		;;
	*)
		echo "unknown kind $kind for $id" >&2
		return 1
		;;
	esac
}

main() {
	parse_args "$@"
	if [[ $SELF_TEST == 1 ]]; then
		python3 "$HERE/lib/test_suite.py"
		exit
	fi
	if [[ $LIST_ONLY == 1 ]]; then
		python3 "$PY" list "$JOBS"
		exit
	fi
	if [[ ${#CELLS[@]} -eq 0 ]]; then
		usage >&2
		exit 2
	fi
	if [[ ${#REPLAYS[@]} -gt 0 ]]; then
		local id replay_ok=0
		for id in "${CELLS[@]}"; do
			if [[ $id == baseline-local ]]; then
				replay_ok=1
			fi
		done
		if [[ $replay_ok == 0 ]]; then
			echo "--replay is only for baseline-local" >&2
			exit 2
		fi
	fi
	unset LIBISCSI_CHAP_USERNAME LIBISCSI_CHAP_PASSWORD
	mkdir -p "$RESULTS"
	if [[ -z $IMAGE ]]; then
		IMAGE=$RESULTS/disk.raw
	fi
	IMAGE=$(realpath -m "$IMAGE")
	trap cleanup EXIT
	local id status=0
	for id in "${CELLS[@]}"; do
		run_cell "$id" || status=1
	done
	if [[ $FIO_RAN == 1 ]]; then
		python3 "$PY" plots "$RESULTS" || status=1
	fi
	exit "$status"
}

main "$@"
