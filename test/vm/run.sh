#!/bin/bash
set -euo pipefail
ulimit -v 8388608

VMDIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SWINIT=$VMDIR/bin/swinit
TPM_DEVICE=/dev/tpmrm0
SET=
OUT=
WORK=

die() {
	printf 'run.sh: %s\n' "$*" >&2
	exit 2
}

find_set() {
	local d
	for d in "$1" "$VMDIR/$1"; do
		if [ -f "$d/tests.txt" ] && [ -f "$d/set.conf" ]; then
			(cd -- "$d" && pwd)
			return
		fi
	done
	die "$1 is not a test set: no tests.txt and set.conf there or in $VMDIR/$1"
}

load_set() {
	SET=$(find_set "$1")
	SUPPORT=()
	DATA=()
	PEERS=
	. "$SET/set.conf"
	[[ -z $PEERS || $PEERS =~ ^[0-9.]+(,[0-9.]+)*$ ]] || die "$SET/set.conf: PEERS must be comma-separated IPv4 addresses"
}

read_tests() {
	NAMES=()
	SECS=()
	RUNS=()
	local name secs run extra
	while read -r name secs run extra; do
		case $name in '' | '#'*) continue ;; esac
		[[ $name =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && $secs =~ ^[0-9]+$ && -z $extra ]] ||
			die "bad line in tests.txt: $name $secs $run $extra"
		[ -x "$SET/bin/$name" ] || die "missing $SET/bin/$name"
		NAMES+=("$name")
		SECS+=("$secs")
		RUNS+=("$run")
	done <"$SET/tests.txt"
	[ "${#NAMES[@]}" -gt 0 ] || die "tests.txt lists no binaries"
}

check_work() {
	[[ $WORK =~ ^/[A-Za-z0-9/._-]*/vmtest\.[A-Za-z0-9]{6}$ ]] && [ -d "$WORK" ] ||
		die "unexpected temp dir $WORK"
}

mounts_under() {
	awk -v p="$1/" 'index($5, p) == 1 {print $5}' /proc/self/mountinfo | sort -r
}

release_mounts() {
	local m
	mounts_under "$1" | while read -r m; do
		umount -l -- "$m" 2>/dev/null || true
	done
}

system_info() {
	local cfg pat='^(# )?CONFIG_(FANOTIFY|FANOTIFY_ACCESS_PERMISSIONS|TMPFS)( is not set|=)'
	cfg=/boot/config-$(uname -r)
	echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
	echo "uname -a: $(uname -a)"
	echo "/proc/version: $(cat /proc/version)"
	echo "id: $(id)"
	grep '^CapEff:' /proc/self/status || true
	if [ -r /proc/config.gz ]; then
		echo "/proc/config.gz:"
		zcat /proc/config.gz | grep -E "$pat" || echo "(no matching lines)"
	fi
	if [ -r "$cfg" ]; then
		echo "$cfg:"
		grep -E "$pat" "$cfg" || echo "(no matching lines)"
	fi
	if [ ! -r /proc/config.gz ] && [ ! -r "$cfg" ]; then
		echo "kernel config: neither /proc/config.gz nor $cfg is readable"
	fi
	if [ "$EUID" -ne 0 ]; then
		echo "tpm: not checked, not root"
	elif [ -c "$TPM_DEVICE" ]; then
		echo "tpm: $TPM_DEVICE present, TestHardwareTPM enabled"
	else
		echo "tpm: $TPM_DEVICE absent, TestHardwareTPM will skip"
	fi
	echo "binaries:"
	(cd "$SET/bin" && sha256sum -- "${NAMES[@]}" "${SUPPORT[@]}" "${DATA[@]}")
	sha256sum -- "$SWINIT"
}

inner() {
	local i name secs run dir rc start
	local -a envs args
	TPID=
	trap 'for p in $(jobs -p); do kill -TERM -- "-$p" 2>/dev/null || kill -TERM "$p" 2>/dev/null || true; done; exit 130' INT TERM
	check_work
	[ -z "$(ls -A -- "$WORK")" ] || die "temp dir $WORK is not empty"
	if [ "$EUID" -eq 0 ]; then
		[ "$(readlink /proc/self/ns/mnt)" != "$(readlink /proc/1/ns/mnt)" ] ||
			die "__inner must run in its own mount namespace"
		trap 'release_mounts "$WORK"; umount -l -- "$WORK" 2>/dev/null || true' EXIT
		mount -t tmpfs -o size=1g,mode=0755,nosuid,nodev kanebitsu-test "$WORK"
	fi
	read_tests
	for i in "${!NAMES[@]}"; do
		name=${NAMES[$i]}
		secs=${SECS[$i]}
		run=${RUNS[$i]}
		dir=$WORK/$i
		mkdir -- "$dir"
		envs=(PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME="$dir" TMPDIR="$dir" KANEBITSU_E2E_BIN="$SET/bin")
		if [ -n "$PEERS" ]; then
			envs+=(KANEBITSU_E2E_PEER_IPS="$PEERS")
		fi
		if [ "$EUID" -eq 0 ] && [ -c "$TPM_DEVICE" ]; then
			envs+=(KANEBITSU_TEST_TPM_DEVICE="$TPM_DEVICE")
		fi
		args=(-test.v -test.count=1 "-test.timeout=${secs}s")
		if [ -n "$run" ]; then
			args+=("-test.run=$run")
		fi
		echo "run.sh: running $name"
		start=$SECONDS
		rc=0
		(cd "$dir" && exec timeout -k 10 $((secs + 30)) env -i "${envs[@]}" "$SET/bin/$name" "${args[@]}") \
			>"$OUT/$name.log" 2>&1 &
		TPID=$!
		wait "$TPID" || rc=$?
		TPID=
		echo "exit=$rc seconds=$((SECONDS - start))" >"$OUT/$name.status"
		{
			echo "findmnt after $name"
			findmnt -o TARGET,SOURCE,FSTYPE,PROPAGATION,OPTIONS 2>&1 || cat /proc/self/mountinfo
		} >"$OUT/$name.mounts.txt"
		mounts_under "$dir" >"$OUT/$name.leftover"
		release_mounts "$dir"
	done
}

cleanup() {
	[ -n "$WORK" ] && [ -d "$WORK" ] || return 0
	local left
	left=$(mounts_under "$WORK")
	if [ -n "$left" ]; then
		printf '%s\n' "$left" >"$OUT/cleanup-mounts.txt"
		release_mounts "$WORK"
	fi
	if mountpoint -q -- "$WORK"; then
		umount -l -- "$WORK" || true
	fi
	if [ -n "$(mounts_under "$WORK")" ] || mountpoint -q -- "$WORK"; then
		echo "run.sh: mounts remain under $WORK, so it was left in place" >&2
		return 0
	fi
	rm -rf --one-file-system -- "$WORK"
}

outer() {
	local rc=0 inner_rc=0 name addr
	OUT=$(realpath -m -- "${1:-$SET/out}")
	if [ -e "$OUT" ] && [ -n "$(ls -A -- "$OUT")" ]; then
		die "$OUT is not empty; move it away or pass another directory"
	fi
	read_tests
	for name in "${SUPPORT[@]}"; do
		[ -x "$SET/bin/$name" ] || die "missing $SET/bin/$name"
	done
	for name in "${DATA[@]}"; do
		[ -r "$SET/bin/$name" ] || die "missing $SET/bin/$name"
	done
	[ -x "$SWINIT" ] || die "missing $SWINIT"
	if [ "$EUID" -eq 0 ]; then
		command -v unshare >/dev/null || die "unshare from util-linux is needed when running as root"
		if [ -n "$PEERS" ]; then
			command -v ip >/dev/null || die "ip from iproute2 is needed to check the peer addresses"
			for addr in ${PEERS//,/ }; do
				[[ $(ip -o addr show) == *" inet $addr/"* ]] ||
					die "peer address $addr is not configured; on a disposable VM run: ip addr add $addr/32 dev lo"
			done
		fi
	fi
	mkdir -p -- "$OUT"
	trap cleanup EXIT
	IPID=
	trap 'for p in $(jobs -p); do kill -TERM "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; exit 130' INT TERM
	WORK=$(mktemp -d "${TMPDIR:-/tmp}/vmtest.XXXXXX")
	check_work
	system_info >"$OUT/system.txt"
	if [ "$EUID" -eq 0 ]; then
		unshare --mount --propagation private -- "$BASH" "$VMDIR/run.sh" __inner "$SET" "$OUT" "$WORK" &
	else
		"$BASH" "$VMDIR/run.sh" __inner "$SET" "$OUT" "$WORK" &
	fi
	IPID=$!
	wait "$IPID" || inner_rc=$?
	IPID=
	if [ "$EUID" -eq 0 ]; then
		dmesg >"$OUT/dmesg.txt" 2>&1 || true
	fi
	"$SWINIT" summarize "$OUT" "${NAMES[@]}" >"$OUT/SUMMARY" || rc=1
	[ "$inner_rc" -eq 0 ] || rc=1
	grep -E '^(BINARY|FAIL|NORESULT|LEFTOVER|MISSING|LOGERROR|TOTAL)' "$OUT/SUMMARY" || true
	echo "run.sh: results in $OUT"
	exit "$rc"
}

if [ "${1:-}" = __inner ]; then
	[ "$#" -eq 4 ] || die "usage: run.sh __inner SET OUT WORK"
	load_set "$2"
	OUT=$3
	WORK=$4
	inner
else
	[ "$#" -ge 1 ] && [ "$#" -le 2 ] || die "usage: run.sh SET [OUTDIR]"
	load_set "$1"
	outer "${@:2}"
fi
