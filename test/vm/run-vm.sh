#!/bin/bash
set -euo pipefail
ulimit -v 8388608

VMDIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SWINIT=$VMDIR/bin/swinit
VM_TIMEOUT=${VM_TIMEOUT:-900}
KVER=$(uname -r)
KERNEL=${KERNEL:-/boot/vmlinuz-$KVER}
KCONFIG=${KCONFIG:-/boot/config-$KVER}
WORK=

die() {
	printf 'run-vm.sh: %s\n' "$*" >&2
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

SWTPM_PID=

cleanup() {
	if [ -n "$SWTPM_PID" ]; then
		kill "$SWTPM_PID" 2>/dev/null || true
		wait "$SWTPM_PID" 2>/dev/null || true
	fi
	if [ -n "$WORK" ] && [ -d "$WORK" ]; then
		rm -rf -- "$WORK"
	fi
}

[ "$#" -ge 1 ] && [ "$#" -le 2 ] || die "usage: run-vm.sh SET [OUTDIR]"
SET=$(find_set "$1")
SUPPORT=()
DATA=()
PEERS=
VTPM_DEFAULT=0
MEMORY_MB=2048
CPUS=2
. "$SET/set.conf"
VTPM=${VTPM:-$VTPM_DEFAULT}
pin=()
if [ -n "${CORES:-}" ]; then
	pin=(taskset -c "$CORES")
fi

[ "$EUID" -ne 0 ] || die "run this as an ordinary user; qemu needs only /dev/kvm"
command -v qemu-system-x86_64 >/dev/null || die "qemu-system-x86_64 not found"
[ -r /dev/kvm ] && [ -w /dev/kvm ] || die "/dev/kvm is not usable by $(id -un)"
[ -r "$KERNEL" ] || die "cannot read kernel image $KERNEL"
[ -r "$KCONFIG" ] || die "cannot read kernel config $KCONFIG"
[[ $VM_TIMEOUT =~ ^[0-9]+$ ]] || die "VM_TIMEOUT must be a number of seconds"
[[ $MEMORY_MB =~ ^[0-9]+$ && $CPUS =~ ^[0-9]+$ ]] || die "$SET/set.conf: MEMORY_MB and CPUS must be numbers"
[[ -z $PEERS || $PEERS =~ ^[0-9.]+(,[0-9.]+)*$ ]] || die "$SET/set.conf: PEERS must be comma-separated IPv4 addresses"

OUT=$(realpath -m -- "${2:-$SET/out}")
[[ $OUT != *,* ]] || die "qemu cannot take a comma in the output path $OUT"
if [ -e "$OUT" ] && [ -n "$(ls -A -- "$OUT")" ]; then
	die "$OUT is not empty; move it away or pass another directory"
fi

names=()
while read -r name secs run extra; do
	case $name in '' | '#'*) continue ;; esac
	[[ $name =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && $secs =~ ^[0-9]+$ && -z $extra ]] ||
		die "bad line in tests.txt: $name $secs $run $extra"
	[ -x "$SET/bin/$name" ] || die "missing $SET/bin/$name"
	names+=("$name")
done <"$SET/tests.txt"
[ "${#names[@]}" -gt 0 ] || die "tests.txt lists no binaries"
for name in "${SUPPORT[@]}"; do
	[ -x "$SET/bin/$name" ] || die "missing $SET/bin/$name"
done
for name in "${DATA[@]}"; do
	[ -r "$SET/bin/$name" ] || die "missing $SET/bin/$name"
done
[ -x "$SWINIT" ] || die "missing $SWINIT"

need=(BLK_DEV_INITRD BINFMT_ELF PROC_FS SYSFS DEVTMPFS TMPFS FANOTIFY FANOTIFY_ACCESS_PERMISSIONS SERIAL_8250 SERIAL_8250_CONSOLE)
missing=()
config_lines=()
for opt in "${need[@]}"; do
	line=$(grep -E "^CONFIG_$opt=|^# CONFIG_$opt is not set" "$KCONFIG" || true)
	config_lines+=("${line:-CONFIG_$opt absent}")
	case $line in
	"CONFIG_$opt=y") ;;
	"CONFIG_$opt=m") missing+=("CONFIG_$opt=m is a module, and the initramfs carries no modules") ;;
	*) missing+=("CONFIG_$opt is not enabled") ;;
	esac
done
if [ "${#missing[@]}" -gt 0 ]; then
	printf 'run-vm.sh: kernel %s cannot run this job (%s):\n' "$KVER" "$KCONFIG" >&2
	printf '  %s\n' "${missing[@]}" >&2
	die "use a kernel with these built in, through KERNEL=... and KCONFIG=..."
fi

mkdir -p -- "$OUT"
{
	echo "kernel: $KERNEL"
	echo "config: $KCONFIG"
	printf '%s\n' "${config_lines[@]}"
} >"$OUT/host-kernel-config.txt"

trap cleanup EXIT
trap 'exit 130' INT TERM
WORK=$(mktemp -d "${TMPDIR:-/tmp}/kanebitsu-vm.XXXXXX")
root=$WORK/root
mkdir -p -- "$root/bundle" "$root/proc" "$root/sys" "$root/work" "$root/tmp"
cp -- "$SWINIT" "$root/init"
cp -- "$SET/tests.txt" "$root/tests.txt"
if [ -n "$PEERS" ]; then
	printf '%s\n' "$PEERS" >"$root/peers"
fi
libdirs=()
: >"$OUT/initramfs-libs.txt"
for name in "${names[@]}" "${SUPPORT[@]}"; do
	cp -- "$SET/bin/$name" "$root/bundle/$name"
	if ! deps=$(ldd "$SET/bin/$name" 2>&1); then
		echo "$name: static" >>"$OUT/initramfs-libs.txt"
		continue
	fi
	if [[ $deps == *"not found"* ]]; then
		die "$name needs a library this host lacks: $deps"
	fi
	while read -r lib; do
		mkdir -p -- "$root$(dirname -- "$lib")"
		cp -L -- "$lib" "$root$lib"
		echo "$name: $lib" >>"$OUT/initramfs-libs.txt"
		libdirs+=("$(dirname -- "$lib")")
	done < <(printf '%s\n' "$deps" | awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// {print $1}')
done
for name in "${DATA[@]}"; do
	cp -- "$SET/bin/$name" "$root/bundle/$name"
done
if [ "${#libdirs[@]}" -gt 0 ]; then
	printf '%s\n' "${libdirs[@]}" | awk '!seen[$0]++' | paste -sd: >"$root/ldpath"
fi
"$SWINIT" mkcpio "$root" "$WORK/initramfs.cpio"

echo "run-vm.sh: booting $KERNEL with ${MEMORY_MB} MiB and $CPUS CPUs${CORES:+ on cores $CORES}, initramfs $(du -h --apparent-size -- "$WORK/initramfs.cpio" | cut -f1), timeout ${VM_TIMEOUT}s"
tpm_args=()
if [ "$VTPM" != 0 ] && command -v swtpm >/dev/null; then
	mkdir -m 0700 -- "$WORK/tpm"
	"${pin[@]}" swtpm socket --tpm2 --terminate \
		--tpmstate dir="$WORK/tpm" \
		--ctrl type=unixio,path="$WORK/tpm/ctrl.sock",mode=0600 \
		--log file="$OUT/swtpm.log",level=2 &
	SWTPM_PID=$!
	for _ in $(seq 50); do
		[ -S "$WORK/tpm/ctrl.sock" ] && break
		sleep 0.1
	done
	[ -S "$WORK/tpm/ctrl.sock" ] || die "swtpm did not create its control socket, see $OUT/swtpm.log"
	tpm_args=(-chardev "socket,id=chrtpm,path=$WORK/tpm/ctrl.sock" -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0)
	echo "run-vm.sh: attached a fresh swtpm vTPM (state in the work dir, discarded after the run)"
else
	echo "run-vm.sh: no vTPM (VTPM=0 or swtpm missing); a TPM device test in this set will skip"
fi
rc=0
"${pin[@]}" timeout --kill-after=10 "$VM_TIMEOUT" qemu-system-x86_64 \
	-enable-kvm -cpu host -machine q35 -m "$MEMORY_MB" -smp "$CPUS" \
	-nodefaults -nographic -no-reboot -monitor none -nic none \
	-serial "file:$OUT/console.log" \
	"${tpm_args[@]}" \
	-kernel "$KERNEL" -initrd "$WORK/initramfs.cpio" \
	-append "console=ttyS0 loglevel=4 panic=-1" \
	</dev/null >"$OUT/qemu.log" 2>&1 || rc=$?
echo "qemu exit=$rc" >>"$OUT/qemu.log"
[ -f "$OUT/console.log" ] || die "qemu wrote no console log, see $OUT/qemu.log"

done_rc=0
tr -d '\r' <"$OUT/console.log" | awk -v out="$OUT" '
	/^@@SW-BEGIN [A-Za-z0-9._-]+@@$/ {
		name = substr($0, 12, length($0) - 13)
		if (name ~ /^\.+$/ || name == "console.log" || name == "qemu.log") { file = ""; next }
		file = out "/" name
		printf "" > file
		next
	}
	/^@@SW-END [A-Za-z0-9._-]+@@$/ { if (file != "") close(file); file = ""; next }
	/^@@SW-DONE@@$/ { done = 1; next }
	file != "" { print > file }
	END { exit done ? 0 : 3 }
' || done_rc=$?

status=0
if [ "$rc" -ne 0 ]; then
	echo "run-vm.sh: qemu exited $rc (124 means the ${VM_TIMEOUT}s timeout fired)" >&2
	status=1
fi
if [ "$done_rc" -ne 0 ]; then
	echo "run-vm.sh: the console log has no @@SW-DONE@@ marker, so the guest did not finish; see $OUT/console.log" >&2
	grep -m5 -E 'Kernel panic|BUG:|Oops|swinit:' "$OUT/console.log" >&2 || true
	status=1
fi
if [ -f "$OUT/SUMMARY" ]; then
	"$SWINIT" summarize "$OUT" "${names[@]}" >"$WORK/SUMMARY.host" || status=1
	if ! cmp -s "$WORK/SUMMARY.host" "$OUT/SUMMARY"; then
		echo "run-vm.sh: SUMMARY rebuilt from the split logs differs from the guest's SUMMARY; the console split lost or changed lines" >&2
		status=1
	fi
	grep -E '^(BINARY|FAIL|NORESULT|LEFTOVER|MISSING|LOGERROR|TOTAL)' "$OUT/SUMMARY" || true
else
	echo "run-vm.sh: no SUMMARY in the console log" >&2
	status=1
fi
echo "run-vm.sh: results in $OUT"
exit "$status"
