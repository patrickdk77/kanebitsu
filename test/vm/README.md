# VM test runner

Some tests skip unless they run as root, with CAP_SYS_ADMIN, or next to a TPM device. The two scripts here run them as root and collect the results. `run-vm.sh` boots the host's kernel in a throwaway KVM guest. `run.sh` runs on a disposable Linux VM you already have.

## Test sets

A set is a directory with a `tests.txt`, a `set.conf` and a `bin/` that you fill with built binaries. There are two.

- `privileged` runs every test in `driver.test` (nodeagent/driver), `fanotify.test` (nodeagent/fanotify) and `tpm.test` (slots/tpm). Six of them skip without privilege. `TestTmpfsMount`, `TestBindReadOnly` and `TestBindPropagatesReadOnly` need euid 0. `TestReadOnlyVolumeEndToEnd` needs euid 0 and CAP_SYS_ADMIN, and `TestFanotifyReadOnlyBindMount` needs CAP_SYS_ADMIN. Both also skip if `fanotify_init` fails with EPERM. `TestHardwareTPM` runs only when `KANEBITSU_TEST_TPM_DEVICE` names a TPM device.
- `nodeagent` runs `TestNodeAgent` and `TestNodeAgentPerPodAllow` from the e2e module, with etcd, kube-apiserver, `kanebitsu-node` and `rbac.yaml` next to the test binary. [docs/e2e.md](../../docs/e2e.md) says what they check.

`tests.txt` lists one test binary per line: its name in `bin/`, its `-test.timeout` in seconds and an optional `-test.run` pattern. `set.conf` is shell that both scripts source. It can set these:

| Variable | Meaning | Default |
|---|---|---|
| `SUPPORT` | array of other executables in `bin/` that the tests run | none |
| `DATA` | array of other files in `bin/` that the tests read | none |
| `PEERS` | comma-separated IPv4 addresses. The guest adds them to `lo`, and the tests get them in `KANEBITSU_E2E_PEER_IPS` | none |
| `VTPM_DEFAULT` | 1 gives the guest a vTPM unless `VTPM=0` | 0 |
| `MEMORY_MB`, `CPUS` | guest size | 2048, 2 |

Both scripts set `KANEBITSU_E2E_BIN` to the directory that holds the binaries.

## Building

Build from the workspace root. `swinit` serves both sets. It is the guest's init, it writes SUMMARY for both scripts, and it writes the initramfs for `run-vm.sh`. It is a module of its own outside go.work, so it builds with `GOWORK=off`.

```sh
source scripts/env.sh
(cd test/vm/swinit && GOWORK=off CGO_ENABLED=0 go build -o ../bin/swinit .)
```

The `privileged` set:

```sh
CGO_ENABLED=0 go test -c -o test/vm/privileged/bin/driver.test ./nodeagent/driver
CGO_ENABLED=0 go test -c -o test/vm/privileged/bin/fanotify.test ./nodeagent/fanotify
CGO_ENABLED=1 go test -c -o test/vm/privileged/bin/tpm.test ./slots/tpm
```

`tpm.test` is dynamic, because the go-tpm-tools simulator is C code. It needs glibc 2.34 or newer and OpenSSL 3 (`libcrypto.so.3`). `run-vm.sh` copies the libraries `ldd` lists into the initramfs.

The `nodeagent` set, with etcd and kube-apiserver in `$BIN` as in "Getting the binaries" in docs/e2e.md:

```sh
CGO_ENABLED=0 go test -c -o test/vm/nodeagent/bin/e2e.test ./e2e
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o test/vm/nodeagent/bin/kanebitsu-node ./nodeagent/cmd/kanebitsu-node
install -m 0644 deploy/nodeagent/rbac.yaml test/vm/nodeagent/bin/rbac.yaml
install -m 0755 "$BIN/etcd" "$BIN/kube-apiserver" test/vm/nodeagent/bin/
```

Git ignores `bin/` and `out/` here, so built binaries and results stay out of commits.

## run-vm.sh

```sh
test/vm/run-vm.sh SET [OUTDIR]
```

SET is a set directory, or the name of one under test/vm. Run the script as an ordinary user who can open `/dev/kvm`. It refuses to run as root.

It reads `/boot/config-$(uname -r)` first. The initramfs carries no kernel modules, so the script stops and names the option if any of these is a module or off: BLK_DEV_INITRD, BINFMT_ELF, PROC_FS, SYSFS, DEVTMPFS, TMPFS, FANOTIFY, FANOTIFY_ACCESS_PERMISSIONS, SERIAL_8250, SERIAL_8250_CONSOLE.

Then it copies swinit as `/init`, `tests.txt`, the set's binaries and data files and the libraries `ldd` lists into a temp dir under `$TMPDIR`. It packs them into an uncompressed newc initramfs and boots `/boot/vmlinuz-$(uname -r)` with `-enable-kvm`, the set's memory and CPUs, no network device and no disks, under `ulimit -v 8388608`. `timeout` stops qemu after `VM_TIMEOUT` seconds. The temp dir goes away when the script exits. With a vTPM and `swtpm` installed, the guest gets a fresh TPM whose state lives in that temp dir.

In the guest, swinit mounts proc, sysfs, devtmpfs and a 1 GiB tmpfs on `/work`, brings `lo` up and adds the set's peer addresses. It runs each binary as root with `-test.v -test.count=1`, its `-test.timeout` and its `-test.run` pattern, with HOME and TMPDIR under `/work`. Then it prints every result file to the serial console between `@@SW-BEGIN <file>@@` and `@@SW-END <file>@@` lines, prints `@@SW-DONE@@` and powers off.

`run-vm.sh` splits `console.log` back into files and rebuilds SUMMARY from the split logs. If its copy differs from the guest's, the split lost lines, and the script says so and exits 1.

These variables change the defaults:

| Variable | Meaning | Default |
|---|---|---|
| `KERNEL`, `KCONFIG` | kernel image and its config | `/boot/vmlinuz-$(uname -r)`, `/boot/config-$(uname -r)` |
| `VM_TIMEOUT` | seconds before `timeout` stops qemu | 900 |
| `VTPM` | 1 or 0, a vTPM for the guest | the set's `VTPM_DEFAULT` |
| `CORES` | `taskset` CPU list for qemu and swtpm | no pinning |
| `TMPDIR` | where the temp dir goes | `/tmp` |

## run.sh

```sh
sudo test/vm/run.sh SET [OUTDIR]
```

Use a disposable Linux VM. It needs:

- x86_64 and Linux 6.12 or newer
- root
- fanotify permission events, CONFIG_FANOTIFY_ACCESS_PERMISSIONS=y
- bash, coreutils and util-linux (unshare, findmnt, mount, mountpoint)
- awk and grep
- iproute2, and the set's peer addresses on an interface, for a set with `PEERS`. For `nodeagent` that is `ip addr add 192.0.2.11/32 dev lo` and the same for 192.0.2.12.
- glibc 2.34 or newer and OpenSSL 3, for `tpm.test`
- optionally an emulated TPM 2.0 such as swtpm, attached as a vTPM

When `/dev/tpmrm0` exists, `run.sh` sets `KANEBITSU_TEST_TPM_DEVICE=/dev/tpmrm0` and `TestHardwareTPM` runs. That test creates transient keys only and writes no NV index. It uses empty owner auth, so a TPM with an owner password fails it.

As root, `run.sh` runs itself again under `unshare --mount --propagation private`. That copy mounts a 1 GiB tmpfs on the script's mktemp dir (`$TMPDIR/vmtest.XXXXXX`) and gives each binary a numbered dir inside it as HOME and TMPDIR. Every mount the tests make stays in that private namespace, on that tmpfs. After each binary it saves findmnt output, records any mount still under the binary's dir as LEFTOVER, and lazily unmounts it. At exit it unmounts the tmpfs, and the namespace dies with the process. The outer script then checks that nothing is mounted under the temp dir and removes it with `rm --one-file-system`. If a mount is still there, it leaves the dir alone and says so.

`run.sh` writes only to OUTDIR and its temp dir. The only device it touches is `/dev/tpmrm0`, through `TestHardwareTPM`, and one fanotify unit test opens `/dev/null`.

As an ordinary user, `run.sh` skips the namespace and the tmpfs, never looks at `/dev/tpmrm0`, and the tests that need root skip.

Keep TMPDIR at 36 characters or less. `driver.test`'s `TestServerOverUnixSocket` puts a unix socket in `t.TempDir()`, and the bind fails with "invalid argument" once that path passes the 107 byte limit.

## Output

OUTDIR defaults to `out/` in the set directory. It must be empty or absent.

- `system.txt` has uname -a, `/proc/version`, the uid, CapEff, the kernel config lines for FANOTIFY, FANOTIFY_ACCESS_PERMISSIONS and TMPFS, and whether `/dev/tpmrm0` exists. `run.sh` also records the sha256 of each binary.
- `<binary>.log` is the `-test.v` output.
- `<binary>.status` has the exit code and seconds.
- `<binary>.mounts.txt` is findmnt (`run.sh`) or `/proc/self/mountinfo` (VM) after the binary.
- `<binary>.leftover` lists mounts the binary left under its dir. It is normally empty.
- `SUMMARY` has a BINARY line per binary, a PASS, FAIL, SKIP or NORESULT line per test and subtest, LEFTOVER lines and a TOTAL line. SKIP lines carry the skip message. NORESULT means a test started and never reported, as after a timeout panic.
- `dmesg.txt` is the kernel log after the run, from root runs and the VM only.

`run-vm.sh` adds `console.log`, `qemu.log`, `host-kernel-config.txt` (the checked options of the booted kernel) and `initramfs-libs.txt`, plus `swtpm.log` with a vTPM.

Both scripts exit 0 only when every binary exited 0 and SUMMARY has no FAIL, NORESULT, LEFTOVER or MISSING line.
