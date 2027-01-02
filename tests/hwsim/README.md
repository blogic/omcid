# The pon_hwsim tests

These tests run `omcid` and the PON subsystem of Linux against a simulated PON.
They need no board, no OLT and no build of OpenWrt: the scripts download the SDK
and the root filesystem of an OpenWrt release.

- `pon_hwsim` is a kernel module that simulates the ONUs.
- `pon-olt` (`olt/`) is the OLT on the simulated fibre.
- `olt-sim` (`omcid/test/`) plays the OMCI scripts.
- QEMU boots the kernel with the root filesystem in memory and runs the tests.

`TESTPLAN.md` says what each test checks.

## Packages of the host

The host is an x86_64 Linux system. On Debian or Ubuntu:

```
sudo apt install build-essential bc bison flex cmake ninja-build cpio curl git \
	libelf-dev libssl-dev zstd qemu-system-x86 qemu-system-mips qemu-system-arm
```

- `qemu-system-mips` and `qemu-system-arm` are for the targets `mips` and
  `arm64` only.
- The target `x86_64` uses KVM if your user can write to `/dev/kvm`. Add your user
  to the group `kvm` and log in again: `sudo usermod -aG kvm $USER`. Without KVM
  the tests run more slowly.

## Clone and configure

```
git clone https://github.com/blogic/omcid.git
cd omcid
cp tests/hwsim/config.example tests/hwsim/config
```

Edit `tests/hwsim/config`. Git ignores this file.

- `TARGETS`: the targets to build and run.
- `LINUX_REPO` and `LINUX_REF`: the kernel. The tree must contain
  `drivers/net/pon/pon_hwsim.h`. A URL or a local path is valid.
- `PON_TOOL_REPO` and `PON_TOOL_REF`: `libpon` and the `pon` tool.
- The other entries are the OpenWrt release and the library commits of that
  release. Change them together.

The build uses commits only and prints a warning if a local tree has uncommitted
changes. `omcid` itself is the exception: the build takes the files of this
checkout as they are.

| Target | CPU | Speed |
|---|---|---|
| `x86_64` | 64-bit, little-endian | KVM |
| `mips` | 32-bit, big-endian | emulated |
| `arm64` | 64-bit, little-endian | emulated |

## Build

```
tests/hwsim/build.sh
```

`build.sh -t x86_64` builds one target. `build.sh [-t TARGET] STEP` runs one step:
`sdk`, `rootfs`, `kernel`, `userland` or `initramfs`. All output goes to `builds/`,
which is safe to delete.

Run `build.sh initramfs` after a change of a test, a script or a scenario. Run
`build.sh userland` and then `build.sh initramfs` after a change of the C code.

## Run

```
tests/hwsim/vm-run.sh [-l] [-t TARGET] [-j N] [TEST...]
```

| Command | Effect |
|---|---|
| `vm-run.sh` | every test on every target of `config` |
| `vm-run.sh -l` | lists the tests |
| `vm-run.sh -t x86_64 fibre-pull keys` | two tests on one target |
| `vm-run.sh -j 4` | spreads the tests over four virtual machines |

The script prints `ok` or `FAIL` for each test and the number of failures. The
exit code is 0 only if every test passed.

## Logs

The logs are in `builds/logs/TIME/TARGET/vmN/`:

| File | Content |
|---|---|
| `console.log` | the console of the virtual machine |
| `results` | the exit code and the duration of each test |
| `TEST/test.log` | the checks, one line each, `ok` or `FAIL` |
| `TEST/checks.log` | the output of the command behind each check |
| `TEST/omcid.log`, `TEST/pon-olt.log` | the daemons |
| `TEST/olt-sim-SCRIPT.log` | the mismatches of an OMCI script |
| `TEST/selftest.log` | the output of the kernel selftest, test `flowtable` |
| `TEST/dmesg.log` | the kernel log of the test |
| `TEST/dmesg-bad.log` | the lines of the kernel log that fail the test |

## Add a test

1. Create `tests/hwsim/tests/NAME.sh`. `vm-run.sh` finds it by its name.
2. Write for BusyBox `ash`. The guest has no Python. BusyBox `sleep` takes whole
   seconds only, so use `pause_ms`.
3. Describe the test in `TESTPLAN.md`.
4. Run `build.sh initramfs`, then `vm-run.sh NAME`.

A test has this shape:

```
#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
. "${0%/*}/../lib.sh"

stack_start
script_run "$SCENARIOS/keys.olt" -r
check "the ONU stays in O5" wait_state "$DEV0" O5 5
```

The helpers of `lib.sh`:

| Helper | Use |
|---|---|
| `check NAME COMMAND...` | one check, passes if the command returns 0 |
| `not COMMAND...` | inverts a command |
| `wait_for SECONDS COMMAND...` | repeats a command until it returns 0 or the time ends |
| `wait_state DEV STATE SECONDS` | waits for a PLOAM state; `$DEV0` and `$DEV1` are the ONUs |
| `ploam_state DEV` | prints the PLOAM state: `O1`, `O2-3`, `O5`, `O7` |
| `dev_test DEV EXPRESSION` | a ucode expression on `dev`, one object of `pon -j dev` |
| `omci_status KEY` | prints one field of `ubus call omci status` |
| `olt COMMAND...` | one command on the control socket of `pon-olt` |
| `olt_status_has REGEX` | searches the status of `pon-olt` |
| `script_run FILE [-r]` | plays a script with `olt-sim`, with `-r` after a MIB reset |
| `module_load` | loads `pon_hwsim` only |
| `stack_start` | the module, `ubusd`, `pon-olt` and `omcid`, up to O5 |
| `service_start`, `uplink_start` | a VEIP service, and addresses on both ends |
| `stack_stop` | stops all of it; the exit handler calls it, also after a failure |

`TIME_SCALE` multiplies every deadline, every `pause_ms` and every `wait` line of a
script. A target sets it as `SCALE` in `targets/TARGET.conf`.
