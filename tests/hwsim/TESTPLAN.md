# Test plan

The tests cover the ONU side of ITU-T G.9807.1 (02/2023) and ITU-T G.988
(11/2022) in four levels. Level 2 and level 3 run in a virtual machine, see
`README.md`.

| Level | Subject | Needs |
|---|---|---|
| 1 | Single functions: host tests of this repository, KUnit of the kernel | a host compiler |
| 2 | The PON core of the kernel alone, and `pon-olt` against it | the virtual machine |
| 3 | `omcid` against `pon-olt` on the simulated PON | the virtual machine |
| 4 | A real OLT and real boards | a lab, by hand |

## Rules for level 2 and level 3

- Command for one test: `tests/hwsim/vm-run.sh NAME`, for example
  `tests/hwsim/vm-run.sh fibre-pull`.
- A test passes if each of its checks prints `ok` and its exit code is 0.
- The guest then reads the kernel log. A warning, a lock report, a reference
  leak or a call trace fails the test.
- Each test loads `pon_hwsim` with two ONUs and starts only what it needs.
  At the end it checks that each daemon still runs, stops them and checks that
  the module unloads. No test needs another one.
- A wait for a state has a deadline. The variable `TIME_SCALE` multiplies it on
  an emulated CPU.

## Level 1: host tests

| Part | Command in a build directory | Subject |
|---|---|---|
| `omcid` | `cmake -DOMCID_HOST=ON SOURCE/omcid && make && ctest` | the OMCI core, the MIB, the model, every OMCI script in process |
| `libomci-apply` | `cmake -DOA_HOST=ON SOURCE/libomci-apply && make && ctest` | the kernel calls |
| `libomci-backend` | `cmake -DOB_HOST=ON SOURCE/libomci-backend && make && ctest` | the parts without OpenWrt services |
| `olt` | `cmake -DOLT_HOST=ON SOURCE/olt && make && ctest` | the PLOAM layouts of G.9807.1 Tables C.11.4 to C.11.27 |
| kernel | `tools/testing/kunit/kunit.py run --kunitconfig=net/pon/tests` | the PON core and the PLOAM codec |

Pass rule: `ctest` and `kunit.py` report no failure.

## Level 2: the PON core and pon-olt

### core-defaults

- Purpose: a new PON device reports its defaults and takes an identity.
- Clauses: G.9807.1 Table C.12.1 (O1 is the initial state), C.13.1.1 (the
  response time is 35 us, plus or minus 1 us), C.11.2.6.1 and C.11.2.6.2
  (Vendor_ID and VSSN).
- Pass rule: two devices. Each has the mode `xgs-pon`, the state O1, a response
  time of 35000 ns, no serial number and no carrier. Each then reports the
  serial number that the test set.

### core-light

- Purpose: the state and the LODS alarm follow the light on the fibre.
- Clauses: G.9807.1 Table C.12.1 and Table C.12.4 (O1, O2-3), Table C.14.3
  (LODS).
- Pass rule: a lit ONU that is not enabled stays in O1 without LODS. An enabled
  one reaches O2-3 and has no carrier. Without light it is in O1 with LODS, and
  the other ONU stays in O2-3. With light it is in O2-3 again without LODS.

### core-disable

- Purpose: userspace stops and starts the link of a lit ONU.
- Clauses: none. This is the interface of the kernel, not a PLOAM procedure. The
  states are those of G.9807.1 Table C.12.1.
- Pass rule: O1 without LODS after the stop, O2-3 after the start.

### core-objects

- Purpose: T-CONT, GEM port and mapper rules exist without an OLT, and their
  counters start at 0.
- Clauses: G.9807.1 C.6.1.5.7 (Alloc-ID), C.6.1.5.8 (XGEM Port-ID) and
  Table C.14.1 (frames for each XGEM port, PLOAM counters); G.988 9.3.10 (the
  802.1p mapper).
- Pass rule: the dumps hold exactly the T-CONT, the GEM port and the eight rules
  that the test added. The frame counters and the upstream PLOAM counter are 0.
  The carrier stays down without O5. `ethtool --show-fec` answers. The dumps are
  empty after the removal.

### olt-two-onus

- Purpose: `pon-olt` activates two ONUs at the same time and controls one of
  them while the other one stays in service.
- Clauses: G.9807.1 C.12.1.5 (serial number grants, the OLT knows an ONU that
  returns), C.11.2.1 (ONU-ID), C.11.3.3.2 to C.11.3.3.8 and C.11.3.3.19
  (Assign_ONU-ID, Ranging_Time, Deactivate_ONU-ID, Disable_Serial_Number,
  Request_Registration, Assign_Alloc-ID, Key_Control, Reboot_ONU), C.11.3.4.1
  to C.11.3.4.4 (the upstream messages), Table C.12.4, C.15.5.3.1 (key exchange).
- Pass rule: both ONUs reach O5 and get different ONU-IDs. Each acknowledges
  Ranging_Time and seven Assign_Alloc-ID messages, 8 in all, without an error.
  ONU 0 keeps its ONU-ID over a dark fibre, a deactivate, a disable and an
  enable. Each of the three adds one activation, and each ends in O5 with a
  key. ONU 1 stays in O5 during the dark fibre.

### flowtable

- Purpose: a flow in the nftables flowtable ends when its bridge port goes down.
  The test runs `nft_flowtable_bridge_port.sh` of the kernel selftests.
- Clauses: none, this is not a PON function.
- Pass rule: the script exits with 0 and prints `PASS` for its five cases. A
  skip is a failure.

## Level 3: omcid against pon-olt

### activation

- Purpose: `omcid` delivers the identity and the ONU activates.
- Clauses: G.9807.1 C.12.1.3 and Table C.12.4 (activation), C.11.3.3.7 and
  C.6.1.5.7 (Alloc-IDs), C.15.5.3.1 (key exchange), C.11.3.4.4 (the
  acknowledgement); G.988 B.1 (the OMCC).
- Pass rule: O5 in the kernel and in the status of `omcid`, the OMCC is up, the
  step at the OLT is `keyed` with ONU-ID 0, no acknowledgement reports an error.
  `omcid` logs Alloc-ID 1030, the last of the seven. The OLT receives OMCI
  notifications. No traffic control action is missing in the kernel.

### omci-scripts

- Purpose: `omcid` answers the OLT as the scripts of `omcid/test/scripts/`
  expect. Each script runs after a MIB reset.
- Pass rule: `olt-sim` reports 0 mismatches for each script, and the ONU is in O5
  at the end.

| Script | Clause of G.988 |
|---|---|
| `mib-reset-upload` | 9.1.3, A.2.17 (MIB reset), I.1.2 (MIB data sync) |
| `admin-state` | 9.1.1, 9.1.6, 9.5.1, 9.5.5 |
| `ani-g-thresholds` | 9.2.1 |
| `bridge-port-count` | 9.3.2, 9.3.4 |
| `bridge-root` | 9.3.1, 9.3.2 |
| `circuit-pack-create` | 9.1.6, A.1.1 |
| `evtocd-enhanced` | 9.3.13, A.1.1 |
| `gem-encryption-state` | 9.2.3, 9.1.2 |
| `mac-filter-table` | 9.3.6 |
| `mapper-tp-type` | 9.3.10 |
| `me-attrs` | 9.1.5, 9.1.14, 9.1.15, A.1.1 |
| `qos-flexibility` | 9.1.2, 9.2.2, 9.2.10, 9.2.11 |
| `sfu-service` | 9.2.2, 9.2.3, 9.2.4, 9.3.1, 9.3.4, 9.3.13, 9.5.1 |
| `tc-pm` | 9.2.15, 9.2.16, 9.2.17, 9.12.6 |

### veip-traffic

- Purpose: the OLT provisions a service for the virtual Ethernet interface point,
  and the service carries traffic.
- Clauses: G.988 9.5.5 (VEIP), 9.2.2 (T-CONT), 9.2.3 (GEM port), 9.2.4 (GEM
  interworking), 9.3.1 and 9.3.4 (bridge and ports); G.9807.1 C.6.1.5.8 and
  Table C.14.1 (frames for each XGEM port).
- Pass rule: the kernel holds the T-CONT with Alloc-ID 1024, GEM port 2308 and
  one mapper rule for each of the eight priorities. The carrier of `pon0` is up.
  A ping passes in each direction. The counters of the GEM port are not 0 in both
  directions, and the OLT learned the port.

### fibre-pull

- Purpose: the service survives a dark fibre.
- Clauses: G.9807.1 Table C.12.1, Table C.12.2 (TO2) and Table C.12.4 (O5, O6,
  O1), Table C.14.3 (LODS), C.12.1.5 (the OLT knows the ONU), C.6.1.5.8 (the ONU
  keeps the XGEM Port-IDs that the OLT assigned with OMCI).
- Pass rule: in the dark the state is O1, LODS is raised, the OMCC and the carrier
  are down. With light the state is O5 with the same ONU-ID and a second
  activation, LODS is clear, the OMCC and the carrier are up. The ping passes
  again without a new OMCI message.

### deactivate

- Purpose: the ONU obeys Deactivate_ONU-ID and activates again.
- Clauses: G.9807.1 C.11.3.3.4, Table C.12.4.
- Pass rule: the OLT sees `ranging` and `keyed` again and an OMCI Get passes. The
  ONU ends in O5 with the same ONU-ID and a second activation, and the OMCC is
  up.

### disable-enable

- Purpose: the emergency stop, and the state that `omcid` stores for it.
- Clauses: G.9807.1 C.11.3.3.5, Table C.12.1 (O7 persists over a reboot and a
  power cycle, which is the reason for the stored state), Table C.12.4.
- Pass rule: O7 after the disable, also after further grants. `omcid` stores 1 and
  the OMCC is down. O5 after the enable, `omcid` stores 0 and the OMCC is up.

### reboot

- Purpose: `omcid` handles the reboot depths 0 and 1.
- Clauses: G.9807.1 C.11.3.3.19 and Table C.11.23A; G.988 9.1.3 (MIB reset) and
  A.2.35 (the reboot that depth 1 equals).
- Pass rule: depth 0 sets the MIB data sync to 0 and starts no reboot. Depth 1
  runs the reboot helper once with depth 1 and image 0. The helper of this test
  only records its arguments, so the ONU stays in O5 and answers.

### keys

- Purpose: a second key exchange in O5.
- Clauses: G.9807.1 C.11.3.3.8, C.11.3.4.3, C.15.5.3.1.
- Pass rule: the log of `pon-olt` shows one exchange after the activation and a
  second one after the command. No acknowledgement reports an error, and an OMCI
  Get passes.

### module-unload

- Purpose: the kernel releases each object of a service that carried traffic.
- Clauses: none, this is the life cycle of the kernel module.
- Pass rule: the module unloads and both network devices of ONU 0 are gone. After
  a second load the device is in O1 without a T-CONT, GEM port or mapper rule.

## Level 4: real OLT and boards

These steps are manual. Each has the same pass rule as the test it names, on the
OLT and on the board.

| Step | Same rule as |
|---|---|
| Connect the fibre, watch `pon dev` and `ubus call omci status` | `activation` |
| Provision an Internet service, ping and measure the throughput | `veip-traffic` |
| Pull the fibre for 10 seconds | `fibre-pull` |
| Disable and enable the ONU at the OLT, with a power cycle between them | `disable-enable` |
| Reboot the ONU from the OLT | `reboot`, with the real helper of the platform |

## Limits

- The simulator has no hardware offload. The offload paths of the PON core need a
  board.
- The simulator has no optics: no levels, no bit errors, no laser control.
- The simulated ONU is XGS-PON. G-PON (ITU-T G.984.3) has no simulator.
- The simulator does not check the integrity field of a PLOAM message and does not
  encrypt. A key exchange checks the messages, not the cryptography of G.9807.1
  C.15.
- A serial number grant is a frame on the wire. The tests do not cover the
  bandwidth map, the quiet window or the ranging accuracy of C.13. The simulator
  passes from O1 to O2-3 without the substates of O1.
- procd and netifd do not run in the guest. The tests do not cover the bridges,
  the IP hosts and the services that `omcid` asks them for.
- The scripts with `optics`, `encrypted`, `link`, `alloc` or `download` need the
  fakes of the host build. They run in level 1 only.
- QEMU does not emulate a PON SoC. The `mips` target covers a 32-bit big-endian
  CPU, and the `arm64` target covers a 64-bit Arm CPU.
- The `pon` tool checks the netlink family through libpon. No test reads the YAML
  specification of the family.
