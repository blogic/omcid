# pon-olt

The OLT of the simulated PON, for `pon_hwsim` of the Linux PON subsystem.
Licence GPL-2.0-only.

`pon_hwsim` is the ONU side only: each simulated ONU has a wire network
device, `ponwireN`, which is the fibre seen from the OLT. `pon-olt`
attaches to those wires with a raw packet socket and plays the OLT:

- every 100 ms a `Burst_Profile` and a serial number grant go out on every
  wire;
- an ONU that answers with `Serial_Number_ONU` gets an ONU-ID (its slot in
  the table of the daemon), a `Ranging_Time`, a `Request_Registration` and
  its alloc-ids, `BASE + COUNT x ONU-ID` onwards (1024 and 7 by default);
- then one key exchange, `Key_Control` generate and confirm, unless keys
  are off;
- an ONU heard again after a dark fibre keeps its ONU-ID;
- GEM frames an ONU sends upstream are relayed: the source address is
  learned on the GEM port, a frame for the address of another ONU goes
  down to it, every other frame is received on the uplink, a TAP device
  the daemon creates with `-t`. A frame written to the TAP goes down to
  the ONU its destination was learned on, or to every learned GEM port of
  every ONU when the destination is unknown or not unicast;
- OMCI PDUs go between the ONUs and the clients of the control socket.
  The daemon speaks no OMCI itself; `olt-sim` of the daemon does, over
  this socket.

```
pon-olt [-s SOCKET] [-t TAP] [-a BASE] [-n COUNT] [-k on|off] [-p MS] [-g off] [-v] WIRE...
```

## The control socket

A unix stream socket, `/tmp/pon-olt.sock` unless `-s` says otherwise, one
text line per command, any number of clients. A serial number is written
as four vendor characters and eight hex digits (`ADTN00000001`) or as
sixteen hex digits.

| Command | Effect |
|---|---|
| `omci SERIAL HEX` | sends the PDU down on the OMCC of that ONU, in O5 |
| `deactivate SERIAL` | `Deactivate_ONU-ID`; an enabled, lit ONU activates again at the next grant |
| `disable SERIAL` | `Disable_Serial_Number`, deny: the ONU enters O7 |
| `enable SERIAL` | `Disable_Serial_Number`, allow: the ONU leaves O7 for O1 |
| `reboot SERIAL DEPTH IMAGE` | `Reboot_ONU`; depth 0 is an OMCI MIB reset request |
| `key SERIAL` | one key exchange on key index 1 |
| `alloc SERIAL add ID`, `alloc SERIAL del ID` | `Assign_Alloc-ID`, assign or deallocate |
| `grant on`, `grant off` | the periodic `Burst_Profile` and grant |
| `status` | the wires, every ONU with its step, ONU-ID, wire, acknowledgement counts, activations and learned GEM ports, then the counters, each line prefixed `status` |
| `watch` | this client gets the events below |

Every command answers one line, `ok` or `err REASON`; `status` prints its
`status ...` lines first and `ok` last. A watching client gets:

| Event | When |
|---|---|
| `onu SERIAL STEP ONU-ID` | the activation step changed: `ranging`, `registration`, `operating`, `keyed` |
| `omci SERIAL HEX` | the ONU sent an OMCI PDU |
| `gem SERIAL GEM-ID` | the first upstream frame on a GEM port of the ONU |

## Build and test

```
cmake -DOLT_HOST=ON . && make && ctest
```

needs libubox. `test-ploam` checks the layouts of the PLOAM messages the
daemon builds and reads against ITU-T G.9807.1 Tables C.11.4 to C.11.27.

## The pon_hwsim tests

The tests in `../tests/hwsim/` boot a virtual machine with a kernel that holds
`pon_hwsim` and run `pon-olt` there, alone and against the real `omcid`.
`../tests/hwsim/README.md` is the setup guide and `../tests/hwsim/TESTPLAN.md`
describes each test.

The scenario scripts in `../tests/hwsim/scenarios/` use the wire-only commands
of `olt-sim`: `olt COMMAND` runs a PLOAM command of the daemon for the ONU and
`expect onu STEP` waits for an activation step.
