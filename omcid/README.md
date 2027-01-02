# omcid

omcid is the ONU side of ITU-T G.988 (OMCI), licensed GPL-2.0-only. It
talks to the kernel's PON subsystem (`net/pon`) and to standard Linux
interfaces only, through three libraries, each LGPL-2.1-only:

- `libpon`: the `pon` generic netlink family, for T-CONTs, GEM ports,
  802.1p mapper rules and the OMCI channel, and the GEM and gem-mapper
  network devices;
- `libomci-apply`: tc and the link dump over rtnetlink, and ethtool
  netlink for UNI link modes and counters;
- `libomci-backend`: what belongs to the distribution. On OpenWrt that is
  uloop, the log, udebug, the ubus object, the bridges and interfaces
  that netifd brings up, UCI and the image check.

omcid itself names no OpenWrt interface. What this file says about ubus,
UCI, netifd and udebug describes the OpenWrt backend.

The managed entity tables come from the G.988 (11/2022) text through
`scripts/g988_extract.py` and the reviewed `omci/me_defs.yaml`.

## Files

| Path | Content |
|---|---|
| `/usr/sbin/omcid` | the daemon |
| `/etc/init.d/omcid` | procd service, starts at 80. A reload starts omcid again when `/etc/config/omci` changed, and only then |
| `/etc/config/omci` | the board profile, see below |
| `/etc/uci-defaults/92-omcid-udebug` | adds the udebug service `omcid`, off |
| `/usr/share/rpcd/acl.d/omcid.json` | rpcd ACL for the `omci` ubus object |

The package `libomci-backend` ships what the backend runs:

| Path | Content |
|---|---|
| `/etc/uci-defaults/91-omci-backend-iphost` | adds the firewall zone `iphost` |
| `/usr/libexec/omci/swdl-verify` | runs `sysupgrade -T` on a downloaded image and prints the revision of its fwtool metadata |
| `/usr/libexec/omci/factory-reset` | called when an OLT asks for factory defaults; logs only |
| `/usr/libexec/omci/onu-disabled` | keeps the disabled state in `/etc/omci/onu-disabled` |
| `/lib/upgrade/keep.d/libomci-backend` | keeps `/etc/omci/onu-disabled` over a sysupgrade |

## The ANI-G self test

The OLT can run an optical line supervision test against the ANI-G. omcid
answers it with live values to the resolutions of ITU-T G.988 clause A.3.39.5:
supply voltage at 20 mV per step, received and transmitted power in
decibel-microwatts at 0.002 dB per step, laser bias at 2 uA per step, and
temperature at 1/256 of a degree Celsius. Only select test 7, the self
test, runs (clause A.3.21.1); any other select test is answered as not
supported.

They come from the optical module's hwmon, because the module on this board is
soldered and its A0h page is not an SFF-8472 identifier, so ethtool reports no
module diagnostics for it. `optics.c` finds the hwmon by the name its driver
registered rather than by a fixed index, since hwmon numbering follows the
probe order of every driver in the system. The name is the `optics_hwmon`
option of the `onu` section and defaults to `an8901`.

omcid reads each value on its own. The driver of a module can lack a value, or
refuse it because the module has no calibration for it. The other values still
report.

A value that cannot be read reports as test type 0 with two zero bytes, which
is how the Recommendation marks an unsupported test. Zero received power does
the same rather than reporting 0 dBuW, which would be one microwatt of light.

A Get of the optical signal level (attribute 10) or of the transmit optical
level (attribute 14) reads the same hwmon. The level is referred to 1 mW at
0.002 dB per step (ITU-T G.988 clause 9.2.1). A level that cannot be read,
or no light, is answered with result 9 and the attribute in the attribute
execution mask. The MIB upload carries the last level that was read.

## Signal fail and signal degrade

The ANI-G has two alarms on the bit error ratio of the downstream
(ITU-T G.988 clause 9.2.1). The kernel has the error counters and omcid has
the thresholds, so omcid compares them. The counters are those of the FEC in
XG-PON and XGS-PON, and the BIP errors in G-PON (see below).

| Alarm | Threshold attribute | Default | Valid values |
|---|---|---|---|
| 2, signal fail (SF) | 6 | 5 | 3 to 8 |
| 3, signal degrade (SD) | 7 | 9 | 4 to 10 |

A threshold of n is a ratio of 10^-n. omcid refuses a Set of a value that
is not valid. The SD threshold must also be lower than the SF threshold,
which makes its n larger. omcid checks the pair the ANI-G would hold
after the Set. A Set of one threshold is compared with the stored value
of the other; a Set of both compares the two new values with each
other. A pair out of order refuses every threshold the Set carries. A
refused threshold answers result 9 with the attribute in the attribute
execution mask.

The interval is 10 s, the sample period of the performance monitoring
counters. omcid reads the FEC counters of the PON device one time for
each sample. That read serves the FEC performance monitoring instances
and the two alarms. For each interval:

```
errors = corrected bytes + 17 * uncorrectable codewords
bits   = 1984 * total codewords
ratio  = errors / bits
```

- The downstream code of ITU-T G.9807.1 clause C.10.1.3.1.1 is
  RS(248, 216). A codeword has 248 bytes, which is 1984 bits, and 32 of
  the bytes are parity.
- A corrected byte held one bit error or more. omcid counts one.
- The code corrects 16 bytes of a codeword. An uncorrectable codeword
  held 17 bytes in error or more. omcid counts 17 bit errors.
- The ratio is therefore a lower bound. If the bit errors are
  independent, a byte in error holds 1 + 3.5 * ratio bit errors on
  average, so the bound is 0.4 % low at 10^-3, the highest threshold. If
  the bit errors come in bursts, the bound is lower: a corrected byte
  can hold 8 bit errors, and an uncorrectable codeword can hold 1984.

An alarm with the threshold n is raised when the ratio is 10^-n or more.
It is cleared when the ratio is below 10^-(n+1), a decade below. Between
the two the alarm keeps its level. omcid uses integers: the ratio is
10^-n or more when `errors` is `bits / 10^n`, rounded up, or more.

An interval changes no alarm in these cases:

- It holds less than 10^10 bits, which is about 1 s of an XGS-PON
  downstream. That number of bits shows one error at 10^-10, the lowest
  ratio a threshold can name.
- A counter is lower than in the read before.
- omcid cannot read the counters.

A full interval of an XGS-PON downstream holds 50 160 000 codewords.
With the default thresholds, SD is raised from 100 errors in an interval
and cleared at 9 or fewer. SF is raised from 995 175 errors and cleared
at 99 517 or fewer.

### G-PON

ITU-T G.984.3 clause 11.1.3 counts the BIP violations, and clears an alarm
one decade below the ratio that raises it. omcid reads the group `gtc` of
`tc-stats-get` with each sample:

```
errors = bip-errors
bits   = 311040 * rx-frames
```

A downstream frame has 38880 bytes (clause 8.1). 10^10 bits are 32151
frames, about 4 s. The rules for an interval are those above.

One bit of the BIP-8 covers 38880 bits of a frame, and shows only whether
the number of errors in them is odd. So a frame shows 4 BIP errors on
average at most, and `errors / bits` reads too low from 10^-5 on. omcid
corrects the limits there:

| Threshold n | Raised from | Cleared below |
|---|---|---|
| 3, 4 | 3.9 errors for each frame | 2.162 errors for each frame |
| 5 | 2.162 errors for each frame | the ratio 10^-6 |
| 6 to 10 | the ratio 10^-n | the ratio 10^-(n+1) |

**These limits are calculated for independent bit errors. Nobody measured
them.** The mean for a bit error ratio b is 4 * (1 - exp(-77760 * b)) errors
for each frame. The BIP cannot tell 10^-3 from 10^-4, so the thresholds 3 and
4 act the same: 3.9 errors stand for a ratio of about 4.7 * 10^-5.

The limits also assume that `bip-errors` of the driver counts the bits of the
BIP-8 that differ, 0 to 8 for each frame. A driver that counts errored
frames, 0 or 1 for each frame, never reaches the limits of the thresholds 3
to 5, so SF with its default threshold is never raised. SD with its default
threshold still works, because at 10^-9 the two counts are the same. The
EN751221 driver takes the count from the PHY register 0x24c. That it counts
bits is an inference, not a measurement: the vendor sends this register as
the BIP error count of the REI message.

An interval of 10 s holds 80 000 frames. With the default thresholds, SD is
raised from 25 errors and cleared at 2 or fewer. SF is raised from 172 960
errors and cleared at 24 883 or fewer.

With the downstream FEC on, the BIP covers the corrected data without the
parity (clause 8.1.3.4). The ratio then reads 6.3 % too low, which omcid
ignores.

If the driver has no group `gtc`, the ONU raises neither alarm.

### What was compared

The table `bit_errors` of `ubus call omci status` shows the comparison in
every PON mode:

| Field | Meaning |
|---|---|
| `source` | the counters of the last sample: `fec`, `gtc`, or `none` when the kernel gave none for this mode |
| `intervals` | the intervals compared with the thresholds since omcid started |
| `errors`, `bits` | the last interval compared |

In O5 `intervals` grows by one every 10 s. If it grows and no alarm is
raised, the errors are below the thresholds. If it stands still, omcid
compares nothing, and `errors` and `bits` are old.

## Optical alarms

The ANI-G has alarms on the optical levels (ITU-T G.988 clause 9.2.1).
The optical module has the levels and omcid has the thresholds, so omcid
compares them.

| Alarm | Source | Threshold attribute | Default |
|---|---|---|---|
| 0, low received optical power | `power2_input` | 11 | 0xff |
| 1, high received optical power | `power2_input` | 12 | 0xff |
| 4, low transmit optical power | `power1_input` | 15 | 0x81 |
| 5, high transmit optical power | `power1_input` | 16 | 0x81 |
| 6, laser bias current | `curr1_crit_alarm` | none | none |

omcid reads the hwmon of the optical module one time for each sample of
the performance monitoring counters, which is every 10 s. The name of
the hwmon is the `optics_hwmon` option.

A threshold of the received power is a number from 0 to 254. It counts
half decibels below 0 dBm: 0 is 0 dBm and 254 is -127 dBm. A threshold
of the transmit power is a 2s complement number of half decibels
referred to 0 dBm: 0x04 is 2 dBm and 0xfc is -2 dBm.

The alarm of a lower threshold is raised while the power is below the
threshold. The alarm of an upper threshold is raised while the power is
above the threshold. A power that is equal to the threshold raises no
alarm. The Recommendation names no margin between raise and clear for
these alarms, and omcid has none: a level that moves about a threshold
raises and clears the alarm with each sample that crosses it.

The threshold 0xff of the received power and the threshold 0x81 of the
transmit power select the internal policy of the ONU. omcid has no
internal policy. An alarm whose threshold selects it is not raised, and
is cleared if it was raised.

omcid uses integers. hwmon gives the power in microwatts. omcid turns
the threshold into picowatts with a table of the 20 half decibel steps
of a decade, and compares the two.

The alarm 6 is the high alarm flag of the laser bias current of the
module. The threshold behind the flag is the module's.

A sample changes no alarm in these cases:

- omcid cannot read the hwmon.
- omcid cannot read the value of the alarm. The other alarms are still
  compared. A module without `curr1_crit_alarm` never raises the alarm 6.
- The power reads 0. hwmon rounds to 1 uW, so 0 is no light, or a level
  below -33 dBm. The self test of the ANI-G takes a power of 0 as no
  measurement in the same way. A transmitter that is off reads 0, so
  the alarm 4 is not raised while the ONU is not activated or is
  disabled.

Alarm-reporting control and the administrative state of the ONU-G hold
the notification back and keep the level, as for every alarm.

## Fixed QoS configuration

ONU2-G attribute 13, the QoS configuration flexibility, is 0: the ONU fixes
how its priority queues, traffic schedulers and T-CONTs connect (ITU-T G.988
clause 9.1.2). omcid refuses a Set that changes one of these:

- the policy of a T-CONT;
- the T-CONT pointer or the policy of a traffic scheduler;
- the related port of a priority queue;
- the traffic scheduler pointer of a priority queue, unless it names a
  traffic scheduler of the queue's own T-CONT or is null.

A Set that changes one of them is refused whole with result 3 (parameter
error) and writes nothing. A Set of the value an attribute holds changes
nothing and is accepted. The checks follow attribute 13, so a bit set
there makes its attribute writable.

The fixed shape is the one of ITU-T G.988 Appendix II.3.3.1, as the
vendor stacks seed it. Each T-CONT is strict priority; its traffic
scheduler is WRR; each upstream priority queue starts with a null
traffic scheduler pointer. A queue without a scheduler takes the policy of
its T-CONT, so the default is strict priority; the OLT makes queues
weighted by pointing them at the scheduler of their T-CONT.

## PON modes

omcid takes the mode of the PON device from `dev-get` and has no build
switch for it. The mode decides these things:

| | G-PON (ITU-T G.984.3) | XG-PON, XGS-PON |
|---|---|---|
| Credential of the `dev-set` | `password`, 10 bytes, zero padded | `registration_id`, 36 bytes, zero padded |
| Circuit pack type of the PON slot | 248 | 237, 238 |
| ME 332, enhanced security control | not served | served |
| ME 344, 345, 346, PM of the XG-PON TC layer | not served | served |
| ME 453, enhanced FEC PM | not served | served |
| ME 312, FEC PM | served | served |
| Signal fail and signal degrade | from the BIP errors | from the FEC counters |
| Name of the activation state after O1 | O2, O3 | O2-3 |
| OMCC up | in O5, from the Configure_Port-ID of the OLT | in O5 |

A class that is not served is absent from the MIB and from the ME type
table of the OMCI managed entity (ME 287), and a request for it answers
result 4, unknown managed entity. ITU-T G.984.3 Annex B makes the
authentication of ME 332 optional for a G-PON ONU; omcid leaves it out.

A G.984 OLT assigns the GEM port of the OMCC with the Configure_Port-ID
PLOAM message, after the ONU is in O5. omcid keeps its alarms and attribute
value changes queued until the OMCC is ready. The reconciler runs from O5 on
in every mode.

`omcc_source` of `status` names what tells omcid that the OMCC is ready:

| `omcc_source` | When | The OMCC is ready |
|---|---|---|
| `kernel` | `dev-get` has the attribute `omcc-ready`, any mode | while the attribute is 1; the events `omcc-up` and `omcc-down` report a change |
| `first-pdu` | G-PON, the attribute is absent | from the first PDU of the OLT in this O5 |
| `ploam` | XG-PON and XGS-PON, the attribute is absent | in O5 |

A PDU of the OLT and the event `omcc-up` come on two sockets. When omcid
reads a PDU while the kernel's state is not ready, it reads the events that
wait first. The kernel sends `omcc-up` before a PDU that follows it, so the
request then runs. If the OMCC is still not ready, the PDU is from a session
that ended. omcid does not run it, because the kernel refuses the answer,
and counts it in `rx_omcc_down`.

The Port-ID and the alloc-id of a G-PON have 12 bits. omcid answers result 3,
parameter error, to a Port-ID above 4095 and to an alloc-id that is 254 or
above 4095 in a create. In a Set it answers result 9 with the attribute in
the execution mask. Port-ID 0 is a Port-ID as any other there. An alloc-id of
0x00ff or 0xffff takes the alloc-id away from the T-CONT. A G-PON has at
most one T-CONT for each alloc-id: a Set of an alloc-id that another T-CONT
holds answers result 9 (ITU-T G.984.3 clause 5.5.4).

The alloc-id of an XG-PON and of an XGS-PON has 14 bits. omcid answers
result 9 to a Set of an alloc-id that is 1021 to 1023, the serial number grants, or
above 16383 (ITU-T G.9807.1 Table C.6.5). 0xffff takes the alloc-id away.
The OLT assigns the Port-IDs 1021 to 65534 there (Table C.6.6); omcid
answers result 3 to a create and result 9 to a Set of another Port-ID. An XG-PON ONU gets neither 1021 nor
1022, so omcid refuses them in the same way on an XG-PON device.

The encryption state of a GEM port network CTP (attribute 8) is what the
`pon` family reports with `encrypted` of `gem-get`. An encrypted port reads
the security mode of the ONU2-G, any other port reads 0. omcid asks the
kernel at each Get and MIB upload of the attribute. A G.984 OLT turns the
encryption on and off with the Encrypted_Port-ID PLOAM message, which the MAC
driver handles.

If the driver does not report the state, or the kernel does not have the port,
the attribute follows the key ring (attribute 10). On G-PON that is a guess,
because ITU-T G.988 clause 9.2.3 defines the key ring in G.987 systems only.

Clause 9.2.3 defines no attribute value change for this attribute, so omcid
sends none.

ITU-T G.988 clause 9.2.3 defines the key ring in G.987 systems only. The
MIB of a G-PON ONU keeps the value an OLT writes. The GEM port of the
kernel gets key ring 0, so a new value does not replace the GEM port.

The OMCI channel of the kernel carries a PDU without its trailer in both
directions and in every mode: a baseline PDU is 44 bytes. The MAC driver
adds and checks the CRC-32 of G.984 or the MIC of G.9807.1.

## Performance monitoring of the TC layer

ITU-T G.988 reports the TC layer of an XG-PON or XGS-PON ONU through
three classes. The OLT creates each one with the instance id of the
ANI-G. A G-PON ONU does not serve them (section "PON modes").

| Class | Clause | Counters |
|---|---|---|
| 344, XG-PON TC PM | 9.2.15 | HEC errors, key errors, XGEM frames and bytes, losses of downstream synchronisation |
| 345, XG-PON downstream management PM | 9.2.16 | MIC errors, PLOAM messages received by type, OMCI messages received |
| 346, XG-PON upstream management PM | 9.2.17 | PLOAM messages sent by type |

The counters come from `tc-stats-get` of the `pon` family. The reply
holds one group for each of the three classes: `xgtc` for 344,
`ploam-ds` for 345 and `ploam-us` for 346. omcid reads the group of the
class one time for each instance and sample. `pon tc-stats <dev-id>`
prints the same counters.

Two counters of class 345 do not come from the kernel. omcid receives
the OMCI messages, so it counts them: attribute 13 counts the messages in
the baseline format and attribute 14 the messages in the extended format.
A message counts when it parses as an OMCI message. A repeated message
counts too. `ubus call omci status` reports the totals as `rx_baseline`
and `rx_extended`.

### A counter that the device does not keep

The kernel leaves a counter out of the reply when the device does not
keep it. omcid does not answer 0 for such a counter, because the OLT
cannot tell that 0 from a counter that stands at 0. A Get and a Get
current data answer the result 9, "attributes failed or unknown", and
carry no value for the counter. A mask of the response names it:

| Counter | Mask |
|---|---|
| optional | optional-attribute mask |
| mandatory | attribute execution mask |

The same response carries the counters that the device keeps. The Airoha
driver keeps every counter but one: attribute 8 of class 346, the
Sleep_request messages, because the MAC sends none.

Attribute 7 of class 341, the encryption key errors of a GEM port, is
optional and is not supported in any mode: the kernel counts frames and
bytes per GEM port only. The optional-attribute mask names it.

A kernel that does not know `tc-stats-get` keeps no counter. omcid then
refuses every counter of the three classes in that way, but not the two
OMCI message counts. If the read fails for another reason, omcid takes no
sample and the bins keep their values.

### Threshold crossing alerts

| Class | Alert | Counter | Threshold value |
|---|---|---|---|
| 344 | 1 | 3, PSBd HEC error count | 1 |
| 344 | 2 | 4, XGTC HEC error count | 2 |
| 344 | 3 | 5, unknown profile count | 3 |
| 344 | 4 | 8, XGEM HEC lost words count | 4 |
| 344 | 5 | 9, XGEM key errors | 5 |
| 344 | 6 | 10, XGEM HEC error count | 6 |
| 345 | 1 | 3, PLOAM MIC error count | 1 |
| 345 | 2 | 16, OMCI MIC error count | 2 |

Class 346 has no alert. The threshold value is the attribute of the
threshold data 1 instance that attribute 2 of the PM instance names.

## OMCI authentication, ME 332

omcid serves the enhanced security control of ITU-T G.988 clause 9.13.11
with the procedure of ITU-T G.9807.1 clause C.15.8.2:

1. The OLT writes its crypto capabilities and its random challenge, then
   sets the OLT challenge status. omcid selects AES-CMAC-128, the one hash
   it computes and the one every OLT supports. It draws a challenge of as
   many rows as the OLT's from `getrandom()`, writes the ONU result and
   reports both tables with an attribute value change.
2. The OLT writes its result and sets the OLT result status. omcid checks
   the result. When it matches, omcid hands the master session key to the
   PON MAC after the response to the Set, then reports success and the
   name of the key. Otherwise it reports failure, under the old key.

A Set of the crypto capabilities or the challenge clears the challenge
status; a Set of the OLT result clears the result status. When the OMCC
goes down the status returns to 0 and the key name to zeros.

The pre-shared key comes from `option psk_hex`. There is no default key:
without a valid one omcid answers every authentication with failure and
logs that once. A key that is not 16 bytes is logged and not used.

Each row of the broadcast key table acts on its own key index, 1 or 2:
a set row hands the 16 byte fragment 0, still encrypted with the KEK, to
the PON MAC; a cleared row clears its index; a cleared table clears
both. When the PON MAC refuses the key the Set fails.

The keys travel through the `msk-set` and `bcast-key-set` commands of the
pon family (libpon `pon_dev_msk_set()`, `pon_bcast_key_set()`,
`pon_bcast_key_del()`). A kernel that refuses the master session key ends
the authentication in failure, under the registration-based keys.

A GEM port of key ring 2, broadcast, is created with that key ring: the
PON MAC decrypts its downstream frames with the key of the key index each
frame carries. Its encryption state reads AES-128 like a unicast key ring.

## The dictionary of managed entities

The extractor writes the classes of ITU-T G.988 into
`omci/me_defs.yaml`; nobody edits that file by hand.

To add a class of the Recommendation or to change one:

1. Add the class to the list `SUPPORTED` of `scripts/g988_extract.py`.
2. Run the extractor on the converted text of the Recommendation, into a
   file of its own:
   `scripts/g988_extract.py g.988-2022.md -o draft.yaml --review scripts/me_review.yaml`
3. Read every attribute of the class against the clause. Write what the
   extractor did not get from the text into `scripts/me_review.yaml`, and
   run the extractor again.
4. Replace `omci/me_defs.yaml` with the draft.
5. Generate the table:
   `scripts/gen_me_tables.py omci/me_defs.yaml -o omci/me_tables.c`

The target `me-defs-check` runs the extractor again and compares its
output with `omci/me_defs.yaml`. It exists when the cmake variable
`G988_SPEC` names the converted text of the Recommendation; the host
build then runs it as the test `me-defs`.

The review file also gives the values that the OLT can write, from the
text of the clause:

| Key | Where | What it lists |
|---|---|---|
| `legal` | attribute | the values, each a value or a pair of first and last value |
| `pointer` | attribute | `class`, the class whose instance the value names, and `null`, the values 0 and 0xffff when they name no instance |
| `ids` | class | the instances that the OLT can create |

A create with another value, or of another instance, answers result 3
and names the attribute in the execution mask. A Set of another value
answers result 9 with that mask and does not write the attribute (ITU-T
G.988 clause A.1.1). A pointer to an instance that does not exist is
refused when only the ONU creates the class. When the OLT can create the
instance later, omcid accepts the pointer and logs it. The test is
`value_legal()` in `omci/actions.c`. A rule between two attributes or
two instances is in the hook of the class.

A threshold crossing alert names the counter that it watches, as `attr`.
The extractor takes the counter whose name is the name of the alert.
Where the two names differ, the key `tcas` of the review file gives the
counter. The generator refuses an alert without a counter.

## The disabled state

An OLT disables an ONU with the Disable_Serial_Number message. The ONU
enters the emergency stop state O7 of ITU-T G.9807.1 and sends nothing
until the OLT enables it again. Table C.12.1 of that Recommendation
keeps the state over a reboot and a power cycle. The kernel does not
store it. The platform stores it, through the helper
`/usr/libexec/omci/onu-disabled` of the backend:

| Call | What the helper does |
|---|---|
| `onu-disabled get` | prints `0` or `1` |
| `onu-disabled set 0` | stores that the ONU is not disabled |
| `onu-disabled set 1` | stores that the ONU is disabled |

The helper that ships writes the file `/etc/omci/onu-disabled`. The
README of `libomci-backend` says what the file survives.

omcid does this:

- At start it reads the stored state. If the ONU is disabled, it sends
  `disabled 1` in the `dev-set` that carries the identity and `enable 1`,
  so the link starts in O7. The kernel accepts only 1: only the OLT takes
  the ONU out of O7, so the host never sends `disabled 0`.
- When the activation state of the link enters O7, it stores 1. When
  the state leaves O7 for another known state, it stores 0. It calls the
  helper only when the value changes. It ignores the state while it has
  not enabled the link, and the state `unknown`.
- The kernel refuses `disabled` for a link that is enabled. When omcid
  starts and the link is enabled already, the `dev-set` carries no
  `disabled`. The kernel kept the state of that link, so omcid stores
  whether the link is in O7 if that differs from the stored state.
- The kernel also refuses a serial number that differs from the one in
  use while the link is enabled. If the configured serial number
  differs, omcid stores whether the link is in O7, then sends
  `enable 0`. The `dev-set` with the new serial number and `enable 1`
  then carries the disabled state of the stopped link.
- A helper that fails is logged and stops nothing. If omcid cannot read
  the state, the `dev-set` carries no `disabled`. If the helper did not
  store a change, omcid stores it again with the next state
  notification.

## A start in an OLT session

omcid keeps no MIB over a restart. An OLT provisions an ONU after it ranged
it. If omcid restarts while the link stays in O5, the OLT can see no change
and send nothing, and the next change would act on an empty MIB. So omcid
ends the session at its start: it sends `enable 0`, and the `dev-set` that
carries the identity and `enable 1` follows at once. The OLT ranges the ONU
again and provisions it. The data path stops until then.

| At the start of omcid | What omcid does |
|---|---|
| O5 or O6, link enabled | ends the session, with one log line |
| O1 to O4 | nothing: there is no session, the OLT ranges the ONU anyway |
| O7 | nothing: only the OLT releases the ONU |
| link not enabled | nothing: `enable 1` starts the first session |

If the OLT disables the ONU while the link stops, the kernel stays in O7.
omcid stores that state, and the `dev-set` that starts the link carries it.

The GEM ports and T-CONTs of the earlier omcid stay in the kernel. A T-CONT of
the new MIB uses the kernel T-CONT that holds its alloc-id, whatever its
instance, so a service that the OLT provisions again keeps its GEM port. The OLT
resets the MIB when it provisions, and the run at the end of the settle
deletes what the new MIB does not name (section "After a MIB reset").

omcid does not end a session at each restart after a crash. The file
`/var/run/omcid.session` holds the number of sessions ended and the time of
the last one. Only a clean stop removes the file. After 3 ends, each less
than an hour after the one before, a start leaves the session as it is and
logs a warning. The same holds if omcid cannot write the file. A start an
hour after the last end, or after a clean stop, counts from 0.

The subscriber side stays closed in a kept session. An hour after the last end,
or after a start that could not write the file, omcid ends the session, unless the
subscriber side is open or the OLT provisions the ONU at that time. In a kept
session only a MIB reset opens the subscriber side, because the OLT does not know
that the MIB is empty. The loss of the PON device ends the wait. If the kernel
refuses the start of the link after that end, omcid sends the request again every
10 s. The log holds the first refusal and the end of the refusals.

`status` reports the count as `session_ends`. `session_kept` is true while the
session is older than the start of omcid.

## Configuration, `/etc/config/omci`

```
config onu 'onu'
	option serial 'ADTN00000001'	# 4 letters and 8 hex digits
	option registration_id ''	# up to 36 bytes of text, empty: 36 zeros
	option registration_id_hex ''	# or the same as hex
	option password ''		# G-PON: up to 10 bytes of text, empty: 10 zeros
	option password_hex ''		# or the same as hex
	option loid ''			# ONU-G attribute 10, up to 24 bytes
	option loid_password ''		# ONU-G attribute 11, up to 12 bytes
	option psk_hex ''		# 16 bytes, the key of the ME 332 authentication
	option version 'OpenWrt'	# ONU-G attribute 2
	option equipment_id ''		# ONU2-G attribute 1
	option manufacturer 'OpenWrt'
	option model ''
	option optics_hwmon 'an8901'	# hwmon name of the optical module
	option log_level ''		# syslog level, default 6 (info)

config veip 'veip'			# one VEIP on the PON data interface (HGU)
	option device ''		# empty takes the data interface of dev-get

config uni 'lan1'			# one section per Ethernet UNI, in port order
	option device 'lan1'

config iphost 'iphost0'			# one section per IP host, at most 2
	option mac ''			# empty: the data interface MAC plus 2 plus the index
```

A UNI device must not be a port of any netifd bridge. netifd takes a
port back into its bridge on reload, and the kernel refuses a second
master.

## Network devices

| Name | What it is | Created by |
|---|---|---|
| `pon0` | the PON data interface; the VEIP path and netifd's WAN | the driver |
| `gem<id>` | the GEM network device of a bridged GEM port, or of the multicast GEM port of the VEIP | omcid |
| `mcast0` | a bridge without a port, for the IGMP and MLD reports of the VEIP; only with a multicast profile there | netifd |
| `br-sfu<n>` | the Linux bridge of MAC bridge service profile `n` (low byte of the ME id; the whole ME id when an earlier bridge has that low byte) | netifd |
| `iphost<k>` | the GEM network device of IP host `k + 1` when its bridge has no UNI and one GEM port | omcid |

omcid creates the GEM network devices only, because their link kind is
its own. It declares each bridge, the ports of each bridge and each
interface to netifd, and netifd creates the bridge, adds the ports, sets
the flags of the ports and brings everything up.

An OLT can give an upstream and a downstream GEM port network CTP the same
Port-ID (ITU-T G.988 clause 9.2.3). The kernel has one GEM port for each
Port-ID, so omcid makes one bidirectional GEM port of the two:

- The upstream CTP gives the T-CONT, the queue and the upstream policer.
- The downstream CTP gives the downstream policer.
- The device joins the bridge through the port of the upstream CTP. The
  downstream filters are those of the port of the downstream CTP.
- `model` shows the second CTP with the state `joined`.

netifd names its own bridges `br-<device>`. A network configuration
must therefore not declare a device `sfu<n>`.

## Services

- **VEIP (HGU).** The WAN stays on `pon0`. The first ANI-side bridge
  port of the VEIP bridges becomes the 802.1p mapper of `pon0`: a GEM
  port takes every P-bit, a mapper port its P-bit table. Each further
  ANI-side port with rules of its own gets a device: `gem<id>` for a GEM
  port, the gem-mapper `gmap<n>` for a mapper port (n the low byte of the
  ME 130 instance). tc flower on `pon0` matches the VLAN filters (ME 84)
  and the unmarked frame option (ME 130) of each port, sets the skb
  priority, sends a frame of a further port to its device and drops a
  frame that no rule takes. A frame that `gmap<n>` receives goes to the
  ingress of `pon0`. An untagged frame takes as its priority the
  queue of its GEM port when the mapper sends that P-bit to the GEM
  port, else the lowest P-bit that does, plus 8. The priority queues and
  the traffic schedulers become `ets` under `mq` on `pon0`. The extended VLAN
  tagging operation becomes flower filters with vlan actions, and the
  traffic descriptors become policers. The traffic descriptors of the
  VEIP port (ME 47 attributes 11 and 12) police on `pon0` too, while
  there is one VEIP bridge.
- **SFU.** A MAC bridge with a UNI becomes `br-sfu<n>`, with the UNI and
  `gem<id>` devices as ports. Each port has its own filters. PPTP
  Ethernet UNI administrative state, maximum frame size and auto
  detection configuration apply to the UNI. The traffic descriptors of a
  MAC bridge port (ME 47 attributes 11 and 12) police the frames that
  leave and that enter the bridge on the device of the port. A bridge
  with several UNIs forwards between them only when its port bridging
  ind (ME 45 attribute 3) is true. The bridge runs the spanning
  tree of the kernel (IEEE 802.1D) when the MAC bridge service profile
  (ME 45 attribute 1) enables it. Then each port of the bridge takes part
  in it, and ME 46, ME 48 and the port blocking alarm of ME 47 report what
  the kernel holds.
- **IP host.** netifd runs the address, by DHCP or static, on
  `iphost<k>` or on the bridge. omcid reports the address, mask,
  gateway and DNS back into ME 134: with DHCP the values that netifd
  holds, and 0 while the IP host is not declared; without DHCP the manual
  settings. An IP host comes up when its IP
  options set the IP stack bit (0x08) or the DHCP bit (0x01). This
  departs from ITU-T G.988 clause 9.4.1, where 0x08 enables the IP stack
  and 0x01 only chooses DHCP, on purpose: the lab Adtran OLT sets 0x07
  and never 0x08, and other OLTs may do the same.
- **Multicast.** The multicast operations profile (309) reached through
  a UNI's subscriber config info (310) sets the timers and the limits of
  its joins, see below.
  omcid also installs the downstream multicast tag rules, and the
  upstream rate limit and tag control on the IGMP and MLD frames of the
  UNI, with any number of tags. All these frames share the rate. tc
  cannot write the DEI bit, so an upstream TCI sets the P-bits and the
  VID only. The downstream controls 5 to 7 take the VID (UNI) of the
  first service package and the P-bits of the profile. The multicast GEM
  port of a VEIP bridge has a network device, whose filters hand each
  frame to `pon0`. When an SFU bridge has the same GEM port, `pon0` takes
  a copy. The multicast GEM
  port only receives. A row of its address tables (281 attributes 9 and
  10) with another GEM port-ID than that of its CTP answers result 9: the
  ONU has one GEM port for each multicast GEM interworking TP (ITU-T
  G.988 clause 9.2.5). A table takes 16 rows. Its rows limit the groups of
  their family that the GEM port passes to the bridge or to `pon0`, by the
  destination MAC address; the groups 224.0.0.0/24 and ff02::/16 pass
  always, because they carry the IGMP and MLD queries. A family whose
  ranges take more than 128 MAC prefixes is not limited, and omcid logs its
  filters as over the limit.
- **Joins on an SFU bridge.** With a subscriber config info (310) that names
  a profile at a UNI, omcid is the snooping function of the bridge. The Linux
  bridge does not snoop, with or without a profile, so a change of a profile
  changes filters only: netifd builds a bridge again when one of its
  multicast settings changes, and that takes the link of the UNI down. A UNI
  without a subscriber config info gets every group (ITU-T G.988 clause
  II.1.3.2). The egress filters of each UNI pass
  a frame of the multicast GEM port when the static list of its profile has
  the group, or when a host at the UNI joined a group of the dynamic list.
  The row gives the GEM port, the VLAN ID and the source. When a tagging
  operation of the multicast GEM port changed the tags, the VLAN ID does not
  count. A UNI without a profile on such a bridge gets what its hosts join.
  The VID (UNI) of the service package, the source lists of IGMPv3 and MLDv2,
  the maximum groups, the immediate leave, the robustness, also that of the
  last query of the OLT, and the timers of the profile apply. A UNI that loses
  its carrier loses its joins. omcid sends one general query per family to a
  UNI when its profile takes effect.
  The ONU has room for 256 joins, in equal shares for the UNIs. Two filters
  carry a tagged flow. A report ends at the UNI. omcid sends the records of
  the listed groups on, through a copy of the upstream filters of the UNI, to
  each port of the bridge that leads to the OLT. A join of another group goes
  to the OLT when the profile asks for it (309 attribute 15); it opens
  nothing. No UNI sees the reports of another one.
  A second process, also `omcid`, writes the filters of the joins. The kernel
  can hold a writer of filters for as long as another program has the RTNL
  lock; the process that answers the OLT does not wait for it. The second one
  starts with the first profile and ends with the first process.
- **Access control lists on the VEIP path.** With a subscriber config info
  (310) at the bridge port of the VEIP, `pon0` gets the groups of the
  static list of the profile (309 attribute 8), the groups of the dynamic
  list (attribute 7) that the router joined, 224.0.0.0/24 and ff02::/16, and
  the IGMP and MLD queries of every group.
  The reports of `pon0` go to `mcast0`, a bridge without a port that netifd
  creates, where omcid takes them. omcid sends the records that the profile
  allows back through `mcast0`, where the upstream rate and tag control
  apply, into the upstream filters of `pon0`. A report with the tag of the
  profile skips the 171 of the VEIP. Until `mcast0` exists the whole dynamic
  list passes. The filters of the multicast GEM device match
  the GEM port, the VLAN ID, the source and the group range of each row.
  A list takes 32 rows and 256 filters; a row beyond that opens nothing. The
  downstream tag control of the profile takes the place of the 171 of the
  multicast GEM port. When an SFU bridge has the same GEM port, the tag
  control has no effect on the VEIP and shows as `veip` in
  `mcast_unsupported`, unless it strips a tag and the lists name untagged
  streams alone. The 171 of the VEIP itself still applies. Without a
  subscriber config info, `pon0` gets every group.
- **Software download.** omcid accepts, stores and verifies an image.
  A verified image takes as its version (ME 7 attribute 1) the revision
  that `swdl-verify` reads from the fwtool metadata of the image, cut to
  14 bytes, or a null version when the image carries none. The image
  hash (attribute 6) stays zero, as in the vendor stack. Activate and
  commit answer an error, because the board has no image slots.

Not supported, and reported where the model sees it:

- IGMP proxy and snooping with proxy reporting. The ONU snoops
  transparently (309 function 0); function 1 and 2 answer result 9 on a set
  and result 3 on a create.
- Bandwidth limits, more than one service package for a port, preview
  groups and the querier address. `ubus call omci model` lists these per bridge in
  `mcast_unsupported`.
  `mcast_subscribers_unsupported` counts the instances of ME 310 whose
  managed entity id is that of no UNI or VEIP bridge port.
  omcid stores the access control lists; a row whose range overlaps that
  of another row in the same list answers result 9 (ITU-T G.988 clause
  9.3.27).
- ME 11 pause time. The lan1 driver has no pause operations, so omcid
  stores the value only.
- ME 11 loopback. A Set of the Ethernet loopback configuration
  (attribute 4) to a value other than 0 answers result 9 with the
  attribute in the execution mask. DTE or DCE (attribute 9), the PPPoE
  filter (attribute 14) and the power control (attribute 15) are stored
  only, as in the vendor stack.
- 171 extended criteria.
- A MAC filter table (ME 49 attribute 1) of forward rows and filter rows
  together; ITU-T G.988 clause 9.3.6 does not say what it does. A Set of
  a row that would mix the two kinds answers result 9 with attribute 1
  in the execution mask, as the vendor stack refuses it. A row that
  replaces the only row of the table takes. The table holds 17 rows: a
  write of a further one answers result 9 in the same way.
- Alloc-ID 255 outside G-PON. A T-CONT whose Alloc-ID is 0x00FF or
  0xFFFF is unassigned in every PON mode, as in the vendor stack. ITU-T
  G.988 clause 9.2.2 makes 0x00FF unusable for G.984 systems only; in
  XGS-PON, 255 is the default Alloc-ID of ONU-ID 255 (ITU-T G.9807.1
  Table C.6.5). An ONU with ONU-ID 255 therefore cannot carry user
  traffic on its default Alloc-ID.
- Protection switching. The ONU has no protection cardholder, so
  attribute 7 of the cardholder (ME 5), invoke protection switch, is not
  supported. A Set answers result 9 with it in the optional-attribute
  mask; a Get and the MIB upload leave it out. The equipment of the ONU
  is fixed, so a Set that changes the expected type, the expected port
  count or the expected equipment ID of a cardholder answers result 9
  with the attribute in the execution mask (ITU-T G.988 clause I.2.6.2).
  A Set of the value that the attribute holds answers result 0.
- Link aggregation. The dictionary has no link aggregation service
  profile, so attribute 14 of the MAC bridge port configuration data (ME
  47), the LASP ID pointer, is not supported. A create ignores its value.
- The MAC learning depth of a MAC bridge (ME 45 attribute 9) and of its
  ports (ME 47 attribute 13). netifd has no option for the limit that the
  kernel has for a bridge, and the kernel has none for a port. A Set
  answers result 9 with the attribute in the optional-attribute mask; a
  Get and the MIB upload leave it out; a create ignores its value.
- The spanning tree values of a MAC bridge port (ME 47). netifd has no
  option for them, so the kernel uses its default path cost and priority,
  and it detects topology changes at each port.
  The port priority (attribute 5) is optional and answers as the MAC
  learning depth does. The port path cost (attribute 6) and the port
  spanning tree ind (attribute 7) are mandatory: the ONU takes them, and
  in a bridge that runs a spanning tree `bridges_unsupported` counts each
  port with a path cost or with a false spanning tree ind.
- The upstream unicast flood rate of a dot1 rate limiter (ME 298
  attribute 3). The classifier learns that a bridge floods a frame only
  in a kernel with `CONFIG_NET_TC_SKB_EXT`, which the target does not
  set. The attribute answers as the MAC learning depth does.
- A GEM port that belongs to more than one MAC bridge, as a broadcast GEM
  port can. A network device joins one Linux bridge, so the first bridge has
  the GEM port and each further one is counted in the limits. The bridge of
  the VEIP needs no Linux bridge: it has a multicast GEM port beside an SFU
  bridge.
- The traffic descriptors of an ANI-side port of a VEIP bridge, and those
  of the VEIP ports while there is more than one VEIP bridge (ME 47
  attributes 11 and 12). They are stored and counted in the limits.
- The bridged or IP indication of a PPTP Ethernet UNI (ME 11 attribute
  11) and of a circuit pack (ME 6 attribute 8). No code reads it; the
  bridge ports of the MIB say how a UNI is wired. A Set answers result 9
  with it in the optional-attribute mask; a Get and the MIB upload leave
  it out.
- The counters and the operational state of the GEM entities: the UNI
  counter of a GEM port network CTP (ME 268 attribute 6), the PPTP
  counter and the operational state of a GEM interworking TP and of a
  multicast GEM interworking TP (ME 266 and ME 281, attributes 5 and 6).
  They are optional and read-only, and no code fills them. A Get and the
  MIB upload leave them out.
- The TCP/UDP config data (ME 136). omcid has no client that uses a
  port of an IP host, so the class is not in the dictionary: a create
  answers result 4, unknown ME, and the ME type table leaves it out.
  Attribute 4 of the VEIP (ME 329), the TCP/UDP pointer, could name no
  instance, so it is not supported: a Set answers result 9 with it in the
  optional-attribute mask; a Get and the MIB upload leave it out.
- Power conservation. The ONU has no doze, cyclic sleep or watchful
  sleep mode, so it does not serve the ONU dynamic power management
  control (ME 336, ITU-T G.988 clause 9.1.14). The class is not in the
  dictionary: a request answers result 4, unknown ME, and the ME type
  table leaves it out.
- The block loss alarm of a priority queue (ME 277). The ONU counts no
  discarded bytes for each queue, so attribute 4, the reset interval of
  that counter, and attribute 5, the threshold of the alarm, are not
  supported: a Set answers result 9 with the attribute in the
  optional-attribute mask; a Get and the MIB upload leave it out.
- A GEM interworking TP (ME 266) for a function other than a MAC bridged
  LAN (1), an 802.1p mapper (5) or the downstream broadcast (6): a create
  with another interworking option answers result 3, a Set result 9. The
  GAL loopback configuration (attribute 8) takes 0 only.
- Battery monitoring. A Set of the battery backup attribute of the ONU-G
  (ME 256 attribute 6) to true answers result 9 (ITU-T G.988 clause
  I.2.6.1).
- Attributes that are optional and have no function in the ONU. A Set
  answers result 9 with the attribute in the optional-attribute mask; a
  Get and the MIB upload leave it out:
  - the drop thresholds, max_p and w_q of a priority queue (ME 277
    attributes 13, 14 and 15): the `ets` scheduler drops at the tail;
  - the flash memory performance value of the ONU3-G (ME 441 attribute 1);
  - the relay agent options of a UNI-G (ME 264 attribute 5) and of an IP
    host (ME 134 attribute 16);
  - the time of day information of the OLT-G (ME 131 attribute 4): the
    ONU has no clock that it sets by it;
  - the meter type of a traffic descriptor (ME 280 attribute 8): a create
    ignores the value, the policer has one algorithm;
  - the card configuration and the power shed override of a circuit pack
    (ME 6 attributes 10 and 14).
- The drop precedence color marking of a priority queue, ME 277
  attribute 16. omcid stores the value and applies nothing. The color
  selects the drop thresholds of a frame inside its queue
  (ITU-T G.988 clause 9.2.10), and the `ets` scheduler of a T-CONT has
  no thresholds for a color. flower has no key for the DEI bit.
  `ubus call omci model` counts the upstream queues in use that hold a
  marking in `colour_markings_unsupported`.
- The bridge table of a port of the VEIP service (ME 50). That service has
  no Linux bridge, so its table stays empty. The table of a port of a Linux
  bridge lists the addresses that the kernel learned, 1024 at the most.
  omcid reads the first 16384 entries of the forwarding database of the
  bridge from sysfs, which does not wait for the lock of the network
  configuration (RTNL).
- The multicast subscriber monitor (ME 311) and the lost groups list of the
  multicast operations profile (ME 309 attribute 9). They keep the values of
  their creation.

## Control frames

On the VEIP path omcid puts the frames that keep a service up on queue 7
of their T-CONT. The scheduler serves this queue before the others, and no
GEM port uses it. A full data queue then does not delay them.

The priority queues (ME 277) of a T-CONT share queues 0 to 6. The MIB has
eight for each T-CONT, so the last two in the order of their priority share
a queue. When GEM ports use both, `schedulers_unsupported` in
`ubus call omci model` counts the T-CONT, and weighted queues add their
weights. The OLT gets no report of this. The queue of a GEM port does not
depend on the other GEM ports, so a new one does not move it.

The rules are flower filters on the egress of `pon0`, in chains that a
frame reaches after the queue rule and the policer of its GEM port. A frame
that matches takes `skb->priority` 7 and passes. The PON driver reads this
priority to select the queue. ITU-T G.988 asks for no such rule, and the
OLT does not provision it; the list and the queue are the choice of omcid.

The list is the one of the Airoha vendor driver, `isPriorityPkt()`:

| Frame | Match |
|---|---|
| ARP | ethertype 0x0806 |
| PPPoE discovery | ethertype 0x8863 |
| PPP control | ethertype 0x8864 and PPP protocol 0xc021 (LCP), 0x8021 (IPCP), 0x8057 (IPv6CP), 0xc223 (CHAP) or 0xc057 |
| DHCP | IPv4, UDP from port 68 to 67 and from port 67 to 68 |
| DNS | IPv4 and IPv6, UDP to port 53 |
| ICMP and IGMP | IPv4 protocol 1 and 2 |
| Neighbor discovery | ICMPv6 type 133, 134, 135 and 136 |
| DHCPv6 | IPv6, UDP from port 547 to 546 and from port 546 to 547 |
| TCP connection control | IPv4 and IPv6, a segment with FIN, SYN or RST set |

IPv4 and IPv6 match as the payload of an Ethernet frame and as the
payload of a PPPoE session, for a frame without a tag, with one tag and
with two tags. omcid installs the rules while a VEIP service exists.
Untagged control frames keep their priority unless the mapper of `pon0`
sends every P-bit to one GEM port, because their priority is also their
P-bit.

The kernel reads the headers of a frame and looks it up once for each set
of keys that the filters of a chain use, until a filter matches. So the
filters are four chains that decide for the data first:

| Chain | Filters, in order |
|---|---|
| 4 | TCP over IPv4 or IPv6 with FIN, SYN and RST clear passes, at any number of tags and in a PPPoE session. Frames with 0, 1 or 2 tags go to chain 7. Every other frame passes. |
| 7 | UDP goes to chain 8. TCP, ICMP over IPv4 and IGMP take the queue. ARP, PPPoE discovery, PPP control and neighbor discovery take it. |
| 8 | DNS over IPv4 takes the queue, DNS over IPv6 goes to chain 9. DHCP and DHCPv6 take the queue. |
| 9 | A frame with the IPv6 ethertype behind its tags takes the queue. |

That is 32 filters. A TCP data segment takes one lookup in these chains, a
UDP data frame five.

Limits:

- The GEM network devices `gem<id>` and `iphost<k>` have no such rules. All
  their frames take the queue of the GEM port, PPP LCP, ARP and DHCP too.
- The list has no MLD, STP, PPP PAP or EAP. The kernel gives MLD and STP
  frames priority 7, and the queue rule of the GEM port replaces it.
- An untagged frame behind a mapper with several GEM ports has a priority
  of 8 to 15. The EcoNet driver sends none of these on queue 7. The Airoha
  driver reads the priority modulo 8, so there P-bit 7 takes queue 7.
- DNS over IPv6 inside a PPPoE session takes the queue only without a
  tag: flower then sees the ethertype of the packet in the session.
- In a tagged HSR, PRP or batman-adv frame flower sees the packet inside,
  so a control frame in it takes the queue.
- A flow that the forwarding engine took over does not pass tc.

## After a MIB reset

A MIB reset empties the MIB, and the OLT then provisions the ONU again.
omcid does not take the service down in between. From the reset on, the
reconciler settles:

- It creates what the MIB names and the kernel does not hold: T-CONTs,
  GEM ports, GEM and gem-mapper network devices and mapper rules.
- It deletes nothing, and it replaces no GEM port whose attributes
  differ.
- The traffic control, the subscriber port settings and the network set
  for netifd wait.
- The log lines about configurations that omcid leaves out wait, because
  the MIB is incomplete until the OLT is done.

The settle ends 1 s (`APPLY_SETTLE_QUIET_MS`) after the last PDU of the
OLT, once the MIB names a complete service path: a GEM port on a T-CONT with
an alloc-id that a steering rule or a bridge port reaches. Without such a
path the settle ends 30 s (`APPLY_SETTLE_MAX_MS`) after the first write that
follows the reset. Before that write nothing ends it: an OLT that resets the
MIB and writes nothing keeps the earlier T-CONTs and GEM ports in the kernel
until its next write.

A settle does not end outside O5. The return of the link starts the 30 s
again when the MIB data sync is not 0.

A lock does not wait for the end. When the OLT locks the ONU-G or the VEIP
in a settle, the drop filters and the offload block come at once. A later unlock takes
effect at the end of the settle.

The run at the end deletes what the OLT did not provision again and commits
the rest once. An object the OLT sends again unchanged is never taken down.

An OLT also changes services without a MIB reset. The managed entities of
one change arrive as many requests, and an OLT can delete a managed entity
and create it again. The reconciler then waits: it runs 1 s after the last
PDU of the OLT, counted from the first change, and at the latest 10 s
(`APPLY_CHANGE_MAX_MS`) after the first change. No run acts on the MIB in
between, so an object the OLT deletes and creates again unchanged stays in
the kernel with its counters. An object the OLT only deletes goes at the
end of the wait. The `held` counter of `status` counts the runs that this
wait, or a link outside O5, held back.

A lock does not wait here either. When the OLT locks the ONU-G or the VEIP, the
drop filters and the offload block come at once, and all other changes wait. A
later unlock takes effect at the end of the wait. A lock of a UNI port waits with
the other changes.

`ubus call omci audit` also answers during this wait. It can then report
mismatches that the next run removes.

The filters omcid installs carry the tc cookie `omcid` on their gact
action. omcid deletes only flower filters with that cookie. The filters
of other users of a port stay, also after a MIB reset.

The lab OLT provisions in about 1.1 s after its MIB upload, with a median
of 1.6 ms between two requests and pauses of up to 570 ms (udebug capture,
2026-09-28). `status` reports `settling` and the count `settles`, and the
log shows the start and the end of each settle.

## ubus object `omci`

| Method | Arguments | Returns |
|---|---|---|
| `status` | none | PLOAM state, OMCC up, `omcc_source` and counters, uptime, MIB data sync, instance count, device capabilities, alarms, serial, frame and apply counters, `last_error`, and `mcast`: the counters of the control function and `joins`, one entry for each group with `device`, `group`, `source`, `gem`, `vlan`, `members` and `open` |
| `mib` | `class` (int, optional), `instance` (int, optional) | the MIB data sync and the instances. With a class, the attribute values are included. |
| `alarms` | none | the instances with an alarm bitmap |
| `model` | none | the desired state: T-CONTs, GEMs, steering rules (`maps`), the 802.1p mappers of the kernel (`mappers`: `device`, `me`, `rules` of `pbit` and `gem`), schedulers, compiled filters, bridges with ports and multicast settings |
| `audit` | none | runs an audit now; `mismatches`, `last_error`, and the desired state beside the observed one; `kernel_maps` holds the mapper rules of the kernel (`gem`, `pbit`, `ifindex` for a gem-mapper network device) |
| `frames` | `count` (int, default 16, at most 64) | the last OMCI PDUs, decoded header and hex |
| `log` | `level` (int, required) | sets the syslog threshold |
| `reprovision` | none | schedules a reconcile run |

A mismatch of the audit is a desired object that the kernel does not
hold. What did not fit a table counts as well, because the service is
not what the OLT asked for then. `model` and `audit` report each count:

| Field | What did not fit | Limit |
|---|---|---|
| `gems_dropped` | GEM ports of the MIB | 128 |
| `port_filters_dropped` | network devices that get filters of their own | 32 |
| `kernel_links_dropped` | GEM network devices and subscriber ports in the link dump, `audit` only | 64 |

The ONU2-G (ME 257 attribute 9) advertises the GEM ports the PON device
reports, at most 128. A create of a GEM port network CTP with a further
Port-ID answers result 1, and a Set of a further Port-ID answers result 9.
Two CTPs with one Port-ID count once.

`maps_dropped`, `filters_dropped` and `kernel_filters_dropped` are
reported and logged, and do not count as a mismatch.

The kernel accepts an `ets` that the driver of `pon0` does not take. The
scheduler then runs in software and orders frames only while they wait in
the qdiscs of `pon0`. `schedulers_software` in the `apply` table of `status`
counts these schedulers, and one notice goes to the log when the count
appears or changes. They are no mismatch, because the kernel holds what the
MIB asks for, and no run follows. The count comes from the periodic audit,
every 30 s, and from the `audit` method. It starts at 0 after a MIB reset and
stands still while the ONU is not in O5 or the OLT still provisions. Every
scheduler in place counts, also one with a single GEM port, because control
frames take another queue than the data. `kernel_schedulers` in the reply
of `audit` shows `offloaded` for each T-CONT.

While the OLT locks the VEIP service, `pon0` drops its frames in tc, and the
offload block of the kernel (`offload-block-set`) keeps every flow of the PON
device in software. The administrative state of the ONU-G, of the VEIP and of
their circuit packs locks the service. `offload_block` in the `apply` table of
`status` is true while omcid holds the block. `offload_block_failures` counts the
requests the kernel refused; the drop filters stand all the same, and each later
run asks again. The kernel ends the block when omcid stops.

A lock of the ONU-G or of the circuit pack of the PON slot also drops the frames of
the GEM and gem-mapper network devices, which carry the bridges with a UNI port and
the IP hosts and do not pass `pon0`. So no user frame passes the PON. Frames between
two ports of one bridge go on until the run at the end of the change removes the
bridge. A run installs the drops of a lock first, and applies nothing else while the
kernel refuses one of them.

`traffic_dropped` in the same table is true only while every drop filter is in place:
for a closed subscriber side and a lock of the VEIP those of `pon0`, for a lock of
the ONU those of the GEM devices too. It turns false when a run starts to remove
them, and while omcid cannot read the kernel. It can be true without a lock in the
MIB: the drops of an earlier lock stand until the OLT provisioned the ONU after a
MIB reset.

omcid keeps no MIB over a restart, so at its start it does not know whether the
OLT locks the service. It closes the subscriber side: `pon0` drops all frames in
both directions, and the offload block is set. The first write of the OLT, a MIB
reset, Create, Set or Delete, starts a settle. The end of that settle in O5
(section "After a MIB reset") opens the subscriber side, unless the MIB holds a
lock then. `closed` in the `apply` table of `status` tells, and `closed_reason` says what omcid waits for:
`provisioning`, or `session-retry` while a kept session has its hour (section "A
start in an OLT session"). `close_failed` is true as long as the drop filters are not
in place. omcid then tries again and applies nothing else, and the subscriber side
does not open before the filters were in place. An ONU without an OLT stays closed,
and so does one whose
OLT writes nothing: it has no service either. The OMCI channel and the GEM network devices of the IP hosts do
not go through these filters. A router on the ONU that uses `pon0` as its uplink is
on the subscriber side.

omcid logs a request of the OLT that it refuses as a warning, with the
result, the message type, the class and the instance, for example
`OMCI request refused, instance exists: create MAC bridge port
configuration data (47), instance 0x0fff`. Each kind, a class and a
message type, is logged once after the start or the last MIB reset; a
repeat goes to the debug level with the number of times. Up to 32 kinds
are logged; one more warning then says that new kinds are not. The
counter `failures` of `status` counts every refusal since the start.

The list `rejects` in the table `omci` of `status` names these kinds, at
most 32, since the start or the last MIB reset:

| Field | Meaning |
|---|---|
| `message_type` | the message type, for example `set` |
| `class`, `name` | the ME class |
| `count` | the refusals of this kind |
| `last_result` | the result of the last refusal |
| `last_instance` | the instance of the last refusal |
| `last_failed_mask` | the attributes that the last response names as failed or unsupported, 0x8000 for attribute 1; 0 when it names none |

`rejects_full` is true when a further kind had no room in the list.

Events: `omci.omcc` when the OMCC goes up or down, and `omci.provision`
after a MIB change or a MIB reset. Both carry `omcc_up`, `ploam` and
`mib_data_sync`.

```
ubus call omci status
ubus call omci mib '{"class":134}'
ubus call omci audit
ubus call omci frames '{"count":32}'
```

## Tracing

`omcid_log` takes every log line. `omcid_omci` takes every PDU in both
directions, with an Ethernet header of protocol 0x88b5. The source MAC
is `02:4f:4c:54:00:00` ("OLT") for a PDU the OLT sent, and
`02:4f:4e:55:00:00` ("ONU") for a PDU the ONU sent.

```
uci set udebug.omcid.enabled=1; uci commit udebug; service udebug reload
udebug -o /tmp/omci.pcapng -i omcid:omcid_omci snapshot
```

The `udebug` command comes with the `udebug-cli` package. `udebug -i
omcid:omcid_omci stream` writes the frames live as pcap.

## Host tests and olt-sim

```
cmake -DOMCID_HOST=ON . && make && ctest
```

| Test | Covers |
|---|---|
| `me-tables` | `omci/me_tables.c` is what `scripts/gen_me_tables.py` writes from `me_defs.yaml`. It needs `python3` with the `yaml` module |
| `me-defs` | `omci/me_defs.yaml` is what `scripts/g988_extract.py` writes; only with `-DG988_SPEC=<g.988-2022.md>` |
| `me-scripts` | the checks of `scripts/gen_me_tables.py` refuse a broken dictionary; `scripts/g988_extract.py` reads, repairs and refuses the attributes of a small converted text |
| `me-tables-header` | `omci/me_tables.h` compiles on its own |
| `me-tables-gap` | `scripts/gen_me_tables.py` refuses a class whose attribute numbers skip one |
| `test-core` | frames, the MIB, every message type, uploads, alarms, PM, software download, table rows |
| `test-model` | the model and the tc rule compiler on hand-built MIBs |
| `test-ethernet` | the ME 11 codes and the Ethernet PM counters |
| `test-apply` | the reconciler against a fake kernel |
| `test-identity` | the identity `dev-set` and the disabled state against a fake kernel and a fake backend |
| `test-ber` | signal fail and signal degrade on the seeded MIB, and the one read of the FEC counters for each sample |
| `test-optics` | the optical alarms on the seeded MIB, and the one read of the optical module for each sample |
| `test-hwmon` | `optics.c` on a hwmon tree in a temporary directory: the search by name, a missing value, a module without the laser bias alarm flag |
| `test-pm-source` | the PM classes 344, 345 and 346 against the counters of a fake kernel: both bins, a counter that the device does not keep, the alerts, the OMCI message counts; the Ethernet PM of a UNI, of the VEIP and of an ANI-side bridge port, which sums its GEM ports: the `gem<id>` device, or the frames and bytes that the PON family counts |
| `test-bridge-live` | the status of the bridges in the MIB, read from network devices in a temporary directory |
| `test-runtime` | `main.c`, `config.c`, `status.c`, `swdl_store.c`, `apply/pon.c` and `apply/omcc.c` against a fake kernel and a fake backend |
| `fuzz-rx` | 200000 PDUs from a fixed seed through the core, the seeded MIB and the class hooks; every answer must keep the rules of the message set, the alarm sequence and the MIB data sync |
| `olt-<name>` | every `test/scripts/*.olt` through `olt-sim` |

The host build links none of the three libraries. It takes their headers
from the source tree, fakes their calls in `test/fake_kernel.c` and
`test/fake_backend.c`, and compiles `names.c` of `libpon` into `olt-sim`,
so that the class hooks use the name tables of the library. `olt-sim`
reads nothing of the host: it replaces the optical module with its own,
and the ONU that it simulates has no network device.

`olt-sim -S SOCKET -u SERIAL [-T MS] [-r] SCRIPT` runs the same script
against a real ONU instead: the PDUs go to the control socket of
`pon-olt` (`../olt/`), the OLT of the simulated PON `pon_hwsim`, and the
answers come back from its events. A request waits up to `-T`
milliseconds (2000) for its response. `optics`, `encrypted`, `link`,
`alloc` and `download` fake the host build and are refused over the wire; `olt
COMMAND` and `expect onu STEP` exist over the wire only. `-r` sends a MIB
reset before the script, since a real ONU keeps its MIB between scripts.
The pon_hwsim tests (`../tests/hwsim/`) run the scripts this way.

`olt-sim` plays the OLT against the core, the seeded MIB and the class
hooks. A script has these lines:

- `rx HEX` sends a PDU to the ONU.
- `tx HEX` compares the ONU's next answer; `..` in HEX matches any byte. It
  skips every notification, which is a frame with the transaction id 0.
- `notify HEX` compares the ONU's next frame, which must be a notification.
- `mib_reset` and `mib_upload`.
- `create`, `set`, `get`, `delete` and `test`, followed by `expect result N`.
- `expect attr HEX` compares the attribute bytes of the last Get response.
- `optics MC MV MA TX_UW RX_UW` sets what the optical module reads:
  thousandths of a degree Celsius, millivolts, the bias in milliamperes,
  the transmit and the received power in microwatts. A `-` is a value
  that the module cannot read. `optics off` makes the read fail, which is
  also the state at the start.
- `encrypted GEM 0` and `encrypted GEM 1` set what the kernel reports for
  the encryption state of one GEM port. `encrypted off` makes it report
  none, which is also the state at the start.
- `link PORT up [IND]` and `link PORT down` report the carrier of a
  subscriber port, from 1, with the configuration indication of PPTP
  Ethernet UNI attribute 7.
- `alloc fail N` makes the Nth `calloc()` from here fail; `alloc fail 0`
  makes none fail. olt-sim links with `--wrap=calloc` for this.
- `download INSTANCE FILE [WINDOW [VERSION]]`: a relative FILE is taken
  from the directory of the script; VERSION is what the check of the
  image reports.
- `wait MS`.

`scripts/omci-replay.py` turns a capture, or the output of `ubus call
omci frames`, into a script. Live values, such as the uptime, must be
wildcarded by hand. `-t`, `-g` and `-m` set the T-CONT count, the GEM
port count and the PON mode of the seeded MIB, to match the board's
`dev-get`. `-U` sets the number of subscriber ports; 0 gives an ONU with
the VEIP only. ctest runs a script named `gpon-<what>` with `-m 0 -U 0`,
a G-PON ONU with a VEIP and no subscriber port, and a script named
`xgpon-<what>` with `-m 1`, an XG-PON ONU.
