# libomci-backend

What an OMCI stack asks of the distribution it runs on. License
LGPL-2.1-only.

The header `<libomci-backend/backend.h>` names no type of any
distribution. This package is the OpenWrt implementation, in
`openwrt/`. Another distribution implements the same header and
ships it under the same soname, `libomci-backend.so.0`; a stack links
whichever one the image holds.

The ABI is not stable yet.

## API

| Group | Calls | OpenWrt behind it |
|---|---|---|
| Lifecycle | `ob_init`, `ob_run`, `ob_stop`, `ob_done` | ulog, uloop, signals, ubus connection |
| Event loop | `ob_fd_add`, `ob_fd_events`, `ob_fd_del`, `ob_timer_new`, `ob_timer_set`, `ob_timer_cancel`, `ob_timer_free` | uloop |
| Log | `ob_log`, `ob_log_threshold` | ulog, the udebug ring `<name>_log` |
| Trace | `ob_trace_frame` | the udebug ring `<name>_omci` |
| Status export | `ob_object_add`, `ob_req_u32`, `ob_msg_*`, `ob_event_begin`, `ob_event_send` | a ubus object, blobmsg, ubus events |
| Network | `ob_network_publish`, `ob_network_retry`, `ob_network_reconcile`, `ob_iface_status` | procd service data read by netifd, `network.interface.<name> status` and `restart` |
| Configuration | `ob_config_load`, `ob_config_count`, `ob_config_get`, `ob_config_free` | UCI |
| Software image | `ob_image_begin`, `ob_image_write`, `ob_image_verify`, `ob_image_discard` | a file in tmpfs, `sysupgrade -T`, the version from the revision of the fwtool metadata |
| System | `ob_reboot`, `ob_factory_reset`, `ob_reboot_request` | `/sbin/reboot`, `/usr/libexec/omci/factory-reset`, `/usr/libexec/omci/reboot-onu` |
| Disabled state | `ob_onu_disabled_get`, `ob_onu_disabled_set` | `/usr/libexec/omci/onu-disabled` |

`name` of `ob_init()` is the log identity, the prefix of the two trace
rings, the udebug service and the procd service the network set is
published under. The procd service must exist, so the name is that of the
init script.

## What the caller must know

1. **The loop must run.** The bus connection, its reconnect and the trace
   rings live on the event loop of `ob_run()`. A stack with threads of its
   own calls the library from the thread that runs the loop.
2. **The network set is whole.** Every `ob_network_publish()` carries
   every bridge and interface the stack wants. What an earlier set named
   and this one does not is taken down.
3. **The caller creates what the distribution cannot.** A GEM network
   device is created by the stack (`pon_gem_link_add()` of libpon) and
   named in the set as a port or as the device of an interface. The
   distribution adopts it, raises it and enslaves it.
4. **Call `ob_network_retry()` and `ob_network_reconcile()` from a
   timer.** The first sends a set again that the bus did not take. The
   second sends it again when the distribution lost it.
5. **Roles of an interface.** `OB_IFACE_L2` raises a device and puts no
   address on it. `OB_IFACE_WAN` is the routed uplink; the distribution
   names it, and starts it again when its `path` is replaced or gone while
   it is up. `OB_IFACE_HOST` is a management address with no default
   route and no resolver of its own.

## What is OpenWrt policy here

- The uplink becomes the interfaces `wan` (DHCP) and `wan6` (DHCPv6).
- A host goes into the firewall zone `iphost`, which
  `/etc/uci-defaults/91-omci-backend-iphost` defines.
- Every bridge gets an interface with `proto none`, because netifd builds
  a bridge only when an interface claims it.
- A port entry has no type, because netifd drops an entry of a type it
  does not know.
- The spanning tree is that of the kernel (`stp_kernel`). Its values are
  declared only for a bridge that runs one. netifd has no spanning tree
  option of a port: each port of the bridge takes part with the default cost
  and priority of the kernel.
- The MTU of a port is declared only when it is not 1500, because netifd
  cannot change it on a running port.

## The disabled state

An OLT can disable an ONU. That is the emergency stop state O7 of ITU-T
G.9807.1, and Table C.12.1 of that Recommendation keeps it over a reboot
and a power cycle of the ONU. Where the state is kept belongs to the
platform. `ob_onu_disabled_get()` and `ob_onu_disabled_set()` run the
helper `/usr/libexec/omci/onu-disabled` and wait for it. The helper gets
its arguments as they are; no shell reads them.

| Call | What the helper does | Exit status |
|---|---|---|
| `onu-disabled get` | prints `0` or `1` | 0 |
| `onu-disabled set 0` | stores that the ONU is not disabled | 0 when the value is stored |
| `onu-disabled set 1` | stores that the ONU is disabled | 0 when the value is stored |

The helper that ships keeps the state in the file
`/etc/omci/onu-disabled`, which holds `0` or `1`. It writes a new file
and renames it, and it calls `sync` after each of the two steps. A file
that is absent or that holds other text reads as `0`.

| Event | The file |
|---|---|
| reboot, power cycle | stays, it is in the overlay |
| sysupgrade that keeps the configuration | stays, `/lib/upgrade/keep.d/libomci-backend` names it |
| `sysupgrade -n`, `firstboot`, factory reset | goes with the overlay |

The file stays over a sysupgrade because only the OLT ends the state,
and a sysupgrade is a reboot as the OLT sees it. A product that must
keep the state over a factory reset replaces the helper and keeps the
state outside the overlay.

The caller waits for the helper, so the helper must end in a fraction
of a second.

## Host test

`cmake -DOB_HOST=ON` builds five tests, which `ctest` runs:

- `test-network`: the procd data set that a network set becomes;
- `test-image`: the image store: a private directory, writes within the
  image size, the check (its verdict and the version it prints), the
  discard;
- `test-loop`: the descriptor handling of the event loop;
- `test-args`: the number arguments of the ubus methods;
- `test-system`: the helpers the library runs, with the shipped
  `onu-disabled` helper.
