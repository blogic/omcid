# libomci-apply

What an OMCI stack asks of the Linux kernel beside the `pon` generic
netlink family, which is `libpon`. The OMCI PDUs travel in that family,
through the OMCI channel of `libpon`. License LGPL-2.1-only.

One call creates, replaces, deletes or dumps one kernel object. The
library runs no event loop and writes no log. It holds no ITU-T G.988
type: the caller translates its managed entities into the plain
structures of `<libomci-apply/apply.h>`.

The library keeps one value for the whole process and no other state: the
number of scheduler ticks in a second, which a policer needs for its
burst. `oa_tc_init()` reads it from `/proc/net/psched`. Call it once,
before the first filter with a policer; without the call the library
uses the value of a kernel with a clock of 64 ns, 15625000.

Every netlink call runs over a `struct pon_nl` of libpon and returns 0 or
a negative errno; `pon_nl_error()` gives the kernel's text.

The ABI is not stable yet. The soname is `libomci-apply.so.0`.

## API

| Group | Calls |
|---|---|
| Traffic control | `oa_tc_init`, `oa_tc_observe`, `oa_tc_mq_root`, `oa_tc_clsact`, `oa_tc_clsact_del`, `oa_tc_ets_replace`, `oa_tc_fq_codel_replace`, `oa_tc_filter_replace`, `oa_tc_filter_del` |
| Links | `oa_links_dump`; a GEM network device is created and deleted with `pon_gem_link_add` and `pon_gem_link_del` of libpon |
| IGMP and MLD frames | `oa_membership_open`, `oa_membership_recv`, `oa_membership_send` |
| ethtool | `oa_ethtool_open`, `oa_ethtool_close`, `oa_ethtool_error`, `oa_ethtool_link_get`, `oa_ethtool_link_set`, `oa_ethtool_stats_get` |

A dump fills a structure of a fixed size and counts what did not fit in a
member of that structure: `dropped` of `struct oa_links`, `qdiscs_dropped`
and `filters_dropped` of `struct oa_tc_observed`. The ethtool statistics
drop a counter or a histogram bucket beyond their arrays without a count.
A system holds more network devices than the 64
of `struct oa_links`, so `oa_links_dump` takes a function that says which
devices the caller wants. Without one it keeps every device.

## Rules of the kernel a caller must keep

The library has no reconciler, so these are the caller's to keep.

1. **Order of a delete.** Delete the GEM network device, then the GEM
   port, then the T-CONT. The kernel refuses `gem-del` while the device
   exists.
2. **A child of `mq` is replaced, never deleted.** To take a scheduler
   off a T-CONT, call `oa_tc_fq_codel_replace()`. A queue without a qdisc
   drops every frame.
3. **Send the `ets` again after a `tcont-set`.** The offload belongs to
   the T-CONT object. A T-CONT that was deleted and created again has
   lost it. The kernel also accepts an `ets` that the driver refuses. The
   dump shows both in `offloaded` of `struct oa_qdisc_seen`.
4. **Delete a stale filter first.** Two filters at one chain and
   priority both classify, and a replace with another handle there
   answers `-EEXIST`.
5. **Delete of an absent object.** `-ENOENT` means the object is gone.
   Treat it as done.
6. **The kernel is the authority.** Read the dumps; do not keep a record
   of what was sent. After a lost notification, dump again.
7. **Queues.** On the PON data interface, transmit queue N is T-CONT
   index N, and the hardware queue inside a T-CONT is the skb priority
   modulo 8. The band of each priority is the caller's `priomap`; the
   rule that orders the bands belongs to the conduit driver.
8. **Mark the filters.** Other users put filters on the same devices.
   Set `cookie` of `struct oa_filter`. The gact action carries it. The
   dump reports it in `cookie` of `struct oa_filter_seen`. Delete only
   the flower filters that carry the caller's cookie.
