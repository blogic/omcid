# omcid

The ONU side of ITU-T G.988 for the Linux PON subsystem, in three parts:

- `omcid/`, the OMCI daemon (GPL-2.0-only). It answers the OLT over the
  OMCI channel of the pon generic netlink family, holds the MIB the OLT
  writes and turns it into the objects the kernel owns.
- `libomci-apply/`, the kernel calls of an OMCI stack beside the pon
  family: traffic control, the link dump and ethtool (LGPL-2.1-only).
- `libomci-backend/`, the distribution side of an OMCI stack: the event
  loop, the log, the trace rings, the status export, the network
  bring-up, the configuration, the image store and the system helpers.
  This implementation is for OpenWrt (LGPL-2.1-only).

Each part has its own `CMakeLists.txt` and `README.md`. The daemon links
libpon from the pon-tool repository, libomci-apply and libomci-backend.
The host tests of each part build with the `*_HOST` option named in its
`CMakeLists.txt` and run with `ctest`.

`olt/` is `pon-olt`, the OLT of the simulated PON, and `tests/hwsim/` runs the
daemon against it in a virtual machine (`tests/hwsim/README.md`).
