#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>

"""Turn a capture of an OMCI session into an olt-sim script.

Every PDU the OLT sent becomes an rx line, every PDU the ONU sent a tx
line that olt-sim compares. Input is the pcapng of `udebug -o FILE -i
omcid:omcid_omci snapshot` or the JSON of `ubus call omci frames`. The
frames method returns 16 frames unless it is called with a count, at
most 64: `ubus call omci frames '{"count": 64}'`.
"""

import argparse
import json
import struct
import sys

PCAPNG_SHB = 0x0A0D0D0A
PCAPNG_EPB = 6
PCAPNG_BYTE_ORDER = 0x1A2B3C4D
ETH_HEADER = 14
ETH_P_OMCI = 0x88B5
MAC_OLT = bytes([0x02, ord("O"), ord("L"), ord("T"), 0, 0])


def pcapng_frames(data):
    endian = "<"
    pos = 0
    while pos + 12 <= len(data):
        btype = struct.unpack_from(endian + "I", data, pos)[0]
        if btype == PCAPNG_SHB:
            magic = struct.unpack_from("<I", data, pos + 8)[0]
            endian = "<" if magic == PCAPNG_BYTE_ORDER else ">"
        blen = struct.unpack_from(endian + "I", data, pos + 4)[0]
        if blen < 12 or pos + blen > len(data):
            raise ValueError("truncated pcapng block at offset %d" % pos)
        if btype == PCAPNG_EPB:
            caplen = struct.unpack_from(endian + "I", data, pos + 20)[0]
            packet = data[pos + 28:pos + 28 + caplen]
            if len(packet) > ETH_HEADER and \
               struct.unpack_from(">H", packet, 12)[0] == ETH_P_OMCI:
                yield ("rx" if packet[6:12] == MAC_OLT else "tx",
                       packet[ETH_HEADER:])
        pos += blen


def json_frames(data):
    for frame in json.loads(data).get("frames", []):
        yield frame["dir"], bytes.fromhex(frame["pdu"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", help="pcapng from udebug snapshot, or JSON from ubus")
    parser.add_argument("-o", "--output", help="script to write, default stdout")
    args = parser.parse_args()

    with open(args.capture, "rb") as f:
        data = f.read()
    if data[:4] == struct.pack("<I", PCAPNG_SHB):
        frames = pcapng_frames(data)
    else:
        frames = json_frames(data.decode())

    out = open(args.output, "w") if args.output else sys.stdout
    out.write("# converted from %s\n" % args.capture)
    for direction, pdu in frames:
        out.write("%s %s\n" % (direction, pdu.hex()))
    if out is not sys.stdout:
        out.close()


if __name__ == "__main__":
    main()
