#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# Turn the managed entity dictionary (me_defs.yaml) into the C
# tables the daemon links against. Deterministic: the same input gives the
# same output byte for byte, which the check target relies on.

import argparse
import re
import sys

import yaml

ACTIONS = {
    "create": "ME_ACT_CREATE",
    "delete": "ME_ACT_DELETE",
    "set": "ME_ACT_SET",
    "get": "ME_ACT_GET",
    "get_next": "ME_ACT_GET_NEXT",
    "reboot": "ME_ACT_REBOOT",
    "test": "ME_ACT_TEST",
    "sync_time": "ME_ACT_SYNC_TIME",
    "get_current_data": "ME_ACT_GET_CURRENT_DATA",
    "set_table": "ME_ACT_SET_TABLE",
    "get_all_alarms": "ME_ACT_GET_ALL_ALARMS",
    "mib_upload": "ME_ACT_MIB_UPLOAD",
    "mib_reset": "ME_ACT_MIB_RESET",
    "start_sw_download": "ME_ACT_START_SW_DOWNLOAD",
    "download_section": "ME_ACT_DOWNLOAD_SECTION",
    "end_sw_download": "ME_ACT_END_SW_DOWNLOAD",
    "activate_image": "ME_ACT_ACTIVATE_IMAGE",
    "commit_image": "ME_ACT_COMMIT_IMAGE",
}

ACCESS = {"r": "ME_ACCESS_R", "w": "ME_ACCESS_W", "sbc": "ME_ACCESS_SBC"}


def cstr(text):
    text = text.replace("\\", "\\\\").replace('"', '\\"')
    return '"' + text + '"'


def name_key(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def flags(names):
    return " | ".join(names) if names else "0"


VENDOR_RANGES = ((240, 255), (350, 399), (65280, 65535))


def class_vendor(cid):
    """class_vendor - whether a class value is in a vendor-specific range

    cid: the class value

    Return: True for 240 to 255, 350 to 399 or 65280 to 65535, the ranges
    that ITU-T G.988 Table 11.2.4-1 reserves for vendor-specific use.
    """
    return any(low <= cid <= high for low, high in VENDOR_RANGES)


LEGAL_SIZES = (1, 2, 4)
POINTER_SIZE = 2
POINTER_NULLS = {0: "ME_ATTR_NULL_ZERO", 0xffff: "ME_ATTR_NULL_ONES"}
ID_MAX = 0xffff


def spans(items, limit):
    """spans - read a list of values and value ranges

    items: the list; an entry is a value or a pair of first and last value
    limit: the largest value an entry can name

    Return: the (first, last) pairs in the order of the list, or None when
    the list is empty or an entry is no value from 0 to limit and no
    ordered pair of such values.
    """
    result = []
    if not isinstance(items, list) or not items:
        return None
    for item in items:
        pair = item if isinstance(item, list) else [item, item]
        if len(pair) != 2 or not all(type(v) is int for v in pair):
            return None
        if not 0 <= pair[0] <= pair[1] <= limit:
            return None
        result.append((pair[0], pair[1]))
    return result


def attr_values_check(cid, a):
    """attr_values_check - refuse a value rule that an attribute cannot have

    cid: the class value
    a: the attribute of the dictionary

    The key legal lists the values the OLT can write. The key pointer
    names the class whose instance the value is (class), and the values
    that name no instance (null). Exits when the attribute is a table, is
    not written by the OLT or has another size than the rule can read,
    when a list is malformed or names a value the size cannot hold, or
    when a null value is neither 0 nor 0xffff.
    """
    n = a["n"]
    if "legal" not in a and "pointer" not in a:
        return
    written = "w" in a["access"] or "sbc" in a["access"]
    if a["table"] or not written or a["size"] not in LEGAL_SIZES:
        raise SystemExit("class %d: attribute %d cannot have a value rule"
                         % (cid, n))
    if "legal" in a and spans(a["legal"], 256 ** a["size"] - 1) is None:
        raise SystemExit("class %d: attribute %d has a bad list of legal "
                         "values" % (cid, n))
    if "pointer" not in a:
        return
    pointer = a["pointer"]
    if a["size"] != POINTER_SIZE or type(pointer.get("class")) is not int:
        raise SystemExit("class %d: attribute %d is no pointer to a class"
                         % (cid, n))
    if any(v not in POINTER_NULLS for v in pointer.get("null", [])):
        raise SystemExit("class %d: attribute %d has a null value other "
                         "than 0 and 0xffff" % (cid, n))


def class_check(cls):
    """class_check - refuse a class the C tables cannot represent

    cls: the class of the dictionary

    Exits when a vendor class (one with the key quirk) lies outside the
    vendor ranges or a class of G.988 inside them, the attribute numbers
    do not run 1 to n, a table has no row size, a set-by-create attribute
    sits in a class without a create action, an attribute has a value rule
    it cannot have (attr_values_check()), the key ids, the instances the
    OLT can create, is malformed or sits in a class without a create
    action, or an alert has no threshold number or no readable counter.
    """
    cid = cls["id"]
    attrs = cls["attrs"]
    if "quirk" in cls and not class_vendor(cid):
        raise SystemExit("class %d: a vendor class outside the vendor "
                         "ranges of G.988 Table 11.2.4-1" % cid)
    if "quirk" not in cls and class_vendor(cid):
        raise SystemExit("class %d: a class in a vendor range of G.988 "
                         "Table 11.2.4-1 names no quirk" % cid)
    actions = set(cls["actions"]) | set(cls.get("optional_actions", []))
    for n, a in enumerate(attrs, 1):
        if a["n"] != n:
            raise SystemExit("class %d: attribute %d has mask number %d"
                             % (cid, n, a["n"]))
        if a["table"] and "row_size" not in a:
            raise SystemExit("class %d: table attribute %d has no row size"
                             % (cid, n))
        if "sbc" in a["access"] and "create" not in actions:
            raise SystemExit("class %d: attribute %d is set-by-create, but "
                             "the class has no create action" % (cid, n))
        attr_values_check(cid, a)
    if "ids" in cls and ("create" not in actions or
                         spans(cls["ids"], ID_MAX) is None):
        raise SystemExit("class %d: bad list of instances the OLT can create"
                         % cid)
    for t in cls.get("tcas") or []:
        if "attr" not in t:
            raise SystemExit("class %d: alert %d names no attribute; review it"
                             % (cid, t["n"]))
        if not 1 <= t["attr"] <= len(attrs) or \
           "r" not in attrs[t["attr"] - 1]["access"]:
            raise SystemExit("class %d: alert %d watches no readable attribute"
                             % (cid, t["n"]))
        if not re.match(r"^\d+", str(t.get("text", "")).strip()):
            raise SystemExit("class %d: alert %d has no threshold number"
                             % (cid, t["n"]))


def spans_emit(out, name, pairs):
    """spans_emit - write a table of value ranges

    out: the output lines
    name: the name of the table
    pairs: the (first, last) pairs

    Return: the number of ranges written.
    """
    out.append("static const struct me_span %s[] = {" % name)
    for first, last in pairs:
        out.append("\t{ .min = %d, .max = %d }," % (first, last))
    out.append("};")
    out.append("")
    return len(pairs)


def emit_class(out, cls, ids_by_name):
    """emit_class - write the tables of one class

    out: the output lines, which get the attribute, alarm and alert tables
    cls: the class of the dictionary
    ids_by_name: the class values by the key of their names

    Return: the lines of the class entry in me_classes[]. Exits on a
    class the dictionary describes wrongly.
    """
    cid = cls["id"]
    class_check(cls)
    attrs = cls["attrs"]
    pm = cls.get("pm")
    offset = 0
    lines = []
    for a in attrs:
        f = []
        if a["mandatory"]:
            f.append("ME_ATTR_MANDATORY")
        if a["table"]:
            f.append("ME_ATTR_TABLE")
        if a["avc"]:
            f.append("ME_ATTR_AVC")
        if a.get("supported", True):
            f.append("ME_ATTR_SUPPORTED")
        readable = "r" in a["access"]
        uploaded = readable and not a["table"] and (pm is None or a["n"] == 2)
        if uploaded:
            f.append("ME_ATTR_UPLOAD")
        if a["table"]:
            this_offset = 0xffff
            size = a.get("row_size", a["size"])
        else:
            this_offset = offset
            size = a["size"]
            offset += size
        rule = ""
        if "legal" in a:
            table = "legal_%d_%d" % (cid, a["n"])
            count = spans_emit(out, table,
                               spans(a["legal"], 256 ** a["size"] - 1))
            rule += ", .legal = %s, .n_legal = %d" % (table, count)
        if "pointer" in a:
            if a["pointer"]["class"] not in ids_by_name.values():
                raise SystemExit("class %d: attribute %d points to class %d, "
                                 "which the dictionary lacks"
                                 % (cid, a["n"], a["pointer"]["class"]))
            rule += ", .pointer = %d" % a["pointer"]["class"]
            f.extend(POINTER_NULLS[v]
                     for v in sorted(set(a["pointer"].get("null", []))))
        lines.append("\t{ .name = %s, .size = %d, .offset = %d, .n = %d, .access = %s, .flags = %s%s }," % (
            cstr(a["name"]), size, this_offset, a["n"],
            flags([ACCESS[x] for x in a["access"]]), flags(f), rule))
    ids = ""
    if "ids" in cls:
        count = spans_emit(out, "ids_%d" % cid, spans(cls["ids"], ID_MAX))
        ids = "\t\t.ids = ids_%d,\n\t\t.n_ids = %d," % (cid, count)
    out.append("static const struct me_attr attrs_%d[] = {" % cid)
    out.extend(lines)
    out.append("};")
    out.append("")
    alarms = cls.get("alarms") or []
    if alarms:
        out.append("static const struct me_alarm alarms_%d[] = {" % cid)
        for al in alarms:
            out.append("\t{ .name = %s, .n = %d }," % (cstr(al["name"]), al["n"]))
        out.append("};")
        out.append("")
    tcas = cls.get("tcas") or []
    if tcas:
        out.append("static const struct me_tca tcas_%d[] = {" % cid)
        for t in tcas:
            text = str(t["text"]).strip()
            threshold = int(re.match(r"^(\d+)", text).group(1))
            out.append("\t{ .name = %s, .n = %d, .threshold = %d, .attr = %d },"
                       % (cstr(t["name"]), t["n"], threshold, t["attr"]))
        out.append("};")
        out.append("")
    if cls["created_by"] not in ("onu", "onu_on", "olt"):
        raise SystemExit("class %d: created_by is %r; review it"
                         % (cid, cls["created_by"]))
    if cls.get("created_on") and name_key(cls["created_on"]) not in ids_by_name:
        raise SystemExit("class %d: created_on %r names no class"
                         % (cid, cls["created_on"]))
    pm_c = {None: "ME_PM_NONE", "classical": "ME_PM_CLASSICAL", "extended": "ME_PM_EXTENDED"}[pm]
    cflags = []
    if cls.get("upload", True):
        cflags.append("ME_CLASS_UPLOAD")
    if cls.get("supported", True):
        cflags.append("ME_CLASS_SUPPORTED")
    arc_attr = 0
    admin_attr = 0
    for a in attrs:
        key = name_key(a["name"])
        if key in ("arc", "alarmreportingcontrolarc"):
            arc_attr = a["n"]
        if key == "administrativestate":
            admin_attr = a["n"]
    entry = [
        "\t{",
        "\t\t.name = %s," % cstr(cls["name"]),
        "\t\t.attrs = attrs_%d," % cid,
        "\t\t.alarms = %s," % ("alarms_%d" % cid if alarms else "NULL"),
        "\t\t.tcas = %s," % ("tcas_%d" % cid if tcas else "NULL"),
        "\t\t.actions = %s," % flags([ACTIONS[a] for a in cls["actions"]]),
        "\t\t.optional_actions = %s," % flags([ACTIONS[a] for a in cls.get("optional_actions", [])]),
        "\t\t.id = %d," % cid,
        "\t\t.blob_size = %d," % offset,
        "\t\t.n_attrs = %d," % len(attrs),
        "\t\t.n_alarms = %d," % len(alarms),
        "\t\t.n_tcas = %d," % len(tcas),
        "\t\t.pm = %s," % pm_c,
        "\t\t.flags = %s," % flags(cflags),
        "\t\t.arc_attr = %d," % arc_attr,
        "\t\t.admin_attr = %d," % admin_attr,
    ]
    if ids:
        entry.extend(ids.split("\n"))
    entry.append("\t},")
    return entry


def defs_load(paths):
    """defs_load - read and merge the dictionary files

    paths: the dictionary files

    Return: every class of the files, sorted by class value. Exits when two
    files define the same class value.
    """
    classes = {}
    for path in paths:
        with open(path, encoding="utf-8") as f:
            defs = yaml.safe_load(f)
        for cls in defs["classes"]:
            if cls["id"] in classes:
                raise SystemExit("class %d is defined twice" % cls["id"])
            classes[cls["id"]] = cls
    return [classes[cid] for cid in sorted(classes)]


def main():
    """main - write me_tables.c from the dictionary files"""
    parser = argparse.ArgumentParser(description="me_defs.yaml to me_tables.c")
    parser.add_argument("defs", nargs="+")
    parser.add_argument("-o", "--output", required=True)
    args = parser.parse_args()

    classes = defs_load(args.defs)
    ids_by_name = {name_key(c["name"]): c["id"] for c in classes}

    out = [
        "// SPDX-License-Identifier: GPL-2.0-only",
        "/* Copyright (C) 2026 John Crispin <john@phrozen.org> */",
        "/**",
        " * DOC: managed entity dictionary tables",
        " *",
        " * Managed entity dictionary, derived from ITU-T G.988 (11/2022) clause 9.",
        " * Generated by scripts/gen_me_tables.py from me_defs.yaml.",
        " * Do not edit.",
        " */",
        "#include <stddef.h>",
        "",
        '#include "me_tables.h"',
        "",
    ]
    entries = []
    for cls in classes:
        if len(cls["attrs"]) > 16:
            raise SystemExit("class %d has %d attributes" % (cls["id"], len(cls["attrs"])))
        entries.extend(emit_class(out, cls, ids_by_name))
    out.append("const struct me_class me_classes[] = {")
    out.extend(entries)
    out.append("};")
    out.append("")
    out.append("const unsigned int me_class_count = %d;" % len(classes))
    out.append("")
    out.extend([
        "/**",
        " * me_class_find - look up a managed entity class by its class value",
        " * @id: the class value, ITU-T G.988 Table 11.2.4-1",
        " *",
        " * Return: the class, or NULL when the dictionary does not carry it.",
        " */",
    ])
    out.append("const struct me_class *me_class_find(uint16_t id)")
    out.append("{")
    out.append("\tunsigned int lo = 0, hi = me_class_count;")
    out.append("")
    out.append("\twhile (lo < hi) {")
    out.append("\t\tunsigned int mid = lo + (hi - lo) / 2;")
    out.append("")
    out.append("\t\tif (me_classes[mid].id == id)")
    out.append("\t\t\treturn &me_classes[mid];")
    out.append("\t\tif (me_classes[mid].id < id)")
    out.append("\t\t\tlo = mid + 1;")
    out.append("\t\telse")
    out.append("\t\t\thi = mid;")
    out.append("\t}")
    out.append("\treturn NULL;")
    out.append("}")
    out.append("")
    with open(args.output, "w", encoding="utf-8") as f:
        f.write("\n".join(out))
    print("%d classes" % len(classes), file=sys.stderr)


if __name__ == "__main__":
    main()
