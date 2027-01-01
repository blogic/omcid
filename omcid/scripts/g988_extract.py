#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# Derive the managed entity dictionary from the text of ITU-T G.988
# (11/2022) clause 9, converted to markdown, and the hand review
# me_review.yaml. The output is committed as omci/me_defs.yaml;
# gen_me_tables.py turns it into C tables.

import argparse
import re
import sys

import yaml

CLASS_HEADING = re.compile(r"^## \*\*(9\.\d+\.\d+) (.+?)\*\*\s*$")
CLASS_INLINE = re.compile(r"^\*\*(9\.\d+\.\d+) (.+?)\*\* (.+)$")
GROUP_HEADING = re.compile(r"^## \*\*(9\.\d+) (.+?)\*\*\s*$")
CLAUSE_END = re.compile(r"^## \*\*(1[0-9])(?:\.\d+)* ")
ID_TABLE_START = re.compile(r"^## \*\*11\.2\.4 ")
ID_TABLE_END = re.compile(r"^## \*\*11\.2\.5 ")
ID_ROW = re.compile(r"^\|(\d+)\|([^|]+)\|\s*$")
PAGE = re.compile(r"^<!-- PAGE (\d+) -->")
BOLD = re.compile(r"\*\*([^*]+?)\*\*")
PAREN = re.compile(r"\(([^()]*)\)")
SECTION = re.compile(r"^(?:## )?_?(Attributes|Actions|Notifications|Relationships)_?\s*:?\s*$")
ACTIONS_BOLD = re.compile(r"^(?:## )?\*\*Actions\*\*\s*$")
TABLE_ROW = re.compile(r"^\|(.*)\|\s*$")
RANGE = re.compile(r"^\d+\s*(?:\.\.|…|-|–)\s*\d+$")
SIZE_PRODUCT = re.compile(r"\b[MN]\s*[x×*]\s*[MN]\b")
PLAIN_NAME = re.compile(r"^(?:-\s*)?([A-Z][^:*|()]{2,80}):\s")
HEADING_ONLY = re.compile(r"^#+\s*\*\*[^*]+\*\*\s*$")

ACCESS_WORDS = {"r", "w", "rw", "rwsc", "sc", "set-by-create", "setby-create",
                "set-bycreate", "set-by-", "create", "if", "applicable"}

ACTION_NAMES = {
    "create": "create",
    "delete": "delete",
    "get": "get",
    "set": "set",
    "get next": "get_next",
    "get-next": "get_next",
    "reboot": "reboot",
    "test": "test",
    "synchronize time": "sync_time",
    "synchronise time": "sync_time",
    "get current data": "get_current_data",
    "set table": "set_table",
    "get all alarms": "get_all_alarms",
    "mib upload": "mib_upload",
    "mib reset": "mib_reset",
    "start software download": "start_sw_download",
    "start download": "start_sw_download",
    "download section": "download_section",
    "end software download": "end_sw_download",
    "end download": "end_sw_download",
    "activate image": "activate_image",
    "activate software": "activate_image",
    "commit image": "commit_image",
    "commit software": "commit_image",
}

NAME_REJECT = re.compile(
    r"^(NOTE|Note \d|Table \d|Figure \d|Rec\. ITU|Bit\b.*Meaning|Alarm$|"
    r"Alarm number|Attribute value change|Threshold crossing alert|"
    r"Discussion|Supplementary explanation|Code$|Number$|Value$|"
    r"Description$|Managed entity$|Managed entity class)")
PART_LIST = re.compile(r"^(?:Part \d+(?:,\s*)?)+$")
INSERT_KEYS = ("name", "size", "access", "mandatory")


def name_key(name):
    name = re.sub(r"\(.*?\)", "", name)
    name = re.sub(r"\[.*?\]", "", name)
    return re.sub(r"[^a-z0-9]", "", name.lower())


HEADING_ALIASES = {
    "forwarderrorcorrectionperformancemonitoringhistorydata": 312,
}


def class_id_table(lines):
    ids = dict(HEADING_ALIASES)
    inside = False
    for line in lines:
        if ID_TABLE_START.match(line):
            inside = True
            continue
        if inside and ID_TABLE_END.match(line):
            break
        if not inside:
            continue
        m = ID_ROW.match(line)
        if not m:
            continue
        ids.setdefault(name_key(m.group(2)), int(m.group(1)))
    return ids


def class_sections(lines):
    sections = []
    current = None
    page = 0
    in_clause_9 = False
    for lineno, line in enumerate(lines, 1):
        m = PAGE.match(line)
        if m:
            page = int(m.group(1))
            continue
        if not in_clause_9:
            if GROUP_HEADING.match(line) and line.startswith("## **9.1 "):
                in_clause_9 = True
            else:
                continue
        if CLAUSE_END.match(line):
            break
        m = CLASS_HEADING.match(line)
        rest = None
        if not m:
            m = CLASS_INLINE.match(line)
            if m:
                rest = m.group(3)
        if m:
            current = {"clause": m.group(1), "name": m.group(2).strip(),
                       "line": lineno, "page": page, "lines": []}
            sections.append(current)
            if rest:
                current["lines"].append((lineno, rest))
            continue
        if current is not None:
            current["lines"].append((lineno, line))
    return sections


def split_regions(section):
    regions = {"body": [], "attributes": [], "actions": [], "notifications": [], "ignored": []}
    where = "body"
    seen = set()
    for lineno, line in section["lines"]:
        m = SECTION.match(line)
        if m:
            name = m.group(1).lower()
            if name == "attributes" and "attributes" in seen:
                where = "ignored"
                continue
            seen.add(name)
            if where == "ignored":
                continue
            if name == "relationships":
                where = "body"
            else:
                where = name
            continue
        if ACTIONS_BOLD.match(line):
            where = "actions"
            continue
        regions[where].append((lineno, line))
    return regions


def classify_paren(text):
    """classify_paren - tell what a parenthesis of an attribute holds

    text: the text inside the parenthesis

    Return: the kind ("presence", "size", "access" or None) and the
    stripped text.
    """
    t = text.strip()
    low = t.lower()
    if low.startswith("mandatory") or low.startswith("optional"):
        return "presence", t
    if re.search(r"\bbytes?\b", low):
        return "size", t
    words = re.split(r"[,\s]+", low)
    words = [w for w in words if w]
    if words and all(w in ACCESS_WORDS for w in words):
        return "access", t
    if re.search(r"\b(mandatory|optional)\b", low):
        return "presence", t
    return None, t


def parse_access(text):
    low = text.lower()
    access = []
    note = None
    compact = low.replace(" ", "")
    if "rwsc" in compact:
        access = ["r", "w", "sbc"]
    else:
        if "r" in re.findall(r"\br\b", low) or compact.startswith("r"):
            access.append("r")
        if re.search(r"\bw\b", low) or "rw" in compact:
            access.append("w")
        if "set" in low and "create" in low:
            access.append("sbc")
    if "if applicable" in low:
        note = "set-by-create if applicable"
    if not access:
        raise ValueError("unparsed access: %r" % text)
    return access, note


def parse_presence(text):
    """parse_presence - read the presence of an attribute

    text: the text of the presence parenthesis

    Return: whether the attribute is mandatory (a text that names a
    mandatory part counts) and the rest of the text as a note, or None.
    """
    low = text.lower()
    mandatory = not low.startswith("optional") and "mandatory" in low
    rest = re.sub(r"^(mandatory|optional)[,;]?\s*", "", text.strip())
    return mandatory, (rest if rest else None)


def parse_size(text):
    """parse_size - read the size of an attribute

    text: the text of the size parenthesis, for example "2 bytes"

    Return: the size in bytes (the row size of a table) and whether the
    attribute is a table. A product of two symbols ("MxN bytes") is a
    table of row size 1. Raises ValueError on a text it cannot read.
    """
    m = re.search(r"(\d+)", text)
    number = int(m.group(1)) if m else None
    symbolic = re.search(r"(?<![a-z])_?[NM]_?(?![a-z])", text) is not None
    symbolic = symbolic or SIZE_PRODUCT.search(text) is not None
    table = symbolic or "x" in text.replace("bytes", "").lower().split()
    if number is None and not table:
        raise ValueError("unparsed size: %r" % text)
    if table:
        return (number if number else 1), True
    return number, False


def bold_names(line, pending):
    """bold_names - find the attribute names in bold on a line

    line: one line of the attributes region
    pending: whether a name before this line still waits for its triple

    Return: the (position, name) pairs of the line. A line that holds
    only a markdown heading yields none while a name is pending: such a
    heading titles a table in the description of that attribute.
    """
    if line.lstrip().startswith("|"):
        return []
    if pending and HEADING_ONLY.match(line.strip()):
        return []
    names = []
    pos = 0
    text = line.lstrip("- ").rstrip()
    while True:
        m = BOLD.search(text, pos)
        if not m:
            break
        name = m.group(1).strip().rstrip(":").strip()
        pos = m.end()
        tail = text[pos:]
        joiner = re.match(r"\s*-\s*\*\*([^*]+?)\*\*", tail)
        while joiner:
            name = name + " " + joiner.group(1).strip().rstrip(":").strip()
            pos = pos + joiner.end()
            tail = text[pos:]
            joiner = re.match(r"\s*-\s*\*\*([^*]+?)\*\*", tail)
        if NAME_REJECT.match(name) or "–" in name:
            continue
        if len(name) > 90 and not PART_LIST.match(name):
            continue
        names.append((m.start(), name))
    return names


def plain_name(line, events):
    """plain_name - find an attribute name that is not in bold

    line: one line of the attributes region
    events: the name and triple events already found on the line

    Return: a name event for a leading "Name:" when the line holds a
    complete triple but no bold name, else an empty list.
    """
    kinds = {kind for _, kind, _ in events}
    if "name" in kinds or "triple" not in kinds:
        return []
    m = PLAIN_NAME.match(line.strip())
    if not m:
        return []
    return [(-2, "name", m.group(1).strip())]


def parse_attributes(region, warnings, errors, clause):
    """parse_attributes - read the attributes of a class

    region: the (line number, text) pairs of the attributes region
    warnings: the list that collects the doubts of the parser
    errors: the list that collects the attributes the parser cannot read
    clause: the clause number, for the warnings and errors

    Return: the attributes after the managed entity id, in order.
    """
    attrs = []
    pending = None
    prefix = None
    carry = None
    for lineno, line in region:
        if not line.strip():
            continue
        events = []
        for start, name in bold_names(line, pending is not None):
            if prefix:
                name = prefix + " " + name
                prefix = None
            if name.endswith(","):
                prefix = name
                continue
            events.append((start, "name", name))
        kinds = {}
        start = None
        if carry and line.strip().startswith("("):
            kinds = carry
            start = -1
        carry = None
        for m in PAREN.finditer(line):
            kind, text = classify_paren(m.group(1))
            if kind is None:
                continue
            complete = "access" in kinds and "size" in kinds
            if kind == "access" and kinds:
                if complete:
                    events.append((start, "triple", dict(kinds)))
                kinds = {}
                start = None
            elif kind in kinds and complete:
                events.append((start, "triple", dict(kinds)))
                kinds = {}
                start = None
            if start is None:
                start = m.start()
            kinds[kind] = (text, m.start())
        if "access" in kinds and "size" in kinds:
            events.append((start, "triple", dict(kinds)))
        elif "access" in kinds:
            carry = kinds
        if pending is None and prefix is None:
            events.extend(plain_name(line, events))
        events.sort(key=lambda e: e[0])
        for _, kind, value in events:
            if kind == "name":
                pending = (value, lineno)
                continue
            if "access" not in value or "size" not in value:
                continue
            if pending is None:
                errors.append("%s line %d: attribute pattern with no name"
                              % (clause, lineno))
                continue
            name, name_line = pending
            pending = None
            try:
                access, access_note = parse_access(value["access"][0])
                size, table = parse_size(value["size"][0])
            except ValueError as err:
                errors.append("%s line %d: %s" % (clause, lineno, err))
                continue
            if "presence" in value:
                mandatory, presence_note = parse_presence(value["presence"][0])
            else:
                mandatory, presence_note = True, "presence not stated"
            notes = [n for n in (access_note, presence_note) if n]
            names = [name]
            if PART_LIST.match(name):
                names = [p.strip() for p in name.split(",")]
            for part, one in enumerate(names):
                attr = {"n": len(attrs), "name": one, "size": size,
                        "access": list(access), "mandatory": mandatory,
                        "table": table, "supported": True, "avc": False,
                        "line": name_line}
                if len(names) > 1 and presence_note and "others optional" in presence_note.lower():
                    attr["mandatory"] = part == 0
                if table:
                    attr["row_size"] = size
                if notes:
                    attr["note"] = "; ".join(notes)
                attrs.append(attr)
    if not attrs:
        warnings.append("%s: no attributes found" % clause)
        return []
    first = attrs[0]
    if "managed entity id" not in first["name"].lower():
        warnings.append("%s: first attribute is %r, not the ME id; kept" % (clause, first["name"]))
        return attrs
    return attrs[1:]


def parse_actions(region, warnings, clause):
    text = "\n".join(line for _, line in region)
    text = text.replace("**", "").replace("_", " ")
    actions = []
    optional = []
    for token in re.split(r"[,;\n]|\. ", text):
        token = token.strip().lstrip("-•·# ").strip().strip(":").strip()
        if not token:
            continue
        opt = "(optional)" in token.lower() or "optional" in token.lower()
        token = re.sub(r"\(.*?\)", "", token).strip().strip(":").strip()
        token = token.split(":")[0].strip()
        low = token.lower()
        found = None
        for key in sorted(ACTION_NAMES, key=len, reverse=True):
            if low.startswith(key):
                found = ACTION_NAMES[key]
                break
        if not found:
            continue
        target = optional if opt else actions
        if found not in target:
            target.append(found)
    if not actions and not optional:
        warnings.append("%s: no actions found" % clause)
    return actions, optional


def parse_table(rows):
    result = []
    for cells in rows:
        if len(cells) < 2:
            continue
        number = cells[0].strip().replace("**", "")
        name = cells[1].strip().replace("**", "").replace("<br>", " ")
        if not re.match(r"^\d+$", number):
            continue
        low = name.lower()
        if not name or low in ("n/a", "reserved") or "vendor" in low or low.startswith("reserved"):
            continue
        entry = {"n": int(number), "name": name}
        if len(cells) >= 3:
            extra = cells[2].strip().replace("**", "").replace("<br>", " ")
            if extra and extra.lower() not in ("n/a",):
                entry["text"] = extra
        result.append(entry)
    return result


def parse_notifications(region):
    tables = {"avc": [], "alarm": [], "tca": []}
    current = None
    rows = []
    def flush():
        if current and rows:
            tables[current].extend(parse_table(rows))
    for _, line in region:
        stripped = line.strip()
        low = stripped.lower().replace("*", "")
        if stripped.startswith("|"):
            if current is None:
                continue
            cells = stripped.strip("|").split("|")
            if all(c.strip("- ") == "" for c in cells):
                continue
            if all(c.strip().replace("**", "").replace("<br>", " ").lower().startswith(("alarm", "number", "attribute", "threshold", "description")) or c.strip() == "" for c in cells):
                continue
            if cells and cells[0].strip().lower().startswith("note"):
                continue
            rows.append(cells)
            first = cells[0].strip()
            if re.match(r"^\d+\s*(?:\.\.|…|-|–)\s*(?:223|16)$", first):
                flush()
                current = None
                rows = []
            continue
        if stripped.startswith("**Table ") or stripped.startswith("## **9."):
            flush()
            current = None
            rows = []
        heading = None
        if "threshold crossing alert" in low:
            heading = "tca"
        elif "attribute value change" in low:
            heading = "avc"
        elif low.startswith("alarm") or low.startswith("## alarm") or low == "alarm":
            heading = "alarm"
        if heading:
            flush()
            current = heading
            rows = []
    flush()
    return tables


def tca_attrs(tcas, attrs):
    by_name = {name_key(a["name"]): a["n"] for a in attrs}
    for tca in tcas:
        n = by_name.get(name_key(tca["name"]))
        if n:
            tca["attr"] = n


def created_by(body_text):
    low = body_text.lower()
    m = re.search(r"automatically creates or deletes (?:an? )?instances? of this (?:me|managed entity) upon the creation or deletion of (?:an? )?([a-z0-9 \-/]+?)(?: me| managed entity|\.|,)", low)
    if m:
        return "onu_on", m.group(1).strip()
    if re.search(r"(automatically|autonomously) creates?|instantiates (?:these|the) .*?autonomously|onu creates|created by the onu|creates? .* autonomously", low):
        return "onu", None
    if re.search(r"created (and deleted )?by the olt|instantiated by the olt", low):
        return "olt", None
    return "unknown", None


def upload_included(body_text):
    """upload_included - tell whether the MIB upload carries a class

    body_text: the text of the clause before its attributes

    Return: False when the clause excludes the class from the MIB upload.
    """
    low = body_text.lower()
    return not re.search(r"not included in (an )?mib uploads?|"
                         r"neither captured in (an )?mib uploads?", low)


def pm_kind(name):
    low = name.lower()
    if "extended pm" in low:
        return "extended"
    if "performance monitoring history data" in low:
        return "classical"
    return None


def build(lines, supported, only):
    """build - extract the classes from the converted text

    lines: the lines of the converted Recommendation
    supported: the class values the daemon serves
    only: the class values to extract, or None for every class

    Return: the classes sorted by class value, the warnings and the
    errors. An attribute the extractor cannot read is an error in a
    class the daemon serves; in any other class it is a warning.
    """
    ids = class_id_table(lines)
    classes = []
    warnings = []
    errors = []
    for section in class_sections(lines):
        key = name_key(section["name"])
        class_id = ids.get(key)
        if class_id is None:
            for k, v in ids.items():
                if k and (k in key or key in k) and abs(len(k) - len(key)) <= 3:
                    class_id = v
                    break
        if class_id is None:
            warnings.append("%s %s: no class id" % (section["clause"], section["name"]))
            continue
        if only and class_id not in only:
            continue
        regions = split_regions(section)
        body_text = " ".join(line for _, line in regions["body"])
        unread = []
        attrs = parse_attributes(regions["attributes"], warnings, unread,
                                 section["clause"])
        if class_id in supported:
            errors.extend(unread)
        else:
            warnings.extend(unread)
        actions, optional = parse_actions(regions["actions"], warnings, section["clause"])
        tables = parse_notifications(regions["notifications"])
        avc_numbers = {e["n"] for e in tables["avc"]}
        for attr in attrs:
            attr["n"] = attrs.index(attr) + 1
            attr["avc"] = attr["n"] in avc_numbers
        tca_attrs(tables["tca"], attrs)
        creator, parent = created_by(body_text)
        entry = {
            "id": class_id,
            "name": section["name"],
            "clause": section["clause"],
            "page": section["page"],
            "line": section["line"],
            "supported": class_id in supported,
            "created_by": creator,
            "upload": upload_included(body_text),
            "actions": actions,
            "attrs": attrs,
            "body": body_text,
        }
        if parent:
            entry["created_on"] = parent
        if optional:
            entry["optional_actions"] = optional
        kind = pm_kind(section["name"])
        if kind:
            entry["pm"] = kind
        if tables["alarm"]:
            entry["alarms"] = [{"n": e["n"], "name": e["name"]} for e in tables["alarm"]]
        if tables["tca"]:
            entry["tcas"] = tables["tca"]
        classes.append(entry)
    by_id = {c["id"]: c for c in classes}
    for c in classes:
        if c["attrs"]:
            continue
        body = c.get("body", "")
        twin = None
        m = re.search(r"(?:identical to|same as) (?:that of |those of )?(?:the )?(?:clause )?(9\.\d+\.\d+)", body)
        if m:
            twin = next((t for t in classes if t["clause"] == m.group(1)), None)
        if twin is None:
            m = re.search(r"(?:identical to|same as) the (.+?) (?:ME|managed entity)\b", body)
            if m:
                key = name_key(m.group(1)).replace("pmhistory", "performancemonitoringhistory")
                twin = next((t for t in classes if name_key(t["name"]) == key), None)
        if twin:
            c["attrs"] = [dict(a) for a in twin["attrs"]]
            c["actions"] = list(twin["actions"])
            if "optional_actions" in twin:
                c["optional_actions"] = list(twin["optional_actions"])
            for key in ("alarms", "tcas", "pm", "created_by", "upload"):
                if key in twin:
                    c[key] = twin[key]
            c["note"] = "attributes copied from %s (%s)" % (twin["clause"], twin["name"])
    for c in classes:
        c.pop("body", None)
        if c["attrs"]:
            continue
        empty = "%s: class %d has no attributes" % (c["clause"], c["id"])
        if c["supported"]:
            errors.append(empty)
        else:
            warnings.append(empty)
    classes.sort(key=lambda c: c["id"])
    return classes, warnings, errors


def attrs_renumber(cls):
    """attrs_renumber - give the attributes of a class their mask numbers

    cls: the class, whose attributes are in order
    """
    for i, attr in enumerate(cls["attrs"], 1):
        attr["n"] = i


def review_insert(cls, inserts, errors):
    """review_insert - add the attributes that the text does not yield

    cls: the class to change
    inserts: the review key insert, the new attributes by mask number
    errors: the list that collects an insert the class cannot take
    """
    for n in sorted(inserts, key=int):
        change = inserts[n]
        missing = [key for key in INSERT_KEYS if key not in change]
        if missing or not 1 <= int(n) <= len(cls["attrs"]) + 1:
            errors.append("review: class %d cannot insert attribute %s"
                          % (cls["id"], n))
            continue
        attr = {"n": int(n), "name": change["name"], "size": change["size"],
                "access": list(change["access"]),
                "mandatory": change["mandatory"],
                "table": change.get("table", False), "supported": True,
                "avc": change.get("avc", False)}
        for key in ("line", "row_size", "note"):
            if key in change:
                attr[key] = change[key]
        if attr["table"] and "row_size" not in attr:
            attr["row_size"] = attr["size"]
        cls["attrs"].insert(int(n) - 1, attr)
        attrs_renumber(cls)


def review_names(classes, names, errors):
    """review_names - restore the spaces the converter lost in names

    classes: the extracted classes
    names: the review key names, the right name by the name in the text
    errors: the list that collects a name no alarm or alert carries
    """
    used = set()
    for cls in classes:
        for entry in cls.get("alarms", []) + cls.get("tcas", []):
            if entry["name"] in names:
                used.add(entry["name"])
                entry["name"] = names[entry["name"]]
    for name in sorted(set(names) - used):
        errors.append("review: no alarm or alert is named %r" % name)


def apply_review(classes, review, errors):
    """apply_review - apply the hand review to the extracted classes

    classes: the extracted classes
    review: the parsed me_review.yaml
    errors: the list that collects a review entry the draft cannot take

    The key split names an attribute by its number in the draft. The
    keys insert and attrs follow it; they use the mask numbers of the
    result, which are the numbers of me_defs.yaml.
    """
    by_id = {c["id"]: c for c in classes}
    review_names(classes, review.get("names", {}), errors)
    for cid, fix in review.get("classes", {}).items():
        c = by_id.get(int(cid))
        if c is None:
            errors.append("review: class %s not in the draft" % cid)
            continue
        for key in ("created_by", "created_on", "upload", "actions", "optional_actions", "alarms", "note", "ids"):
            if key in fix:
                c[key] = fix[key]
        by_n = {a["n"]: a for a in c["attrs"]}
        for n, names in fix.get("split", {}).items():
            a = by_n.get(int(n))
            if a is None:
                errors.append("review: class %s attribute %s not in the draft"
                              % (cid, n))
                continue
            index = c["attrs"].index(a)
            copies = []
            for name in names:
                copy = dict(a)
                copy["name"] = name
                copies.append(copy)
            c["attrs"][index:index + 1] = copies
            attrs_renumber(c)
        review_insert(c, fix.get("insert", {}), errors)
        by_n = {a["n"]: a for a in c["attrs"]}
        for n, change in fix.get("attrs", {}).items():
            a = by_n.get(int(n))
            if a is None:
                errors.append("review: class %s attribute %s not in the draft"
                              % (cid, n))
                continue
            a.update(change)
            if a.get("table") and "row_size" not in a:
                a["row_size"] = a["size"]
        for line in fix.get("accept", []):
            accepted = "%s line %d: " % (c["clause"], line)
            errors[:] = [e for e in errors if not e.startswith(accepted)]
        tcas = {t["n"]: t for t in c.get("tcas", [])}
        for n, change in fix.get("tcas", {}).items():
            tca = tcas.get(int(n))
            if tca is None:
                errors.append("review: class %s alert %s not in the draft"
                              % (cid, n))
                continue
            tca.update(change)
        c["reviewed"] = fix.get("clause", True)


SUPPORTED = [2, 5, 6, 7, 11, 24, 45, 46, 47, 48, 49, 50, 51, 52, 79, 84, 89,
             130, 131, 134, 135, 137, 148, 157, 171, 256, 257, 262, 263, 264,
             266, 268, 272, 273, 274, 276, 277, 278, 280, 281, 287, 296, 298,
             307, 308, 309, 310, 311, 312, 321, 322, 329, 332, 334, 341, 344,
             345, 346, 425, 426, 441, 453, 456]


def main():
    """main - write me_defs.yaml from the converted G.988 text

    Return: 0, or 1 when an attribute of a served class or a review
    entry could not be applied. The output is written in both cases.
    """
    parser = argparse.ArgumentParser(description="G.988 clause 9 to me_defs.yaml")
    parser.add_argument("spec", help="the converted G.988 markdown")
    parser.add_argument("-o", "--output", required=True)
    parser.add_argument("--all", action="store_true",
                        help="emit every class, not only the supported set;"
                        " an unread attribute of a class outside the set"
                        " is a warning")
    parser.add_argument("--review", help="hand review overlay to apply (me_review.yaml)")
    args = parser.parse_args()

    with open(args.spec, encoding="utf-8") as f:
        lines = f.read().split("\n")

    classes, warnings, errors = build(lines, set(SUPPORTED),
                                      None if args.all else set(SUPPORTED))
    if args.review:
        with open(args.review, encoding="utf-8") as f:
            apply_review(classes, yaml.safe_load(f), errors)
    for c in classes:
        for tca in c.get("tcas", []):
            if "attr" not in tca:
                warnings.append("%s: alert %d %r names no attribute; review it"
                                % (c["clause"], tca["n"], tca["name"]))
    header = (
        "# SPDX-License-Identifier: GPL-2.0-only\n"
        "# Copyright (C) 2026 John Crispin <john@phrozen.org>\n"
        "#\n"
        "# Managed entity dictionary, derived from ITU-T G.988 (11/2022) clause 9.\n"
        "# Generated by scripts/g988_extract.py from the converted text with\n"
        "# the hand review scripts/me_review.yaml. Do not edit.\n"
        "# Attribute numbers are the A.1.3 mask numbers; the ME id has none.\n"
        "# Sizes are bytes; a table attribute's size is its row size.\n"
    )
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(header)
        yaml.safe_dump({"classes": classes}, f, sort_keys=False, allow_unicode=True, width=100)
    for w in warnings:
        print("warning: " + w, file=sys.stderr)
    for e in errors:
        print("error: " + e, file=sys.stderr)
    print("%d classes, %d warnings, %d errors"
          % (len(classes), len(warnings), len(errors)), file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
