#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
#
# Tests of the dictionary scripts: the checks of gen_me_tables.py on the
# committed dictionary and on broken copies of it; the parsers, the review
# keys and the exit status of g988_extract.py on a small converted text.

import copy
import os
import subprocess
import sys
import tempfile
import unittest

import yaml

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import g988_extract  # noqa: E402
import gen_me_tables  # noqa: E402

OMCI_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "..", "omci")
DEFS = [os.path.join(OMCI_DIR, "me_defs.yaml")]
EXTRACT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "g988_extract.py")
SPEC = """## **9.1 Equipment management**

## **9.1.15 ONU3-G**

The ONU automatically creates an instance of this ME.

## _Attributes_

**Managed entity ID** : There is only one instance. (R) (mandatory) (2 bytes)

**Width** : The width. (R) (mandatory) (%s)

Missing bursts: The threshold. (R, W) (mandatory) (4 bytes)

## _Actions_

Get

## **10 Next clause**

## **11.2.4 Managed entity identifiers**

|441|ONU3-G|

## **11.2.5 Next clause**
"""


def classes_load():
    """classes_load - read the committed dictionary

    Return: every class of me_defs.yaml by class value.
    """
    return {cls["id"]: cls for cls in gen_me_tables.defs_load(DEFS)}


class GenCheckTest(unittest.TestCase):
    """GenCheckTest - the class checks of gen_me_tables.py"""

    @classmethod
    def setUpClass(cls):
        """setUpClass - read the dictionary once"""
        cls.committed = classes_load()

    def setUp(self):
        """setUp - give each test its own copy of the dictionary"""
        self.classes = copy.deepcopy(self.committed)

    def check_refused(self, cid, text):
        """check_refused - expect class_check() to refuse a class

        cid: the class value
        text: a part of the expected message
        """
        with self.assertRaises(SystemExit) as ctx:
            gen_me_tables.class_check(self.classes[cid])
        self.assertIn(text, str(ctx.exception))

    def test_committed_pass(self):
        """test_committed_pass - every committed class passes the checks"""
        for cls in self.classes.values():
            gen_me_tables.class_check(cls)

    def test_attr_gap(self):
        """test_attr_gap - an attribute number out of order is refused"""
        del self.classes[441]["attrs"][5]
        self.check_refused(441, "attribute 6 has mask number 7")

    def test_table_row_size(self):
        """test_table_row_size - a table without a row size is refused"""
        del self.classes[441]["attrs"][5]["row_size"]
        self.check_refused(441, "table attribute 6 has no row size")

    def test_sbc_without_create(self):
        """test_sbc_without_create - set-by-create needs a create action"""
        self.classes[131]["attrs"][0]["access"].append("sbc")
        self.check_refused(131, "attribute 1 is set-by-create")

    def test_tca_threshold(self):
        """test_tca_threshold - an alert needs a threshold number"""
        self.classes[344]["tcas"][0]["text"] = "no number"
        self.check_refused(344, "has no threshold number")

    def test_standard_range(self):
        """test_standard_range - a G.988 class lies outside them"""
        self.classes[441]["id"] = 65290
        self.check_refused(441, "names no quirk")

    def test_tca_counter(self):
        """test_tca_counter - an alert needs a readable counter"""
        self.classes[344]["tcas"][0]["attr"] = 16
        self.check_refused(344, "watches no readable attribute")

    def test_legal_spans(self):
        """test_legal_spans - a value and a pair read as ranges"""
        self.assertEqual(gen_me_tables.spans([0, [3, 8], 11], 255),
                         [(0, 0), (3, 8), (11, 11)])
        for items in ([], [256], [[8, 3]], [[1, 2, 3]], ["1"], 1):
            self.assertIsNone(gen_me_tables.spans(items, 255))

    def test_legal_emitted(self):
        """test_legal_emitted - the ranges and the pointer reach the table"""
        attr = self.classes[298]["attrs"][2]
        attr["legal"] = [1, [3, 0xfffe]]
        attr["pointer"] = {"class": 280, "null": [0, 0xffff]}
        self.classes[298]["ids"] = [[1, 0xfffe]]
        out = []
        ids_by_name = {gen_me_tables.name_key(c["name"]): c["id"]
                       for c in self.classes.values()}
        entry = gen_me_tables.emit_class(out, self.classes[298], ids_by_name)
        text = "\n".join(out + entry)
        self.assertIn("legal_298_3[] = {\n\t{ .min = 1, .max = 1 },\n"
                      "\t{ .min = 3, .max = 65534 },\n};", text)
        self.assertIn("ME_ATTR_NULL_ZERO | ME_ATTR_NULL_ONES, "
                      ".legal = legal_298_3, .n_legal = 2, .pointer = 280 }",
                      text)
        self.assertIn("ids_298[] = {\n\t{ .min = 1, .max = 65534 },\n};",
                      text)
        self.assertIn("\t\t.ids = ids_298,\n\t\t.n_ids = 1,", text)

    def test_legal_value_size(self):
        """test_legal_value_size - a legal value fits the attribute"""
        self.classes[298]["attrs"][1]["legal"] = [[0, 256]]
        self.check_refused(298, "attribute 2 has a bad list of legal values")

    def test_legal_table(self):
        """test_legal_table - a table has no list of legal values"""
        self.classes[441]["attrs"][5]["legal"] = [0]
        self.check_refused(441, "attribute 6 cannot have a value rule")

    def test_legal_read_only(self):
        """test_legal_read_only - a value the OLT cannot write has no rule"""
        self.classes[263]["attrs"][0]["legal"] = [0]
        self.check_refused(263, "attribute 1 cannot have a value rule")

    def test_pointer_size(self):
        """test_pointer_size - a pointer has the size of an instance"""
        self.classes[298]["attrs"][1]["pointer"] = {"class": 280}
        self.check_refused(298, "attribute 2 is no pointer to a class")

    def test_pointer_null(self):
        """test_pointer_null - the null values are 0 and 0xffff"""
        self.classes[298]["attrs"][2]["pointer"] = {"class": 280,
                                                    "null": [1]}
        self.check_refused(298, "a null value other than 0 and 0xffff")

    def test_pointer_class(self):
        """test_pointer_class - a pointer names a class of the dictionary"""
        self.classes[298]["attrs"][2]["pointer"] = {"class": 1}
        with self.assertRaises(SystemExit) as ctx:
            gen_me_tables.emit_class([], self.classes[298], {})
        self.assertIn("points to class 1", str(ctx.exception))

    def test_ids_without_create(self):
        """test_ids_without_create - only a class the OLT creates has ids"""
        self.classes[131]["ids"] = [[0, 1]]
        self.check_refused(131, "bad list of instances")


class ExtractTest(unittest.TestCase):
    """ExtractTest - the parsers and the review of g988_extract.py"""

    def extract_run(self, size, review):
        """extract_run - run the extractor on the small converted text

        size: the text of the size parenthesis of attribute Width
        review: the review overlay as a string

        Return: the exit status, the stderr text and the classes written.
        """
        with tempfile.TemporaryDirectory() as tmp:
            spec = os.path.join(tmp, "spec.md")
            rev = os.path.join(tmp, "review.yaml")
            out = os.path.join(tmp, "out.yaml")
            with open(spec, "w", encoding="utf-8") as f:
                f.write(SPEC % size)
            with open(rev, "w", encoding="utf-8") as f:
                f.write(review)
            run = subprocess.run([sys.executable, "-B", EXTRACT, spec,
                                  "--review", rev, "-o", out],
                                 capture_output=True, text=True, check=False)
            with open(out, encoding="utf-8") as f:
                classes = yaml.safe_load(f)["classes"]
        return run.returncode, run.stderr, classes

    def test_size_product(self):
        """test_size_product - "MxN bytes" is a table of row size 1"""
        self.assertEqual(g988_extract.parse_size("MxN bytes"), (1, True))
        self.assertEqual(g988_extract.parse_size("2 bytes"), (2, False))
        with self.assertRaises(ValueError):
            g988_extract.parse_size("some bytes")

    def test_presence_inside(self):
        """test_presence_inside - a presence need not start the text"""
        kind, _ = g988_extract.classify_paren("part 1 mandatory, others "
                                              "optional")
        self.assertEqual(kind, "presence")

    def test_upload_neither(self):
        """test_upload_neither - "neither captured" leaves the upload"""
        self.assertFalse(g988_extract.upload_included(
            "The buffer is neither captured in an MIB upload, nor kept."))

    def test_plain_name(self):
        """test_plain_name - all three attributes of the text are read"""
        status, err, classes = self.extract_run("MxN bytes", "classes: {}\n")
        self.assertEqual(status, 0, err)
        names = [a["name"] for a in classes[0]["attrs"]]
        self.assertEqual(names, ["Width", "Missing bursts"])

    def test_unread_fails(self):
        """test_unread_fails - an unreadable attribute fails the run"""
        status, err, _ = self.extract_run("some bytes", "classes: {}\n")
        self.assertEqual(status, 1)
        self.assertIn("error: 9.1.15 line 11: unparsed size", err)

    def test_insert_accept(self):
        """test_insert_accept - the review repairs an unread attribute"""
        review = ("classes:\n"
                  "  441:\n"
                  "    accept: [11]\n"
                  "    insert:\n"
                  "      1: {name: Width, size: 1, access: [r],\n"
                  "          mandatory: true, table: true}\n")
        status, err, classes = self.extract_run("some bytes", review)
        self.assertEqual(status, 0, err)
        attrs = classes[0]["attrs"]
        self.assertEqual([(a["n"], a["name"]) for a in attrs],
                         [(1, "Width"), (2, "Missing bursts")])
        self.assertEqual(attrs[0]["row_size"], 1)

    def test_heading_name(self):
        """test_heading_name - a heading does not rename a pending name"""
        region = [(1, "**Managed entity ID** : The id. (R) (mandatory) "
                      "(2 bytes)"),
                  (2, "**Profile pointer** : It points to a profile."),
                  (3, "## **Interworking option profile type**"),
                  (4, "(R, W, set-by-create) (mandatory) (2 bytes)"),
                  (5, "## **Loopback**"),
                  (6, "The loopback. (R, W) (mandatory) (1 byte)")]
        errors = []
        attrs = g988_extract.parse_attributes(region, [], errors, "9.2.4")
        self.assertEqual(errors, [])
        self.assertEqual([(a["name"], a["line"]) for a in attrs],
                         [("Profile pointer", 2), ("Loopback", 5)])

    def test_all_unserved(self):
        """test_all_unserved - an unserved class only warns"""
        unread = "9.1.15 line 11: unparsed size: 'some bytes'"
        lines = (SPEC % "some bytes").split("\n")
        _, warnings, errors = g988_extract.build(lines, set(), None)
        self.assertEqual(errors, [])
        self.assertIn(unread, warnings)
        _, _, errors = g988_extract.build(lines, {441}, None)
        self.assertEqual(errors, [unread])

    def test_review_numbers(self):
        """test_review_numbers - attrs uses the numbers after split"""
        review = ("classes:\n"
                  "  441:\n"
                  "    split: {1: [Width low, Width high]}\n"
                  "    attrs: {3: {name: Burst threshold}}\n")
        status, err, classes = self.extract_run("1 byte", review)
        self.assertEqual(status, 0, err)
        self.assertEqual([(a["n"], a["name"]) for a in classes[0]["attrs"]],
                         [(1, "Width low"), (2, "Width high"),
                          (3, "Burst threshold")])

    def test_review_values(self):
        """test_review_values - legal, pointer and ids reach the output"""
        review = ("classes:\n"
                  "  441:\n"
                  "    ids: [[1, 2]]\n"
                  "    attrs: {2: {legal: [0, [2, 3]], legal_clause: A.1}}\n")
        status, err, classes = self.extract_run("1 byte", review)
        self.assertEqual(status, 0, err)
        self.assertEqual(classes[0]["ids"], [[1, 2]])
        self.assertEqual(classes[0]["attrs"][1]["legal"], [0, [2, 3]])
        self.assertEqual(classes[0]["attrs"][1]["legal_clause"], "A.1")

    def test_review_stale(self):
        """test_review_stale - a review entry that names nothing fails"""
        review = ("names: {Nothing: No thing}\n"
                  "classes:\n"
                  "  441:\n"
                  "    attrs: {9: {name: Nine}}\n")
        status, err, _ = self.extract_run("1 byte", review)
        self.assertEqual(status, 1)
        self.assertIn("attribute 9 not in the draft", err)
        self.assertIn("no alarm or alert is named 'Nothing'", err)


if __name__ == "__main__":
    unittest.main()
