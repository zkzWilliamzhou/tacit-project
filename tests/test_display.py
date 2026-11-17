"""Direct tests for the deepened display seam.

These tests exist because the architecture pass turned five scattered
wrappers into one module with a narrow, independently testable interface.
No renderer output may change; these tests pin the encoding rules themselves.
"""

from __future__ import annotations

import unittest
from xml.etree import ElementTree

from tacit import display


class DisplayTests(unittest.TestCase):
    def test_D01_text_redacts_secrets_and_strips_ansi(self):
        out = display.text("hello\x1b[31mWORLD ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
        self.assertNotIn("\x1b[31m", out)
        self.assertNotIn("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", out)
        self.assertIn("REDACTED", out)
        self.assertIn("WORLD", out)

    def test_D02_xml_text_and_attr_are_both_escaped(self):
        hostile = 'a<&>"b'
        self.assertNotIn("<&", display.xml_text(hostile))
        self.assertIn('"', display.xml_attr(hostile))
        doc = f"<root a={display.xml_attr(hostile)}>{display.xml_text(hostile)}</root>"
        self.assertEqual(ElementTree.fromstring(doc).text, hostile)

    def test_D03_cdata_cannot_be_terminated_early(self):
        out = display.cdata("x]]>y")
        # The payload is split, so parsing it as a child yields the original.
        doc = f"<root>{out}</root>"
        self.assertEqual(ElementTree.fromstring(doc).text, "x]]>y")

    def test_D04_uri_encodes_query_and_fragment_separators(self):
        out = display.uri("a;b=c&d?e#f.txt")
        for char in (";", "=", "&", "?", "#"):
            self.assertNotIn(char, out)
        self.assertIn("%3B", out)
        self.assertIn("%23", out)

    def test_D05_uri_keeps_slashes_and_unreserved_characters(self):
        self.assertEqual(display.uri(".github/workflows/ci.yml"),
                         ".github/workflows/ci.yml")

    def test_D06_none_becomes_empty_string(self):
        self.assertEqual(display.text(None), "")

    def test_D07_text_is_idempotent_on_clean_input(self):
        clean = "Dockerfile:2 FROM node:20 AS build"
        self.assertEqual(display.text(clean), clean)


if __name__ == "__main__":
    unittest.main()
