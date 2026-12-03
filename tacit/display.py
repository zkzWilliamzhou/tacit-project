"""The single deep module for human/structured output encoding.

Before deepening, five thin wrappers lived at the top of render.py and the
underlying secret/control sanitization lived in redact.py, so understanding
"how is this string made safe?" required bouncing between two modules and five
ad-hoc helpers. This module owns the whole seam: one input contract (any
untrusted value), five narrow output adapters (terminal text, XML text, XML
attribute, CDATA, URI).

The interface is deliberately smaller than the implementation: callers never
choose encoders, escape tables, or redaction order. That is the deletion test —
removing this module would concentrate complexity in every renderer.

Behavior preservation contract (verified byte-for-byte by golden/):
  text/json/junit/sarif output, state bytes, exit codes, and run_ids must be
  identical before and after this refactor. No escaping rule changes here.
"""

from __future__ import annotations

from xml.sax.saxutils import escape as _xml_escape, quoteattr as _xml_quoteattr

from .redact import safe_display as _safe_display

_URI_SAFE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/"


def text(value: object) -> str:
    """Terminal/Markdown-safe text: redact secrets, strip ANSI/control bytes."""
    return _safe_display("" if value is None else str(value))


def xml_text(value: object) -> str:
    """Character data in an XML element."""
    return _xml_escape(text(value))


def xml_attr(value: object) -> str:
    """A quoted XML attribute value."""
    return _xml_quoteattr(text(value))


def cdata(value: object) -> str:
    """CDATA section. A literal ]]> is split so it cannot terminate early."""
    text_value = text(value).replace("]]>", "]]]]><![CDATA[>")
    return f"<![CDATA[{text_value}]]>"


def uri(value: str) -> str:
    """Percent-encode a relative artifact path without a URL library.

    Deliberately conservative: everything outside the unreserved set plus '/'
    is encoded, including ';', '=', '&', '?', '#', so a hostile filename cannot
    inject query or fragment separators into a SARIF artifactLocation.
    """
    out = []
    for byte in value.encode("utf-8", "surrogateescape"):
        char = chr(byte)
        out.append(char if char in _URI_SAFE else "%%%02X" % byte)
    return "".join(out)
