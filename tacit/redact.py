"""Secret handling and output sanitization.

Rule: a secret value must never reach a report, the state file, history, or a
CI log. We store a stable token id instead, so a reviewer can correlate two
redactions without seeing the value.
"""

from __future__ import annotations

import hashlib
import re
from typing import Iterable

_SENSITIVE_BASENAMES = frozenset(
    {
        ".env",
        ".env.local",
        ".env.production",
        ".env.staging",
        ".env.development",
        ".npmrc",
        ".pypirc",
        ".netrc",
        "credentials",
        "credentials.json",
        "service-account.json",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
    }
)

_SENSITIVE_SUFFIXES = (".pem", ".key", ".pfx", ".p12", ".secret", ".keystore")

_ALLOWED_EXAMPLES = frozenset({".env.example", ".env.sample", ".env.dist"})

# High-confidence content signatures. Deliberately narrow to limit false hits.
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern], ...] = (
    ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("slack_token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{12,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("bearer", re.compile(r"(?i)authorization:\s*bearer\s+[A-Za-z0-9._\-]{12,}")),
    ("generic_secret_assignment", re.compile(
        r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|client[_-]?secret)"
        r"\s*[:=]\s*['\"]?([A-Za-z0-9/+_.\-]{16,})['\"]?"
    )),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
)


def is_sensitive_path(logical: str) -> bool:
    parts = logical.split("/")
    base = parts[-1]
    if base in _ALLOWED_EXAMPLES:
        return False
    if base in _SENSITIVE_BASENAMES:
        return True
    if base.lower().endswith(_SENSITIVE_SUFFIXES):
        return True
    if any(part == ".aws" or part == ".ssh" for part in parts):
        return True
    return False


def _token(kind: str, value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8", errors="surrogateescape")).hexdigest()[:12]
    return f"[REDACTED:{kind}:{digest}]"


def redact_text(text: str, policy=None) -> tuple[str, int]:
    """Replace high-confidence secret values with stable tokens.

    Returns (clean_text, count). The matched value never appears in the output.
    """
    if not isinstance(text, str):
        text = str(text)
    count = 0
    clean = text
    for kind, pattern in _SECRET_PATTERNS:
        def repl(match: re.Match, kind: str = kind) -> str:
            nonlocal count
            count += 1
            value = match.group(1) if match.lastindex else match.group(0)
            return clean_slice(match, value, _token(kind, value))

        def clean_slice(match: re.Match, value: str, token: str) -> str:
            whole = match.group(0)
            start = whole.find(value)
            if start < 0:
                return token
            return whole[:start] + token + whole[start + len(value):]

        clean = pattern.sub(repl, clean)
    if policy is not None and count:
        policy.redaction_count += count
    return clean, count


def redact_mapping(value: object, policy=None) -> tuple[object, int]:
    """Recursively redact every string in a serializable structure."""
    total = 0
    if isinstance(value, str):
        out, n = redact_text(value, policy)
        return out, n
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            safe_key, n1 = redact_text(str(key), policy)
            safe_item, n2 = redact_mapping(item, policy)
            result[safe_key] = safe_item
            total += n1 + n2
        return result, total
    if isinstance(value, (list, tuple)):
        result_list = []
        for item in value:
            safe_item, n = redact_mapping(item, policy)
            result_list.append(safe_item)
            total += n
        return result_list, total
    return value, 0


_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def sanitize_control(text: str) -> str:
    """Strip ANSI escapes and control characters from any repo-derived string."""
    if not isinstance(text, str):
        text = str(text)
    # Order matters: remove complete escape sequences first, then stray controls.
    text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)
    text = re.sub(r"\x1b[@-_]", "", text)

    def replace(match: re.Match) -> str:
        return "\\x%02x" % ord(match.group(0))

    return _CONTROL_RE.sub(replace, text)


def safe_display(text: str, policy=None) -> str:
    """The single function every human-readable renderer uses for untrusted text."""
    clean, count = redact_text(text, policy)
    return sanitize_control(clean)


def redact_count_from(values: Iterable[str], policy=None) -> int:
    total = 0
    for value in values:
        _, n = redact_text(value, policy)
        total += n
    return total
