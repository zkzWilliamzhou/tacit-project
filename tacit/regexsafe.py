"""User-authored regexes are untrusted input.

We bound them three ways: a static lint that rejects known catastrophic
constructs, a flag allowlist, and a hard cap on input length. Python's `re`
has no timeout, so we deliberately do NOT add threads/signals/subprocesses;
instead we make unbounded work unrepresentable in the accepted grammar.
"""

from __future__ import annotations

import re
from typing import Iterable

from .errors import ProbeError, ResourceError
from .limits import LimitPolicy

_ALLOWED_FLAG_NAMES = frozenset({"MULTILINE", "IGNORECASE", "DOTALL", "ASCII"})

# A quantifier applied to a group that itself contains a quantifier is the
# classic catastrophic-backtracking shape, e.g. (a+)+ or (a|a)*.
_NESTED_QUANTIFIER = re.compile(
    r"\((?:\?:)?[^()]*[+*{][^()]*\)[+*{]"
)
# (a|a)* is exponential even without an inner quantifier: each character has
# two ways to match, and the outer quantifier explores all partitions.
_QUANTIFIED_ALTERNATION = re.compile(
    r"\((?:\?:)?[^()]*\|[^()]*\)[+*{]"
)
# Adjacent quantified atoms, e.g. a+a+ or \w*\w*, are polynomial but can still
# blow up on long inputs; reject them rather than reason about every shape.
_ADJACENT_QUANTIFIED = re.compile(
    r"(?:[A-Za-z0-9\\\]\[.^$]|\\[A-Za-z])[+*][A-Za-z0-9\\\]\[.^$][+*]"
)
_BACKREFERENCE = re.compile(r"\\[1-9]| \(\?P=[^)]+\)")
_LOOKAROUND = re.compile(r"\(\?[=!<]|\(\?<[=!]")
_ATOMIC_OR_CONDITIONAL = re.compile(r"\(\?>|\(\?\(| \(\?#[^)]*\)")
_INLINE_FLAG = re.compile(r"\(\?[aiLmsux]+\)|\(\?-[aiLmsux]+:")
_UNBOUNDED_REPEAT = re.compile(r"\{(\d*),\s*\}")


def lint_pattern(pattern: str, policy: LimitPolicy) -> None:
    if not isinstance(pattern, str):
        raise ProbeError("regex pattern must be a string")
    if len(pattern) > policy.max_regex_pattern:
        raise ResourceError(
            "regex pattern exceeds length limit",
            detail=f"length={len(pattern)} limit={policy.max_regex_pattern}",
        )
    if "\x00" in pattern:
        raise ProbeError("regex pattern contains NUL byte")
    reasons: list[str] = []
    if _NESTED_QUANTIFIER.search(pattern):
        reasons.append("nested quantifier")
    if _QUANTIFIED_ALTERNATION.search(pattern):
        reasons.append("quantified alternation")
    if _ADJACENT_QUANTIFIED.search(pattern):
        reasons.append("adjacent quantified atoms")
    if _BACKREFERENCE.search(pattern):
        reasons.append("backreference")
    if _LOOKAROUND.search(pattern):
        reasons.append("lookaround")
    if _ATOMIC_OR_CONDITIONAL.search(pattern):
        reasons.append("atomic group or conditional")
    if _INLINE_FLAG.search(pattern):
        reasons.append("inline flag (use the flags field)")
    if _UNBOUNDED_REPEAT.search(pattern):
        reasons.append("unbounded repetition without upper bound")
    # Bounded repeats with a huge upper bound are still cheap-ish, but cap them.
    for match in re.finditer(r"\{(\d+)(?:,(\d+))?\}", pattern):
        upper = match.group(2) or match.group(1)
        if int(upper) > 4096:
            reasons.append("repeat bound exceeds 4096")
            break
    if reasons:
        raise ProbeError("regex pattern rejected by static lint", detail="; ".join(sorted(set(reasons))))
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ProbeError("regex pattern does not compile", detail=str(exc)) from exc


_FLAG_VALUES = {
    "MULTILINE": re.MULTILINE,
    "IGNORECASE": re.IGNORECASE,
    "DOTALL": re.DOTALL,
    "ASCII": re.ASCII,
}


def resolve_flags(names: Iterable[str]) -> int:
    flags = re.MULTILINE  # the spec's default for regex_match
    for name in names or ():
        if name not in _FLAG_VALUES:
            raise ProbeError("regex flag is not allowed", detail=str(name))
        flags |= _FLAG_VALUES[name]
    return flags


def safe_compile(pattern: str, flag_names: Iterable[str], policy: LimitPolicy) -> re.Pattern:
    lint_pattern(pattern, policy)
    return re.compile(pattern, resolve_flags(flag_names))


def safe_search(pattern: str, flag_names: Iterable[str], text: str, policy: LimitPolicy):
    policy.check_regex_input(len(text))
    compiled = safe_compile(pattern, flag_names, policy)
    return compiled.search(text)
