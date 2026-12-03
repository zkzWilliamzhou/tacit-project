#!/usr/bin/env python3
"""Mechanically prove the runtime dependency and no-execution claims.

Checks every module in tacit/ with the ast module (no imports of the target
code happen here). Prints PASS or FAIL and exits 0/1.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "tacit"

STDLIB_ALLOWLIST = frozenset({
    "__future__", "argparse", "collections", "dataclasses", "datetime", "errno",
    "fnmatch", "hashlib", "json", "os", "posixpath", "re", "stat", "sys",
    "tempfile", "typing", "unicodedata", "xml", "xml.sax", "xml.sax.saxutils",
})

FORBIDDEN_MODULES = frozenset({
    "subprocess", "socket", "urllib", "http", "requests", "pickle", "yaml",
    "importlib", "runpy", "ctypes", "multiprocessing", "threading", "signal",
    "shutil", "asyncio", "ssl", "ftplib", "smtplib", "telnetlib", "paramiko",
})

FORBIDDEN_NAMES = frozenset({
    "eval", "exec", "compile", "__import__", "input", "breakpoint",
})

FORBIDDEN_ATTRS = frozenset({
    "system", "popen", "spawnv", "spawnve", "spawnvp", "execv", "execve",
    "execvp", "fork", "forkpty", "rmtree", "call", "run",
    "check_output", "Popen", "urlopen", "urlretrieve", "connect",
})

# String-based attribute lookup could hide a dangerous call from a name-only
# AST check. Reject both the lookup helpers and the literal names an attacker
# would pass to them.
FORBIDDEN_LOOKUP_HELPERS = frozenset({"getattr", "setattr", "delattr", "__getattribute__"})
FORBIDDEN_STRING_NAMES = FORBIDDEN_NAMES | FORBIDDEN_ATTRS | frozenset({
    "load", "loads", "system", "popen", "connect", "urlopen", "eval", "exec",
})
# The package uses getattr() only for optional POSIX open flags and typed
# error attributes. Every such lookup must name one of these literals.
SAFE_LOOKUP_TARGETS = frozenset({
    "O_CLOEXEC", "O_NOFOLLOW", "O_DIRECTORY", "category", "message", "exit_code",
})


def _check_lookup(source_name: str, node: ast.Call, findings: list[str]) -> None:
    """Allow only literal, explicitly safe targets for getattr-style lookups."""
    if len(node.args) < 2 or not isinstance(node.args[1], ast.Constant):
        findings.append(f"{source_name}: dynamic attribute lookup target is not a literal")
        return
    target = node.args[1].value
    if not isinstance(target, str):
        findings.append(f"{source_name}: attribute lookup target is not a string")
        return
    if target in FORBIDDEN_STRING_NAMES or target not in SAFE_LOOKUP_TARGETS:
        findings.append(f"{source_name}: forbidden lookup target {target!r}")


def main() -> int:
    findings: list[str] = []
    modules = sorted(PACKAGE.glob("*.py"))
    if not modules:
        print("FAIL: no modules found")
        return 1
    for source in modules:
        tree = ast.parse(source.read_text(), filename=str(source))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in FORBIDDEN_MODULES:
                        findings.append(f"{source.name}: forbidden import {alias.name}")
                    elif top not in STDLIB_ALLOWLIST:
                        findings.append(f"{source.name}: non-allowlisted import {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                if node.level:  # relative import inside the package
                    continue
                top = (node.module or "").split(".")[0]
                if top in FORBIDDEN_MODULES:
                    findings.append(f"{source.name}: forbidden import {node.module}")
                elif top not in STDLIB_ALLOWLIST:
                    findings.append(f"{source.name}: non-allowlisted import {node.module}")
            elif isinstance(node, ast.Name) and node.id in FORBIDDEN_NAMES:
                findings.append(f"{source.name}: forbidden name {node.id}")
            elif isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_ATTRS:
                findings.append(f"{source.name}: forbidden attribute .{node.attr}")
            elif isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name):
                    if func.id in FORBIDDEN_NAMES:
                        findings.append(f"{source.name}: forbidden call {func.id}()")
                    elif func.id in FORBIDDEN_LOOKUP_HELPERS:
                        _check_lookup(source.name, node, findings)
                elif isinstance(func, ast.Attribute) and func.attr in FORBIDDEN_LOOKUP_HELPERS:
                    findings.append(f"{source.name}: forbidden attribute lookup .{func.attr}()")

    print(f"tacit stdlib proof: scanned {len(modules)} modules")
    if findings:
        for item in sorted(set(findings)):
            print(f"  FAIL {item}")
        print("FAIL")
        return 1
    print("  imports: stdlib allowlist only; no third-party runtime deps")
    print("  no eval/exec/compile/__import__, no subprocess/socket/network, no pickle/yaml.load")
    print("PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
