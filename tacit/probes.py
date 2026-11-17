"""Pure declarative probes. A probe never executes repository content.

Every probe yields PASS, FAIL, or UNKNOWN. UNKNOWN means the evidence needed
for a true/false decision was absent or unreadable under the declared grammar;
it is never a euphemism for "the user should decide".
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from typing import Optional

from .artifacts import Evidence, ScanResult, load_json_strict, locate_value_line
from .errors import ContainmentError, ProbeError
from .limits import LimitPolicy
from .paths import ArtifactStore, LogicalPath
from .redact import is_sensitive_path, redact_text
from .regexsafe import safe_search

_VERSION_TOKEN = re.compile(r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?")


@dataclass
class ProbeResult:
    probe_id: str
    type: str
    result: str
    evidence: list[Evidence] = field(default_factory=list)
    detail: str = ""
    source_path: str = ""
    line: int = 0

    def to_dict(self) -> dict:
        return {
            "probe_id": self.probe_id,
            "type": self.type,
            "result": self.result,
            "source_path": self.source_path,
            "line": self.line,
            "detail": self.detail,
            "evidence": [e.to_dict() for e in self.evidence],
        }

    def snapshot(self) -> dict:
        """Compact form persisted in state for falsification diffs."""
        return {
            "probe_id": self.probe_id,
            "type": self.type,
            "result": self.result,
            "source_path": self.source_path,
            "line": self.line,
            "raw": self.evidence[0].raw if self.evidence else "",
        }


def canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def resolve_json_path(data: object, path: str) -> tuple[bool, object]:
    if not isinstance(path, str) or not path.startswith("$"):
        raise ProbeError("json_path must start with '$'")
    cursor = data
    for member, index in re.findall(r"\.([A-Za-z0-9_-]+)|\[(\d+)\]", path[1:]):
        if member:
            if not isinstance(cursor, dict) or member not in cursor:
                return False, None
            cursor = cursor[member]
        else:
            position = int(index)
            if not isinstance(cursor, list) or position >= len(cursor):
                return False, None
            cursor = cursor[position]
    return True, cursor


def _line_of(text: str, position: int) -> tuple[int, str]:
    number = text.count("\n", 0, position) + 1
    start = text.rfind("\n", 0, position) + 1
    end = text.find("\n", position)
    if end == -1:
        end = len(text)
    return number, text[start:end]


def _ev(policy: LimitPolicy, path: str, line: int, raw: str, fact: str,
        value: object, extractor: str, result: str) -> Evidence:
    clean, _ = redact_text(raw, policy)
    return Evidence(
        source_path=path, line=line, column=1, raw=clean,
        normalized_fact=fact, normalized_value=value, extractor=extractor,
        comparable={}, result=result,
    )


def _result(probe, result: str, evidence: list[Evidence], detail: str,
            source_path: str = "", line: int = 0) -> ProbeResult:
    tagged = [replace(e, result=result) for e in evidence]
    return ProbeResult(
        probe_id=probe.id, type=probe.type, result=result, evidence=tagged,
        detail=detail, source_path=source_path, line=line,
    )


def _read_target(probe, store: ArtifactStore, policy: LimitPolicy):
    path = probe.path()
    if path is None:
        return None, None, None
    if is_sensitive_path(path):
        raise ContainmentError(
            "probe target is excluded by the default secret policy", detail=path
        )
    logical = LogicalPath.parse(path, policy)
    text = store.get_text(logical)
    return logical, text, path


def compare_version(value: str, expect: dict, policy: LimitPolicy) -> tuple[str, str]:
    match = _VERSION_TOKEN.search(str(value))
    if not match:
        return "UNKNOWN", "no version token found in observed value"
    parts = [int(p) if p else 0 for p in match.groups()]
    if "exact" in expect:
        return ("PASS", "exact match") if str(value) == str(expect["exact"]) else (
            "FAIL", f"observed {value!r} != expected {expect['exact']!r}")
    if "version_matches" in expect:
        pattern = expect["version_matches"]
        hit = safe_search(str(pattern), [], str(value), policy)
        return ("PASS", "version_matches satisfied") if hit else (
            "FAIL", f"observed {value!r} does not match {pattern!r}")
    keys = ("major", "minor", "patch")
    for index, key in enumerate(keys):
        if key in expect and expect[key] is not None:
            if int(expect[key]) != parts[index]:
                return "FAIL", f"{key} observed={parts[index]} expected={expect[key]}"
    if not any(key in expect and expect[key] is not None for key in keys):
        raise ProbeError("version expectation must declare major/minor/patch, exact, or version_matches")
    return "PASS", "version constraint satisfied"


def evaluate(probe, scan: ScanResult, store: ArtifactStore, policy: LimitPolicy) -> ProbeResult:
    if probe.type == "cross_source_agreement":
        return _cross_source(probe, scan, policy)
    logical, text, path = _read_target(probe, store, policy)
    if text is None:
        return _result(probe, "UNKNOWN", [], f"target file absent: {path}", path or "", 0)

    expect = probe.expect
    target = probe.target

    if probe.type == "file_contains":
        pattern = expect.get("pattern")
        if not isinstance(pattern, str):
            raise ProbeError("file_contains requires expect.pattern")
        match = safe_search(pattern, expect.get("flags", []), text, policy)
        number, line = _line_of(text, match.start()) if match else (1, "")
        ev = [_ev(policy, path, number, line, "generic.file.content",
                  {"matched": bool(match)}, "file_contains", "PASS" if match else "FAIL")]
        return _result(probe, "PASS" if match else "FAIL", ev,
                       f"pattern {'matched' if match else 'did not match'} at {path}:{number}", path, number)

    if probe.type == "regex_match":
        pattern = expect.get("pattern")
        if not isinstance(pattern, str):
            raise ProbeError("regex_match requires expect.pattern")
        match = safe_search(pattern, expect.get("flags", []), text, policy)
        number, line = _line_of(text, match.start()) if match else (1, "")
        ev = [_ev(policy, path, number, line, "generic.file.content",
                  {"matched": bool(match)}, "regex_match", "PASS" if match else "FAIL")]
        return _result(probe, "PASS" if match else "FAIL", ev,
                       f"regex {'matched' if match else 'did not match'} at {path}:{number}", path, number)

    if probe.type == "json_path_equals":
        data = load_json_strict(text, path, policy)
        found, value = resolve_json_path(data, target.get("json_path", "$"))
        if not found:
            return _result(probe, "UNKNOWN", [], f"json_path not found: {target.get('json_path')}", path, 0)
        expected = expect.get("value")
        same = type(value) is type(expected) and canonical(value) == canonical(expected)
        number = locate_value_line(text, str(target.get("json_path", "$")).split(".")[-1].split("[")[0])
        ev = [_ev(policy, path, number, f'"{value}"', "json.path.value", value,
                  "json_path_equals", "PASS" if same else "FAIL")]
        return _result(probe, "PASS" if same else "FAIL", ev,
                       f"json path {'equals' if same else 'differs from'} expectation", path, number)

    if probe.type in ("version_pin", "runtime_toolchain"):
        value = text
        if target.get("json_path"):
            data = load_json_strict(text, path, policy)
            found, value = resolve_json_path(data, target["json_path"])
            if not found:
                return _result(probe, "UNKNOWN", [], "json_path not found", path, 0)
            value = str(value)
        else:
            for line in text.splitlines():
                candidate = line.strip()
                if candidate and not candidate.startswith("#"):
                    value = candidate
                    break
        verdict, detail = compare_version(value, expect, policy)
        number = locate_value_line(text, "node") if target.get("json_path") else 1
        ev = [_ev(policy, path, number, value.strip()[:200], "runtime.version.observed",
                  {"value": value.strip()[:200]}, probe.type, verdict)]
        return _result(probe, verdict, ev, detail, path, number)

    if probe.type == "image_ref":
        candidates = [e for e in scan.by_source(path) if e.extractor == "dockerfile_from"]
        if "stage" in target:
            candidates = [e for e in candidates if e.normalized_value.get("stage") == target["stage"]]
        if "reference_index" in target:
            candidates = [e for e in candidates
                          if e.normalized_value.get("reference_index") == target["reference_index"]]
        if not candidates:
            return _result(probe, "UNKNOWN", [], f"no Dockerfile FROM evidence in {path}", path, 0)
        item = candidates[0]
        observed = item.normalized_value
        ok = True
        detail_bits = []
        for key in ("name", "tag", "digest", "stage"):
            if key in expect and observed.get(key) != expect[key]:
                ok = False
                detail_bits.append(f"{key} {observed.get(key)!r} != {expect[key]!r}")
        if "version_matches" in expect:
            hit = safe_search(str(expect["version_matches"]), [], str(observed.get("tag") or ""), policy)
            if not hit:
                ok = False
                detail_bits.append("version_matches failed")
        return _result(probe, "PASS" if ok else "FAIL", [item],
                       "; ".join(detail_bits) or "image reference matches", path, item.line)

    if probe.type == "env_default":
        key = expect.get("key")
        candidates = [e for e in scan.by_source(path)
                      if e.normalized_value.get("key") == key]
        if not candidates:
            return _result(probe, "UNKNOWN", [], f"env key {key!r} not found", path, 0)
        item = candidates[0]
        observed = item.normalized_value.get("value")
        same = str(observed) == str(expect.get("value"))
        return _result(probe, "PASS" if same else "FAIL", [item],
                       f"env {key}={observed!r} expected {expect.get('value')!r}", path, item.line)

    if probe.type == "workflow_pin":
        kind = target.get("kind", "github_actions_container_image")
        wanted_extractor = {
            "github_actions_container_image": "github_actions_container_image",
            "github_actions_uses": "github_actions_uses",
        }.get(kind, kind)
        candidates = [e for e in scan.by_source(path) if e.extractor == wanted_extractor]
        if target.get("job"):
            candidates = [e for e in candidates
                          if e.normalized_value.get("job") == target["job"]]
        if not candidates:
            return _result(probe, "UNKNOWN", [], f"no {kind} evidence in {path}", path, 0)
        item = candidates[0]
        observed = str(item.normalized_value.get("reference") or
                       item.normalized_value.get("name", ""))
        if "tag" in item.normalized_value and item.normalized_value.get("tag"):
            observed = f"{item.normalized_value['name']}:{item.normalized_value['tag']}"
        expected = expect.get("reference")
        same = expected is None or observed == str(expected)
        return _result(probe, "PASS" if same else "FAIL", [item],
                       f"workflow pin {observed!r} expected {expected!r}", path, item.line)

    if probe.type == "lockfile_version":
        candidates = [e for e in scan.by_source(path)
                      if e.normalized_fact == "dependency.package.version"
                      and e.normalized_value.get("package") == expect.get("package")
                      and e.normalized_value.get("ecosystem") == expect.get("ecosystem")]
        if not candidates:
            return _result(probe, "UNKNOWN", [], "package/ecosystem not found in lockfile", path, 0)
        item = candidates[0]
        observed = item.normalized_value.get("version")
        same = str(observed) == str(expect.get("version"))
        return _result(probe, "PASS" if same else "FAIL", [item],
                       f"locked version {observed!r} expected {expect.get('version')!r}", path, item.line)

    if probe.type == "flag_default":
        candidates = [e for e in scan.by_source(path)
                      if e.normalized_fact == "configuration.feature_flag"
                      and e.normalized_value.get("key") == expect.get("key")]
        if not candidates:
            return _result(probe, "UNKNOWN", [], f"flag {expect.get('key')!r} not found", path, 0)
        item = candidates[0]
        observed = item.normalized_value.get("enabled")
        same = observed is expect.get("value")
        return _result(probe, "PASS" if same else "FAIL", [item],
                       f"flag {expect.get('key')!r}={observed!r} expected {expect.get('value')!r}",
                       path, item.line)

    raise ProbeError("probe type is not implemented", detail=probe.type)


def _cross_source(probe, scan: ScanResult, policy: LimitPolicy) -> ProbeResult:
    fact = probe.target.get("fact")
    if not isinstance(fact, str) or not fact:
        raise ProbeError("cross_source_agreement requires target.fact")
    mode = probe.expect.get("mode", "exact")
    items = scan.by_fact(fact)
    values: list[str] = []
    for item in items:
        value = item.comparable.get(fact)
        if mode == "exact_major":
            from .artifacts import version_major

            major = version_major(value)
            value = major if major else value
        values.append(str(value))
    distinct = sorted(set(values))
    if len(values) < 2:
        return _result(probe, "UNKNOWN", items, f"fewer than two sources for fact {fact}", "", 0)
    ok = len(distinct) == 1
    # On a disagreement, the outlier is the interesting source. Put it first so
    # a falsification diff points at the artifact that actually changed.
    if not ok:
        from collections import Counter

        majority = Counter(values).most_common(1)[0][0]
        items = sorted(
            items,
            key=lambda e: (
                0 if str(e.comparable.get(fact)) != majority else 1,
                e.source_path, e.line, e.extractor,
            ),
        )
        values = [str(e.comparable.get(fact)) for e in items]
    detail = "; ".join(f"{e.source_path}:{e.line}={e.comparable.get(fact)}" for e in items)
    return _result(probe, "PASS" if ok else "FAIL", items,
                   f"{'agreement' if ok else 'disagreement'} across {len(items)} sources: {detail}",
                   items[0].source_path if items else "", items[0].line if items else 0)
