"""Deterministic extractors.

Every extractor reads a bounded, allow-listed file and returns evidence with
file:line lineage. No file content is executed, imported, or interpolated.
Normalization is deliberately conservative: node:20, node:20.18.0 and
node:20-alpine remain three different observed facts.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Optional

from .errors import ContainmentError, ParseError, ResourceError
from .limits import LimitPolicy
from .paths import ArtifactStore, LogicalPath, Root, walk_artifacts
from .redact import redact_text

_VERSION_RE = re.compile(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?")


@dataclass
class Evidence:
    source_path: str
    line: int
    column: int
    raw: str
    normalized_fact: str
    normalized_value: object
    extractor: str
    comparable: dict
    result: str = ""

    def to_dict(self) -> dict:
        return {
            "source_path": self.source_path,
            "line": self.line,
            "column": self.column,
            "raw": self.raw,
            "normalized_fact": self.normalized_fact,
            "normalized_value": self.normalized_value,
            "extractor": self.extractor,
            "comparable": dict(self.comparable),
            "result": self.result,
        }

    def ref(self) -> dict:
        return {
            "source_path": self.source_path,
            "line": self.line,
            "raw": self.raw,
            "extractor": self.extractor,
        }


@dataclass
class ScanResult:
    evidence: list[Evidence] = field(default_factory=list)
    unsupported: list[dict] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    parse_errors: list[dict] = field(default_factory=list)
    files_scanned: int = 0
    policy: Optional[LimitPolicy] = None

    def by_fact(self, fact: str) -> list[Evidence]:
        return [e for e in self.evidence if fact in e.comparable]

    def by_source(self, path: str) -> list[Evidence]:
        return [e for e in self.evidence if e.source_path == path]


def _evidence(
    policy: LimitPolicy,
    source: str,
    line: int,
    column: int,
    raw: str,
    fact: str,
    value: object,
    extractor: str,
    comparable: dict,
    out: list[Evidence],
) -> None:
    clean, _ = redact_text(raw, policy)
    policy.check_evidence(len(out))
    out.append(
        Evidence(
            source_path=source,
            line=line,
            column=column,
            raw=clean,
            normalized_fact=fact,
            normalized_value=value,
            extractor=extractor,
            comparable={k: str(v) for k, v in comparable.items()},
        )
    )


def parse_image_ref(ref: str) -> dict:
    """Split a container image reference into name / tag / digest."""
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    name, tag = ref, None
    if ":" in ref:
        head, tail = ref.rsplit(":", 1)
        # A colon in the last path segment is a tag; a colon before a slash is
        # a registry port, not a tag.
        if "/" not in tail:
            name, tag = head, tail
    return {"name": name, "tag": tag, "digest": digest}


def version_major(value: object) -> Optional[str]:
    match = _VERSION_RE.search(str(value))
    return match.group(1) if match else None


def _runtime_facts(name: str, tag: Optional[str]) -> dict:
    facts: dict = {}
    base = name.rsplit("/", 1)[-1].lower()
    canonical = {
        "node": "runtime.node.version",
        "python": "runtime.python.version",
        "golang": "runtime.go.version",
        "go": "runtime.go.version",
        "ruby": "runtime.ruby.version",
        "openjdk": "runtime.java.version",
    }.get(base)
    if canonical and tag:
        major = version_major(tag)
        if major:
            facts[canonical] = major
    return facts


def load_json_strict(text: str, logical: str, policy: LimitPolicy) -> object:
    if len(text) > policy.max_manifest_size:
        raise ResourceError("JSON document exceeds size limit", detail=logical)

    def reject_constant(value: str):
        raise ParseError("non-finite JSON number is not accepted", detail=f"{logical}: {value}")

    def reject_duplicates(pairs):
        seen = set()
        for key, _ in pairs:
            if key in seen:
                raise ParseError("duplicate JSON key", detail=f"{logical}: {key}")
            seen.add(key)
        return dict(pairs)

    try:
        data = json.loads(text, parse_constant=reject_constant, object_pairs_hook=reject_duplicates)
    except ParseError:
        raise
    except json.JSONDecodeError as exc:
        raise ParseError("invalid JSON", detail=f"{logical}:{exc.lineno}: {exc.msg}") from exc

    def check_depth(node: object, depth: int = 0) -> None:
        if depth > policy.max_json_depth:
            raise ResourceError("JSON nesting exceeds depth limit", detail=logical)
        if isinstance(node, dict):
            for value in node.values():
                check_depth(value, depth + 1)
        elif isinstance(node, list):
            for value in node:
                check_depth(value, depth + 1)

    check_depth(data)
    return data


def locate_value_line(text: str, key: str) -> int:
    pattern = re.compile(r'"' + re.escape(key) + r'"\s*:')
    for index, line in enumerate(text.splitlines(), 1):
        if pattern.search(line):
            return index
    return 1


def iter_lines(text: str, policy: LimitPolicy, logical: str):
    for number, line in enumerate(text.splitlines(), 1):
        policy.check_line(line, logical)
        yield number, line


def extract_dockerfile(text: str, logical: str, policy: LimitPolicy, out: list[Evidence]) -> None:
    from_re = re.compile(r"^\s*FROM\s+(\S+)(?:\s+AS\s+(\S+))?", re.IGNORECASE)
    index = 0
    for number, line in iter_lines(text, policy, logical):
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        match = from_re.match(line)
        if not match:
            continue
        ref, stage = match.group(1), match.group(2)
        parsed = parse_image_ref(ref)
        # Keyed by stage/index: multi-stage builds legitimately use different
        # images, so a shared "container.base_image" fact would be a false
        # conflict. Runtime version facts stay shared and comparable.
        comparable = {f"container.base_image.{stage or index}": ref}
        comparable.update(_runtime_facts(parsed["name"], parsed.get("tag")))
        _evidence(
            policy, logical, number, match.start(1) + 1, line.strip(),
            "container.base_image",
            {"name": parsed["name"], "tag": parsed["tag"], "digest": parsed["digest"],
             "stage": stage, "reference_index": index},
            "dockerfile_from", comparable, out,
        )
        index += 1


_YAML_ANCHOR = re.compile(r"(?:^|\s)[&*][A-Za-z0-9_-]+")


def workflow_lines(text: str, logical: str, policy: LimitPolicy) -> list[dict]:
    """Line-oriented YAML reader. Intentionally NOT a YAML parser."""
    rows: list[dict] = []
    for number, line in iter_lines(text, policy, logical):
        if line.startswith("\ufeff"):
            raise ParseError("UTF-8 BOM is not accepted", detail=logical)
        leading = re.match(r"[ \t]*", line).group(0)
        if "\t" in leading:
            raise ParseError("tab indentation in workflow file", detail=f"{logical}:{number}")
        indent_text = line[: len(line) - len(line.lstrip(" "))]
        if _YAML_ANCHOR.search(line) or "<<:" in line:
            raise ParseError("YAML anchors, aliases and merge keys are not accepted", detail=f"{logical}:{number}")
        body = line.strip()
        if not body or body.startswith("#") or body in ("---", "..."):
            continue
        depth = len(indent_text) // 2
        if depth > policy.max_yaml_depth:
            raise ResourceError("workflow indentation depth exceeds limit", detail=f"{logical}:{number}")
        if ":" not in body:
            continue
        key, _, value = body.partition(":")
        key = key.strip().lstrip("- ").strip()
        value = value.strip()
        if value in ("|", ">", "|-", ">-"):
            continue  # block scalar: not interpreted
        if value.startswith(("&", "*", "!!")):
            raise ParseError("YAML tag or alias is not accepted", detail=f"{logical}:{number}")
        rows.append({"number": number, "indent": len(indent_text), "key": key, "value": value})
    return rows


def extract_workflow(text: str, logical: str, policy: LimitPolicy, out: list[Evidence]) -> None:
    rows = workflow_lines(text, logical, policy)
    env_stack: list[int] = []
    image_index = 0
    in_jobs = False
    current_job = ""
    # When a workflow declares several jobs, different jobs legitimately run
    # different toolchains. Scoping the shared runtime fact by job prevents a
    # false "disagreement" while single-job workflows stay globally comparable
    # with Dockerfile / .nvmrc / package.json.
    job_names: list[str] = []
    in_jobs_block = False
    for row in rows:
        if row["key"] == "jobs" and not row["value"] and row["indent"] == 0:
            in_jobs_block = True
            continue
        if in_jobs_block and row["indent"] == 0:
            in_jobs_block = False
        if in_jobs_block and row["indent"] == 2 and not row["value"]:
            job_names.append(row["key"])
    multi_job = len(set(job_names)) > 1

    def scoped(facts: dict) -> dict:
        if multi_job and current_job:
            return {f"{fact}.job.{current_job}": value for fact, value in facts.items()}
        return dict(facts)

    for row in rows:
        key, value, indent, number = row["key"], row["value"], row["indent"], row["number"]
        while env_stack and indent <= env_stack[-1]:
            env_stack.pop()
        if key == "jobs" and not value and indent == 0:
            in_jobs = True
            current_job = ""
        elif in_jobs and indent == 0 and key != "jobs":
            in_jobs = False
            current_job = ""
        elif in_jobs and indent == 2 and not value:
            current_job = key
        if env_stack:
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                comparable = {f"configuration.env.default.{key}": f"{key}={value}"}
                match = re.fullmatch(r"(NODE|PYTHON|GO|RUBY|JAVA)_VERSION", key)
                if match:
                    major = version_major(value)
                    if major:
                        comparable.update(scoped(
                            {f"runtime.{match.group(1).lower()}.version": major}
                        ))
                _evidence(
                    policy, logical, number, indent + 1, f"{key}: {value}",
                    "configuration.env.default", {"key": key, "value": value},
                    "github_actions_env", comparable, out,
                )
            continue
        if key == "env" and not value:
            env_stack.append(indent)
            continue
        if key == "image" and value:
            value = value.strip("'\"")
            parsed = parse_image_ref(value)
            comparable = {f"ci.runner.image.{image_index}": value}
            comparable.update(scoped(_runtime_facts(parsed["name"], parsed.get("tag"))))
            image_index += 1
            _evidence(
                policy, logical, number, indent + 1, value,
                "ci.runner.image", {**parsed, "job": current_job},
                "github_actions_container_image", comparable, out,
            )
        elif key == "uses" and value:
            action_name = value.split("@", 1)[0]
            _evidence(
                policy, logical, number, indent + 1, value,
                "ci.action.version", {"reference": value, "job": current_job},
                "github_actions_uses", {f"ci.action.version.{action_name}": value}, out,
            )
        elif key == "runs-on" and value:
            # Runner labels differ legitimately across jobs; observation only.
            _evidence(
                policy, logical, number, indent + 1, value,
                "ci.runner.label", {"label": value},
                "github_actions_runs_on", {}, out,
            )


def extract_package_json(text: str, logical: str, policy: LimitPolicy, out: list[Evidence]) -> None:
    data = load_json_strict(text, logical, policy)
    if not isinstance(data, dict):
        raise ParseError("package.json must be a JSON object", detail=logical)
    engines = data.get("engines")
    if isinstance(engines, dict):
        for tool in ("node", "npm", "python"):
            if tool in engines and isinstance(engines[tool], str):
                value = engines[tool]
                comparable = {f"runtime.{tool}.version": str(version_major(value))}
                _evidence(
                    policy, logical, locate_value_line(text, tool), 1,
                    f'"engines.{tool}": "{value}"',
                    f"runtime.{tool}.version", {"constraint": value},
                    "package_json_engines", comparable, out,
                )


def extract_version_file(text: str, logical: str, policy: LimitPolicy, out: list[Evidence]) -> None:
    extractor_map = {
        ".nvmrc": ("nvmrc", "runtime.node.version"),
        ".python-version": ("python_version", "runtime.python.version"),
    }
    extractor, fact = extractor_map[logical]
    for number, line in iter_lines(text, policy, logical):
        stripped = line.strip().rstrip("\r")
        if not stripped or stripped.startswith("#"):
            continue
        major = version_major(stripped)
        comparable = {fact: major} if major else {}
        _evidence(
            policy, logical, number, 1, stripped,
            fact, {"value": stripped}, extractor, comparable, out,
        )
        break


def extract_tool_versions(text: str, logical: str, policy: LimitPolicy, out: list[Evidence]) -> None:
    for number, line in iter_lines(text, policy, logical):
        parts = line.split()
        if len(parts) < 2 or line.lstrip().startswith("#"):
            continue
        tool, value = parts[0], parts[1]
        fact = f"runtime.{tool}.version"
        _evidence(
            policy, logical, number, 1, line.strip(),
            fact, {"tool": tool, "value": value},
            "tool_versions", {fact: str(version_major(value))}, out,
        )


_ENV_LINE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")


def extract_env_example(text: str, logical: str, policy: LimitPolicy, out: list[Evidence]) -> None:
    for number, line in iter_lines(text, policy, logical):
        if line.lstrip().startswith("#"):
            continue
        match = _ENV_LINE.match(line.strip())
        if not match:
            continue
        key, value = match.group(1), match.group(2)
        comparable = {f"configuration.env.default.{key}": f"{key}={value}"}
        match2 = re.fullmatch(r"(NODE|PYTHON|GO|RUBY|JAVA)_VERSION", key)
        if match2:
            major = version_major(value)
            if major:
                comparable[f"runtime.{match2.group(1).lower()}.version"] = major
        _evidence(
            policy, logical, number, 1, line.strip(),
            "configuration.env.default", {"key": key, "value": value},
            "env_example", comparable, out,
        )


def extract_package_lock(text: str, logical: str, policy: LimitPolicy, out: list[Evidence]) -> None:
    data = load_json_strict(text, logical, policy)
    if not isinstance(data, dict):
        raise ParseError("package-lock.json must be a JSON object", detail=logical)
    packages = data.get("packages")
    items: list[tuple[str, str]] = []
    if isinstance(packages, dict):
        for key, meta in packages.items():
            if isinstance(meta, dict) and isinstance(meta.get("version"), str):
                name = key.split("node_modules/")[-1] if "node_modules/" in key else key
                items.append((name, meta["version"]))
    elif isinstance(data.get("dependencies"), dict):
        for name, meta in data["dependencies"].items():
            if isinstance(meta, dict) and isinstance(meta.get("version"), str):
                items.append((name, meta["version"]))
    for name, version in sorted(items)[:200]:
        _evidence(
            policy, logical, locate_value_line(text, name.rsplit("/", 1)[-1]), 1,
            f'"{name}": "{version}"',
            "dependency.package.version",
            {"ecosystem": "npm", "package": name, "version": version},
            "package_lock", {f"dependency.npm.{name}.version": version}, out,
        )


def _parse_toml_package_blocks(text: str, logical: str, policy: LimitPolicy,
                               ecosystem: str, extractor: str, out: list[Evidence]) -> None:
    name = version = None
    start_line = 1
    for number, line in iter_lines(text, policy, logical):
        stripped = line.strip()
        if stripped == "[[package]]":
            if name and version:
                _evidence(
                    policy, logical, start_line, 1, f'name = "{name}" version = "{version}"',
                    "dependency.package.version",
                    {"ecosystem": ecosystem, "package": name, "version": version},
                    extractor, {f"dependency.{ecosystem}.{name}.version": version}, out,
                )
            name, version, start_line = None, None, number
            continue
        if stripped.startswith("name") and "=" in stripped:
            name = stripped.split("=", 1)[1].strip().strip('"')
        elif stripped.startswith("version") and "=" in stripped:
            version = stripped.split("=", 1)[1].strip().strip('"')
    if name and version:
        _evidence(
            policy, logical, start_line, 1, f'name = "{name}" version = "{version}"',
            "dependency.package.version",
            {"ecosystem": ecosystem, "package": name, "version": version},
            extractor, {f"dependency.{ecosystem}.{name}.version": version}, out,
        )


def extract_requirements(text: str, logical: str, policy: LimitPolicy, out: list[Evidence]) -> None:
    for number, line in iter_lines(text, policy, logical):
        stripped = line.strip()
        if "==" not in stripped or stripped.startswith("#"):
            continue
        name, version = stripped.split("==", 1)
        _evidence(
            policy, logical, number, 1, stripped,
            "dependency.package.version",
            {"ecosystem": "pypi", "package": name.strip(), "version": version.strip()},
            "requirements", {f"dependency.pypi.{name.strip()}.version": version.strip()}, out,
        )


def extract_flags(text: str, logical: str, policy: LimitPolicy, out: list[Evidence]) -> None:
    data = load_json_strict(text, logical, policy)

    def walk(node: object, prefix: str) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                path = f"{prefix}.{key}" if prefix else key
                if isinstance(value, bool) and (key in ("enabled", "disabled") or prefix.startswith("flags")):
                    _evidence(
                        policy, logical, locate_value_line(text, key), 1,
                        f'"{key}": {str(value).lower()}',
                        "configuration.feature_flag", {"key": path, "enabled": value},
                        "json_flag_default", {f"configuration.feature_flag.{path}": str(value).lower()}, out,
                    )
                else:
                    walk(value, path)
        elif isinstance(node, list):
            for item in node:
                walk(item, prefix)

    walk(data, "")


def extract_lockfile(text: str, logical: str, policy: LimitPolicy, out: list[Evidence]) -> None:
    base = logical.rsplit("/", 1)[-1]
    if base == "package-lock.json":
        extract_package_lock(text, logical, policy, out)
    elif base == "Cargo.lock":
        _parse_toml_package_blocks(text, logical, policy, "cargo", "cargo_lock", out)
    elif base == "poetry.lock":
        _parse_toml_package_blocks(text, logical, policy, "pypi", "poetry_lock", out)
    elif base.startswith("requirements") or base == "Pipfile.lock":
        if base == "Pipfile.lock":
            data = load_json_strict(text, logical, policy)
            if isinstance(data, dict):
                for section in ("default", "develop"):
                    block = data.get(section)
                    if isinstance(block, dict):
                        for name, meta in sorted(block.items()):
                            if isinstance(meta, dict) and "version" in meta:
                                value = str(meta["version"]).lstrip("=")
                                _evidence(
                                    policy, logical, locate_value_line(text, name), 1,
                                    f'"{name}": "{value}"',
                                    "dependency.package.version",
                                    {"ecosystem": "pypi", "package": name, "version": value},
                                    "pipfile_lock", {f"dependency.pypi.{name}.version": value}, out,
                                )
        else:
            extract_requirements(text, logical, policy, out)
    else:
        # yarn.lock / pnpm-lock.yaml: record the artifact itself, no package
        # identity is inferred. Documented as a deliberate v0.1 limitation.
        for number, line in iter_lines(text, policy, logical):
            if line.strip() and not line.lstrip().startswith("#"):
                _evidence(
                    policy, logical, number, 1, line.strip()[:200],
                    "dependency.lockfile.present",
                    {"file": base}, "lockfile_present", {}, out,
                )
                break


def extract_generic(text: str, logical: str, policy: LimitPolicy, out: list[Evidence]) -> None:
    # Generic file evidence is created only when a probe matches; the extractor
    # itself records a single readable-file observation with no secret content.
    _evidence(
        policy, logical, 1, 1, f"<file:{logical}:{len(text)} chars>",
        "generic.file.present", {"size": len(text)}, "generic_file", {}, out,
    )


_DISPATCH = [
    (lambda p: p == "Dockerfile" or p.startswith("Dockerfile."), extract_dockerfile),
    (lambda p: p.startswith(".github/workflows/") and p.endswith((".yml", ".yaml")), extract_workflow),
    (lambda p: p == "package.json", extract_package_json),
    (lambda p: p in (".nvmrc", ".python-version"), extract_version_file),
    (lambda p: p == ".tool-versions", extract_tool_versions),
    (lambda p: p in (".env.example", ".env.sample", ".env.dist"), extract_env_example),
    (lambda p: p.endswith(".lock") or p.endswith("-lock.json") or p.startswith("requirements"), extract_lockfile),
    (lambda p: p.startswith("config") and p.endswith(".json") or p.startswith("flags") and p.endswith(".json"), extract_flags),
]


def extract_one(logical: str, text: str, policy: LimitPolicy, out: list[Evidence]) -> None:
    matched = False
    for predicate, fn in _DISPATCH:
        if predicate(logical):
            matched = True
            fn(text, logical, policy, out)
    if not matched:
        extract_generic(text, logical, policy, out)


def scan(root: Root, policy: LimitPolicy, extra_paths: Optional[list[str]] = None,
         include_globs: Optional[list[str]] = None,
         exclude_globs: Optional[list[str]] = None) -> tuple[ScanResult, ArtifactStore]:
    """Scan allow-listed artifacts plus explicit probe targets.

    Globs filter which discovered files are actually read; explicit probe
    targets are always read because a probe cannot be evaluated without them.
    """
    from fnmatch import fnmatch

    result = ScanResult(policy=policy)
    store = ArtifactStore(root, policy)
    paths, result.unsupported = walk_artifacts(root, policy)
    if include_globs:
        paths = [p for p in paths if any(fnmatch(p.text, g) for g in include_globs)]
    if exclude_globs:
        paths = [p for p in paths if not any(fnmatch(p.text, g) for g in exclude_globs)]

    wanted = {p.text for p in paths}
    for raw in extra_paths or ():
        try:
            logical = LogicalPath.parse(raw, policy)
        except Exception:
            continue  # manifest validation reports this separately
        if not raw.startswith("/") and logical.text not in wanted:
            from .redact import is_sensitive_path

            if not is_sensitive_path(logical.text):
                wanted.add(logical.text)
                paths.append(logical)

    for logical in sorted(paths, key=lambda p: p.text):
        try:
            text = store.get_text(logical)
        except (ResourceError, ContainmentError):
            raise
        except Exception as exc:
            result.parse_errors.append(
                {"path": logical.text, "category": getattr(exc, "category", "internal"),
                 "message": str(exc)}
            )
            continue
        if text is None:
            continue
        result.files_scanned += 1
        try:
            extract_one(logical.text, text, policy, result.evidence)
        except (ResourceError, ContainmentError):
            raise
        except Exception as exc:
            result.parse_errors.append(
                {"path": logical.text, "category": getattr(exc, "category", "internal"),
                 "message": str(exc)}
            )
    result.missing = sorted(store.missing)
    result.evidence.sort(key=lambda e: (e.source_path, e.line, e.extractor, e.raw))
    return result, store
