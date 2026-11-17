# Module architecture

Clean DAG — no circular imports. Arrows point from dependant to dependency.

```text
cli.py ──────────────► assess.py ──► artifacts.py ──► paths.py ──► limits.py
   │                       │              │               │            └► errors.py
   │                       │              │               └► redact.py
   │                       │              └► regexsafe.py
   │                       ├► manifest.py ──► paths.py
   │                       ├► probes.py ────► artifacts.py, regexsafe.py
   │                       ├► conflicts.py ─► artifacts.py, manifest.py
   │                       └► state.py ─────► io_safe.py
   ├► render.py ──► display.py ──► redact.py
   ├► draft.py ───► artifacts.py, manifest.py (validation of output)
   └► io_safe.py ──► paths.py (decode_bytes)
```

## Module responsibilities (deep modules only)

| Module | Owns | Interface |
|---|---|---|
| `paths.py` | The *only* path validator and safe reader | `LogicalPath`, `Root`, `authorize`, `safe_open_fd`, `walk_artifacts`, `ArtifactStore` |
| `limits.py` | All independent resource bounds | `LimitPolicy` |
| `redact.py` | Secret tokens + control-character sanitization | `redact_text`, `redact_mapping`, `safe_display`, `is_sensitive_path` |
| `regexsafe.py` | The unrepresentable-by-construction regex grammar | `lint_pattern`, `resolve_flags`, `safe_compile`, `safe_search` |
| `display.py` | Every per-sink output encoding rule | `text`, `xml_text`, `xml_attr`, `cdata`, `uri` |
| `artifacts.py` | Deterministic artifact → fact extraction with lineage | `scan`, `Evidence`, `ScanResult` |
| `manifest.py` | Closed, versioned input schema | `validate_manifest`, `read_manifest`, `Assumption`, `Probe` |
| `probes.py` | 11 pure declarative evaluators, PASS/FAIL/UNKNOWN | `evaluate`, `ProbeResult` |
| `conflicts.py` | Automatic cross-source disagreement grouping | `detect_conflicts`, `Conflict` |
| `state.py` | Canonical, checksummed, atomic, private persistence | `load_state`, `save_state`, `record_run`, `now_iso` |
| `assess.py` | Orchestration, truth-state machine, falsification diff | `assess`, `Assessment` |
| `render.py` | Four output renderers | `render`, `render_history` |
| `draft.py` | Evidence → runnable manifest compilation | `build_manifest` |
| `cli.py` | Six subcommands, exit-code contract | `main` |

## Key invariants

1. No module concatenates a raw repository string with the root.
2. No module executes, imports, or evaluates repository content.
3. Every untrusted string entering a report passes through `display` →
   `safe_display`.
4. Every filesystem effect on repository content goes through `safe_open_fd`.
5. Every bound comes from the single `LimitPolicy` instance created in `main`.
6. `assess()` is pure with respect to the repository; the only mutation is the
   optional state write.
7. All externally visible bytes are frozen by `golden/`.

## Glossary (v0.1)

- **fact** — a normalized, comparable key such as `runtime.node.version`.
- **evidence** — one observed artifact location (`source_path`, `line`, `raw`,
  `extractor`) asserting one or more facts.
- **assumption** — a human- or scan-authored claim with probes, severity,
  owner, and a conflict policy.
- **probe** — one of 11 declarative checks yielding PASS / FAIL / UNKNOWN.
- **conflict** — ≥2 evidence items asserting different values for the same
  fact, with a stable id.
- **truth state** — `documented | checked | verified | falsified | unknown`.
- **falsification diff** — the structured previous→current evidence comparison
  attached to a `verified → falsified` transition.
