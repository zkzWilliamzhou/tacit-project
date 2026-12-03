# Spec vs implementation — honest gap register

This file exists because Round 5's product-honesty audit found 13 places where
an earlier draft of the spec over-promised. Each gap is either **fixed**,
**deliberately rejected**, or **documented as a v0.1 limit**. Nothing is
silently ignored.

| # | Gap | Status | Reality in v0.1 |
|---|---|---|---|
| 1 | "Automatic derivation emits a runnable manifest" | **FIXED** | `tacit/draft.py` + `scan --emit-manifest` produce a `validate_manifest`-checked manifest with concrete probes and automatic agreement assumptions. `scan --format json` also includes `proposed_manifest`. The human-readable `drafts` list remains for browsing. |
| 2 | `derived_assumptions` / nested inheritance | **REJECTED LOUDLY** | `validate_manifest` raises `schema_error` if the field is non-empty, rather than ignoring it. |
| 3 | Suppression / owner / expiry | **FIXED** | `owner`, `suppressed`, `suppress_reason`, `expires_at` are schema fields. A suppression requires a reason, downgrades conflicts to `ignore`, marks `active=false`, and an expired waiver restores the gate. `owner` is reported but not used for routing. |
| 4 | `conflict_policy=ignore` | **FIXED** | Explicitly excluded from the blocking set; `strict-derived` never overrides `ignore`. |
| 5 | `required=false` exit behavior | **FIXED** | Optional assumptions cannot fail CI, and a malformed target of an optional probe becomes `UNKNOWN` + a warning instead of a global input error. |
| 6 | `workflow_pin` job targeting | **FIXED** | Workflow extraction tracks the enclosing job; `target.job` filters candidates. Multi-job runtime facts are job-scoped to avoid false conflicts. |
| 7 | `evidence_min_count` semantics | **DOCUMENTED** | Counts **PASS** probes, not evidence rows. All UNKNOWN → `unknown`; any FAIL → `falsified`; mixed UNKNOWN+PASS → `checked`; PASS ≥ threshold → `verified`. |
| 8 | `commit` field | **DOCUMENTED** | Always `null`. The tool is offline and never shells out to `git`. Wrap it in CI if you need a commit id. |
| 9 | `baseline` semantics | **DOCUMENTED** | `--baseline` replaces the state file used to **read** prior truth states; `--state` is still where `--apply` writes. This supports ephemeral CI checkouts. |
| 10 | `flag_default` namespace rules | **DOCUMENTED** | A JSON boolean is treated as a flag when the key is `enabled`/`disabled`, or when its parent path starts with `flags`. Its fact key is the dotted path. |
| 11 | `strict_derived` | **DOCUMENTED** | Promotes `warn` conflicts to `block`. It does not override `ignore`, does not enable new probe types, and does not change manifest validation (unknown top-level fields are always rejected). |
| 12 | `scan` / `history` format support | **DOCUMENTED** | Both support `text` and `json`. JUnit/SARIF have no meaningful shape for an evidence scan or an event log; `--format` choices enforce this rather than emitting empty documents. `report` supports all four. |
| 13 | `min-confidence` | **DOCUMENTED** | Only `high` is accepted. Low-confidence heuristics were cut instead of shipped as noise. |
| 14 | `yarn.lock` / `pnpm-lock.yaml` decoding | **V0.1 LIMIT** | Recorded as `dependency.lockfile.present`; package identities are not decoded. `package-lock.json`, `Cargo.lock`, `poetry.lock`, `Pipfile.lock` and `requirements*.txt` are decoded. |
| 15 | Full YAML | **V0.1 LIMIT** | Conservative line-oriented reader. Anchors, aliases, merge keys, tags, tab indentation and block scalars are rejected with a warning. |
| 16 | Automatic remediation | **OUT OF SCOPE** | `tacit` never edits the repository. It reports and gates. |
| 17 | 105k GitHub stars | **NOT A DELIVERABLE** | See [GROWTH.md](GROWTH.md). |
| 18 | Corrupt state → `unknown` (early security checklist) | **INTENTIONALLY STRICTER** | Shipped behavior is `StateCorruptError` → exit 3. Continuing with untrusted history would fabricate a run; fail-closed wins over graceful degradation. See [RESEARCH_INDEX.md](RESEARCH_INDEX.md). |
| 19 | Evidence-addressed assumption graph / full lockfile decoding (early spec) | **V0.1 SUBSET** | Six artifact families, 11 probe types, four output formats. `yarn.lock`/`pnpm-lock.yaml` record presence only. Full graph edges are not built. |

## Behavior contract

The four files in `golden/` freeze the externally visible output of a
falsification run (text, JSON, JUnit, SARIF), including the `run_id`, summary
counts, conflict ids, and the exact wording of the falsification diff. The
architecture pass in Round 8 had to keep them byte-identical; it did.
