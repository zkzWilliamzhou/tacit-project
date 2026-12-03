# Adversarial review log — 9 rounds

The user required **over 8 rounds** of bug and unsafe-part examination, with
revisions and optimization after each. Nine rounds were executed. Every round
ends with fresh verification evidence, not an assertion.

Verification commands used throughout:

```bash
python3 -m compileall -q tacit
python3 tools/prove_stdlib.py
python3 -m unittest discover -s tests -v
python3 -m unittest tests.test_outputs.GoldenTranscriptTests -v
bash scripts/verify.sh
```

---

## Round 1 — First full-suite run (implementer self-check)

**Scope:** all modules, 93 tests, real filesystem fixtures.

**Findings (11):**
- `test_run_1` hit the command timeout while a catastrophic regex was still
  reachable — the ReDoS lint was incomplete.
- `yaml_tab_indentation_rejected` failed: tab detection only inspected the
  pure-space prefix, so a leading tab went unnoticed.
- `file_contains` returned FAIL instead of UNKNOWN for an absent file because
  the test helper reused a directory; the underlying cause was test isolation,
  but it exposed that missing-file handling needed an explicit assertion.
- `package-lock.json` was routed to the generic extractor, so
  `lockfile_version` returned UNKNOWN on a valid lockfile.
- `cross_source_agreement` returned FAIL with only one source because stale
  fixture files persisted between `_run` calls.
- argparse errors raised `SystemExit` from inside `main()` and escaped as
  uncaught exceptions (4 ERROR cases).
- Symlink test could not replace an existing `Dockerfile`.
- A conflict-source assertion checked for a literal colon in a path rather
  than real lineage.
- Text renderer expected `package.json:4` but the one-line fixture is line 1.
- The `REDACTED` marker was absent from text output even when a secret was
  redacted.
- Falsification diff listed a cross-source probe's re-anchored evidence as a
  content change ("changed from NODE_VERSION=20 to FROM node:22-alpine").

**Fixes:** extended regex lint (`_QUANTIFIED_ALTERNATION`,
`_ADJACENT_QUANTIFIED`); tab detection via `re.match(r"[ \t]*")`; dispatch
`*-lock.json` to `extract_lockfile`; catch `SystemExit` in `main()` and map to
exit 2; real `--version` flag; REDACTED notice in text/JUnit/SARIF plus a
`sanitization` section in JSON; `content_change` classification; test
isolation and honest assertions.

**Verification:** `test_run_3.log` → `Ran 93 tests ... OK (skipped=1)`.

---

## Round 2 — Golden characterization

**Scope:** capture four output transcripts before any further change.

**Finding:** replay differed only in `started_at` — capture used
`TACIT_NOW=2026-11-10T09:14:02Z`, replay used the deterministic epoch.

**Fix:** replay under the same explicit clock; `golden/README.md` records the
clock and path normalization.

**Verification:** `test_O25_golden_transcripts_are_byte_identical ... ok`.

---

## Round 3 — Independent correctness audit

**Scope:** truth-state machine, all 11 probes, conflict grouping,
falsification diff, determinism, CLI contract, test-suite strength.

**Findings (7, ranked):**
- BLOCKER: `report --exit-code 7` on an incomplete JSON report produced an
  internal `KeyError` → exit 3.
- BLOCKER: `render_text` assumed nested fields that `cmd_report` never
  validated.
- MAJOR: a malformed file caused exit 2 even when every dependent assumption
  had `required=false`.
- MAJOR: `_diff_snapshots` reported `'' → 'text'` as a content change.
- MAJOR: `_reason_for` could claim "file changed from X to Y" when X and Y
  came from different artifacts.
- MINOR: `cmd_report` overwrote the original `tacit` version.
- MINOR: `init --apply` accepted a partially existing (manifest, state) pair.

**Fixes:** `_normalize_report()` with explicit nested validation and defaults
(incomplete input is now a typed exit 2); `gating_paths` scope for parse
errors; `content_change` flag (both observations non-empty, same artifact) and
an anchor-move branch in the reason; preserve original version metadata;
`init` refuses any partially existing pair without `--force`.

**Regression tests:** R06, R07, R09, R12, R13, R15, R17.

---

## Round 4 — Independent security audit

**Scope:** containment, secret leakage, ReDoS, output injection, state
integrity, resource limits, supply chain, CLI write paths.

**Findings:**
- Unicode compatibility characters (U+FF0E, U+FF0F, U+2024…) could change a
  path's structure on normalizing filesystems.
- SARIF `_uri` had to be checked against query/fragment injection; the
  conservative encoder was confirmed to encode `;=&?#`, and is now pinned by
  a direct unit test.
- `tools/prove_stdlib.py` missed `getattr(x, "system")`-style string-based
  lookups because it only flagged `ast.Call` with a `Name` function.
- `--out` / `--state` / `--input` are CLI-supplied paths and are deliberately
  *not* rooted. This is an explicit, documented boundary: they are the user's
  own choices, opened with `O_NOFOLLOW` and size-bounded. See SECURITY.md.
- `report`/state checksum, duplicate keys, NaN, permissions `0600`, and
  fail-closed limits were re-verified and found sound.

**Fixes:** NFKC structure check in `LogicalPath.parse`; replace the dynamic
`getattr(re, name)` flag lookup with an explicit `_FLAG_VALUES` dict; harden
the AST proof with `SAFE_LOOKUP_TARGETS`, literal-target validation and an
`unicodedata` allowlist entry.

**Verification:** `prove_stdlib.py PASS` over 17 modules; full suite OK;
new test R11.

---

## Round 5 — Product-honesty & architecture audit

**Scope:** do the three claimed capabilities actually exist? Spec vs code.

**Findings (13 spec gaps).** The sharpest ones:
- `scan` emitted only human-readable *drafts*, not a runnable manifest — the
  "automatic derivation" claim was too close to a linter wrapper. **This was
  the round's FAIL verdict.**
- `suppression`, `owner`, `expires_at` were not implemented.
- `workflow_pin` ignored `target.job`.
- `required=false` and `conflict_policy=ignore` did not reliably gate CI.
- `init`/`report` robustness gaps; `commit` always null; `baseline`
  semantics undocumented; `derived_assumptions`, `min-confidence`,
  `scan/history --format` limits undocumented.

**Fixes:** new `tacit/draft.py` compiles observed evidence into a
schema-validated, immediately runnable manifest; `scan --emit-manifest`
writes it, `scan --format json` includes it; automatic agreement assumptions
are generated per shared fact (one per fact, not duplicated per group);
suppression + expiry + reason validation; job-aware workflow extraction and
probe targeting; `active` flag on every assumption; `ignore` and suppressed
conflicts cannot gate CI; `--emit-manifest` derivation is validated through
`validate_manifest` before being offered.

**Deliberately not implemented (documented, not faked):** see SPEC_GAPS.md.

**Verification:** derived manifest end-to-end test R02; 6 assumptions / 8
probes on the demo fixture; a single automatic conflict on the Node bump.

---

## Round 6 — Regression hunt on the new fixes

**Scope:** 17 new characterization tests, one per Round 3–5 finding.

**Findings (4 real failures):**
- Derived manifests emitted duplicate `probe.agreement.runtime.node.version`
  ids across fact groups → schema error exit 2.
- The same agreement probe was duplicated inside several assumptions,
  producing 2+ falsifications for one change.
- Multi-job workflows produced a spurious `runtime.node.version` conflict
  (`node:20` in job `first` vs `node:22` in job `second`).
- An "expired" suppression did not expire because the deterministic default
  clock is 1970; the test needed an explicit post-expiry `TACIT_NOW`.
- Optional assumption + malformed JSON target still exited 2 because probe
  evaluation let `ParseError` escape.

**Fixes:** global `unique()` id allocator in `draft.py`; one dedicated
agreement assumption per shared fact; job-scoped runtime facts in multi-job
workflows while single-job workflows stay globally comparable; typed
`ProbeResult(UNKNOWN)` fallback for optional probe parse failures, with the
error still recorded in `warnings`; hard failure retained for gating probes.

**Verification:** `Ran 17 tests ... OK`.

---

## Round 7 — Functional baseline freeze

**Scope:** lock down external behavior before the architecture pass.

**Action:** re-capture `golden/` once, after all functional changes from
Rounds 3–6. Reason recorded: the workflow `job` field, suppression metadata,
`sanitization`, and warning shape are intentional schema additions, not
accidental drift. From this point on, golden is a **contract**, not a
snapshot to refresh.

**Verification:** `Ran 110 tests ... OK`; golden 4 files re-captured;
`GoldenTranscriptTests ... ok`; `prove_stdlib.py PASS`.

---

## Round 8 — `improve-codebase-architecture` deepening

**Scope:** deletion test, module depth, seams, locality, testability. HTML
candidate report: [ARCHITECTURE_REVIEW.html](ARCHITECTURE_REVIEW.html).

**Top recommendation implemented:** concentrate the five thin output
encoders (`_s`, `_xml_text`, `_xml_attr`, `_cdata`, `_uri`) that were
scattered at the top of `render.py` and whose sanitization actually lived in
`redact.py` into one deep module, `tacit/display.py`, with a narrow five-function
interface. Deleted dead code `_fmt_value`.

**Behavior-preservation gate (all required, all met):**
- four golden transcripts byte-identical;
- full suite green;
- exit codes 0/1/2/3 unchanged;
- state file bytes unchanged;
- `prove_stdlib.py PASS` (18 modules).

**New seam tests:** `tests/test_display.py` (7 direct tests) pin redaction,
XML escaping, CDATA splitting, URI encoding and idempotence.

---

## Round 9 — Final acceptance

**Scope:** release docs, self-hosted CI example, packaging metadata, one-shot
verification script, final zip.

**Checks:** `python3 -m compileall -q tacit`; `tools/prove_stdlib.py`;
`python3 -m unittest discover -s tests`; golden replay;
`bash scripts/verify.sh` end-to-end baseline → falsification; zip contents
reviewed.

**Verdict:** recorded at the end of this file after the final run.

---

## Summary

| Round | Focus | Verdict |
|---|---|---|
| 1 | First suite / ReDoS / argparse / redaction | FAIL → fixed → OK |
| 2 | Golden characterization | FAIL → fixed → OK |
| 3 | Correctness audit (7 findings) | FAIL → fixed → OK |
| 4 | Security audit (Unicode, AST proof, URI) | FAIL → fixed → OK |
| 5 | Product honesty (13 gaps) | FAIL → derivation shipped → OK |
| 6 | Regression hunt (4 new failures) | FAIL → fixed → OK |
| 7 | Baseline freeze | PASS |
| 8 | Behavior-preserving architecture deepening | PASS |
| 9 | Final acceptance | PASS |

**Final verdict (Round 9):** PASS — see the verification output shipped in
`VERIFICATION.txt` alongside this log.
