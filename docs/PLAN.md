# Build plan

Owner: the manager agent (strict gate). Specialists: see [../agents/](../agents/).
This plan was written *before* implementation and amended only by recorded
review findings (see [REVIEW_LOG.md](REVIEW_LOG.md)).

## Phase 0 — Methods and constraints

- Vendor real skills from five public GitHub repositories into `skills/`.
  Record provenance. Use the brainstorming / grilling / verification /
  code-review / TDD / architecture methods as working discipline.
- Hard constraints, agreed up front:
  - Python 3.10 standard library only, zero runtime dependencies.
  - Fully offline; no network, no subprocess, no `eval`, no shell.
  - Deterministic by default; no implicit wall-clock time.
  - Repository content is data: never imported, executed, or interpolated.
  - Read-only by default; any write requires an explicit `--apply` /
    `--emit-manifest` / `--out`.
  - Public exit-code contract: 0 / 1 / 2 / 3.

## Phase 1 — Product definition

- Pick one pain with asymmetric visibility: hidden cross-artifact assumptions
  drifting silently.
- Define three irreducible capabilities that a policy linter cannot supply
  (automatic derivation, automatic conflict detection, persisted falsification
  history). Anything less is out of scope.
- Write the honest prior-art survey and the self-grilling record.

## Phase 2 — Design

- Single path validator (`LogicalPath` + `Root` + `authorize`).
- Single resource policy object with independent fail-closed limits.
- Closed, versioned manifest schema; eleven declarative probe types.
- One normalizer per artifact family, each emitting `file:line` lineage.
- Truth-state machine with exactly five states.
- Checksummed, atomic, private state envelope.
- Four output formats with per-sink encoding.

## Phase 3 — Implementation (TDD-first where it matters)

1. `errors.py`, `limits.py`, `redact.py`, `regexsafe.py` (safety primitives).
2. `paths.py`, `io_safe.py` (containment).
3. `artifacts.py` (deterministic extractors).
4. `manifest.py`, `probes.py`, `conflicts.py`.
5. `state.py`, `assess.py` (orchestration + memory).
6. `render.py`, `cli.py` (six subcommands).
7. `draft.py` (automatic derivation — added after Round 5).
8. `display.py` (architecture deepening — added in Round 8).

## Phase 4 — Verification scaffolding

- `tests/` with real fixtures, not mocks of the module under test.
- `tools/prove_stdlib.py`: AST-based supply-chain proof.
- `golden/`: four byte-for-byte characterization transcripts.
- `scripts/verify.sh`: one-shot proof + suite + golden + end-to-end demo.

## Phase 5 — Nine adversarial review rounds

Each round: independent audit → concrete findings with file:line → fixes →
fresh verification evidence. Low-quality, missing, or faked work is rejected
and redone. No round may end on an unverified "should pass".

Detailed record: [REVIEW_LOG.md](REVIEW_LOG.md).

## Phase 6 — Architecture deepening (behavior-preserving)

- Run the `improve-codebase-architecture` method: explore, produce an HTML
  candidate report, grill the candidates, pick one.
- Hard gate: **no function may change**. Evidence required: all golden
  transcripts byte-identical, full suite green, exit codes unchanged, state
  bytes unchanged.
- Implemented: concentrate the five output encoders into `tacit/display.py`.

## Phase 7 — Release

- README, SECURITY, SPEC_GAPS, GROWTH, architecture HTML, agent charters,
  skill provenance, self-hosted CI example, MIT license, packaging metadata.
- Final verification, then package the entire deliverable as a zip.

## Definition of done

- `tools/prove_stdlib.py` → PASS.
- `python3 -m unittest discover -s tests` → 0 failures.
- Golden transcripts → byte-identical.
- End-to-end before/after demo → exit 1 with a real falsification diff.
- `bash scripts/verify.sh` → ALL CHECKS PASSED.
- Zip delivered.
