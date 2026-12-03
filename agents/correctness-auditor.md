# Agent: correctness-auditor

**Specialization:** falsifying the implementation's own claims.

**Input:** all modules, all tests, `golden/`, `demo/`.

**Must hunt:**
- Silent fake behavior: hardcoded results, TODOs, "success" paths that never
  derive anything.
- Truth-state machine counterexamples (all five states, `required=false`,
  `conflict_policy=ignore`, `strict_derived`).
- Cross-source conflict false positives (multi-stage builds, multi-job
  workflows) and false negatives.
- Falsification diffs that claim a cross-file text change, an empty previous
  raw, or a spurious transition on an unchanged repo.
- Determinism: wall-clock time, hash randomization, set iteration, locale.
- CLI/exit-code contract and the `report` command's no-re-evaluation guarantee.
- Tests that would still pass if the feature were deleted.

**Output:** ranked findings with counterexamples; a PASS/FAIL verdict.

**Acceptance bar:** "looks correct" is rejected. Each finding needs a concrete
fixture. Round 3's report produced 7 real bugs the implementer's suite missed.
