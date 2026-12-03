# Workflow & the strict manager gate

```mermaid
flowchart LR
    A[Phase 0: vendor skills] --> B[Phase 1: product definition]
    B --> C[Phase 2: design]
    C --> D[Phase 3: implementation]
    D --> E[Phase 4: test + golden + AST proof]
    E --> F[Phase 5: 9 adversarial review rounds]
    F -->|finding| G[Fix + fresh evidence]
    G --> F
    F -->|all rounds pass| H[Phase 6: behavior-preserving deepening]
    H -->|golden byte-identical| I[Phase 7: docs + zip]
    H -->|any byte differs| G
```

## Agent topology

The manager (this build) assigns one narrow job to each specialist and does
**not** accept a specialist's self-report as evidence. Full charters live in
[../agents/](../agents/).

| Agent | Owns | Deliverable |
|---|---|---|
| product-strategist | The pain, the three irreducible capabilities | one-sentence thesis + rejection list |
| prior-art-researcher | Adjacent categories, honest novelty claim | PRIOR_ART.md |
| security-auditor | Containment, redaction, ReDoS, injection, state integrity | findings with reproductions |
| correctness-auditor | State machine, probes, diff, determinism, exit codes | findings with counterexamples |
| test-engineer | Real fixtures, golden transcripts, regression tests | green suite + byte-identical golden |
| architecture-reviewer | Deletion test, deepening candidates, HTML report | candidates + behavior contract |
| release-manager | Docs, CI example, packaging, final zip | verifiable release artifact |

## The manager's rules (enforced, not aspirational)

1. **Evidence before assertions.** A round is complete only when the verification
   command was run in that round, its full output was read, and the exit code
   was checked. "Should pass", "looks fine", and "the agent said success" are
   rejected.
2. **Independent distrust.** A specialist's conclusion is re-run by the
   manager. Round 3's auditors found real bugs that the implementer's own suite
   had missed; Round 6's new regression tests found four more the auditors'
   suggested fixes had introduced.
3. **Rejection criteria.** Any of the following sends work back:
   - a hardcoded or fabricated result where real derivation was claimed;
   - a missing part of the requested scope;
   - a claim of global novelty without a survey;
   - a test that would still pass if the feature were deleted;
   - a fix that changes behavior in the architecture phase;
   - an unverified completion claim.
4. **Rework loop.** Findings are fixed, new regression tests are written for
   each fix, and the *whole* suite is re-run — not just the affected test.
5. **Behavior freeze.** During Phase 6, no external behavior may change. The
   golden transcripts are the contract, not a snapshot to regenerate casually.
   Golden was re-captured exactly once, at the end of Phase 5, and the reason
   is recorded in REVIEW_LOG.md.
6. **Honesty over polish.** Unimplemented spec items are documented in
   SPEC_GAPS.md and, where possible, rejected loudly by the schema. Star counts
   are never promised.

## Review round protocol

For each round: scope → independent audit → severity-ranked findings →
concrete reproduction → fix → new regression test(s) → full verification →
verdict (PASS/FAIL) → log entry. Nine rounds were executed; see
[REVIEW_LOG.md](REVIEW_LOG.md).
