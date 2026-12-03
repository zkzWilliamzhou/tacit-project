# Brainstorming & self-grilling record

Method used: the `brainstorming` skill (obra/superpowers), `grill-me` /
`grilling` (Matt Pocock), `scientific-critical-thinking`, and a deliberately
adversarial "manager" pass. The point of this file is to show the questions
that could have killed the idea, and what the answers actually changed.

## The one-sentence idea

> A versioned ledger of the facts a repository believes about itself, with a
> falsification diff when a commit breaks one of them.

## Deep-thinking: what is the real pain?

Not "configuration is messy". The real pain is **asymmetric visibility**:
when five files agree, nobody looks; when one drifts, the failure surfaces in a
different place and at a different time than the edit. Debugging cost is paid
by whoever is on call, not by whoever bumped the image. A tool that only says
"these two files disagree" is a diff. A tool that says "yesterday this was
*verified*, today it is *falsified*, here is the exact probe and line that
changed, and here is why CI now fails" is a memory.

That distinction — **state over time**, not just a snapshot — is the load-bearing
decision. Everything else (offline, stdlib-only, no execution, deterministic)
follows from "this will run in CI on untrusted pull requests".

## Grilling: questions I asked myself, and what they changed

**Q1. Isn't this just Renovate / Dependabot with extra steps?**
No: those tools *propose* version changes. They do not record whether the
repository's own artifacts still agree with each other. But the question forced
a boundary: `tacit` must never edit files, only observe. Hence `--apply` writes
only the state file, never the repository.

**Q2. Isn't this just a policy linter (OPA/Conftest/Checkov) with a prettier report?**
A linter answers "does rule R hold right now?". `tacit` answers "did the
repository's belief change since the last run, and which file:line caused it?".
To make that non-trivial, I required three things a linter cannot supply
without being rebuilt: automatic derivation, automatic cross-source conflict
grouping, and persisted falsification diffs. Round 5 of the review log is
exactly the audit that caught me shipping only *drafts* instead of a runnable
derived manifest — the honest answer to Q2 was initially "yes, too close to a
linter", and `tacit/draft.py` + `--emit-manifest` was the fix.

**Q3. "Does not exist in the world already" — can you actually claim that?**
No, and I should not. [PRIOR_ART.md](PRIOR_ART.md) surveys the adjacent
categories and states only: *no identical tool found in the surveyed sources*.
The defensible claim is a specific combination, not global novelty.

**Q4. Can you honestly promise 105k GitHub stars?**
No. Star count is an outcome of distribution, timing, and community work, not
a function of the program. Shipping a feature because it might go viral would
make the tool worse. [GROWTH.md](GROWTH.md) separates the popularity target
from the technical deliverable and lists what would actually earn adoption.

**Q5. What if a user-authored regex hangs CI forever?**
Python's `re` has no timeout. Threads, signals and subprocesses are all
unappealing in a deterministic offline tool. So I inverted the problem: make
catastrophic patterns *unrepresentable*. Static lint rejects nested
quantifiers, quantified alternation, adjacent quantified atoms, lookarounds,
backreferences, inline flags and unbounded repeats; inputs and pattern lengths
are capped; flags come from an allowlist mapped through an explicit dict (no
`getattr`). Round 4 hardened the supply-chain proof after an auditor found
that string-based attribute lookup could hide behind a name-only AST check.

**Q6. What if the tool itself executes the repository it scans?**
It must not. The manifest is data with a closed schema: keys like `command`,
`script`, `exec`, `url`, `plugin` are rejected. No `import`, no `eval`, no
shell, no network, no YAML parser that can construct objects. Every file is
opened `O_NOFOLLOW` after ancestor `lstat` checks. `tools/prove_stdlib.py`
mechanically proves the import/name/attribute claims from the AST.

**Q7. What about secrets in `.env` or CI logs?**
Default exclude-list for sensitive paths; high-confidence signature redaction
with stable tokens; every renderer calls one sanitizer; state file is `0600`.
An auditor still found that the *count* of redactions was invisible in the text
renderer — fixed by adding an explicit `REDACTED` notice to all four formats.

**Q8. Won't multi-stage Dockerfiles and multi-job workflows produce constant
false alarms?**
They would. Round 6 built exactly that fixture (two jobs, `node:20` and
`node:22`) and got a spurious conflict. Fix: key base-image / action facts per
stage and per occurrence; in multi-job workflows scope the shared runtime fact
by job, while single-job workflows stay globally comparable with the
Dockerfile. Legitimate heterogeneity is not a disagreement.

**Q9. What does `UNKNOWN` actually mean?**
Evidence was absent or unreadable under the declared grammar — not "user
should decide". All-UNKNOWN → `unknown`; any FAIL → `falsified`; any UNKNOWN
mixed with PASS → `checked`; PASS count ≥ `evidence_min_count` → `verified`.
A missing file is never a silent FAIL.

**Q10. Why not just store the last report in git?**
Because the state must be append-only across CLI invocations, tamper-evident,
private, and independent of whether the user commits artifacts. Hence a
checksummed envelope written atomically with `0600`, with a bounded event
history and a stable run id derived from content — not from wall-clock time.

**Q11. What is the smallest honest v0.1?**
Eleven declarative probe types, six artifact families, four output formats,
four exit codes, one state machine. Anything I could not implement well
(`derived_assumptions`, nested inheritance, automatic remediation, full YAML,
full lockfile decoding) is explicitly rejected or documented in
[SPEC_GAPS.md](SPEC_GAPS.md) rather than faked.

**Q12. How do you know the architecture pass did not change behavior?**
Four golden transcripts (text/json/junit/sarif) plus the full unittest suite
plus the state/exit-code contract. The `display.py` deepening was accepted
only because all of them stayed byte-identical. See
[ARCHITECTURE_REVIEW.html](ARCHITECTURE_REVIEW.html).

## Approaches considered and rejected

| Approach | Why rejected |
|---|---|
| Browser extension / dashboard | Not CI-native; needs a server; loses offline determinism |
| "AI reads your repo and guesses drift" | Non-reproducible, cannot be a CI gate, weak lineage |
| Git hook that rewrites files | Violates the read-only boundary; destructive |
| Yet another YAML policy language | Redundant with existing linters; no truth-state memory |
| Full YAML/TOML parser dependency | Supply-chain surface, alias bombs, breaks stdlib-only promise |

## The decision

Build the ledger. Keep it offline, deterministic, dependency-free, and
ruthlessly honest about what it does not do. Make the falsification diff the
headline output, because that is the moment a developer's afternoon is saved.
