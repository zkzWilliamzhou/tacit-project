# Research archive — status note

`docs/research/` holds four long-form research documents produced during the
earliest brainstorming phase, before a single line of `tacit/` existed:

| File | What it is |
|---|---|
| `product_spec.md` | The original 60 KB product specification and "not a policy linter" argument |
| `prior_art_research.md` | Six-candidate novelty landscape with primary-source method notes |
| `adversarial_acceptance.md` | Independent QA inquisitor operations manual / acceptance gate |
| `security_checklist.md` | Eight-round security and robustness review gate |

**Read them as historical design input, not as the current contract.** Three
things changed between those drafts and the shipped v0.1:

1. **Name.** The drafts use `AssumptionLedger`. The shipped tool is `tacit`.
2. **Novelty wording.** The draft says "GENUINELY UNDERSERVED". The shipped
   claim in [PRIOR_ART.md](PRIOR_ART.md) is the narrower, defensible
   "no identical tool found in the surveyed sources".
3. **Scope.** The drafts specify a larger system (evidence-addressed graphs,
   full lockfile decoding, DTD/entity defenses, acceptance scoring). v0.1
   implements a deliberate subset. Every deliberate reduction is recorded in
   [SPEC_GAPS.md](SPEC_GAPS.md); unimplemented schema fields are rejected
   loudly rather than ignored.

One deliberate divergence worth calling out: the security checklist proposed
that a corrupt state file should "downgrade the run to unknown". The shipped
implementation is **stricter** — `load_state` raises `StateCorruptError` and
the CLI exits 3, because silently continuing with untrusted history would
violate the "no fabricated run" rule. See [SECURITY.md](SECURITY.md).

The documents are kept because they show the questions that shaped the build,
including requirements that were consciously cut. Deleting them would make the
final scope look more arbitrary than it is.
