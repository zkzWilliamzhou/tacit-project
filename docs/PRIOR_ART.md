# Prior art survey (honest scope)

**Claim made by this project:** *no identical tool was found in the surveyed
sources*. This is not a claim of global non-existence. Open-source ecosystems
are large, and a tool with a different name may overlap partially. What is
defensible is the specific **combination** below.

## Categories surveyed

| Category | Representative examples | What they do well | Where `tacit` differs |
|---|---|---|---|
| Policy / config linters | Conftest/OPA, Checkov, tfsec, Semgrep, Trivy config | Evaluate rules against files; great at "is X allowed?" | Stateless snapshot; no ledger of what the repo *believed* yesterday, no falsification diff, no persisted truth states |
| Dependency update bots | Dependabot, Renovate | Propose version bumps, open PRs | They are actors that change files; they do not detect that five existing artifacts disagree with each other |
| Reproducible-build / environment pinning | Nix, Devbox, mise/asdf, `.tool-versions`, Docker digests | Make one toolchain authoritative and enforce it | Require adoption of a new runtime workflow; do not observe or explain drift in an existing heterogeneous repo |
| Repo consistency checkers / monorepo lint | `syncpack`, `manypkg`, custom "version alignment" scripts | Compare versions across `package.json` files | Single ecosystem, single fact type; no cross-format facts, no CI truth-state history |
| SBOM / supply-chain scanners | Syft, Grype, `npm audit` | Inventory packages and CVEs | Output is a package inventory, not an assertion ledger with file:line lineage and transition history |
| CI drift / config validators | actionlint, zizmor, workflow linters | Validate workflow syntax and security | Validate *shape*; do not correlate a workflow's `container.image` with a Dockerfile's `FROM` |
| General-purpose assertion frameworks | pytest, asserts in CI | Arbitrary checks | Require a human to write and maintain every assertion; no automatic derivation from artifacts |

## The specific combination that appears unserved

1. Normalize heterogeneous artifacts (Dockerfile, GitHub Actions,
   `package.json#engines`, `.nvmrc`, `.tool-versions`, `.env.example`,
   lockfiles, JSON flag defaults) into shared, comparable facts with
   `file:line` lineage.
2. Group those facts automatically and report live disagreements with a stable
   conflict id, while suppressing legitimate multi-stage / multi-job
   heterogeneity.
3. Persist a tamper-evident, append-only truth-state history and emit a
   **falsification diff** (previous evidence → current evidence → changed
   probes → plain-language reason) when a previously verified assumption
   breaks.
4. Do all of the above offline, deterministically, with zero runtime
   dependencies, never executing repository content, and gating CI with
   stable exit codes plus text/JSON/JUnit/SARIF output.

## Honest caveats

- The survey is a category survey, not an exhaustive repository-by-repository
  census. GitHub's search API was rate-limited during this build, so commit
  SHAs for the vendored skill repositories could not be recorded; the vendored
  files are the archive contents fetched from `codeload.github.com`, not a
  pinned-commit guarantee. See [../skills/INSTALLED.md](../skills/INSTALLED.md).
- A determined team can approximate `tacit` with a custom script plus a
  database. The contribution is making that a one-file, zero-infrastructure,
  CI-native default with a principled safety model.
- "Can truly make a difference" is a claim about developer time saved on
  drift-induced incidents, not a measured statistic. There is no usage
  telemetry in this repository.
