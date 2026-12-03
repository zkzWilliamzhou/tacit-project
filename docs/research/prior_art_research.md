# Open-source developer CLI: prior-art and novelty landscape

## Executive summary

No candidate is empty greenfield; the defensible decision is to build **F — a project assumption ledger and silent-default failure detector**, with a narrower first product named **AssumptionLedger**. Its novelty verdict is **GENUINELY UNDERSERVED**, not “no identical tool found in surveyed sources”: lockfile, Dependabot, Renovate, SBOM, Nix flakes and IaC drift tools cover pieces of the problem, while surveyed tools do not yet provide a general-purpose machine-readable ledger that extracts tool versions, CI runner images, environment defaults, transitive dependencies and feature flags; compiles each into a falsifiable probe; records the evidence and runtime status that make the assumption true; and fails CI when a previously valid assumption becomes false.

Candidate A is the strongest market temptation because agent logs, blame, rewind and per-file undo already exist, but its decisive unserved wedge is a deterministic **intent → observed file/command → semantic change group → isolated rollback/replay** ledger rather than vendor-specific transcripts or whole-snapshot restore. Candidate C is also strong because executable README tests are mature; F wins only because the “silent assumption becoming false” failure is less well solved and easier to demonstrate with a failing pull request. The proposed positioning should therefore be: **“Every project depends on hidden assumptions. AssumptionLedger proves them, watches them, and fails CI the moment one turns false.”**

## Method, scope and evidence quality

This review covers the six candidate capabilities named in the brief and searches primary sources where possible: official project pages, official GitHub repositories, official documentation and primary papers. It uses the exact phrase “no identical tool found in surveyed sources” when a capability has not been observed, and never claims global non-existence. Searches were conducted on 2026-11-10.

The hardest limitation is that the agent-tooling ecosystem is moving faster than durable primary records. A project may exist in multiple secondary catalogues while having only a placeholder repository, and high star counts from late 2026 are especially vulnerable to short-term artificial popularity. GitHub’s public topic pages and third-party aggregators are useful for discovery, but they are not canonical evidence of long-run adoption. This report therefore distinguishes between: (1) official pages that directly state a capability; (2) official repositories whose self-description makes the capability highly likely; and (3) secondary or Chinese-language sources that only support a project’s existence or require confirmation. No Chinese-language blog claim is used as the sole basis for a novelty verdict.

Star-count discussion is deliberately narrow. A platform snapshot of the `cli-tool` topic on 2026-11-09 listed 244 repositories totalling 3.2 million stars and gave Codex 134.2k, Agent-Reach 110.5k and rtk 85.9k; it explicitly says it tracks only 244 selected repositories and is not an official GitHub ranking [16]. Another 2026-11-07 secondary ranking gives a different codex figure, 439k for a project that other contemporary pages rank much lower, and 99k for a username-search tool [17]. These contradictions disqualify any attempt to infer “100k+ guarantees virality.” The common design signals below come from official project self-descriptions, not from treating those star totals as audited measurements.

## Candidate A — Agent session ledger: crowded, but the real wedge is semantic change groups

### Closest prior art

| Project | URL | One-sentence capability observed |
|---|---|---|
| re_gent | https://re-gent.dev/?ref=ftt | Local agent session version control with `rgt log`, `rgt blame`, per-agent branches and rewind. |
| Entire | https://www.besthub.dev/articles/entire-a-dashcam-for-ai-coding-that-explains-every-line-of-code-b36b206115bb | Records prompts, file changes and tokens as Git refs and lets a line be traced to a checkpoint. |
| re-gent `rgt sessions` description | https://re-gent.dev/?ref=ftt | “Each conversation gets its own branch. Work in parallel, no collisions.” |
| League of Agents | https://github.com/League-of-Agents/League-of-Agents | Maps code changes, allows files outside a selected scope to be blocked or flagged. |
| GitButler | https://gitbutler.com/ | Agent-oriented version control with stacked/parallel branches and unlimited undo/redo. |
| snaprevert | https://github.com/HadiFrt20/snaprevert | Snapshots AI coding work and selectively rolls back individual files or exports patches. |
| VCC | https://github.com/lllyasviel/VCC | Normalizes local agent JSONL into reproducible transcript views. |

### Core-capability verdict

The core capability **partially exists**. Vendor and cross-vendor transcript capture, code blame, branching, snapshots, file-level undo and scope warnings already exist. The exact unserved wedge is a four-stage causal ledger: capture a declared intent; observe which files and shell commands were touched; group hunks by semantic intent rather than by time or whole commit; and support `undo --change <id>` plus deterministic replay of one change group elsewhere. Re_gent’s own page describes rewinding “both code and conversation,” not selecting one causal change group and replaying only that group [1]. Snaprevert allows per-file rollback and patch export [6], while League of Agents can block or flag out-of-scope writes [5]; neither demonstrates automatic intent-to-hunk grouping or cross-branch replay. GitButler’s unlimited undo/redo and parallel branches are general VCS capabilities, not agent-session causal grouping [4].

### Novelty and scoring

**Novelty verdict: CONTESTED.** A skeptic would cite re_gent, Entire, GitButler, League of Agents and snaprevert, then ask why the tool is not merely a transcript index plus `git apply`. The answer must be that ordinary file patches do not encode intent, causal dependency, scope boundaries or replayable environmental effects.

| Dimension | Score |
|---|---:|
| Novelty | 3 |
| Universality of pain | 5 |
| Small dependency-free feasibility | 2 |
| Viral/open-source growth potential | 5 |

The high growth score reflects a universal audience—anyone using an agent can immediately understand “why did the agent change this?”—but the dependency-free score is low. Reliable capture needs vendor adapters, filesystem snapshots, AST or hunk grouping, shell tracing and safe replay; “no dependencies” is not a credible implementation boast.

## Candidate B — “Works on my machine” solver: a useful diagnostic shell, not a defensible universal CLI

### Closest prior art

| Project | URL | One-sentence capability observed |
|---|---|---|
| strace/ltrace | https://man7.org/linux/man-pages/man1/strace.1.html | Trace system calls, signals and library calls to show how a program interacts with its environment. |
| rr | https://rr-project.org/ | Record and replay application executions for low-level debugging. |
| Nix / flakes | https://nixos.org/guides/reproducible-dev-environments | Declare and reproduce toolchain closures rather than diffing unexplained machines. |
| Docker | https://docs.docker.com/build/guide/ | Isolate and ship a known runtime environment. |
| linux-baseline | https://github.me/christopher-gholmieh/linux-baseline | Record packages, systemd services, /etc metadata and critical-file hashes, then compare two hosts. |
| diffoscope | https://diffoscope.org/ | Deeply compare files, archives, directories or containers to explain differences. |
| repro-get | https://github.com/sorah/repro-get | Pin and reproduce specific toolchain/package versions. |
| ProcDelta | https://apps.microsoft.com/detail/xpdnjs1khwlvrx?hl=lv-LV | Record a working Windows application baseline, compare it with a failing host and rank runtime/environment deltas. |

### Core-capability verdict

The core capability **partially exists**. Strace/ltrace and rr observe runtime behavior; Nix, Docker and repro-get reduce environmental freedom; diffoscope compares artifacts; linux-baseline snapshots packages, service state, /etc metadata and file hashes [2]. ProcDelta is the closest behavioral neighbor: it records registry, file, network and runtime access on Windows, compares against a baseline and produces a ranked report. However, it is Windows-specific, not POSIX, and its ranking is application-trace derived rather than a general causal model across machines.

The unserved wedge is a cross-platform harness that records a sufficiently complete POSIX execution envelope—environment variables, locale, timezone, ulimits, versions, sysctl, CPU flags, DNS, filesystem tree—runs the same behavioral test on two machines, records a trace, and then orders differences by estimated causal likelihood. “Ranking” is the hard part. A naïve feature vector can rank differences by heuristics, but “bisect and rank by causal likelihood” over unknown non-independent configuration variables is not generally solved. Any credible claim must restrict the causal claim to a testable statistical/randomized design or explicitly label the output as a heuristic ranking.

### Novelty and scoring

**Novelty verdict: GENUINELY UNDERSERVED, but easily overclaimed.** The best initial implementation should not promise general causal explanation. It should promise: (1) reproducible capture; (2) semantic grouping; (3) test-controlled delta ranking; and (4) optional randomized ablation once the user opts in.

| Dimension | Score |
|---|---:|
| Novelty | 3 |
| Universality of pain | 5 |
| Small dependency-free feasibility | 1 |
| Viral/open-source growth potential | 3 |

The low feasibility score is intentional. Reliable sysctl, CPU-flag, DNS and ulimit capture, plus controlled test execution, is inherently platform-specific and dependency-heavy. Growth potential is also constrained: “it works on my machine” is painful, but only a minority of projects have two sufficiently similar machines, a deterministic divergence and the patience to install a research-grade harness.

## Candidate C — Verified docs: the capability exists; the winning wedge is breadth and CI semantics

### Closest prior art

| Project | URL | One-sentence capability observed |
|---|---|---|
| Rust doctests | https://doc.rust-lang.org/rustdoc/write-documentation/documentation-tests.html | Compile and run Rust documentation examples as tests. |
| Sphinx doctest | https://www.sphinx-doc.org/en/master/usage/extensions/doctest.html | Run selected Python examples and compare their output. |
| mdBook `test` | https://rustmax.net/library/mdbook/cli/test | Run Rust book examples through rustdoc. |
| runme | https://github.com/stateful/runme | Discover and execute Markdown code cells while preserving state between cells. |
| mdoctest | https://github.com/ingrid-owusu/mdoctest | Run fenced blocks in a persistent shell, compare actual and documented output, and emit exit-code/annotations. |
| Readme Doctor | https://github.com/readme-doctor/readme-doctor | Run README shell examples in disposable Docker sandboxes and report drift per Markdown line. |
| doc-check | https://www.npmjs.com/package/@siliconvalleyglobal/doc-check | Extract marked Markdown snippets, execute them and compare expected output. |

### Core-capability verdict

The core capability **already exists in several forms**. Rust, Sphinx and mdBook prove that documentation examples can be tests; runme makes Markdown executable; mdoctest, Readme Doctor and doc-check turn blocks into probes and gate CI. Rust doctests run examples as part of `cargo test`; Sphinx’s doctest builder runs marked examples; mdBook’s test command runs book examples, currently with Rust support [7][8]. Readme Doctor discovers shell/console blocks, runs them in disposable Docker sandboxes, locates failures by line and makes CI fail [9]. Mdoctest compares actual and documented output, supports cross-block shell state, emits annotations and can autofix [10].

The exact unserved wedge is narrower than the candidate brief implies: a polyglot extractor that (a) treats **claims** and **commands** as different assertion types; (b) supports inter-block state and isolated fixtures; (c) maps observed output back to source line and prose; (d) separates semantic assertions from display formatting; and (e) makes the resulting evidence package consumable by agents as well as CI. This is viable, but it is an incremental quality wedge rather than a new category.

### Novelty and scoring

**Novelty verdict: CROWDED.** A skeptic would cite mdoctest, Readme Doctor and doc-check and ask what is left. The defensible answer is a richer claim model plus stable machine-readable evidence, not another fenced-code runner.

| Dimension | Score |
|---|---:|
| Novelty | 2 |
| Universality of pain | 5 |
| Small dependency-free feasibility | 3 |
| Viral/open-source growth potential | 4 |

Candidate C can spread through “your docs lie; here is the proof” demo screenshots, but it must resist becoming a regex extractor with an LLM attached. The best early scope is Markdown README/runbook verification for shell plus one or two language ecosystems; universal arbitrary-claim verification is too broad for a credible first release.

## Candidate D — Context compiler: mature category with strong incumbents

### Closest prior art

| Project | URL | One-sentence capability observed |
|---|---|---|
| repomix | https://github.com/yamadashy/repomix | Pack a repository into an AI-friendly XML/Markdown/JSON file with structure and tokens. |
| gitingest | https://gitingest.com/ | Turn a Git repository into prompt-ready text and summaries. |
| code2prompt | https://github.com/mufeedvh/code2prompt | Generate prompt-friendly repository packs, often with templates. |
| files-to-prompt | https://github.com/simonw/files-to-prompt | Concatenate selected files into one prompt input. |
| Becket | https://npmjs.com/package/becket | Build a deterministic code graph, grounded wiki and token-budgeted context bundle with incremental updates and CI lint. |
| repo-context-ledger | https://github.com/gviiisen/repo-context-ledger | Maintain feature-level context ledgers, boundaries and verification evidence for agent handoff. |

### Core-capability verdict

The core capability **already exists and is increasingly saturated**. Repomix and its peers already turn repositories into prompt packs; Becket directly covers token budget, provenance from real source, incremental builds, stale-page detection, wiki health and an index-quality report [11]. Its deterministic core derives a graph from source, slices snippets from disk rather than regenerating them, and supports `becket report` metrics and `--strict` CI linting [11]. Repo-context-ledger addresses a nearby but broader problem: preserving feature-level “what/why/where/boundary/verification” knowledge for cross-session and cross-agent continuation.

The unserved wedge is not “pack a repo.” It would have to be a substantially better incremental compiler with stable, composable context plans; explicit freshness budgets; cross-repository provenance; and measurable token-value trade-offs. That is a strong engineering bet, but it is not an easily defensible novelty story in late 2026.

### Novelty and scoring

**Novelty verdict: CROWDED.** A skeptic would ask why the tool is better than Repomix plus Becket, and the answer would require published benchmarks rather than architectural aspiration.

| Dimension | Score |
|---|---:|
| Novelty | 2 |
| Universality of pain | 4 |
| Small dependency-free feasibility | 3 |
| Viral/open-source growth potential | 4 |

## Candidate E — Behavioral dependency diff: real need, but the runnable differentiator already has neighbors

### Closest prior art

| Project | URL | One-sentence capability observed |
|---|---|---|
| Dependabot | https://docs.github.com/en/code-security/dependabot | Alert on vulnerabilities and open version-update pull requests. |
| Renovate | https://docs.renovatebot.com/ | Schedule automated dependency updates across many platforms and package managers. |
| japicmp / revapi | https://siom79.github.io/japicmp/, https://revapi.org/ | Compare Java API surface across library versions. |
| cargo-semver-checks | https://github.com/obi1kenobi/cargo-semver-checks | Check whether Rust API changes conform to semantic-versioning expectations. |
| go-mod-outdated | https://github.com/psampaz/go-mod-outdated | Show outdated Go modules. |
| Migratowl | https://github.com/migratowl/migratowl | Bump dependencies in an isolated sandbox, run tests, explain failures and cite changelogs. |
| Drift | https://github.com/drift-tools/drift | Detect, compare published API surfaces, analyze affected source and run build/test verification. |
| UpgradeLens | https://marketplace.windsurf.com/extension/AnandShah/upgradelens | Simulate a dependency bump and score API/usage impact before installation. |

### Core-capability verdict

The core capability **partially exists**. Semver and API-surface tools establish what changed; update bots propose changes; Migratowl and Drift run real tests/builds and connect failures to call sites or changelog evidence. Drift’s self-description includes detection, registry/changelog evidence, published-API comparison, static analysis and running the ecosystem’s own typecheck, build and tests [12]. Migratowl explicitly frames the problem as “will anything break, and how do I fix it?” rather than relying on SemVer [13].

The exact unserved wedge is a human-readable **behavioral delta** that distinguishes observed behavioral changes from API-only changes: old/new test-result diff, changed test coverage, observed output changes, documented behavioral claims, flakiness and confidence in attribution. This is valuable, but it depends on the repository having meaningful tests and a stable baseline. Without those, the product degrades to an API diff with a test runner attached.

### Novelty and scoring

**Novelty verdict: CONTESTED.** A skeptic would correctly say that Migratowl and Drift already occupy the high ground of “test before you upgrade.” The product must justify itself with a clearly superior behavioral-report schema, not merely by wrapping `npm install` and `npm test`.

| Dimension | Score |
|---|---:|
| Novelty | 2 |
| Universality of pain | 5 |
| Small dependency-free feasibility | 2 |
| Viral/open-source growth potential | 4 |

## Candidate F — Silent-default drift detector: the clearest unowned product surface

### Closest prior art

| Project | URL | One-sentence capability observed |
|---|---|---|
| Dependabot / Renovate | https://docs.github.com/en/code-security/dependabot, https://docs.renovatebot.com/ | Propose version updates but do not turn implicit defaults into falsifiable project assumptions. |
| Nix flakes | https://nixos.org/guides/reproducible-dev-environments | Declare exact toolchain inputs; they are an environment definition, not a project assumption ledger. |
| Lockfiles / SBOM tools | https://docs.github.com/en/code-security/supply-chain-security, https://cyclonedx.org/ | Record resolved dependencies/artifacts; they do not continuously test whether an operational assumption still holds. |
| IaC / config-drift tools | https://www.openpolicyagent.org/, https://spacelift.io/blog/terraform-drift-detection | Detect deployed-infrastructure drift; they generally do not cover project toolchains and feature flags. |
| Drift | https://github.com/drift-tools/drift | API/version/release/test evidence for dependency upgrades; it is an upgrade verifier, not a project-wide assumption ledger. |
| linux-baseline | https://github.com/christopher-gholmieh/linux-baseline | Snapshot and diff host configuration; it is a host-baseline tool, not a code-derived assumption ledger. |

### Core-capability verdict

The core capability **does not yet exist as a general, integrated product in surveyed sources**. Lockfiles and Dependabot know what versions are declared or outdated; SBOM tools inventory software; Nix defines a reproducible environment; IaC tools detect deployed configuration drift. None of these, in the surveyed descriptions, continuously derives a readable ledger of **project-level assumptions**, proves each against code/manifest/runtime, observes when the surrounding system changes, and fails CI only when an assumption previously used by the project becomes false.

The exact unserved wedge is the three-way contract among assumption, evidence and probe. An assumption such as “the project builds on Node 20, uses Postgres 16 in CI and treats `BILLING_ENABLED` as off by default” must identify where it came from, what would falsify it, and what changed in the manifest, image, environment or runtime that makes the old statement invalid. This is different from an inventory, an update reminder and a style/configuration linter.

### Novelty and scoring

**Novelty verdict: GENUINELY UNDERSERVED.** This is the recommended answer, but with a strict scope. It should not begin by trying to infer all assumptions with an LLM. It should begin with explicit, high-value extractors and user-authored assumption manifests, then add discovery later.

| Dimension | Score |
|---|---:|
| Novelty | 4 |
| Universality of pain | 5 |
| Small dependency-free feasibility | 3 |
| Viral/open-source growth potential | 4 |

## Side-by-side ranking and the recommendation

| Rank | Candidate | Verdict | Novelty | Pain | Feasibility | Growth |
|---:|---|---|---:|---:|---:|---:|
| 1 | F — Silent-default ledger | GENUINELY UNDERSERVED | 4 | 5 | 3 | 4 |
| 2 | A — Agent black box | CONTESTED | 3 | 5 | 2 | 5 |
| 3 | E — Behavioral dependency diff | CONTESTED | 2 | 5 | 2 | 4 |
| 4 | C — Verified docs | CROWDED | 2 | 5 | 3 | 4 |
| 5 | D — Context compiler | CROWDED | 2 | 4 | 3 | 4 |
| 6 | B — “Works on my machine” solver | GENUINELY UNDERSERVED | 3 | 5 | 1 | 3 |

**Recommend exactly one: F, branded as AssumptionLedger.** The strongest argument for F is that it converts invisible operational knowledge into visible, testable facts. Teams already manage versions, images, dependencies, flags and environment variables, but those facts live in READMEs, CI scripts, Dockerfiles, comments and institutional memory. A ledger that says “assumption X was true yesterday because evidence Y said so, and is false today because Z changed” is intuitively useful, CI-integrable, automatable and does not require AI to understand the result. Its value is observable in one pull request: a previously green assumption turns red after a base-image bump, dependency upgrade or default change.

The strongest argument against F is the inference problem. “Extract every implicit assumption” is not a sound general requirement: natural-language documentation is ambiguous, context-sensitive, incomplete and often wrong. An extractor that produces too many low-value assumptions will create more alert noise than value. The project must therefore be assumption-first, not hallucination-first: support a human-readable manifest and a small set of reliable extractors; require evidence; allow severity and owner metadata; and only propose candidate assumptions with low confidence. It should never silently promote an LLM inference into a blocking rule.

A second counterargument is that mature platforms may absorb the idea. GitHub already has Dependabot and supply-chain features; Nix, SBOM and policy engines cover related governance surfaces; Drift covers upgrade assumptions. To survive, AssumptionLedger must integrate with these systems rather than replace them, and must win on **actionable assumption truth**, not yet another inventory format.

### How to kill the recommendation

The harshest test is whether AssumptionLedger is materially different from “a YAML policy file plus CI scripts.” If its ledger entries are merely human-written assertions, it loses. The defense must be: automatic derivation from real artifacts; automatic selection of the cheapest validating probe; evidence lineage; truth-state history; and a clear distinction between declared, inferred, verified and falsified assumptions.

The next killer objection is that most assumptions cannot be proven from a static repository. A toolchain version may be declared in CI, but the project’s runtime behavior may depend on locale, kernel, DNS or cloud configuration not present in source. The response is to introduce three states—**documented, checked, verified**—and not claim universal proof. An assumption can be “documented” from a manifest, “checked” by an environment probe and “verified” only when actual runtime behavior has been observed. This makes the truth model honest and avoids turning absence of evidence into evidence of correctness.

The final objection is the silent-failure premise. Some teams want drift notifications; others will treat every surprise as an outage. The product should support non-blocking observations, advisory mode and change reviews before enabling CI failure, with graduated rollout rather than a universal fail-closed default.

## What 100k+ open-source growth teaches, translated into five design rules

The surveyed developer-tool ecosystem is noisy, and no exact count of “100k+ CLI tools” can be established here. The usable pattern is nevertheless clear from official project pages and mature tools: successful tools become part of an existing workflow, make their operation inspectable, offer fast time-to-first-proof, and give users safe escape hatches. These are design consequences, not guarantees of audience size.

### 1. Make the first value visible in one command and one pull request

Fzf presents itself as a general-purpose fuzzy finder and interactive toolkit, not an abstract “terminal productivity framework” [14]. Its official page also shows how quickly it enters a shell: one `eval` for Bash or one `source` for Zsh [14]. AssumptionLedger should follow that pattern: `assumeledger init`, `assumeledger scan` and `assumeledger verify` must produce a readable report without requiring a server, account or model. The first demo should be a repository where a Dockerfile base-image bump silently changes a runtime default and CI explains exactly which assumption broke.

### 2. Compose through files, exit codes and stdout rather than owning the whole stack

Fzf’s official page emphasizes its event-driven, programmable architecture for building custom terminal interfaces and workflows [14]. Neovim’s official site describes an API that is discoverable, versioned and documented; ubiquitous RPC; and compatibility with Vim’s editing model [15]. AssumptionLedger should emit stable JSON, machine-readable SARIF-like evidence, Markdown and JUnit-style CI output. It should integrate with Dependabot, Renovate, SBOM and policy engines instead of replacing them. Its CLI contract must be versioned and its output suitable for scripting, diffing and archival.

### 3. Use deterministic core semantics; let models assist only where value is demonstrable

Becket’s strongest design move is separating deterministic code-derived facts from optional model-authored wiki content. It slices real source code from disk and uses deterministic checks against a live graph, while wiki prose is explicitly optional [11]. AssumptionLedger should do the same: manifests, extractors, probes, results and lineage must run without a model. Natural-language inference may propose candidate assumptions, but it must be marked `inferred` and never silently converted into a blocking rule.

### 4. Make false positives a first-class product concern, not a post-launch cleanup task

A generic extractor that flags every version mismatch will train users to ignore it. Becket exposes quality metrics, wiki health, edge confidence and snippet integrity, including a `--strict` CI mode [11]. AssumptionLedger should expose assumption severity, confidence, blast radius, owner, suppression reason and a clear distinction between evidence absence and verified falsehood. A reviewer must be able to see why an assumption matters, what evidence supports it and what change invalidated it.

### 5. Distribute as a single static binary, but do not fetishize zero dependencies at the cost of trust

Fzf advertises portable single-binary installation, speed, programmability and integrations for Bash, Zsh, Fish, Nushell, Vim and Neovim [14]. That is the correct distribution ambition for a CLI, not “no runtime dependencies” as an absolute requirement. AssumptionLedger should offer one binary for Linux, macOS and Windows, respect `.gitignore`, support offline use, print version and provenance, and allow teams to lock extractor behavior. Runtime probes may require language toolchains, containers or cloud CLIs, and that should be explicit rather than hidden behind a zero-dependency claim.

## Positioning, name and “wow” statement

**Recommended project name: AssumptionLedger.**  
**Memorable “wow” statement: “Your project runs on hidden assumptions. AssumptionLedger proves them, watches them, and fails CI the moment one turns false.”**

The name is **not confirmed to be unburdened by other projects**. A GitHub search returns at least one prior “Assumption Ledger” repository that uses the same phrase for recording ambiguity, assumptions and blockers in product-definition workflows [18]. It does not appear to be a widely known general-purpose developer CLI, but it is close enough that the new project should not rely on the bare phrase alone. A defensive strategy would be to use the registered CLI command `assumeledger`, a distinct subtitle, a unique repository name such as `assumption-ledger-cli`, clear trademark/search-engine wording and an unambiguous domain/trademark check before launch.

The initial scope should deliberately exclude universal mind-reading. Version 0.1 should support: (1) a versioned `assumptions.toml`/`assumptions.yaml` schema; (2) extractors for Dockerfile/CI image, language toolchain, lockfile and selected environment variables; (3) probes for declared toolchain and default values; (4) a human-readable ledger; (5) JSON/SARIF-style evidence; and (6) CI fail/open modes. Feature flags, semantic code defaults and LLM-inferred assumptions can follow only after the deterministic core has proven itself on real repositories.

## Decision criteria for the chosen wedge

The recommendation succeeds only if AssumptionLedger satisfies four measurable conditions. First, a newly added assumption must have at least one traceable source location. Second, its probe must be cheap enough to run in pre-commit and CI without becoming an obstacle. Third, changing the underlying artifact must produce a precise diff that names the assumption, evidence and new truth value. Fourth, users must be able to suppress, own and expire assumptions without forking the tool.

If the project cannot meet those conditions, it collapses into one of three weaker products: another policy linter, another dependency dashboard, or another AI-generated documentation layer. Conversely, if it can turn implicit defaults into falsifiable, evidence-backed claims whose failure is reproducible, it occupies a product space that no surveyed incumbent owns end to end.

## References

[1] https://re-gent.dev/?ref=ftt
> “Git tracks files. re_gent tracks the agent conversations that produced those files.”

[2] https://github.me/christopher-gholmieh/linux-baseline
> “The project snapshots packages, service enablement, key configuration trees, and hashes of critical files.”

[3] https://github.com/ingrid-owusu/mdoctest
> “Runs them and checks that the output still matches what you documented.”

[4] https://gitbutler.com/
> “Stacked Branches… Parallel Branches… Unlimited Undo.”

[5] https://github.com/League-of-Agents/League-of-Agents
> “See every change your agents make.”

[6] https://github.com/HadiFrt20/snaprevert
> “Auto-snapshots your project, instant rollback.”

[7] https://doc.rust-lang.org/rustdoc/write-documentation/documentation-tests.html
> “Documentation tests, also known as doctests, are tests written in documentation.”

[8] https://rustmax.net/library/mdbook/cli/test
> “mdBook supports a test command that will run all available tests in a book.”

[9] https://github.com/readme-doctor/readme-doctor
> “Readme Doctor 会让 README 中可执行的 Shell 示例变成 CI 检查.”

[10] https://www.npmjs.com/package/@siliconvalleyglobal/doc-check
> “Turn Your README Code Examples Into Real Tests.”

[11] https://npmjs.com/package/becket
> “one call → one context bundle… with verified code snippets + meaning + impact, within a token budget.”

[12] https://github.com/drift-tools/drift
> “Verify — Drift runs the ecosystem's own typecheck, test, and build commands.”

[13] https://github.com/migratowl/migratowl
> “If I upgrade this dependency, will anything break — and how do I fix it?”

[14] http://github.me/junegunn/fzf
> “fzf is a general-purpose command-line fuzzy finder and an interactive terminal toolkit.”

[15] https://neovim.io/
> “API is discoverable, versioned, documented.”

[16] https://github.locker/topics/cli-tool
> “GitHub.Locker tracks 244 CLI tool repositories with 3.2M stars combined.”

[17] https://findarepo.com/categories/dev-tools/
> “Updated Nov 7, 2026 · ranking recomputed daily.”

[18] https://github.com/assumption-ledger/assumption-ledger
> “Keep product-definition work moving by recording ambiguity as assumptions or blockers.”
