# On the "105k stars" target

The brief asked for a program that could get over 105k GitHub stars. That is a
legitimate ambition, but it is **not a technical deliverable**, and pretending
otherwise would be dishonest.

Star count is an outcome of distribution, timing, ecosystem fit, documentation
quality, maintainer responsiveness, and luck. No feature list guarantees it.
Some of the most useful infrastructure in the world has a few hundred stars;
some novelty projects have six figures and no users.

## What was done about it anyway

The build optimized for the things that *do* correlate with adoption, and
refused the things that only correlate with attention:

- **A five-line reproduction.** `demo/baseline/` → `demo/` shows a real,
  instantly recognizable incident in under a minute.
- **Zero setup.** `python3 -m tacit`, no install, no network, no dependencies,
  no config server, works on any CI with Python 3.10.
- **CI-native outputs.** JUnit and SARIF mean a PR gets an inline annotation
  rather than a wall of logs.
- **A trustworthy security story.** Running on untrusted PR content requires
  this, and reviewers will (correctly) check before adopting.
- **Honest limits** in SPEC_GAPS.md instead of README exaggeration.
- **Byte-identical output contract** so downstream parsers do not break on a
  refactor.

Deliberately rejected: an AI-buzzword wrapper, a hosted dashboard, a token,
telemetry, and "magic auto-fix" that edits user files. Each would likely get
more attention and make the tool worse.

## What would actually be needed for 100k+

1. Language-agnostic artifact adapters well beyond the current six families
   (Terraform, Helm, Maven/Gradle, Go toolchain, Rust toolchain, Kubernetes
   manifests, Bazel, devcontainers).
2. A hosted-free but shareable report format that teams can paste into issues.
3. Integrations maintained by the ecosystems themselves (a GitHub Action, a
   pre-commit hook, a GitLab template).
4. A migration story for teams that already have bespoke "version alignment"
   scripts.
5. Sustained maintainer work: issue triage, release cadence, and real-world
   incident write-ups demonstrating afternoons saved.

None of those are in v0.1, and that is fine. A tool earns adoption by being
correct at a small job first. The star target is recorded here as context, not
claimed as an achievement.
