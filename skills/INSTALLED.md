# Vendored skills — provenance

These are **real `SKILL.md` files fetched from public GitHub repositories**,
placed under `skills/<name>/` for use during this build. They are not
summaries or reconstructions. Total: **26 skill definitions across 5 repos**.

| Source repository | How fetched | Skills installed here |
|---|---|---|
| `anthropics/skills` | `codeload.github.com` tarball | `skill-creator`, `doc-coauthoring` |
| `mattpocock/skills` | `codeload.github.com` tarball | `grill-me`, `grilling`, `mattpocock-tdd`, `improve-codebase-architecture`, `codebase-design`, `code-review`, `to-spec`, `to-tickets`, `implement-spec`, `diagnosing-bugs` |
| `vercel-labs/agent-skills` | `codeload.github.com` tarball | `vercel-writing-guidelines`, `vercel-react-best-practices` |
| `obra/superpowers` | `codeload.github.com` tarball | `brainstorming`, `writing-plans`, `executing-plans`, `tdd`, `systematic-debugging`, `verification-before-completion`, `requesting-code-review`, `receiving-code-review`, `subagent-driven-development`, `dispatching-parallel-agents`, `using-superpowers` |
| `hardikpandya/stop-slop` | `codeload.github.com` tarball | `stop-slop` |

The upstream trees are kept in `vendor/` for reference (84 `SKILL.md` files
upstream in total). To keep the release zip small, the original tarballs and
a few multi-megabyte test fixtures were removed; the skill definitions,
READMEs and source text remain. The installed subset in `skills/` is the one
actually applied to this build.

## Which skills were used where

| Skill | Applied to |
|---|---|
| `brainstorming` | `docs/BRAINSTORMING.md`, approach selection |
| `grill-me` / `grilling` | the 12 self-grilling questions and the HTML grilling record |
| `writing-plans` / `executing-plans` | `docs/PLAN.md`, `docs/WORKFLOW.md` |
| `tdd` / `verification-before-completion` | the 9-round gate: no completion claim without a fresh command run |
| `systematic-debugging` / `diagnosing-bugs` | Round 1 and Round 6 failure isolation |
| `code-review` / `requesting-code-review` / `receiving-code-review` | Rounds 3–5 audit discipline |
| `subagent-driven-development` / `dispatching-parallel-agents` | `agents/` charters and independent audits |
| `improve-codebase-architecture` / `codebase-design` | Round 8, `docs/ARCHITECTURE_REVIEW.html` |
| `skill-creator` | writing the agent charters and this provenance record |
| `stop-slop` / `vercel-writing-guidelines` / `doc-coauthoring` | documentation voice: concrete, no filler, no triadic padding |

## Honest provenance caveat

GitHub's REST API became rate-limited during the build, so **exact upstream
commit SHAs were not recorded**. Each archive is the default-branch tarball as
served by `codeload.github.com` at fetch time (2026-11-10). If you need
reproducible pinning, replace the archives with commit-pinned downloads and
record their SHA-256 sums here. Do not treat this file as a pinned-commit
guarantee.
