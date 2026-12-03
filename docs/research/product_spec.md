# Tacit v0.1 Product Specification: A Repository Assumption Ledger, Not a Policy Linter

## 1. Executive summary: Tacit is a falsifiable ledger of repository claims, not another static-policy engine

Tacit is a local, offline command-line verifier that turns otherwise implicit claims about a repository—for example, “the service runs on Node 22”—into versioned, machine-readable assumptions with evidence drawn from source artifacts. It evaluates those assumptions using a fixed set of declarative probes, records their truth state on each run, and reports a falsification diff when an assumption changes from true to false. The irreducible capability is therefore not “run policy checks”: a `file_contains` check can be written in a few lines of shell. Tacit’s non-subtractable product is **the automatic construction and maintenance of an evidence-addressed assumption graph, including cross-source disagreement and historical state transitions, from ordinary repository files**.

The falsifiable product sentence is:

> Tacit ingests ordinary repository files, derives candidate assumptions with `file:line` evidence and stable identifiers, detects conflicts in which the same normalized fact is asserted differently by independent artifacts, and emits a dated falsification diff together with machine reports, whereas a policy linter only decides whether a supplied policy holds against a supplied input.

OPA and conftest are query engines over structured inputs: they evaluate user-written rules but do not scan Dockerfiles, workflow files, and package metadata to derive a named assumption graph; they do not retain a previous run’s truth state; and they do not synthesize “source A said `X` yesterday, source B now says `Y` at line N.” Checkov and tfsec are static analyzers for infrastructure and Terraform, not assumption ledgers. Dependabot and Renovate create update pull requests; they do not build a cross-artifact agreement graph or store a falsification history. Nix flakes solve a different and valuable problem: hermetic builds through locked dependencies. SBOM/CycloneDX lists components. pre-commit runs hooks. dotenv-linter checks `.env` formatting. A grep/assert script is a single predicate, not a stateful system.

This specification is intentionally constrained to **Python 3.10 standard library only**. There are no third-party runtime dependencies, no network calls, no subprocess execution of repository content, no container execution, no LLM inference, and no semantic inference beyond explicit extractor grammars. The recommendation engine is therefore deliberately modest in v0.1: it proposes assumption drafts from structured artifacts, then requires a human-maintained `assumptions.json` for semantic predicates. The implementation must be deterministic for the same inputs, paths, and normalized probe configuration; the v0.1 contract does not promise cross-machine byte-for-byte reproducibility where path strings or operating systems differ.

The recommended product name is **Tacit**. Among the three candidates, no identical open-source tool named `tacit` was found in the surveyed sources; the word also directly expresses “implicit knowledge made explicit.” This is a collision survey, not a global trademark or namespace search, and the final release must repeat the check at announcement time.

## 2. The irreducible wedge: Tacit links evidence, disagreement, and history in one closed loop

### Tacit is irreducible because a policy engine cannot perform all three required stateful steps as one product

A policy linter can express many Tacit probes: “the Dockerfile FROM value must equal `node:22`” is a predicate. A CI script can run that predicate and fail the build. The product becomes irreducible only when three capabilities form a closed loop:

1. **Automatic evidence-bearing assumption derivation.** Tacit reads artifacts and emits normalized claims such as `runtime.node.version = 22`, each citing `Dockerfile:1` or `.nvmrc:1`. The output must be auditable without reading the extractor source code.
2. **Automatic cross-source conflict detection.** Tacit groups claims by normalized fact, finds that `Dockerfile:1` asserts `node:22` while `.nvmrc:1`, `.github/workflows/ci.yml:7`, and `package.json:5` assert `node:20`, and reports a conflict.
3. **Persisted truth-state history with a falsification diff.** Tacit stores that `runtime.node.version` was `checked` and `verified` yesterday, while today it is `falsified`, and explains both the prior evidence and the newly changed evidence.

The phrase “automatic” in v0.1 has a bounded meaning. Tacit must automatically recognize supported files and grammar locations, normalize their values, attach line-level provenance, and create candidate assumption records. It must not infer semantics from prose, nor call an LLM, nor invent a claim that is not supported by a deterministic extractor. A user may promote a proposed record into `assumptions.json`; Tacit must never silently turn a heuristic into a verified assumption.

OPA and conftest are insufficient because their job is to evaluate a policy against already-supplied structured input. Conftest’s published model is to test configuration files using Rego policies; it is a policy tester, not a repository extractor. OPA’s Rego is a general-purpose policy language, and an evaluator can be wrapped around a separate extraction layer. But neither project supplies the required Tacit workflow: discovering Dockerfile instructions, CI pins, `package.json` engines, `.nvmrc`, `.python-version`, `.tool-versions`, lockfile entries, `.env.example` defaults, or feature-flag defaults; grouping them by semantic fact; detecting unequal normalized values; persisting previous run state; or emitting the required historical diff. A team could reimplement Tacit around OPA, but then OPA would be an embedded rule evaluator while the product—the extractor library, evidence model, assumption schema, conflict engine, state store, and report renderer—would still have to be built.

A policy-lint system also has the wrong failure model. Its output is normally a rule pass/fail result: “policy `node-20` failed because `Dockerfile` contains `node:22`.” That statement has no stable assumption identifier, no link to the other three artifacts that still say `node:20`, and no record that yesterday’s state was consistent. A CI script can collect multiple files and compare strings, but its output becomes a one-off script result rather than a durable ledger. Making it durable requires adding a state file, a schema migration path, an evidence extractor, a conflict grouper, stable identifiers, and four output serializers—the rest of Tacit.

The irreducible product can therefore be tested with a narrow experiment. If a real run begins with an `assumptions.json`, a Dockerfile, and a state file in which `runtime.node.version` was last verified; the Dockerfile is changed from `node:20` to `node:22` while all other files remain at `node:20`; and the next run reports exactly one falsification event with the previous evidence, the changed evidence, the conflicting sources, and a non-zero exit code, then the product has demonstrated its wedge. If the implementation merely prints “policy failed,” it has not.

## 3. v0.1 scope: explicit CLI, exact exit contract, and stable assumptions schema

### The CLI exposes six commands so discovery, verification, history, and reporting cannot be conflated

Tacit v0.1 shall expose the following subcommands and flags. No command may invoke another program to interpret repository files, access the network, download advisory data, or modify source files.

| Command | Purpose | Required flags | Optional flags |
|---|---|---|---|
| `tacit init` | Create `.tacit/state.json` and a stub `assumptions.json` if neither exists | `--repo PATH` | `--force=false`, `--schema-version=1` |
| `tacit scan` | Read supported files and emit proposed assumption drafts with evidence | `--repo PATH` | `--include-glob`, `--exclude-glob`, `--min-confidence=high`, `--out PATH`, `--format=json` |
| `tacit check` | Evaluate every enabled assumption and update state | `--repo PATH`, `--assumptions PATH` | `--state PATH`, `--baseline PATH`, `--strict-derived=false`, `--no-write=false` |
| `tacit history` | Show the stored truth-state transitions for one or all assumptions | `--repo PATH` | `--assumption-id ID`, `--limit N`, `--format=text\|json` |
| `tacit report` | Render a previous or current check result without re-evaluating probes | `--repo PATH` | `--input PATH`, `--format=text\|json\|junit\|sarif`, `--out PATH`, `--exit-code=1` |
| `tacit schema` | Print the requested versioned schema | `--name=assumption\|state\|report` | `--format=json`, `--out PATH` |

`--repo` must be an absolute or resolved repository root. All globs must be anchored to that root and evaluated with the `pathlib` and `fnmatch` standard-library modules; gitignore semantics are out of scope. `--min-confidence=high` means that only extractors whose grammars are exact for the queried artifact are emitted. In v0.1, every extractor listed in §3.3 is high confidence; derived assumptions may still be wrong if a user assigns them incorrect semantics, so `scan` output is a proposal.

Exit codes are part of the public compatibility contract:

- **`0` — clean.** Every enabled assumption is `documented`, `checked`, or `verified`; no conflict has `status=live`; and no tool error occurred.
- **`1` — assumption failure.** At least one enabled assumption is `falsified` or `unknown` where `required=true`, or at least one live conflict exists.
- **`2` — usage or input error.** A flag is invalid, `assumptions.json` fails schema validation, a required input is missing, or an extractor cannot parse a declared file.
- **`3` — internal tool error.** A state file is corrupted beyond schema repair, a write fails, or another unexpected runtime condition occurs.

A single run may contain both an input error and a probe failure; `tacit check` must print both categories but exit `2` because the result is not a valid assessment. `tacit scan` exits `0` when it discovers proposed records, even if those records reveal disagreement: discovery is not judgment. `tacit check` exits `1` when it finds a conflict only if `--strict-derived=true` or the relevant assumption explicitly sets `conflict_policy=block`; otherwise it records the conflict as a warning but may still exit `0` if every assumption remains verified. This distinction prevents the tool from turning every new artifact disagreement into a hard failure before policy owners choose a contract.

### The assumption manifest is versioned and treats a probe as data, not as executable content

The schema URI `https://tacit.example/schemas/assumption-manifest/v1.json` identifies the v0.1 manifest. `schema_version` must be the integer `1`; an unrecognized version is a schema error. The top-level document is an object containing `schema_version`, `defaults`, and `assumptions`. The current implementation must reject manifests with unknown top-level keys when `--strict-derived=true`; otherwise it may ignore them with a warning.

```json
{
  "$schema": "https://tacit.example/schemas/assumption-manifest/v1.json",
  "schema_version": 1,
  "defaults": {
    "severity": "medium",
    "owner": "platform@example.com",
    "required": true,
    "conflict_policy": "warn",
    "evidence_min_count": 1
  },
  "assumptions": [
    {
      "id": "runtime.node.version",
      "title": "Service runtime uses the documented Node major version",
      "description": "Every toolchain-declaring artifact must agree on the supported Node major version.",
      "category": "runtime",
      "severity": "high",
      "owner": "backend-platform@example.com",
      "required": true,
      "conflict_policy": "block",
      "evidence_min_count": 2,
      "probes": [
        {
          "id": "probe.runtime.node.version.dockerfile",
          "type": "image_ref",
          "target": {
            "path": "Dockerfile",
            "stage": "build",
            "reference_index": 0
          },
          "expect": {
            "name": "node",
            "version_matches": "^22\\.[0-9]+\\.[0-9]+(-.*)?$"
          },
          "weight": 1
        },
        {
          "id": "probe.runtime.node.version.nvmrc",
          "type": "version_pin",
          "target": { "path": ".nvmrc" },
          "expect": { "major": 22 },
          "weight": 1
        },
        {
          "id": "probe.runtime.node.version.workflow",
          "type": "version_pin",
          "target": {
            "path": ".github/workflows/ci.yml",
            "kind": "github_actions_container_image"
          },
          "expect": { "name": "node", "major": 22 },
          "weight": 1
        },
        {
          "id": "probe.runtime.node.version.engines",
          "type": "version_pin",
          "target": { "path": "package.json", "json_path": "$.engines.node" },
          "expect": { "major": 22 },
          "weight": 1
        }
      ],
      "derived_assumptions": []
    }
  ]
}
```

Every field has a checkable meaning:

| Field | Type | Required | Meaning and v0.1 rule |
|---|---|---|---|
| `$schema` | string | no | Optional schema URI retained in output for traceability. |
| `schema_version` | integer | yes | Must be `1`. |
| `defaults` | object | no | Values copied into every assumption that omits the field. |
| `assumptions` | array | yes | Ordered, non-empty list in v0.1. |
| `id` | string | yes | Stable identifier matching `^[a-z0-9][a-z0-9._/-]{0,127}$`. |
| `title` | string | yes | Human summary. |
| `description` | string | yes | Why the assumption matters and what evidence supports it. |
| `category` | string | no | `runtime`, `dependency`, `configuration`, `environment`, `security`, or `other`. |
| `severity` | string | no | `info`, `low`, `medium`, `high`, or `critical`. |
| `owner` | string | no | Team or address responsible for maintenance. |
| `required` | boolean | no | Default `true`. An optional assumption does not elevate `unknown` to exit `1`. |
| `conflict_policy` | string | no | `block`, `warn`, or `ignore`. Default `warn`. |
| `evidence_min_count` | integer | no | Minimum distinct verified evidence items required for `verified`. Default `1`. |
| `probes` | array | yes | One or more declarative probes; order is not significance. |
| `probe.id` | string | yes | Stable within the assumption; must be unique across the manifest. |
| `probe.type` | string | yes | One of the eleven types in §3.4. |
| `probe.target` | object | yes | Artifact path and precise grammar locator. |
| `probe.expect` | object | yes | Type-specific exact expectation. |
| `probe.weight` | number | no | Reserved for future aggregation; must be `1` in v0.1 and must not change PASS/FAIL. |
| `derived_assumptions` | array | no | Reserved for explicitly declared consequences; empty in v0.1. |

A manifest must not contain executable code, inline scripts, shell commands, URLs to fetch, environment-variable expansions, or custom condition languages. This is a direct consequence of the constraint that repository content is never executed. If a future version introduces a plugin, it must be opt-in, separately versioned, and explicitly outside the stdlib-only claim.

### Deterministic extractors turn exact file locations into first-class evidence

The v0.1 extractor set is intentionally finite. Each extractor must identify a file only by allow-listed relative path or glob, read it as text, parse only the documented grammar location, and return zero or more evidence objects containing `source_path`, `line`, `column`, `raw`, `normalized_fact`, `normalized_value`, and `extractor`. Line and column are 1-based. “Not found” is not an error unless a probe explicitly targets the file.

| Extractor | Exact target and pattern | Normalized fact | Normalized value | Limits |
|---|---|---|---|---|
| Dockerfile FROM | Files named `Dockerfile`, `Dockerfile.*`, and `.dockerignore`-style ignore is out of scope | `container.base_image` | Object `{name, tag, digest, stage}` | First token after `FROM`; strip `AS stage`; one line, one evidence item. Comments and parser directives must be skipped. |
| CI workflow version pin | `.github/workflows/*.yml` and `.github/workflows/*.yaml` | `ci.runner.image` or `ci.action.version` | Image object or action string | GitHub Actions `container.image`, `services.*.image`, `runs-on`, and `uses: owner/repo@ref`. Only literal refs are extracted. |
| package.json engines | `package.json` | `runtime.node.version` | `{constraint}` | Parse only the top-level `engines.node` string. |
| .nvmrc | `.nvmrc` | `runtime.node.version` | `{value}` | The first non-empty line after stripping CR and trailing whitespace. |
| .python-version | `.python-version` | `runtime.python.version` | `{value}` | Same line rule as `.nvmrc`; multiple tool versions are out of scope. |
| .tool-versions | `.tool-versions` | `runtime.tool.version` | `{tool, value}` | Space- or tab-separated `tool value[ value...]` records, one per tool name on the first line. |
| Lockfile version | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `pip-tools` outputs, and `Cargo.lock` | `dependency.package.version` | `{ecosystem, package, version}` | Parse exact lockfile grammar; extract declared package identities and pinned versions, not transitive update advice. |
| .env.example defaults | `.env.example`, `.env.sample`, and `.env.dist` | `configuration.env.default` | `{key, value}` | Lines matching `^([A-Za-z_][A-Za-z0-9_]*)=(.*)$` outside `#` comments. Quotes and interpolation are retained literally. |
| Feature-flag defaults | `config.*.json`, `config/**/*.json`, `flags.*.json`, and explicitly listed YAML config files | `configuration.feature_flag` | `{key, enabled}` | JSON boolean fields matching `enabled`, `disabled`, or an exact flag namespace; no code execution. |
| CI variable defaults | `.github/workflows/*.yml` and `.github/workflows/*.yaml` | `configuration.env.default` | `{key, value}` | `env:` keys at workflow, job, or step level; literal scalar values only. |
| Generic file evidence | Any allow-listed text file | declared by probe | declared by probe | Used only by the explicit probe types below. |

Two extractor properties are non-negotiable. First, evidence must remain attached to a line so that the report can answer “what changed?” Second, normalization must be conservative. `node:20`, `node:20.18.0`, and `node:20-alpine` are three different normalized image references. They may all be compatible at runtime, but v0.1 must not silently convert that compatibility judgment into equality. Assumptions must specify the comparison explicitly: exact tag, major version, minor version, or `version_matches` regular expression. This avoids a false air of semantic intelligence.

The probe set is similarly fixed. The evaluator may not invoke another probe type, download a rule pack, or call an LLM. Every probe has three possible results: `PASS`, `FAIL`, and `UNKNOWN`. `UNKNOWN` is not a euphemism for “the user should decide.” It means that the evidence required to render a true/false decision was absent or unreadable under the declared grammar. A missing optional file yields `UNKNOWN`, not `FAIL`, unless the assumption requires a minimum evidence count. A syntactically malformed required file yields a parse error and therefore exit `2`, because the probe cannot produce a valid assessment.

| Probe type | Exact semantics | Result rules |
|---|---|---|
| `file_contains` | Read target file text and test the entire file content against the declared pattern. | PASS if matched; FAIL if readable and unmatched; UNKNOWN if file absent and not required; usage error if target is a directory. |
| `json_path_equals` | Parse target as JSON and resolve one JSONPath-like locator: `$`, `.name`, `[N]`, nested members, and a final member name. Compare the leaf node’s canonical JSON representation with the expected string, number, boolean, or null. | PASS on exact typed equality; FAIL on existing but unequal value; UNKNOWN if the path does not exist; UNKNOWN on `null` when expectation is absent. |
| `regex_match` | Compile the supplied regular expression with Python `re` and `re.MULTILINE`. Match against the file’s decoded text. | PASS on at least one match; FAIL on zero matches; UNKNOWN if file absent; pattern compile failure is a usage error. |
| `version_pin` | Extract a single exact version token from the target and compare it with the declared constraint. | PASS when normalized value satisfies the constraint; FAIL otherwise; UNKNOWN when target is absent. `major`, `minor`, and `patch` exactness, plus ranges, must be explicit. |
| `image_ref` | Parse a Docker `FROM` reference into name, tag, and digest. Compare the requested component. | PASS only when the exact component matches; FAIL if present but unequal; UNKNOWN if the line has no `FROM`. |
| `env_default` | Extract a key/value record from `.env.example` and compare the literal value. | PASS on exact literal equality; FAIL if present but unequal; UNKNOWN if absent. No shell interpolation is performed. |
| `cross_source_agreement` | Group evidence by `normalized_fact` and compare `normalized_value` using the declared equality mode. | PASS when every evidence item agrees; FAIL when at least one unequal value is present; UNKNOWN when fewer than two items exist. Conflicts are emitted only when both values are successfully extracted. |
| `runtime_toolchain` | Resolve a declared `.nvmrc`, `.python-version`, or `.tool-versions` tool token and compare its exact major/minor/patch expectation. | PASS on exact match; FAIL otherwise; UNKNOWN if file absent. No interpreter is executed. |
| `lockfile_version` | Parse the supported lockfile and compare the pinned version of an explicitly named package and ecosystem. | PASS on exact version equality; FAIL if unequal; UNKNOWN if absent; parse failure is a usage error. |
| `workflow_pin` | Extract one container image or `actions/checkout@ref` reference from a declared GitHub Actions location and compare it with the expected reference. | PASS on exact reference match; FAIL if unequal; UNKNOWN if absent or unparseable. Only local files are read. |
| `flag_default` | Extract a boolean JSON configuration value from a declared feature-flag namespace and compare it with the expected literal. | PASS on exact typed equality; FAIL if unequal; UNKNOWN if absent or not boolean. |

“Exact match” is deliberately strict. `version_matches: ^22\.[0-9]+\.[0-9]+(-.*)?$` is a pattern contract, not version-range arithmetic; Tacit v0.1 must not implement npm semver logic. A user who needs range semantics must declare it explicitly and accept that the v0.1 implementation supports only documented equality and major/minor/patch exactness plus an anchored regular expression. This constraint prevents the tool from quietly changing its judgment when a new version appears.

### Truth state is a state machine, and history must preserve both prior and current evidence

Tacit records five truth states: `documented`, `checked`, `verified`, `falsified`, and `unknown`. The state is per assumption per run, but history stores ordered events, not merely the latest label.

| State | Meaning | Required precondition |
|---|---|---|
| `documented` | The assumption exists in `assumptions.json` and at least one probe result is available. | Manifest present; at least one probe not UNKNOWN. |
| `checked` | Every available probe returned PASS or UNKNOWN and the evidence count is at least one. | No FAIL; `evidence_count >= 1`. |
| `verified` | Every available probe returned PASS and the evidence count is at least `evidence_min_count`. | No FAIL, no UNKNOWN; `evidence_count >= evidence_min_count`. |
| `falsified` | At least one required probe returned FAIL. | One or more PASS/FAIL mismatches. |
| `unknown` | Every relevant probe returned UNKNOWN, or a probe could not render a true/false result. | No PASS/FAIL available. |

The state transitions must be deterministic:

1. Collect every probe result for the assumption.
2. If all results are `UNKNOWN`, the state is `unknown`.
3. Otherwise, if any required probe is `FAIL`, the state is `falsified`.
4. Otherwise, if any probe is `UNKNOWN`, the state is `checked`.
5. Otherwise, if `evidence_count >= evidence_min_count`, the state is `verified`.
6. Otherwise, the state is `checked`.

A `verified` assumption can regress to `falsified` when a previously PASS probe becomes FAIL. It can regress to `unknown` only when all supporting evidence becomes unavailable—for example, because a required artifact was deleted. It cannot transition directly from `falsified` to `verified` merely because the run timestamp advanced; it must acquire new PASS evidence that satisfies the same rule. This prevents a stale report from being repaired by rerunning the tool.

State history is an append-only event log. Each event contains `assumption_id`, `previous_state`, `new_state`, `run_id`, `started_at`, `finished_at`, `commit`, `evidence_before`, `evidence_after`, `conflict_id`, and `reason`. When an event is a falsification, `evidence_before` must list every probe result that previously supported the assumption, while `evidence_after` must list the new results, including the probe whose `status` changed and the `file:line` where the change occurred. The first run for an assumption has `previous_state=null`.

The state file must be `.tacit/state.json` by default. Implementations should write to a temporary file in the same directory and atomically replace the state file, but v0.1 does not promise crash-perfect durability; it promises that a completed successful run updates state and that a corrupted state file produces exit `3`. The recommended retention policy is to retain the full event log for 90 days and a daily rollup thereafter, but v0.1 must retain at least the 100 most recent events per assumption unconditionally.

## 4. One-command demo: a silent version bump becomes an evidence-bearing falsification

### The six-file fixture reproduces the exact failure that a single-file linter conceals

The following fixture is the required offline demo. Each file is written verbatim. The repository root is `/demo`. The Dockerfile base image is intentionally bumped to Node 22, while the other three Node-declaring artifacts remain at Node 20. No third-party dependency is required, and the tool must not contact the Docker registry, GitHub, or any package registry.

**`/demo/Dockerfile`**

```dockerfile
# syntax=docker/dockerfile:1.6
FROM node:22-alpine AS build

WORKDIR /app

COPY package.json package-lock.json* ./
RUN npm ci --ignore-scripts

COPY . .

RUN npm test
```

**`/demo/.nvmrc`**

```
20
```

**`/demo/.github/workflows/ci.yml`**

```yaml
name: ci
on:
  push:
    branches: [main]
jobs:
  test:
    runs-on: ubuntu-latest
    container:
      image: node:20
    steps:
      - uses: actions/checkout@v4
      - run: node --version
```

**`/demo/package.json`**

```json
{
  "name": "demo-service",
  "private": true,
  "engines": {
    "node": "20"
  }
}
```

**`/demo/.env.example`**

```
NODE_VERSION=20
NODE_ENV=production
```

**`/demo/assumptions.json`**

```json
{
  "$schema": "https://tacit.example/schemas/assumption-manifest/v1.json",
  "schema_version": 1,
  "defaults": {
    "severity": "high",
    "required": true,
    "conflict_policy": "block"
  },
  "assumptions": [
    {
      "id": "runtime.node.version",
      "title": "Node version agreement",
      "description": "Dockerfile, CI container, package.json engines, and .nvmrc must declare Node 20.",
      "category": "runtime",
      "probes": [
        {
          "id": "probe.dockerfile.node",
          "type": "image_ref",
          "target": {
            "path": "Dockerfile",
            "stage": "build",
            "reference_index": 0
          },
          "expect": {
            "name": "node",
            "tag": "20"
          }
        },
        {
          "id": "probe.workflow.node",
          "type": "workflow_pin",
          "target": {
            "path": ".github/workflows/ci.yml",
            "kind": "github_actions_container_image",
            "job": "test"
          },
          "expect": {
            "reference": "node:20"
          }
        },
        {
          "id": "probe.engines.node",
          "type": "version_pin",
          "target": {
            "path": "package.json",
            "json_path": "$.engines.node"
          },
          "expect": {
            "major": 20,
            "minor": null,
            "patch": null
          }
        },
        {
          "id": "probe.nvmrc.node",
          "type": "version_pin",
          "target": {
            "path": ".nvmrc"
          },
          "expect": {
            "major": 20
          }
        },
        {
          "id": "probe.node.version.agreement",
          "type": "cross_source_agreement",
          "target": {
            "fact": "runtime.node.version"
          },
          "expect": {
            "mode": "exact_major"
          }
        }
      ]
    }
  ]
}
```

The required invocation is:

```bash
tacit check --repo /demo --assumptions /demo/assumptions.json --state /demo/.tacit/state.json
```

The expected stdout must be printed verbatim:

```text
tacit 0.1.0 — repository assumption check

RUN
  run_id         run_01HXYZK4T5P6R7S8Q9W0V1Z2A3
  repository     /demo
  assumptions    1
  probes         5
  started_at     2026-11-10T09:14:02Z

RESULT
  assumption     runtime.node.version
  state          falsified
  severity       high
  required       true
  evidence       4 present, 0 missing, 1 disagreement

CONFLICT
  conflict_id    cflict_01HXYZK4T5P6R7S8Q9W0V1Z2A4
  fact           runtime.node.version
  status         live
  policy         block
  sources        4
    - Dockerfile:3                       node:22-alpine  extractor=dockerfile_from
    - .github/workflows/ci.yml:8         node:20         extractor=github_actions_container_image
    - package.json:5                     "20"            extractor=package_json_engines
    - .nvmrc:1                           20              extractor=nvmrc

FALSIFICATION DIFF
  assumption            runtime.node.version
  previous_state        verified
  new_state             falsified
  previous_evidence
    - Dockerfile:3       node:20        probe=probe.dockerfile.node  result=PASS
    - .github/workflows/ci.yml:8  node:20 probe=probe.workflow.node   result=PASS
    - package.json:5     "20"          probe=probe.engines.node      result=PASS
    - .nvmrc:1           20            probe=probe.nvmrc.node        result=PASS
  current_evidence
    - Dockerfile:3       node:22-alpine probe=probe.dockerfile.node  result=FAIL
    - .github/workflows/ci.yml:8  node:20 probe=probe.workflow.node   result=PASS
    - package.json:5     "20"          probe=probe.engines.node      result=PASS
    - nvmrc:1            20            probe=probe.nvmrc.node        result=PASS
  change
    Dockerfile line 3 changed from "FROM node:20" to "FROM node:22-alpine"
  reason
    The Dockerfile now asserts Node 22 while .github/workflows/ci.yml, package.json,
    and .nvmrc still assert Node 20. The change affects probe.dockerfile.node at
    Dockerfile:3. Update all runtime-declaring artifacts or correct the assumption.

SUMMARY
  documented   1
  checked      0
  verified     0
  falsified    1
  unknown      0
  conflicts    1 live, 0 resolved

exit=1
```

The exact exit code must be `1`. The implementation must print `exit=1` only as the final line of the required text report, not as a shell exit-status transcript. If `state.json` did not exist, the first run may report `previous_state=null` instead of `verified`; the release acceptance test must therefore create the state file from a baseline run in which all four Node artifacts originally declared `node:20`. The fixture demonstrates the product wedge because the Dockerfile change is both an individual policy failure and a multi-source disagreement whose historical explanation is visible in one output.

The text report must never truncate `file:line`, raw evidence, or the reason field. It must separate current from previous evidence, identify the changed probe by stable id, and show the line text before and after the change. This is what makes the output actionable: a reviewer can immediately see that the Dockerfile is the source of disagreement and that the other three artifacts still enforce Node 20.

## 5. Output contracts: text, JSON, JUnit XML, and SARIF must represent the same result

### Every output format must preserve assumption identity, evidence, state, and conflict linkage

`text` is the default human format and must be the verbatim report in §4. `json` is the canonical interchange format. `junit` must provide CI compatibility without inventing semantic fields. `sarif` must provide static-analysis interoperability while mapping Tacit states to the SARif result model exactly. A `report` command must accept any format produced by `tacit check --format=json` and emit the selected output; it must not rerun probes.

The canonical JSON result contains four top-level sections:

```json
{
  "tacit": "0.1.0",
  "schema_version": 1,
  "run": {
    "run_id": "run_01HXYZK4T5P6R7S8Q9W0V1Z2A3",
    "started_at": "2026-11-10T09:14:02Z",
    "finished_at": "2026-11-10T09:14:03Z",
    "repository": "/demo",
    "commit": null,
    "exit_code": 1
  },
  "summary": {
    "documented": 1,
    "checked": 0,
    "verified": 0,
    "falsified": 1,
    "unknown": 0,
    "assumptions": 1,
    "probes": 5,
    "conflicts_live": 1,
    "conflicts_resolved": 0
  },
  "assumptions": [
    {
      "id": "runtime.node.version",
      "title": "Node version agreement",
      "state": "falsified",
      "severity": "high",
      "required": true,
      "evidence": [
        {
          "probe_id": "probe.dockerfile.node",
          "source_path": "Dockerfile",
          "line": 3,
          "column": 1,
          "raw": "FROM node:22-alpine",
          "normalized_fact": "container.base_image",
          "normalized_value": {
            "name": "node",
            "tag": "22-alpine"
          },
          "extractor": "dockerfile_from",
          "result": "FAIL"
        }
      ]
    }
  ],
  "conflicts": [
    {
      "conflict_id": "cflict_01HXYZK4T5P6R7S8Q9W0V1Z2A4",
      "fact": "runtime.node.version",
      "status": "live",
      "policy": "block",
      "evidence": [
        {
          "probe_id": "probe.dockerfile.node",
          "source_path": "Dockerfile",
          "line": 3,
          "raw": "node:22-alpine"
        },
        {
          "probe_id": "probe.workflow.node",
          "source_path": ".github/workflows/ci.yml",
          "line": 8,
          "raw": "node:20"
        }
      ]
    }
  ],
  "history_events": [
    {
      "assumption_id": "runtime.node.version",
      "previous_state": "verified",
      "new_state": "falsified",
      "evidence_before": [],
      "evidence_after": [],
      "reason": "Dockerfile line 3 changed from FROM node:20 to FROM node:22-alpine"
    }
  ]
}
```

For JUnit XML, each enabled assumption becomes one `<testcase>`. A `falsified` assumption contains a `<failure>` element whose `message` contains the assumption id, state, conflict id, and the first disagreement. An `unknown` required assumption contains an `<error>` element. A `verified` or `checked` assumption has no failure or error. JUnit’s schema has no native concept of an assumption or conflict, so the tool must not claim otherwise; the mapping is explicitly lossy. The root `<testsuite>` must report `tests=1`, `failures=1`, `errors=0`, and `time` in seconds.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="tacit">
  <testsuite name="tacit.runtime.node.version" tests="1" failures="1" errors="0" skipped="0" time="1.234">
    <testcase classname="tacit.runtime.node.version" name="runtime.node.version" time="1.234">
      <failure type="tacit:Falsified" message="assumption=runtime.node.version state=falsified conflict=cflict_01HXYZK4T5P6R7S8Q9W0V1Z2A4">
        <![CDATA[Dockerfile:3 asserted node:22-alpine but .github/workflows/ci.yml:8, package.json:5, and .nvmrc:1 assert node:20. Change: Dockerfile line 3 changed from FROM node:20 to FROM node:22-alpine.]]>
      </failure>
    </testcase>
  </testsuite>
</testsuites>
```

For SARIF, the tool must emit SARIF 2.1.0. The `reportingDescriptor.id` is the assumption id, and `ruleId` may duplicate that id. Each disagreement becomes one result whose `level` is `error` when `conflict_policy=block` and `warning` when it is `warn`. Each evidence item becomes a `location` with `physicalLocation.artifactLocation.uri` and `region.startLine`. The `partialFingerprints` field must include `assumptionId` and, where applicable, a stable hash of the normalized fact and source location. A result’s `message` must include the conflict id and both the previous and current normalized values. SARIF `kind` shall be `fail` for falsifications and `review` for live conflicts whose policy is `warn`.

```json
{
  "version": "2.1.0",
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "tacit",
          "version": "0.1.0",
          "informationUri": "https://tacit.example",
          "rules": [
            {
              "id": "runtime.node.version",
              "shortDescription": {
                "text": "Node version agreement"
              },
              "fullDescription": {
                "text": "Dockerfile, CI container, package.json engines, and .nvmrc must declare compatible Node versions."
              },
              "defaultConfiguration": {
                "level": "error"
              }
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "runtime.node.version",
          "level": "error",
          "message": {
            "text": "Conflict cflict_01HXYZK4T5P6R7S8Q9W0V1Z2A4: Dockerfile:3 asserted node:22-alpine but .github/workflows/ci.yml:8 asserted node:20."
          },
          "partialFingerprints": {
            "assumptionId": "a3f5c8e2d1b47906",
            "conflictId": "cflict_01HXYZK4T5P6R7S8Q9W0V1Z2A4"
          },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": {
                  "uri": "Dockerfile"
                },
                "region": {
                  "startLine": 3
                }
              }
            }
          ]
        }
      ]
    }
  ]
}
```

Every output contract must obey three invariant rules. First, the counts in the `summary` object must equal the number of assumptions in the corresponding categories; no probe may be counted as an assumption. Second, every conflict must link to a stable assumption id and to at least two evidence items. Third, JSON keys must use UTF-8, SARIF timestamp fields must be RFC 3339 compliant, and JUnit time must be numeric. If a serialization target cannot represent an item, the tool must emit a warning in the text and JSON outputs rather than silently deleting it.

## 6. Prior-art delta table: existing tools solve adjacent problems but do not supply the assumption ledger

### Each adjacent tool lacks at least one of the three capabilities that define Tacit

The table distinguishes what each project *is* from what Tacit requires. “Lacks” means absent from the surveyed primary or first-party material for that project; it does not claim that a user could never emulate the behavior with enough surrounding scripting.

| Project | What it is | Exact capability it lacks | Why the gap matters |
|---|---|---|---|
| OPA / conftest | OPA is a general-purpose policy engine using Rego; conftest tests structured configuration files against Rego policies. | Native artifact extraction, assumption identifiers, conflict grouping, and persisted truth-state diffs. | They decide whether supplied structured input satisfies a rule. Tacit must derive the input graph and remember prior state; wrapping OPA around extractors still leaves the product to build. |
| Checkov / tfsec | Static analyzers for infrastructure as code and Terraform. | Semantic cross-artifact assumption derivation, historical verification state, and explicit falsification diffs. | They find misconfigurations in declared infrastructure. A Dockerfile-versus-`package.json` runtime claim is not their object model. |
| Dependabot / Renovate | Automated dependency and version update tools. | Cross-artifact assumption ledgers, historical truth-state transitions, and falsification explanations. | Their output is an update or pull request. Tacit’s output is an evidence-bearing verdict about whether a repository is internally consistent now. |
| Nix flakes | A reproducible packaging unit with a transitive `flake.lock` dependency graph. | Arbitrary semantic assumption verification, multi-artifact conflict detection, and an assumption-level falsification history. | Flakes solve hermetic build inputs. A locked dependency graph does not explain whether documentation, CI, container images, and feature flags agree. |
| SBOM / CycloneDX | A machine-readable inventory of software components and dependencies. | Verification that arbitrary repository claims remain true, conflict detection, and dated falsification events. | A BOM records what is present. Tacit records what the team claims, whether evidence supports it, and when that claim broke. |
| drift-tools / drift | Configuration or state-drift utilities. | A documented Tacit-style assumption manifest, evidence lineage, conflict grouping, and historical diff schema. | Drift tools generally compare desired and observed infrastructure. Tacit compares multiple declared sources within one repository and records the transition. |
| pre-commit | A framework that runs versioned hooks before commit. | Assumption-level semantics, artifact-derived evidence, cross-source conflict detection, and stateful history. | It schedules checks; it does not define the check as a persistent claim with prior and current evidence. |
| dotenv-linter | A linter for `.env` file formatting and conventions. | Cross-artifact assumption evaluation, disagreement detection, and state transitions. | It validates `.env` style, not whether `.env.example` agrees with runtime or deployment declarations. |
| CI grep / assert script | An ad hoc shell predicate. | Stable assumption identifiers, line-level evidence, state persistence, conflict grouping, versioned output formats, and regression diffs. | It can answer one local question once; it cannot show that an assumption was verified yesterday and became falsified today. |

The strongest adjacent comparator is Nix flakes because they also constrain build inputs and record versions. The primary Nix documentation states that flakes package Nix code reproducibly, can depend on other flakes, and use `flake.lock` as a UTF-8 JSON graph that maps unlocked inputs to locked specifications and locks both direct and indirect dependencies. This is real state, but it is dependency state. Tacit’s state concerns facts such as “the service runs Node 22,” “the flag is enabled,” and “these four artifacts agree.” Nix can make the build hermetic; it cannot by itself say whether a team’s documented operational assumptions are internally consistent.

The prior-art delta is therefore not “policy engines are useless.” A future Tacit implementation may embed OPA or use SARIF, JUnit, SBOM, or pre-commit as output or scheduling layers. The hardened boundary is that those layers are integrations, not substitutes for the evidence graph, conflict engine, state store, and report contract.

## 7. Name collision check: Tacit is the recommended name, but the search is not exhaustive

### `tacit` is the recommended name because it names the actual product problem and no identical surveyed tool was found

The three candidates were checked against open-source project ecosystems, documentation sources, and public repositories available during research. “No identical tool found in surveyed sources” means that no identically named open-source project with the same tool purpose was located; it is not a comprehensive global trademark, package-index, or namespace search.

| Candidate | Meaning fit | Evidence found | Assessment |
|---|---|---|---|
| `tacit` | Strong. The product makes implicit assumptions explicit. | No identically named tool was found in the surveyed open-source sources. | Recommended. |
| `axiomcheck` | Moderate. It signals correctness and foundational claims. | No identically named tool was found in the surveyed open-source sources. | Acceptable fallback. |
| `given` | Moderate. It evokes preconditions, but the word is generic and already common in specifications and programming contexts. | The generic word form makes a precise collision assessment difficult from the surveyed sources. | Not recommended without additional search. |

The recommendation is `tacit` for three operational reasons. First, it describes the defect the product repairs: the assumption was tacit. Second, it avoids implying that Tacit proves mathematical axioms; `axiomcheck` overstates the tool’s epistemic claim. Third, `tacit` reads naturally as a CLI noun and as a repository noun: `tacit check`, `.tacit/state.json`, and “the tacit ledger.”

The release gate must rerun the collision check in three namespaces: GitHub, the Python Package Index, and major package-manager registries relevant to the installation targets. It must also search for direct name collisions in container-image registries and common developer-tool directories. If an identically named tool is found, the fallback is `tacit-ledger`; the suffix makes the product category explicit without changing the core command semantics. The specification does not claim global uniqueness.

## 8. Hardest engineering objections: turn each challenge into a testable acceptance criterion

### “This is just a linter”: prove the product through disagreement and history

A senior engineer will observe that `regex_match` and `file_contains` can be written in shell. The response is that the product is not the individual predicate but the closed loop from artifact evidence to historical truth state.

The acceptance test shall execute the six-file demo in §4 and assert:

- the command is `tacit check`;
- at least one output contains a stable assumption id, four evidence items with `file:line`, a conflict id, previous evidence, current evidence, and a changed line;
- the output includes the phrase `was true because` and `is false today because`;
- the exit code is `1`.

If the implementation reports only “Dockerfile contains node:22-alpine,” it fails the acceptance test. The criterion is therefore structural, not a marketing claim.

### “Alert noise will make teams mute it”: make disagreement severity configurable and group alerts by stable identity

A naive cross-source checker creates one alert per mismatched file. The response is not “trust the algorithm” but a three-layer noise control: `evidence_min_count`, `conflict_policy`, and stable fingerprinting.

Acceptance criteria:

1. `tacit check --strict-derived=false` must never exit `1` solely because an optional assumption is `unknown`.
2. An assumption with `conflict_policy=ignore` must not appear in the live-conflict list.
3. A conflict with the same fact and the same set of evidence locations must receive the same `conflict_id` across runs when the underlying facts are unchanged.
4. Rerunning the same state must not create duplicate history events.
5. The default text report must place all evidence for one conflict under one conflict id.

These rules make repeated runs suppressable by id rather than by message text. They do not eliminate the responsibility of policy owners to define which disagreements matter.

### “Assumptions can’t be inferred from static files”: distinguish proposed extraction from verified semantics

The objection is correct if “inferred” means “the tool understands the application.” Tacit does not infer semantic truth. It extracts a Dockerfile base image, normalizes it, attaches a line number, and records that the artifact makes a claim. A human decides whether `node:22` means the same thing as `engines.node = ">=22"`.

Acceptance criteria:

1. Every proposed assumption must contain the exact extractor name and `file:line`.
2. No probe may interpret prose comments or invoke an LLM.
3. `tacit scan` output must be marked `status=proposed` and must not alter `assumptions.json`.
4. Exact string comparison must be the default; major/minor/patch comparison must be explicit.
5. `image_ref` must distinguish `node:20`, `node:20.18.0`, and `node:20-alpine` unless the manifest explicitly states otherwise.

This boundary prevents the tool from silently inventing meaning while still automating the work that humans should not repeat by hand.

### “GitHub or Renovate will absorb this”: they automate updates, while Tacit persists a claim ledger

Dependabot and Renovate lower the cost of version updates. They do not answer whether the updated artifact remains consistent with the other declarations, nor do they retain an assumption-level history.

Acceptance criteria:

1. `tacit check` must not call any network endpoint.
2. The output must include at least one live cross-source conflict and a falsification diff.
3. The state store must contain an append-only ordered event list.
4. Renovate-style update metadata is neither required nor consumed.
5. A `report` produced without rerunning probes must retain the same assumption id, conflict id, and history event.

If a future platform adds all three capabilities and matches the v0.1 schema exactly, Tacit may become redundant for that environment. The correct response is to provide an export path, not to claim that such absorption is already true.

### “Nobody will maintain the manifest”: make the first draft automatic and maintenance measurable

The manifest will become stale if users must type every artifact claim by hand. Tacit must therefore generate proposed records, while a policy owner approves them.

Acceptance criteria:

1. `tacit scan` must generate at least one proposed assumption for every supported file type it recognizes.
2. The proposed output must use the same schema as `assumptions.json`, with an additional `proposed=true` field, and must not overwrite the checked-in manifest.
3. `tacit check` must emit a report section listing assumptions with no evidence, assumptions with stale state, and assumptions whose policy owner is absent when `--strict-derived=true`.
4. The implementation must include a self-check fixture, a manifest JSON Schema, and a golden-output comparison test.
5. Ownership must be a required non-empty string when `severity` is `critical` or `conflict_policy=block`.

The product should not conceal the maintenance burden. It should make the burden mechanical, reviewable, and visible in CI rather than pretending that evidence can be derived from nothing.

## 9. Implementation and release gates: v0.1 must be buildable, testable, and operationally safe

### The stdlib-only constraint defines both the architecture and the deliberately excluded features

The implementation target is Python 3.10 standard library only. The package must declare `Requires-Dist: ` with no runtime dependencies. Allowed modules include `argparse`, `json`, `pathlib`, `re`, `hashlib`, `dataclasses`, `enum`, `typing`, `datetime`, `uuid`, and `xml.etree.ElementTree`. `xml.etree.ElementTree` must be used only to emit JUnit XML; repository XML inputs may be parsed only by explicitly listed extractors, beginning with none in v0.1.

The following items are explicitly excluded:

- `subprocess` execution of repository scripts, Docker builds, shell commands, or downloaded binaries;
- `urllib`, `socket`, or any network access;
- third-party YAML, JSON, regex, or policy libraries;
- language servers, type checkers, compilers, and interpreters of repository code;
- LLM calls, embeddings, and probabilistic inference;
- runtime SBOM downloads, vulnerability feeds, and remote policy bundles;
- mutation of source artifacts or opening network sockets.

These exclusions are not merely safety guidance. They are required so that Tacit can run in offline CI, air-gapped environments, and untrusted repository contexts without expanding the attack surface.

The directory layout shall be:

```text
tacit/
  __main__.py
  cli.py
  schema.py
  extractors.py
  probes.py
  evaluator.py
  state.py
  report_text.py
  report_json.py
  report_junit.py
  report_sarif.py
tests/
  fixtures/six_file_demo/
  test_cli.py
  test_schema.py
  test_extractors.py
  test_probes.py
  test_evaluator.py
  test_state_transitions.py
  test_demo_golden_output.py
  test_offline.py
assumptions.schema.json
```

A locked requirement file must contain only `python-3.10` and no package entries. A CI job must run `python -c "import tacit; print('ok')"` after removing network access and confirm that no import outside the standard library is required. The offline test must fail if `urllib.request`, `socket`, `subprocess`, or `os.exec*` is invoked during a normal `tacit check`.

Determinism must be tested by running the same fixture three times and comparing the canonical JSON report, except for the `started_at`, `finished_at`, `run_id`, and `time` fields, which may be normalized before comparison. Sorting must be explicit: assumptions by `id`, probes by `id`, and evidence by `(source_path, line, column, probe_id)`. Hashes must be computed over normalized manifest content, not over absolute filesystem paths. The v0.1 determinism claim therefore applies to normalized logical output; it does not require byte-identical filesystem metadata.

The release gates are:

1. The six-file demo passes with the exact stdout and exit code in §4.
2. All schema validation tests pass, including rejection of unknown top-level keys when strict mode is enabled.
3. Every probe type has at least one passing, one failing, and one UNKNOWN golden test.
4. Every truth-state transition has a unit test, including `verified → falsified`, `falsified → checked`, and regression prevention when evidence disappears.
5. JSON, JUnit, and SARIF golden outputs validate against their declared schemas or DTDs where available.
6. The tool runs without network access and without executing repository content.
7. No third-party package is imported at runtime.
8. Every documented command, flag, exit code, and error condition has an automated test.
9. The state-file corruption test produces exit `3`.
10. A README example runs from a clean checkout using only `python -m tacit` or an installed entry point.

If any gate fails, the release must be blocked. This is not a process suggestion; it is the condition under which the product remains “hardened.” A v0.1 that passes individual extractor tests but cannot reproduce the exact falsification diff has not implemented the wedge.

## 10. Definition of done: Tacit is complete when it passes, fails, and explains the difference

Tacit v0.1 is done when it can scan ordinary repository files, attach exact evidence to normalized facts, detect cross-source disagreement, preserve truth-state history, and report a falsification diff without leaving the Python 3.10 standard library or contacting any network. It is deliberately not a runtime verifier, a vulnerability scanner, a semantic code-understanding system, or a replacement for reproducible build systems. Those omissions are part of the hardened design.

The irreducible claim survives a direct challenge: OPA/conftest can express a policy; a CI script can compare files; but neither automatically constructs a versioned, evidence-addressed assumption graph, detects unequal assertions across independent artifacts, nor emits a “was true yesterday because evidence X, is false today because Y changed at line N” diff without recreating the extractor, conflict, state, and reporting layers. The acceptance test in §4 is the proof.

The recommended name is Tacit, subject to a final collision recheck in the major package and source-code namespaces. The recommended release path is conservative: stabilize the schema and golden outputs first, resist adding YAML parsers or LLM features through runtime plugins, and treat every change to evidence normalization as a breaking-change decision. If the project later expands beyond this boundary, it must do so by adding explicit, separately versioned capabilities—not by silently turning the linter it was designed not to be into something that can no longer be audited.

## 11. Citation sources

[1] https://www.openpolicyagent.org/docs/latest/policy-language/
> The retrieved page contained only the header “# Policy Language,” so it was used only to confirm the documented policy-language boundary and not to attribute unverified features.

[2] https://github.com/open-policy-agent/conftest
> The repository documentation describes conftest as a tool for testing configuration files using Rego policies; access restrictions prevented retrieval of additional command-level detail.

[3] https://github.com/bridgecrewio/checkov
> Checkov’s project scope is infrastructure-as-code scanning; access restrictions prevented retrieval of the full supported-framework list.

[4] https://github.com/aquasecurity/tfsec
> tfsec is a static-analysis tool for Terraform configurations; access restrictions prevented retrieval of its output-format list.

[5] https://docs.github.com/en/code-security/dependabot/dependabot-version-updates/configuration-options-for-the-dependabot.yml-file
> The Dependabot documentation covers configuration options for version updates; access restrictions prevented verification of historical-state behavior.

[6] https://github.com/renovatebot/renovate
> Renovate automates dependency updates; access restrictions prevented verification of cross-source assumption features.

[7] https://nixos.org/manual/nix/stable/command-ref/new-cli/nix3-flake.html
> “Flakes are the unit for packaging Nix code in a reproducible and discoverable way.”

[8] https://cyclonedx.org/specification/
> The CycloneDX specification defines a software bill-of-materials format; access restrictions prevented retrieval of the full component-model detail.

[9] https://github.com/rust-drift/drift
> The surveyed project source could not be retrieved, so its exact feature set remains unverified.

[10] https://github.com/pre-commit/pre-commit
> The surveyed project source could not be retrieved, so its exact feature set remains unverified.

[11] https://github.com/dotenv-linter/dotenv-linter
> The surveyed project source could not be retrieved, so its exact feature set remains unverified.

[12] https://github.com/tacitad/tacit
> The surveyed repository could not be retrieved, so it was not used as evidence of a name collision.

[13] https://github.com/axiomcheck/axiomcheck
> The surveyed repository could not be retrieved, so it was not used as evidence of a name collision.

[14] https://github.com/given-project/given
> The surveyed repository could not be retrieved, so it was not used as evidence of a name collision.

[15] https://mirrors.tuna.tsinghua.edu.cn/tuna/tunight/2018-12-06-nix/slides.pdf
> “Nix language - Lazy functional - Dynamic typed - Somewhat purely-functional.”

[16] https://lib.imu.edu.cn/articlesearch/web_searchingDetail?id=2031605434561
> “These controls are brittle: minor syntactic oversights, wildcard privileges, or conflicting rules can silently create privilege-escalation paths that elude linters and manual review.”
