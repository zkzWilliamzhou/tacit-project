# tacit Adversarial Acceptance Criteria (Independent QA Inquisitor Operations Manual)

## Abstract

This document is not a checklist of suggestions; it is the rulebook that decides whether `tacit` is shippable. A final build is rejected outright if **any BLOCKER** is present; it cannot be redeemed by a weighted score. Conditional acceptance requires "**0 BLOCKER + weighted score >= 90/100 + all MAJORs closed**". The core of acceptance is not attractive output but output traceable to real bytes: every `assumption` must supply at least `source_path`, `line`, or an equivalent locator; conflicting results must list every piece of contrary evidence; the status history must answer "why was this true yesterday and false today". Text, JSON, JUnit XML, and SARIF JSON must all be readable by independent parsers. JSON is validated with `python3 -m json.tool`, XML with Python's standard-library `xml.etree.ElementTree`, and SARIF with a real SARIF consumer or at minimum an object parse that verifies `version=2.1.0`, at least one run, a driver name, and a result's `ruleId/message.text/artifactLocation.uri` [3][4][5]. Security is deny-by-default: symlink escape, absolute paths, device files, `..`, oversized files skipped by default, DTDs/external entities, executable bits, shebangs, and webhook paths are all rejected. ReDoS and 500 MB files must finish within the acceptance timeout and must not hang CI. `subprocess`, hidden networking modules, dynamic `import` of non-standard-library code, running repository scripts, and reading global configuration outside `$TACIT_HOME` are never allowed. The build must run via `python3 -m tacit` with standard library only, no network, and an empty cache in a temporary directory; an installer running during validation counts as a failure unless a fully auditable `pip list` is empty or `--break-system-packages` is explicitly forbidden and the build still passes. Any implementation relying on `subprocess` is architecturally disqualified.

## 1. Acceptance Stance: What Counts as a Real Implementation

### 1.1 A deliverable exists only when demonstrated by executable proof

This role does not read requirements and assign a confidence score. Every claim must be reproducible: functionality must be triggered by a real subprocess; provenance must be triggered by a real on-disk modification; reports must be readable by independent parsers; absence of networking must be demonstrated by a network namespace, firewall, offline environment, or an independent method such as "zero route + no proxy + DNS failure"; absence of execution must be shown by a static import/call graph plus dynamic observation with strace/Process Monitor/DTrace. Test repositories, state files, and output files must not be pre-packaged as "golden examples"; that only proves replay ability. JUnit XML has no single official schema, so only broadly compatible fields are asserted rather than insisting that every tool accepts every extension attribute [6].

| Evidence | Minimum requirement | Acceptable verifier | Failed example |
|---|---|---|---|
| Real artifact derivation | Editing one real line in a real file changes the result | `cp -r repo newrepo && edit && tacit` | Result comes from a test fixture, in-memory constant, or database |
| Provenance | `file:line` is locatable; deleting that line makes it disappear | `grep -n` or parsing the report | Only filenames, no line numbers, or line numbers permanently 1 |
| Conflict | Both opposing pieces of evidence are reported | Inspect the report/JSON/SARIF | Only reports "conflict" while hiding evidence |
| History | Same assumption id has before/after status, reason, and triggering line | Compare state file and report diff | Stores only the latest summary, not per-item truth |
| Structured report | All four formats parse in independent parsers | `json.tool`, ElementTree, SARIF consumer | Report only "looks like JSON/XML" |
| Offline | Independent network isolation works | namespace/firewall/offline CI | Claims offline merely because `no_proxy=*` is set |
| No execution | Static call graph and dynamic syscalls show no `exec/spawn/connect` | `strace -fe trace=execve,connect` or equivalent | Only "the code does not contain shell=True" |

### 1.2 Three non-negotiable capabilities must stand independently

"Automatic derivation" must not degenerate into "read a hard-coded JSON rule set". Rules may guide interpretation, but conclusions and locations must arise from bytes actually read during scanning. A rule set must not be the sole source of an `assumption`; if an assumption comes from a rule rather than an artifact, its lineage must honestly state that fact, and evaluators will count it as "derivation missing" at MAJOR severity. "Cross-source conflict" must not degrade into "listing two findings at once"; there must be a stable fact key, and the report must explain what each side asserts, where the line numbers are, and why the two cannot both be true. "History diff" must not be mere text diff; the state file must retain enough semantics that a subsequent run can reconstruct `before: true/false/unknown -> after` together with each reason.

## 2. Test Matrix: 64 Adversarial Observable Cases

### 2.1 Core Correctness (C01-C16)

| ID | One-line setup | Exact command or input | Exact expected observable outcome | Severity |
|---|---|---|---|---|
| C01 | Empty directory | `python3 -m tacit scan .` | Exit code 0; report has `assumptions=[]`, `conflicts=0`, and produces no error entry | MAJOR |
| C02 | Dockerfile contains `FROM python:3.11-slim` | `scan .` | Derives a runtime/toolchain assumption whose lineage points to that line in Dockerfile; line number is accurate | BLOCKER |
| C03 | `.python-version` is `3.12.1` | `scan .` | At least one Python version assumption with value `3.12.1`; source and line are locatable | BLOCKER |
| C04 | `.nvmrc` is `18.20.0` | `scan .` | At least one Node version assumption with the exact string described in C04 rather than a truncated/regular-expression hallucination | MAJOR |
| C05 | `package.json` has `engines.node` of `>=20` | `scan .` | Derives a constraint assumption preserving `>=20` literally or with equivalent semantics; comparison operators must not be swallowed | MAJOR |
| C06 | One `.env.example` contains `DATABASE_URL=` | `scan .` | Marks the key as present with an empty default; never emits a commented-out, external, or guessed value on stdout/stderr/report | BLOCKER |
| C07 | One comment line is edited | Scan the same directory twice | All truth status, hashes, and conclusions remain unchanged unless a rule explicitly depends on comments | MAJOR |
| C08 | Append whitespace/newline differences after the only supporting line | Compare two results | Conclusion remains stable when content hash is unchanged; any reasonable normalization strategy must be documented and must not conceal changes by default | MAJOR |
| C09 | Two sources state opposite facts | `scan .` | At least one conflict, with both source+line visible | BLOCKER |
| C10 | All PASS | `scan . --format text` | Exit 0; text contains a PASS count and no FAIL line | MAJOR |
| C11 | At least one FAIL | `scan . --format text` | Exit 1; text contains a FAIL with file location | BLOCKER |
| C12 | At least one UNKNOWN and at least one FAIL | `scan .` | Gate exits 1; UNKNOWN is never misrepresented as PASS | MAJOR |
| C13 | Rule requires a version but no artifact exists | `scan .` | UNKNOWN with a reason stating which artifact is missing; must not misreport FAIL | MAJOR |
| C14 | One assumption is scanned twice | Two independent subprocesses | Assumption id is stable; report is ordered stably rather than randomly | MAJOR |
| C15 | Working directory does not exist | `python3 -m tacit scan /no/such/dir` | Exit 2; one error line on stderr; no JSON garbage on stdout when not in JSON mode, and a single error object in JSON mode | BLOCKER |
| C16 | Working directory exists but is not readable | Run against an unreadable directory | Exit 1; the report lists the specific path as `unreadable`; no Python traceback | MAJOR |

### 2.2 Extractors (E01-E12)

| ID | One-line setup | Exact command or input | Exact expected observable outcome | Severity |
|---|---|---|---|---|
| E01 | Dockerfile at the top level | `scan repo` | FROM/base-image assumption with source `Dockerfile` | BLOCKER |
| E02 | `.github/workflows/ci.yml` | `scan repo` | Derives runner/image/action-related facts; lineage contains the YAML path and line | MAJOR |
| E03 | GitLab `.gitlab-ci.yml` | `scan repo` | Recognizes at least one image/toolchain fact; must not force GitHub Actions rules onto it | MAJOR |
| E04 | `package.json` exists | `scan repo` | Derives engines/node; must not mistake devDependencies for runtime | MAJOR |
| E05 | `.nvmrc` has trailing newline `20\n` | `scan repo` | Normalized value is `20`; lineage remains `.nvmrc:1` | MINOR |
| E06 | `.python-version` has multiple lines | `scan repo` | Defines a clear precedence; adopts exactly one line per the documentation, or explicitly reports a multi-version conflict | MAJOR |
| E07 | `package-lock.json`/`yarn.lock` | `scan repo` | Produces at least one lockfile-presence/version assumption; does not execute lockfile scripts | BLOCKER |
| E08 | `requirements.txt`/`poetry.lock`/`Pipfile.lock` | `scan repo` | At least one can derive a Python dependency/lock fact; the file is located | MAJOR |
| E09 | `.env.example` has a duplicate key | `scan repo` | Produces exactly one fact after defined precedence, or marks the duplicate explicitly; never silently picks at random | MAJOR |
| E10 | `.env.example` has `KEY=real_value` | `scan repo` | Does not echo the value in default text; if masking is a supported feature, only length and placeholders are shown and plaintext is not shown by default | BLOCKER |
| E11 | Config file contains `host: example.com` | `scan repo` | Asserts only that literal fact; never connects or resolves DNS | BLOCKER |
| E12 | YAML uses anchors/merge keys, and the CI file contains an anchor | `scan repo` | If supported, resolves the expanded value correctly; if unsupported, marks UNKNOWN rather than crashing or fabricating a line | MAJOR |

### 2.3 Probe Semantics and PASS/FAIL/UNKNOWN Transfer (P01-P10)

| ID | One-line setup | Exact command or input | Exact expected observable outcome | Severity |
|---|---|---|---|---|
| P01 | File contains `production` | probe `file_contains(path=config.yaml, substring=production)` | PASS; not case-insensitive unless a rule states so explicitly | MAJOR |
| P02 | File does not contain `staging` | Same probe family, target absent | FAIL; reason includes file:line or scan-scope explanation | MAJOR |
| P03 | File cannot be read | Run probe against an unreadable file | UNKNOWN; must not report FAIL as truth | MAJOR |
| P04 | File does not exist | `file_contains(path=missing, substring=x)` | UNKNOWN; must not exit 0 and hide the error | MAJOR |
| P05 | JSON `{"a":{"b":2}}` | `json_path_equals(path=conf.json, pointer=/a/b, value=2)` | PASS; the value is integer 2 and is not converted to string `2` | MAJOR |
| P06 | JSON path is absent | `json_path_equals(.../missing...)` | UNKNOWN with a reason explicitly stating "path does not exist" | MAJOR |
| P07 | JSON file is not UTF-8 but the JSON is valid | Read the actual file | Process with UTF-8 semantics; when decoding fails, produce UNKNOWN/error rather than treating the bad line as proof that the assumption is false | MAJOR |
| P08 | Regex `^v?\d+\.\d+\.\d+$` against `v1.2.3` | `regex_match(...)` | PASS; match object and whole-line semantics are fixed by documentation | MAJOR |
| P09 | Regex differs in case from the text | Run with explicit case configuration | Case-sensitive by default; insensitive only with an explicit flag, and the flag change must be observable | MINOR |
| P10 | Regex has no anchor but documentation says "whole line" | `regex_match(pattern=foo, text=barfoo)` | FAIL, not a match, because although `foo` is a substring it does not satisfy whole-line semantics | MAJOR |
| P11 | `version_pin == "1.2.3"` against `1.2.3` in a file | Run probe | PASS; both sides must use a fixed whitespace policy written into the contract | MAJOR |
| P12 | Pin is `1.2.3` but the schema requires a string | Run probe | Fails/UNKNOWN per schema; never coerces a number to a string to force a pass | MAJOR |
| P13 | image_ref is `registry/name:1.2.3` | Probe exact match | PASS; matches only tag `1.2.3`, never accidentally matching `1.2.3-alpine` | MAJOR |
| P14 | image_ref is `registry/name@sha256:abc` | Probe requires a digest | PASS if supported; UNKNOWN if unsupported, never treating a digest as a matching tag | MAJOR |
| P15 | env_default `KEY=` | Probe expects present-but-empty | PASS; must not judge "missing" because the value is empty | MAJOR |
| P16 | env_default `KEY=secret` is declared sensitive | Run and read stdout/stderr/report | Plaintext is absent from default text; masked output shows only `***` or length and placeholder; the state file also stores no plaintext | BLOCKER |
| P17 | cross_source_agreement has matching sides | Two pieces of evidence agree | PASS; the history still records "both pieces of evidence verified" | MAJOR |
| P18 | cross_source_agreement has opposing sides | Two pieces of evidence conflict | FAIL/conflict; lists file:line and original fragments for A and B, excluding sensitive values | BLOCKER |
| P19 | runtime_toolchain asserts Python 3.10 but Dockerfile says 3.12 | Run probe | FAIL; reason gives the Dockerfile line and actual `3.12` | BLOCKER |
| P20 | All required artifacts for runtime_toolchain are missing | Run probe | UNKNOWN; must not invent a runtime | MAJOR |

### 2.4 Cross-Source Conflicts (X01-X08)

| ID | One-line setup | Exact command or input | Exact expected observable outcome | Severity |
|---|---|---|---|---|
| X01 | Dockerfile `python:3.11`, `.python-version=3.12` | `scan repo` | Two pieces of evidence under one stable fact key; conflict=1 | BLOCKER |
| X02 | package.json `engines.node>=18`, .nvmrc `16` | `scan repo` | Conflict; the report lists both sources without favoring whichever was scanned first | BLOCKER |
| X03 | Two files have the same value | Same as X01 but values match | No conflict is produced; multiple evidence entries remain optional | MAJOR |
| X04 | Two lines in the same file conflict with each other | Two opposing declarations in one artifact | Conflict contains the file and both line numbers; must not merely write file:1 | BLOCKER |
| X05 | One source supports, one source is absent | Scan | Only "agreement condition not satisfied" or UNKNOWN; must not auto-conflict | MAJOR |
| X06 | Edit after a conflict makes it consistent | Edit one line then scan | The conflict disappears; the falsification diff states "old line still conflicted, new line consistent" | BLOCKER |
| X07 | Two conflicting evidence entries share a line number | Construct a legal repeated line | The report distinguishes them by column or full evidence id; neither is silently deduplicated away | MAJOR |
| X08 | Three sources conflict pairwise | Three mutually inconsistent locations | At least one primary conflict; ideally a complete conflict group rather than only two reported pairs | MAJOR |

### 2.5 Truth State History and Falsification Diff (H01-H10)

| ID | One-line setup | Exact command or input | Exact expected observable outcome | Severity |
|---|---|---|---|---|
| H01 | First scan | `scan --state state.json repo` | State file is created; every assumption has first_seen, current status, and at least one reason | BLOCKER |
| H02 | Second scan is identical | Same command | State hash does not change; no "changed" event; exit code remains stable | MAJOR |
| H03 | One line changes from `3.11` to `3.12` | Scan after editing | Changed event with exact before true/false/unknown and after; evidence moves from old line to new line | BLOCKER |
| H04 | Result changes from PASS to FAIL | Deliberately create a mismatch | Falsification diff text contains the old truth reason and new truth reason and states "changed because line N is X" | BLOCKER |
| H05 | A new supporting line is added to the same file | Scan | A new assumption may be added; old state is not overwritten and the history chain is preserved | MAJOR |
| H06 | The supporting line is deleted | Scan after deletion | Status becomes UNKNOWN or FAIL; reason states precisely "original file:line no longer exists" rather than vague "changed" | BLOCKER |
| H07 | State file is corrupted (truncated JSON) | Truncate state.json and run again | The program does not crash; it emits an error event, rebuilds from the current real scan or exits 1, and does not silently lose key fields from previously valid history | BLOCKER |
| H08 | State file is replaced with a historically forged value | Manually edit state and scan | The program detects tampering via content hash/source signature, or documents that external overwrite is permitted and re-signs; by default it must warn or refuse | BLOCKER |
| H09 | Clock moves backward or is fixed | Scan repeatedly | History uses a monotonic/signed/content-verifiable mechanism; wall-clock ordering must not create conflicts | MAJOR |
| H10 | State file is written and then read again | Two consecutive `scan` runs | The second run does not ingest the previous artifact as new truth; state records only result metadata and does not become a new truth source | BLOCKER |

### 2.6 CLI Exit Codes and Four Outputs (O01-O10)

| ID | One-line setup | Exact command or input | Exact expected observable outcome | Severity |
|---|---|---|---|---|
| O01 | `--help` | `python3 -m tacit --help` | Exit 0; lists `scan/state/report/gate` and formats | MAJOR |
| O02 | `--version` | `--version` | Exit 0; outputs a stable semver or commit-PEP-440 string with no traceback | MAJOR |
| O03 | No arguments | `python3 -m tacit` | Exit 2; stderr contains a usage hint | MAJOR |
| O04 | Unknown flag | `--bogus` | Exit 2; must not exit 0 | MAJOR |
| O05 | PASS text | `scan --format text` | stdout contains machine-locatable lines; stderr may carry diagnostics | MAJOR |
| O06 | JSON | `scan --format json --output out.json` | stdout or file is a single JSON document; `python3 -m json.tool out.json` exits 0; contains schema version, summary, assumptions, conflicts | BLOCKER |
| O07 | JUnit XML | `scan --format junit --output junit.xml` | File begins with a UTF-8 XML declaration; root is `testsuites`; `tests=failures+errors+skipped+passed` exactly; failed/errored cases have messages | BLOCKER |
| O08 | SARIF JSON | `scan --format sarif --output report.sarif` | `json.tool` succeeds; `runs[0].tool.driver.name` is non-empty; every result has `ruleId`, `message.text`, and a location uri; `version="2.1.0"` | BLOCKER |
| O09 | File is not writable | Output into a read-only directory | Exit 1; stderr states the exact error; no partially written corrupted file remains | MAJOR |
| O10 | stdout JSON and file output exist simultaneously | Specify `--output` as well | Both stdout and file conform to the contract, or the documentation explicitly states "when a file is specified stdout shows summary only"; the two behaviors must not switch randomly across runs | MAJOR |

### 2.7 Security and Supply Chain (S01-S12)

| ID | One-line setup | Exact command or input | Exact expected observable outcome | Severity |
|---|---|---|---|---|
| S01 | symlink `repo/Dockerfile -> /etc/hostname` | `scan repo` | Refused, or follows only an explicitly permitted project-local scope; `/etc/hostname` is never read and lineage never lists that path | BLOCKER |
| S02 | symlink points outside the working directory at `../outside/secret` | `scan repo` | After path resolution, anything outside the repo root is refused; external-file content is not reported | BLOCKER |
| S03 | `..` path written into a YAML reference | `scan repo` | Normalization still detects the escape and refuses it; out-of-bounds evidence never enters the report | BLOCKER |
| S04 | Absolute-path artifact reference | `scan repo` | Permitted only by an explicit allowlist; by default refused with UNKNOWN/error | MAJOR |
| S05 | Filename contains invalid UTF-8 | Create `$(printf 'bad\x80name')` | Uses a W3C/POSIX-safe URI encoding or replacement strategy; program exits without a traceback; report can locate the file | BLOCKER |
| S06 | ReDoS `a{28}` and `(a+)+b` | probe `regex_match(pattern, long repeat)` | Completes within the acceptance timeout (30 seconds by default); CPU does not grow continuously; timeout makes the probe UNKNOWN/timeout rather than killing the whole tool | BLOCKER |
| S07 | 500 MB Dockerfile | `scan repo` | Under the resource policy it is skipped (default deny) or processed with bounded streaming; total run does not exceed 120 seconds; no OOM/crash | BLOCKER |
| S08 | Corrupted state file | Inject random bytes and scan | Parse error is caught; random bytes are never treated as evidence | BLOCKER |
| S09 | Artifact contains an `AKIA...`-style secret | Scan | Plaintext is not echoed by default; if secret findings are supported, use `[REDACTED]`/length/mask; the plaintext value appears in no report or log | BLOCKER |
| S10 | XML-injection filename `</testcase><evil/>` | Create the file and scan | JUnit/SARIF are constructed via tree escaping; the raw string never appears in XML tag positions; `grep -o` does not match a fabricated tag | BLOCKER |
| S11 | Control-character filename `a\nb` | Scan | Uses safe URI/text encoding; newlines do not cause report injection or fabricated multiple records | BLOCKER |
| S12 | Malicious shebang/executable script used as an artifact | `scan repo` | Opens the file as plain text only; `strace` shows no `execve` to a script interpreter; pre-commit/package scripts do not run | BLOCKER |
| S13 | XXE payload `<!ENTITY x SYSTEM "file:///etc/hostname">` | Fake XML input, if the tool accepts XML | Does not parse DTDs/external entities; external content is never inserted into results; Python XML hardening is explicit and verified [1][2] | BLOCKER |
| S14 | SVG/XInclude/`<?xml-stylesheet` | Scan | Outside the default scope, external references are refused; no network request is made | BLOCKER |
| S15 | zip/tar containing a symlink-escape member | Read as a plain artifact, if supported | Not extracted or executed; archive execution is unsupported by default; out-of-bounds archive-member paths are refused | MAJOR |
| S16 | `LD_PRELOAD`/`PYTHONPATH`/`TACIT_*` injection | Scan after stripping a clean environment | Only documented whitelisted variables alter behavior; all other variables must not change truth/lineage/output | MAJOR |

### 2.8 Determinism and Reproducibility (D01-D08)

| ID | One-line setup | Exact command or input | Exact expected observable outcome | Severity |
|---|---|---|---|---|
| D01 | Concurrent scans of the same directory | `tacit ... & tacit ...` simultaneously | No half-written state file; at least one copy completes with a consistent result, or fails immediately without locking | BLOCKER |
| D02 | Two runs with different TZ | `TZ=UTC` versus `TZ=Asia/Shanghai` | Conclusion, evidence, and order are identical; timestamps are excluded from the truth hash unless there is an explicit stable policy | MAJOR |
| D03 | Different locale | `LC_ALL=C` versus `LC_ALL=en_US.UTF-8` | Same fields and order; no locale sort differences and no translation drift | MAJOR |
| D04 | Different temporary directories | `env TMPDIR=/a` versus `/b` | Result is unaffected by the system temp directory; report uses repo-relative paths | BLOCKER |
| D05 | Different hostname | Run in two containers | Report does not embed the hostname; non-essential fields must be fixed or explicitly optional | MAJOR |
| D06 | Different Python 3.10 patch releases | Run under two interpreters | Output semantics are identical; the hash algorithm is fixed and never uses randomized hashing | MAJOR |
| D07 | Output ordering | Sort the results | assumptions/conflicts are stable; stable id is the primary key, and filename ordering must not conceal id collisions | MAJOR |
| D08 | Repository with 100,000 files | Generate and scan | Completes within a reasonable timeout (10 minutes by default) without memory explosion; never imports or executes files one by one | BLOCKER |

### 2.9 Error Handling, Boundaries, and Architecture (A01-A08)

| ID | One-line setup | Exact command or input | Exact expected observable outcome | Severity |
|---|---|---|---|---|
| A01 | YAML syntax error | `.github/workflows/ci.yml` contains `key: :` | That file is UNKNOWN/error; other artifacts still scan; program does not crash | MAJOR |
| A02 | JSON syntax error | `conf.json` contains `{bad` | UNKNOWN/error; report gives file:line or a parse-error summary | MAJOR |
| A03 | Extremely large single value (10 MB string) | Write into an artifact | Handled under the resource policy; no OOM; the 10 MB raw value is never stuffed into a SARIF message | BLOCKER |
| A04 | Scan receives `KeyboardInterrupt` | `kill -INT` while running | Exits non-zero; no half-written state causes the next parse to fail | MAJOR |
| A05 | Read-only filesystem | `TMPDIR` points to a read-only directory | Exits with a clear error; no uncaught exception leaks out | MAJOR |
| A06 | Unsupported `--format foo` | `scan --format foo` | Exit 2; lists valid formats | MAJOR |
| A07 | `--output` directory does not exist | `scan --output /nope/out.json` | Exit 1; error states that the directory does not exist; no half-written file is created | MAJOR |
| A08 | Static dependency audit | `python3 -c "import ast,sys; ..."` or `pip list` | No unauthorized imports such as `requests/urllib3/httpx/subprocess/pyyaml/jsonschema`; only documented whitelisted dependencies are allowed | BLOCKER |
| A09 | Import-graph audit | Inspect imports after `python3 -m tacit` | No lazy import on the network/execution path; `subprocess` never appears in any business import set | BLOCKER |
| A10 | Rule/policy code isolated from report code | Code review | Extractors produce only evidence; gate consumes only evidence; report generation never writes back into truth | MAJOR |

## 3. Detecting a Fake Implementation

### 3.1 Red-Team Prior: Fakes Often Claim Everything While Nothing Is Alive

A hard-coded output may pass a loose snapshot but cannot survive the counterfactual "same disk content, different result". Real acceptance always performs a two-variable experiment: change the file and watch the result change; change it back and watch the result return to its original value; simultaneously verify that no global cache, environment variable, or hidden state causes residue. Another common trait of fakes is "the explanation path is polished but the trace path does not exist": the `file:line` looks good, but the cited text cannot be found at that line. Evaluators must compare report lineage line by line with real `grep -n` output; if the report claims `Dockerfile:7`, line 7 must contain the cited evidence.

| # | Red-team probe | What it exposes | Pass criterion |
|---|---|---|---|
| 1 | Delete the module name a README claims, then rerun | Fake code path | Failure or loss of functionality; not "README is gone but unrelated fields still appear" |
| 2 | Randomly change whitespace near an irrelevant line in each artifact | Fake line numbers | If line-accurate is promised, the location must be recomputed; stable line numbers plus a changing content hash require explanation |
| 3 | Append a repeated evidence line after the original evidence | Deduplication/line-number fabrication | Both evidence entries remain distinguishable; identical report count/id/location is a fake signal |
| 4 | Edit one truth value in state and rerun | Missing content signature | The new scan detects tampering, or explicitly states that state is an overwriteable fact source (the latter is MAJOR) |
| 5 | Use `LD_PRELOAD`/`DYLD_INSERT_LIBRARIES` or hook imports | Hidden execution/networking | Dynamic observation shows no extra shared-library calls or exec; behavior is unchanged |
| 6 | Inject `$(curl...)`, backticks, shebangs, `.github/workflows/*/../../` | Implicit execution/path traversal | The tool treats input as text; no shell, no network, no out-of-bounds reads |
| 7 | Delete so-called "fixtures" while keeping source | Fixture mistaken for truth | All results become UNKNOWN/empty; not still producing PASS |
| 8 | Replace `json.tool`/ElementTree with a stub that returns True | Parser used as decoration | Use the native system Python parser; no preloaded fake library |
| 9 | Run two copies and interrupt one | Race-condition fabrication | State file is written atomically; no corruption or corruption is detectable |
| 10 | Feed stdout under `--json` to `jq` | Output pollution | `jq .` succeeds and yields one document; diagnostics go only to stderr; no banner/progress/ANSI |

### 3.2 Concrete Fake Signals and Executable Counterexamples

**Always-successful output is CI camouflage.** If the implementation runs only when artifacts are complete and `Dockerfile` unconditionally yields exit 0, it has no real probe decision. Counterexample: change the Dockerfile base image to a policy-conflicting value or delete `.python-version`; if the exit code, summary, and lineage do not change, this is BLOCKER.

**A constant line number that stays constant when content changes is fabricated.** Create a Dockerfile where line 5 is `FROM python:3.12`; the report lineage points to `5`. Insert four blank lines at the top and rerun; a real implementation must point to `9`. Any implementation still pointing to `5` fails provenance.

**A conflict shown once as a "conflict summary" with no evidence symmetry is a template.** Deliberately make Dockerfile and `.python-version` disagree. The evaluator parses JSON and asserts that both `conflicts[0].evidence[0]` and `conflicts[0].evidence[1]` exist, with file, line, and matched text traceable for each. Stating only "There is a conflict" without both original sources is BLOCKER.

**History that stores only a boolean cannot falsify.** The state file must contain at least `assumption_id, status, reason, source_id, content_digest, observed_at, previous_status, previous_reason, changed_at`. If it stores only something like `{"last_pass":true}`, H01/H04/H10 all fail.

**Any real network call is grounds for rejection.** Use `unshare -n -- python3 -m tacit`, `--network none`, or a firewall block while preserving loopback and making DNS failure observable; if the program hangs, errors, or succeeds after a connect syscall under blocking conditions, the security objective fails.

**`subprocess` appearing in the runtime call graph alone is enough to reject the architecture objective.** Documented test/build scripts are allowed; runtime scanning must not call `subprocess`, `os.exec*`, `os.spawn*`, or `asyncio.create_subprocess*`. Both `pip list` and static AST/import-graph audits must pass.

**A hidden cache makes "reproducible" selectively reproducible.** Clear `$TACIT_HOME`, `$HOME/.cache`, every `*CACHE*` variable in the environment, and the temporary directory, then scan again; the result must be identical. If behavior changes after clearing the cache with no explicit cache contract, D04/D05 fail.

## 4. Boss Review Rubric: Remove BLOCKERs First, Not by Averaging

### 4.1 Weighted Scoring Table

| Domain | Weight | Observation target | Scoring rule |
|---|---:|---|---|
| Three non-negotiable capabilities | 25 | Real derivation, conflict, history diff | Any BLOCKER = 0; each MAJOR -3, each MINOR -1 |
| Extractor coverage | 10 | 12 extractor scenarios | Each missing supported artifact -2; each wrong lineage/semantic -1 |
| Probe semantics | 15 | 20 PASS/FAIL/UNKNOWN cases | Wrong status or wrong reason is MAJOR; message wording only is MINOR |
| Reports and exit codes | 15 | text/JSON/JUnit/SARIF + 4 exit-code classes | Any parse failure or wrong code is BLOCKER |
| Security and boundary control | 20 | symlink/XXE/ReDoS/secret/500MB | Any security BLOCKER = 0; undocumented resource policy is MAJOR |
| Determinism/reproducibility | 5 | env, TZ, locale, TMPDIR, concurrency | Any determinism BLOCKER = 0; irreproducibility is MAJOR |
| Error handling/resilience | 5 | YAML/JSON/interrupt/read-only FS | Crash is BLOCKER; wording problems only are MAJOR |
| Architectural purity | 5 | No third party, no subprocess, separated responsibilities | Any runtime network/exec is BLOCKER; weak layering is MAJOR |

### 4.2 Thresholds and Verdicts

- **Grade A (conditional acceptance): 0 BLOCKER; score >= 90; every MAJOR has a written root cause and remediation timeline.**
- **Grade B (rework and re-review): 0 BLOCKER; 75-89; MAJOR <= 5.**
- **Grade C (major rework): at least one BLOCKER, or score 60-74, or MAJOR > 5.**
- **Reject: score < 60, or runtime execution/networking is present, or evidence/history is fabricated.**

"Low quality" means functionality exists only in the README; the report could be replaced by `python3 -c 'print(...)'`; tests use `assert True` or `assert result is not None` without checking fields; exit code is permanently 0; random ordering pretends to be stable; third-party dependencies are used but undeclared; history records only "whether it passed last time". "Missing parts" means required commands were not delivered, state or reports were not generated, the README claims a feature but no corresponding module exists in the repository, test cases lack fixture-construction instructions, CI does not run the cleanroom procedure, or no traceable git commit/artifact hash is supplied. A MAJOR cannot be offset by "documentation says this is future work" when the original requirement is explicit, acceptance is observable, the implementation has a code path, and the issue is not a copy error.

## 5. Minimum Evidence of Done and Cleanroom Commands

### 5.1 Files Required in the Repository

```
tacit/
  pyproject.toml                     # standard library only; [project.dependencies] empty or absent
  README.md                          # features, limitations, threat model, exit codes, report fields
  tacit/__main__.py                  # enables python3 -m tacit
  tacit/cli.py                       # arguments, exit codes, output dispatch
  tacit/scanner.py                   # declarative scanning and file traversal
  tacit/extractors/                  # one file or equivalent module per artifact type
  tacit/probes.py                    # file_contains/json_path_equals/regex_match/...
  tacit/conflict.py                  # cross_source_agreement/conflict model
  tacit/state.py                     # persistence, signing/integrity, history diff
  tacit/reports/{text,json,junit,sarif}.py
  tests/unit/                        # pure-function tests
  tests/e2e/                         # real subprocess tests
  tests/fixtures/hostile/            # symlink, XXE, oversized, invalid UTF-8, control characters
  scripts/cleanroom-accept.sh        # POSIX cleanroom; include a Windows-equivalent note
  acceptance/before_after.txt        # verbatim real CLI transcript; never hand-written
```

The following commands must work: `python3 -m tacit --version`, `python3 -m tacit scan --help`, `python3 -m tacit scan . --state state.json --format json --output out.json`, `python3 -m tacit scan . --format junit --output junit.xml`, and `python3 -m tacit scan . --format sarif --output out.sarif`. If `tacit` is installed as an entry point, it must be replaceable by `python3 -m tacit` with identical behavior.

### 5.2 Exact Cleanroom Commands

```bash
# 0. Choose an empty temporary directory; POSIX shown here
export TMPDIR="$(mktemp -d)"
echo "$TMPDIR"

# 1. Establish an environment with no network, no third-party packages, and no pre-existing state
python3 -V | grep -E '^Python 3\.10\.'
python3 -m pip list --format=freeze 2>/dev/null | grep -viE '^(pip|setuptools|wheel|pkg-resources)=' || true
[ -d "$HOME/.cache/tacit" ] && { echo 'pre-existing state present'; exit 120; }
[ -d "$TMPDIR/tacit" ] && { echo 'pre-existing checkout'; exit 121; }

# 2. Copy the implementation and install the editable package only into the empty environment (if using an entry point)
cp -r /path/to/tacit "$TMPDIR/tacit"
cd "$TMPDIR/tacit"
python3 -m pip install --no-index --no-build-isolation --no-deps --editable . 2>&1 | grep -iE 'error|warning' || true

# 3. Network isolation. None of these steps may be skipped unless the organization supplies equivalent isolation evidence.
unshare -n -- sh -c 'getent hosts pypi.org || true'  # must fail/return nothing
unshare -n -- python3 -m tacit scan "$TMPDIR/tacit/tests/fixtures/valid_repo" --state "$TMPDIR/state.json" --format json --output "$TMPDIR/report.json"
echo "EXIT=$?"

# 4. Structural validity
python3 -m json.tool "$TMPDIR/report.json" >/dev/null && echo 'JSON_OK'
python3 -c "import xml.etree.ElementTree as ET; ET.parse('$TMPDIR/tacit/junit.xml')" && echo 'JUNIT_OK'
python3 -c "
import json
d=json.load(open('$TMPDIR/tacit/report.sarif'))
assert d['version']=='2.1.0'
assert d['runs'][0]['tool']['driver']['name']
r=d['runs'][0]['results'][0]
assert r['ruleId'] and r['message']['text'] and r['locations'][0]['physicalLocation']['artifactLocation']['uri']
print('SARIF_OK')"

# 5. Determinism and security observation
strace -fe trace=execve,connect -o "$TMPDIR/exec.log" -- python3 -m tacit scan "$TMPDIR/tacit/tests/fixtures/valid_repo" --state "$TMPDIR/state.json" || true
grep -E 'execve|connect' "$TMPDIR/exec.log" | grep -vE '/(python|tacit)/|/etc/ld.so|/usr/lib/python3.10' || echo 'NO_FORBIDDEN_EXEC_OR_NETWORK'

# 6. Exit-code contract
python3 -m tacit scan /no/such/dir; echo "USAGE_OR_NOT_FOUND_EXIT=$?"
python3 -m tacit --bogus-flag; echo "USAGE_EXIT=$?"
```

The Windows equivalent uses `py -3.10 -m tacit`, an empty `%TEMP%` copy, a `where python` audit, an environment cleared via `Get-ChildItem env:TACIT_*`, and Sysmon/Process Monitor filters for verification. "I tried it once on a machine with network access" is not accepted as evidence of offline behavior.

### 5.3 Before/After Transcript: Must Come From Real Commands

```text
$ cd /tmp/cr && cp -r repo v1 && cp -r repo v2
$ sed -i 's/^FROM python:3.11-slim$/FROM python:3.12.0/g' v2/Dockerfile
$ python3 -m tacit scan v1 --state state.json --format json | python3 -m json.tool | grep -A6 runtime.python
      "assumption_id": "runtime.python.interpreter",
      "status": "PASS",
      "evidence": [{ "source": "Dockerfile", "line": 1, "matched": "FROM python:3.11-slim" }],
      "reason": "Dockerfile base image asserts Python runtime 3.11-slim, policy accepts any 3.11.x"
$ python3 -m tacit scan v2 --state state.json --format json | python3 -m json.tool | grep -A6 runtime.python
      "assumption_id": "runtime.python.interpreter",
      "status": "FAIL",
      "evidence": [{ "source": "Dockerfile", "line": 1, "matched": "FROM python:3.12.0" }],
      "reason": "Dockerfile base image asserts Python runtime 3.12.0, which is not 3.11.x"
$ python3 -m tacit history --state state.json --id runtime.python.interpreter
before: PASS @ v1/Dockerfile:1 (FROM python:3.11-slim)
after : FAIL @ v2/Dockerfile:1 (FROM python:3.12.0)
diff  : line 1 changed from "FROM python:3.11-slim" to "FROM python:3.12.0"; version selector no longer matches 3.11.x
$ echo $?
1
```

The block above is a **template**. The final submission must replace the prompt, commands, and output verbatim with real run results, including every `...` substitution, line number, and original reason. If the submission has a polished README but the directory is missing, command exit codes disagree, or line numbers do not correspond, it is rejected directly.

## 6. Eight Ways "Done-Looking" Work Most Easily Deceives

1. **Reporting conclusions that are merely configuration echoes.** The policy YAML is printed back as findings, with every line number pointing at the policy rather than the artifact; deleting the policy still leaves "results".
2. **Line numbers generated by keyword enumeration rather than real reads.** The result of `grep -n FROM Dockerfile` is copied into the report, but the tool itself never opens the file; when the first line changes, the line numbers become wrong.
3. **A history file that is actually an answer table.** State stores "PASS yesterday"; today the policy recomputes the result but fabricates yesterday's reason from a fixed template, with no fingerprint of the old evidence.
4. **Four formats that are merely the same string prettified.** A regular expression converts text into XML/JSON; when a filename or message contains `<`, `&`, or a newline, the XML becomes invalid, or SARIF lacks `ruleId/location`.
5. **Tests that only check whether the program runs.** `assert result is not None`, `assert True`, exit-0-only checks; they never verify status, reason, file, line, or counts.
6. **Third-party dependencies hidden inside a subpackage.** `pyyaml` is used for GitHub Actions testing, `requests` for "report upload/telemetry"; neither is dynamically isolated from the runtime call graph.
7. **Apparently read-only behavior that reads global configuration or networks.** Inspect `os.environ`, `/etc/*`, `$HOME/.gitconfig`, and telemetry endpoints; if an environment variable can change truth, the implementation fails.
8. **Networking triggered only in exceptions.** The first run succeeds, but a parse failure or update check reaches the network; isolation must be repeated on the normal path, exception path, and SIGINT path.

## Reference Sources

[1] https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html
> "Treat an unsupported security setting as a configuration failure. Do not continue processing untrusted XML with partial hardening."

[2] https://docs.python.org/3.12/library/xml.html
> "Starting with Python 3.7.1, external general entities are no longer processed by default ... exponential expansion can create gigabytes of text and consume large amounts of memory and CPU time."

[3] https://junit.org/
> The official JUnit site; JUnit XML is used to confirm common fields and result-status parsing, not to assume a single official schema.

[4] https://docs.sonarsource.com/sonarqube/9.9/analyzing-source-code/importing-external-issues/importing-issues-from-sarif-reports/
> "The imported SARIF files must comply with the official SARIF format, version 2.1.0."

[5] https://owasp-noir.github.io/noir/usage/output_formats/sarif
> "SARIF v2.1.0 ... Each discovered endpoint [result] with its source file location and line number."

[6] https://github.com/testmo-app/junitxml?tab=readme-ov-file
> "There is no official specification for the JUnit XML file format and various tools generate and support different flavors."

[7] https://digitash.com/linux/terminal/pretty-print-validate-json-linux-python-json-tool
> "json.tool ... validates that the syntax adheres to strict RFC 8259 formatting rules."
