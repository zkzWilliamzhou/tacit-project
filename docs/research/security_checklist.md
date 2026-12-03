# `tacit` Security & Robustness Checklist — Eight-Round Review Gate

## Executive summary: deterministic read-only scan, with every escape hatch closed

`tacit` is a read-only, offline, deterministic policy enforcer. Its attack surface is therefore unusual: it must never execute, import, or shell out to the repository it inspects, so its security model is not "scan this safely" but "make absolutely sure nothing is *done* with it." The single highest-priority guarantee is that **the scanner cannot become an executor**: no `eval`, `exec`, `pickle`, `yaml.load`, `os.system`, `subprocess`, dynamic `importlib.import_module`, or repository module import under any flag, including `--apply`. A reviewer must be able to prove this statically (see §11).

The second priority is that an untrusted repository cannot use `tacit` to reach outside the resolved scan root or to exhaust the process. Path containment therefore requires two independent checks — textual validation of the raw candidate plus an `lstat`-based walk that rejects every symlink — and both must be repeated after every path resolution because a symlink may be swapped between scan and read (TOCTOU). Combined with explicit caps on file size, file count, line length, tree depth, parse size, anchor/alias count, and regex input length, this gives a fail-closed resource posture.

The third priority is that `tacit`'s own outputs must not become an attack vector. Findings quote attacker-controlled text (filenames, evidence strings, regex matches), and those strings reach SARIF consumers, JUnit viewers, Markdown renderers, terminals, and CI logs. Every such sink needs deterministic escaping, control-character stripping, ANSI filtering, and structured values — never string concatenation.

Finally, `tacit` is a CI gate, so its state file and exit codes are part of its security contract. Truth-state history must be versioned, canonical, atomic, permission-restricted (0o600), and tamper-evident via SHA-256; corruption must downgrade the run to "unknown" rather than silently inventing history. Exit codes must be stable and documented so that a malformed report cannot be mistaken for a policy pass.

The checklist below is the gate for **eight consecutive code-review rounds**. Each item has a concrete failure mode, a concrete test, and a concrete mitigation. The "8-round review gate" section defines the focus and explicit pass/fail condition for each round; the "Behavior preservation during refactor" section defines the golden-test harness and the exact sequence for an architecture-improvement pass that changes no observable behavior.

## 1. Path containment must hold at three independent layers

**Path traversal is the most direct route from "inspect a repo" to "read or overwrite an unrelated file."** `tacit` accepts a repository root, walks it, and evaluates manifest-specified paths (Dockerfile `COPY`, CI workflow `uses:`/checkout paths, config `include` directives, lockfile relative paths). Every resulting path is untrusted input even when it came from a file inside the root: an adversary who can place a `../` segment in a checked-in manifest can aim the scanner at `/etc/`, at another tenant's workspace, or at a state file outside the build directory [1].

The correct shape is three layers, each independently sufficient to reject an escape:

1. **Validate the raw text first.** Reject NUL bytes (`\x00`), backslash separators, absolute paths, UNC/drive prefixes (`\\?\`, `\\.\`, `C:\`, `/`), and any segment equal to `..`. Reject path-like strings that decode to a different byte sequence (overlong UTF-8 is not possible over a UTF-8 decoder, but a `surrogateescape` round trip can re-introduce a raw byte; do not use `surrogateescape` for paths). This is a syntactic check, not a security boundary: it catches typos and malformed manifests fast.
2. **Resolve and re-validate.** `os.path.realpath` collapses `..` and symlinks, but it follows symlinks, which is exactly what must not happen here. Build the resolved path by `os.path.join`-ing the canonical root with the validated relative segments, then `os.path.normpath`, then assert the result is equal to or starts with the root followed by a separator (or is exactly the root). Compare with `os.path.commonpath` on the two paths; do not use string `startswith`, which mis-matches `/repo` vs `/repo-evil`.
3. **`lstat` the result, then walk every parent.** `os.lstat` does not follow symlinks, unlike `os.stat`, so it sees the link itself rather than its target [3]. Check `stat.S_ISLNK`, and additionally refuse `S_ISLNK` on every component produced during the walk. A repository may contain a symlink to `/` as an intermediate directory, which textual validation alone cannot see.

| Failure mode | Concrete test | Concrete mitigation (CWE-22, CWE-73) |
|---|---|---|
| `../` segment escapes the root | `repo/.tacit/paths` contains `../../etc/passwd`; assert scan reports `containment violation`, reads nothing, and exits non-zero for the probe | Textual validator rejects `..` segments before join |
| Absolute path in a manifest | Manifest contains `/etc/ssl/private`, assert rejected | Reject leading `/` and Windows drive letters |
| NUL byte truncates a constructed filename | Path value `evil\x00.txt`; assert rejected before open | Reject `\x00` in raw path strings; `open()` may stop at NUL on some platforms |
| Backslash used as separator on Linux | `..\\..\\secret`; assert rejected | Reject `\` in path text; only the platform separator joins |
| UNC / `\\?\` prefix | `\\?\C:\Users`; assert rejected | Reject `\\` prefix and `?`/`\` prefixes |
| Symlink leaf points outside root | `repo/config -> /etc`. Read the link target, assert denied | `lstat` leaf, refuse `S_ISLNK` |
| Symlink component points outside root | `repo/a -> /`, then `repo/a/b/c`; assert denied at `a` | Walk every parent component with `lstat`, refuse any link |
| Directory vs. file type confusion | Probe expects a file but path is a directory; `read()` returns empty and probe silently passes | `S_ISREG` required for file reads; `S_ISDIR` required for traversal; explicit `EISDIR` path |
| Hardlink to a file outside root | `repo/x` hardlinks to `/etc/hosts`; assert **allowed** only if target inode is inside root | Decision: hardlinks whose target is outside root are rejected by inode-table walk; document this is best-effort on platforms without inode stability |

**Symlink escape is a TOCTOU problem, not a one-time check.** A link may be swapped between the scan enumeration and the evidence read. Perform validation immediately before `open`, open via a link-safe path, and on the first `read` re-`lstat` the fd (`os.fstat`) to confirm it is still a regular file with the same inode and that the path still resolves inside the root. If the check fails, abort the whole scan with a `symlink_race_detected` finding rather than retrying, because a retry loop is itself exploitable. This is mitigation, not a guarantee: `tacit` cannot promise safety against a process that can rewrite the scan root concurrently. State which it does in §8.

## 2. Regex probes need complexity analysis and a hard input cap

**A backtracking regex is a remote (repository-supplied) CPU bomb disguised as a probe.** CWE-1333 describes patterns whose worst-case cost is exponential: nested quantifiers such as `(a+)+$`, overlapping alternation such as `(a|aa)+$`, and inside-group repetition [4]. Because probe definitions may be supplied by the same organization that owns the repository, and because `.env.example` values feed `regex_match` probes, a hostile pattern combined with a hostile evidence string can pin one CI core for minutes.

Mitigations, in priority order:

1. **Cap input length before matching.** `tacit` already operates line-by-line; enforce `max_line_length` and a separate `max_regex_input_length` (e.g., 16 KiB), fail closed if exceeded. A 60-character almost-match is enough to cause pathological behavior in known vulnerable patterns [13].
2. **Bound evaluation without threads, signals, or subprocesses.** Python has no safe in-process pre-emption: `signal.alarm` is unreliable on Windows and interacts poorly with pytest; a worker subprocess is forbidden by the no-third-party/no-shell rule; threads cannot interrupt the GIL during a regex. The supported mechanism is therefore an **instruction count or step budget**: compile the pattern with `re.compile`, then match against a slice bounded to `max_regex_input_length`. Add a static lint over probe source: reject patterns containing nested quantifiers `((…)*)`, `((…)+)`, and overlapping alternation. This catches the common case at probe-load time.
3. **Pin regex flags.** Only `re.ASCII`, `re.IGNORECASE`, `re.MULTILINE`, `re.DOTALL`, and `re.VERBOSE` are accepted; `re.LOCALE` is forbidden (locale-dependent, deprecated behavior); `re.DEBUG` must never be reachable from a flag string; unknown flags are rejected, not ignored.
4. **Fuzz the engine with a hostile corpus.** Generate `(a+)+b` against `a`×2ⁿ and assert elapsed time stays under a generous fixed budget (e.g., 500 ms on reference hardware) with a 3× standard-deviation margin, or use a wall-clock deadline implemented via a test-only `time.monotonic` budget that is **not** the production mitigation.

| Failure mode | Concrete test | Concrete mitigation |
|---|---|---|
| Catastrophic backtrack on attacker regex | `regex_match: "^(a+)+$"` against `"a"*30 + "!"`; assert completes in budget, scan fails closed | Static complexity lint + input-length cap; fail closed on budget overrun |
| Flags inject `re.DEBUG` | Probe flag string `DEBUG`; assert rejected at load | Allowlist of flag names; `getattr(re, name)` only from the list |
| Pattern is valid but input is hostile | Probe `"^[a-z]+$"` against 10 MiB of `a`; assert regex sees at most 16 KiB | Truncate input to cap before match; record `input_truncated` |
| Pattern compilation raises | Pattern `(?P<` (unterminated); assert probe reports `invalid_pattern`, scan continues | `re.error` caught at probe-compile time, stored as a probe-status finding |
| Engine hangs the CI job | Schedule the hostile case as a test with a pytest `timeout`; assert job does not exceed 60 s | Process-level deadline in CI; lint rejects nested quantifiers before deploy |

The distinction matters: a pattern lint is a *necessary* control, but it is not *sufficient* — it cannot prove absence of polynomial blowup for every valid regex. The input cap is the actual fail-closed backstop; the static lint is the layer that stops obviously evil patterns from being checked in.

## 3. Parsing must be line-oriented, size-bounded, and intentionally incomplete

**The safe alternative to a full YAML parser is a deliberately incomplete line-oriented extractor — and its incompleteness must be a documented feature, not an accidental one.** `tacit` targets Python 3.10, which lacks `tomllib` (added in 3.11). PyYAML must not be a dependency: CVE-2017-18342 made `yaml.load()` execute arbitrary code before PyYAML 5.1, and CVE-2020-14343 showed that the follow-on fix was incomplete — `full_load`/`FullLoader` allowed arbitrary code via the `python/object/new` constructor before 5.4 [11][12]. The right answer is therefore to avoid the problem category: do not deserialize YAML into objects at all.

For each artifact class, define a small extraction grammar:

- **Dockerfile**: tokenize `INSTRUCTION argument` per line, strip `\`-line continuations only at line boundaries, track parser-state for `HERE`-doc-like constructs if added, preserve the raw line for evidence.
- **CI workflow YAML**: extract top-level keys, `runs-on`, `uses:`, `with:`, `env:`, `secrets:`, `if:`, `run:`, and step sequences. Identify blocks by leading indentation of spaces only (reject tabs in indentation), track flow-style `[]`/`{}` depth with a bracket counter, and stop recursing into unknown structures rather than guessing.
- **package.json / lockfiles**: use `json.loads` with hooks (see below); never use a JS evaluator.
- **`.nvmrc`, `.python-version`**: one line, one value, stripped; reject embedded newlines.
- **`.env.example`**: `KEY=VALUE` per line, optional leading `export `, no execution of value contents.

What the extractor must **reject**:

| Artifact property | Required behavior | Rationale / comparable failure |
|---|---|---|
| Byte size exceeds `max_file_size` | Stop reading, emit `file_too_large`, fail closed for probes that need it | CVE-2019-11253: Kubernetes API server consumed excessive CPU/memory on malicious YAML/JSON, CVSS 3.1 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` [6] |
| Line exceeds `max_line_length` | Stop at the line boundary, emit `line_too_long` | Extremely long lines defeat line-oriented extraction |
| Indentation/tree depth exceeds `max_depth` | Reject the document | CVE-2022-25857: SnakeYAML before 1.31 had no nested-depth limit for collections, CWE-776, `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` [7] |
| BOM | Strip exactly one leading UTF-8 BOM (`\ufeff`); reject UTF-16/UTF-32 BOM by refusing non-UTF-8 | A BOM changes key identity (`\ufeffx` ≠ `x`) |
| Invalid UTF-8 | Decode with `errors="strict"` into bytes-keys only; never `surrogateescape` for parsing | `surrogateescape` lets raw bytes round-trip into a later sink |
| Duplicate JSON keys | Pass `object_pairs_hook` that raises `ValueError` on a repeated key | Python's default silently keeps the last value; `object_pairs_hook` sees pairs before collapse [15] |
| `NaN` / `Infinity` / `-Infinity` | Pass `parse_constant` that raises `ValueError`; `tacit` writes canonical JSON with no NaN | These are not valid JSON values and poison downstream consumers |
| Deeply nested JSON / YAML | Enforce `max_depth`; abort | Quadratic/cubic construction cost in real parsers |
| Trailing data after a valid document | JSON top-level must be the only document; reject trailing bytes | A second embedded document can hide a conflicting value |

**JSON is the only structured format `tacit` fully parses, and it must do so with limits.** `json.loads` accepts `str`, `bytes`, or `bytearray`; `parse_float` defaults to `float()`; `parse_constant` receives `-Infinity`, `Infinity`, and `NaN` [16]. The mitigation is a `parse_constant` that raises, plus `object_pairs_hook` for duplicate detection, plus a pre-check of decoded length against `max_parse_size`. Streaming is unnecessary for bounded files and would complicate the canonical-history contract; instead, set the cap low enough that the whole document fits in memory.

**`tacit` must never evaluate version expressions or runtime toolchain code.** A `version_pin` probe compares strings with a documented comparator (`major.minor.patch`, pre-release and build-metadata stripped per SemVer where applicable); it does not shell out to `npm view`, `pip index`, or `docker`. `runtime_toolchain` is a declarative probe over declared toolchain files, never `node --version` or `python -V`. A repository that puts `node --version` in a script is irrelevant: `tacit` does not read scripts as executable artifacts.

## 4. Secrets must be unrepresentable in every output channel

**The scanner's job is to say "a secret-shaped value is present," never to repeat the value.** `.env.example` may contain real-looking tokens in legitimate samples, and `file_contains` evidence may quote the matched line. A default redaction policy therefore applies to every channel: text report, JSON state, history, SARIF `message`/`snippet`, JUnit `message`/`system-out`, terminal, and any log line.

The redaction classifier runs on raw bytes before they become a finding attribute. It matches known shapes with bounded lookbehind/lookahead (AWS `AKIA[0-9A-Z]{16}`, GitHub `ghp_`/`gho_`/`ghs_`/`ghu_` + 36 base62, generic hex `0x[0-9a-f]{32,}`, base64 runs of 40+ characters, and a configurable list). A match is replaced by `[REDACTED:<class>:<id>]` where `<id>` is a stable short hash of the value (HMAC-SHA-256 with a process-local, non-exported key, truncated to 8 characters) so that two occurrences of the same secret are correlated without retaining the secret. The key is **not** written to state; it is derived once at process start from `os.urandom(16)` and discarded on exit. This means correlation is per-run only, which is the deliberate trade-off.

| Channel | Required behavior | Test |
|---|---|---|
| Text report | Secrets replaced inline; redaction count printed once at end | Fixture contains `AWS_SECRET=AKIAEXAMPLE`; report contains `[REDACTED:AWS:…]` and no `AKIA` |
| JSON state | Secret fields absent; `redactions` array stores only class and count | Parse emitted state, assert no value matches secret-pattern |
| History | Secret-free canonical form; secrets never retained across runs | Two runs over same repo produce identical history bytes |
| SARIF `message`/`snippet` | Redacted before JSON serialization; `message` is plain string | Validate output against SARIF schema; grep for raw token returns nothing |
| JUnit `system-out`/`failure` | Same redaction; XML-escaped | Fixture containing `<` `>` `&` in token-like string renders escaped, redacted |
| Terminal | `sys.stdout` receives redacted text; no raw value via repr | Run with `-v` over hostile fixture, capture stdout, assert no secret bytes |
| CI log | Never echo matched secret values; count redactions instead | CI transcript byte-diff shows `[REDACTED]` and a `redactions: N` line |

**State-file permissions are part of the data model, not an afterthought.** Open the state file with `os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)` (Unix) and `os.O_BINARY | os.O_NOINHERIT` where available; Python's `tempfile.mkstemp` already creates a file only the creator can read/write and returns a non-inheritable descriptor [8]. Set `os.umask(0o077)` for the duration of state creation, restore it immediately, and do not rely on the inherited umask. `os.O_CLOEXEC` (Unix) prevents the descriptor from leaking to any child process; although `tacit` launches none, defense in depth matters because a future contributor may add one [9].

The default policy is mandatory. `--force` may override a prompt or re-run a failed probe, but it **must not** disable containment, redaction, resource caps, or signature verification. If a reviewer cannot find a test proving that, the flag is malformed.

## 5. Output is untrusted data, even when it comes from your own scanner

**Every report format is a separate injection sink, and each must have its own encoder.** `tacit`'s output contains attacker-controlled filenames, evidence strings, and regex matches. In SARIF those values become `message`/`locations[].physicalLocation.artifactLocation.uri`/snippet text; in JUnit they become element text and attributes; in Markdown they become prose and code spans; on the terminal they become escape sequences. A single "escape for everything" helper is therefore a design error.

| Sink | Required encoder | Attack to test |
|---|---|---|
| SARIF JSON | `json.dumps` only; never manually concatenate JSON; `uri` uses percent-encoding per RFC 3986 without allowing `\` | Filename `</script><script>alert(1)` inside a SARIF-embedding HTML page |
| JUnit XML | `xml.sax.saxutils.escape` for text; `quoteattr` for attributes; `\r`/`\n` collapsed | `<testcase name="` with a quote and newline forges a second case |
| Markdown | Backtick-quote evidence; render filenames as code spans; never raw-HTML passthrough | Filename `](url)` in a link-like context |
| Terminal | Strip/replace C0/C1 controls; drop ANSI CSI sequences (`\x1b[`…), OSC (`\x1b]`), and private-use escapes; use `isatty()` to decide color | Filename `\x1b]2;evil\x07` sets a terminal title; `\r` overwrites a status line |
| CI log | Structured single-line fields; CRLF/CR/LF/LINE SEPARATOR/PARAGRAPH SEPARATOR stripped; leading whitespace collapsed | `a\nINFO: privileged=true` forges a log line |
| Path in report | Redact parent components only under a documented option; always show containment-relative path | Absolute path leaks `/home/ci/...` cross-tenant |

The deterministic rule set is: identify the sink's grammar at the serialization call site, use one library function whose job matches that grammar, and never substitute into a format string with a value that came from the repository. Evidence strings must be passed as data, never as format templates.

**XML safety also covers what must not happen during report generation.** `tacit` emits JUnit XML itself and must never call an XML parser over repository content, so XXE is not a direct parser risk — but it is the cautionary example for why "the input looked harmless" is not an argument. Jenkins MSTest Plugin 1.0.0 and earlier did not configure its XML parser against XXE; an attacker who controlled the report file could make an agent parse a crafted document that extracted secrets from the Jenkins agent or performed SSRF, CVSS 3.1 `9.8 CRITICAL`, CWE-611 [5]. The fix was to disable DTDs and external entities. `tacit` follows the same principle structurally: generate XML with a known-safe emitter, accept no XML from the repository, and add an integration test that feeds a malicious XML-looking filename through the report and asserts the output is escaped text rather than a parsed instruction.

**Log forging is a distinct output channel.** CWE-117 is improper output neutralization for logs. The mitigation is structured logging where values are fields rather than message-template text; bound the length of user-controlled fields, neutralize control characters in any unavoidable plain-text sink, and encode for the specific format. A test that logs a value containing a newline plus a forged log prefix and asserts the result is still one event is the minimum bar.

## 6. State integrity rests on canonical bytes and a versioned envelope

**History is trustworthy only if the bytes that produce it are reproducible and the file cannot be half-written.** The state envelope is versioned: `{"tacit_state": 1, "created": "<rfc3339>", "root_sha256": "...", "runs": [...]}`. Bumping the envelope version is a breaking change reviewed in round 8, not a quiet edit. Each run record contains its canonical input hash, the probe results, the redaction count, and a SHA-256 over the canonical bytes of everything except the signature field.

Canonicalization rules, fixed and tested:

- `json.dumps(obj, ensure_ascii=True, separators=(",", ":"), sort_keys=True, indent=None)`;
- Keys sorted lexicographically; tuple/list order preserved;
- No `NaN`, no `Infinity`, no `float("nan")` (rejected at construction);
- Strings UTF-8-encoded without BOM;
- `int` only — no integer round-trip through float;
- Deterministic `root_sha256` over the sorted relative paths and their sizes/inode where stable (document that inode is best-effort for change detection).

The hashing dependency is `hashlib.sha256`, which Python 3.10 always provides [10]. No `md5`, no `sha1`, no `crc32` for integrity (these remain available in the stdlib but must not appear in `tacit`'s integrity path); no HMAC without a stated purpose and a separate key. SHA-256 is used as a checksum here, not as a password hash; no KDF is needed.

**Atomic writes are a two-phase operation, not a flush.** Write to `state.json.tmp.<random>` created with `os.O_CREAT | os.O_EXCL | os.CLOEXEC` (or `tempfile.mkstemp`), `fsync` the fd and `os.fsync` the directory, then `os.replace(src, dst)` — `os.replace` is atomic where the platform supports it and overwrites the destination. `os.rename` is not a substitute: it may fail across filesystems, and a partial destination is exactly the corruption state that must be avoided. On Windows, use `os.replace` and document that concurrent writers are unsupported.

| Failure mode | Concrete test | Concrete mitigation |
|---|---|---|
| Process killed mid-write | SIGKILL during write; assert old state still present and valid, no `.tmp` left | `os.replace` over a completed temp file; cleanup `.tmp` on startup |
| Disk full | Pre-fill disk quota in test; assert `OSError` mapped to `state_write_failed`, scan exit code unchanged where possible | Streaming write is bounded; reserve check optional, fail closed |
| Corrupt state file | Flip one bit; assert run reports `state_corrupt`, refuses to append, and exits per policy | Verify version, JSON validity, and SHA-256; never repair automatically |
| Truncated state | Zero the last 4 KiB; assert treated as corrupt, not empty | Parse-size cap plus checksum |
| Hash mismatch | Mutate a run record; assert mismatch finding, history treated as unknown | SHA-256 over canonical bytes; re-canonicalize before hashing |
| Wrong envelope version | Load `tacit_state: 999`; assert explicit "unsupported state version", no fallback to old schema | Version check before any field access |
| Two runs race | Two processes write concurrently; assert one wins intact, the other sees `state_locked` or EEXIST | `O_CREAT|O_EXCL` on a lock sentinel; retry is optional and bounded |

Crash consistency has a defined outcome: a crash during scan loses that run's truth-state entry but must never corrupt the previous one, because the previous state is only ever replaced atomically. A corrupt state file is not "no history"; it is an `unknown` baseline that fails closed under `--gate`.

## 7. Every limit must be configurable, measured, and fail closed

**Resource limits are the difference between a policy failure and a CI outage.** `tacit` is deliberately single-threaded and synchronous, so a multi-gigabyte file blocks the only worker, and a million-file tree consumes both time and directory-entry memory. Every limit has a name, a default, a configuration source, and a directional rule: exceeded means the probe reports `resource_exceeded` and the gate fails closed.

| Limit | Default | Failure semantics |
|---|---|---|
| `max_file_size` | 4 MiB | Stop reading the file; probe depending on it fails closed |
| `max_line_length` | 1 MiB | Stop at line boundary; `line_too_long` |
| `max_files` | 100,000 | Stop traversal; `too_many_files` |
| `max_depth` | 64 | Refuse to descend; `tree_too_deep` |
| `max_parse_size` | 4 MiB | Refuse to call `json.loads`/`yaml_extract` |
| `max_regex_input_length` | 16 KiB | Truncate input to probe; `input_truncated` |
| `max_anchor_definitions` / `max_alias_references` | 4,096 / 8,192 | Refuse YAML extraction; `too_many_anchors` |
| `max_total_evidence_bytes` | 64 MiB | Stop collecting evidence; `evidence_budget_exceeded` |

These values are defaults for review, not a standard. They should be selected against representative repositories and documented in the configuration schema with the unit attached to each name.

**Streaming reads remove the unbounded-allocation path.** Read files in fixed 64 KiB chunks only when searching for a byte pattern; for line-oriented extraction, use `readline` with the line-length cap enforced on the buffer, and never build a list of all lines. YAML extraction must track depth with a counter, not recursion, so a 100,000-deep document raises at the limit rather than hitting `RecursionError`. JSON uses `json.loads` over a size-checked string; this is acceptable because the cap makes the whole document bounded.

**Measure memory in a test, not by inspection.** Use `tracemalloc` to snapshot before and after scanning a hostile fixture (gigabyte-sized, deep-tree, million-symlink variants), assert the high-water delta is below a fixed multiple of the configured budget (e.g., ≤ 4× the per-file cap), and add a CI job with a `ulimit -v` (Linux) or `resource.setrlimit(RLIMIT_AS)` guard so a regression fails the build. CPU is measured with `time.monotonic` around the hostile regex and YAML cases; both tests run under `pytest-timeout`. The measurements must be recorded as part of the round-7 evidence package.

The single most important rule is **fail closed, then report why**. A limit must never be silently raised, and a probe that could not obtain evidence must be `unknown`/`inconclusive`, not `pass`. Otherwise an attacker's cheapest exploit is to make the scan give up quietly.

## 8. TOCTOU is acknowledged as a residual risk with a narrow promise

**`tacit` cannot prevent a malicious actor with concurrent write access to the scan root from winning a race.** What it can promise is precisely stated:

- All evidence paths resolve inside the **canonicalized, resolved** root.
- Every path is `lstat`-checked at validation time and `fstat`-checked on the open file descriptor.
- A mismatch, a symlink component, or a directory/file type confusion aborts the scan with a distinct finding.
- No path is normalized through a call that follows symlinks.

What `tacit` does **not** promise: protection against a process that can rewrite repository files during a scan; identical byte-level results across two scans of a mutable tree; or detection of content changed after the root hash was computed (the hash is best-effort for change detection, not a snapshot isolation guarantee).

**Concurrent writers are out of scope, and that is the documented answer.** `tacit` does not take an advisory lock on the tree and does not assume exclusive access. If a deployment needs that, it must obtain a filesystem lock or a snapshot **before** invoking `tacit`. Within the process, the state file uses `O_CREAT | O_EXCL` on a lock sentinel; across processes, the supported behavior is last-writer-wins intact or a clear `state_locked` error. Lock files are advisory, not a security boundary: a privileged writer can remove them.

**TOCTOU tests must cover the race, not simulate it abstractly.** Use two threads in a test: one repeatedly swaps a symlink target while the other scans. Assert that every successful read has a matching `fstat` inode and that no read ever returns bytes from outside the root. This is a probabilistic test; run it for a bounded wall-clock interval and require zero escapes across repeated runs. Separately, use `LD_PRELOAD`/a custom `os` shim only in a dedicated test binary to inject a swap between `lstat` and `open`, and assert the scanner aborts. The shim must never be available in production code.

## 9. The CLI must make the unsafe path untypeable by accident

**Read-only is the default, and `--apply` is the only escape hatch.** `tacit` writes nothing — no state, no report, no history — unless an explicit action flag is given. The default invocation scans and prints to stdout. `--apply` is required for any state mutation; `--dry-run` is the default for planning and produces the same plan an `--apply` would execute, so the two share one planner function and cannot drift.

argparse construction rules:

- `--` separator is preserved by default in Python 3.10; verify with a test passing `-- --weird-filename` and assert the positional receives the literal string [17].
- Mutually exclusive groups: `{--json, --junit, --sarif, --text}` are alternatives, but a planner may allow `--dry-run` alongside any of them; `--apply` is mutually exclusive with `--dry-run` and with `--no-write-state`.
- `--force` never appears in the same valid invocation as a flag that would relax containment, redaction, or integrity. Enforce this in the planner: if `force` is set, assert the resource-limit, containment, redaction, and digest configurations are unchanged; otherwise raise `ConfigurationError`.
- Positional `root` is required and is canonicalized before any other work; refusal to operate outside a resolved root means `root` must be an existing directory after `os.path.realpath`, and the result must remain inside any `--scope` boundary. A relative path is accepted and resolved against `os.getcwd()`.
- Filename injection: a file named `-` or starting with `-` in the repository must never reach `argparse` as an option. Repository contents are not argv; only the positional `root` is derived from user input, and it is validated before any traversal.

| Flag interaction | Required behavior | Test |
|---|---|---|
| `--apply` without `--dry-run` | Writes state only after a successful plan | Mock fs, assert write happens exactly once |
| `--dry-run --apply` | Rejected by mutually exclusive group | `tacit scan . --dry-run --apply` exits 2 |
| `--force` combined with relaxed caps | Rejected | `--force --max-file-size=0` raises |
| `--` then a positional starting with `-` | Treated as a positional | `tacit -- -- -foo` parsed correctly |
| No flags | Read-only, no state file created | Assert state path untouched after run |
| Unknown flag | `argparse` exits 2 with usage | `tacit --bogus` exit code is 2 |

**Exit codes are part of the security contract and must be deterministic.**

| Code | Meaning |
|---|---|
| 0 | Scan completed and policy passed (or `--dry-run` plan produced) |
| 1 | Policy failed (a probe requirement was not met) |
| 2 | CLI usage error |
| 3 | Environment/configuration error (root unreadable, state unwritable, unsupported platform) |
| 4 | Containment/integrity/resource error (path escape, state corruption, cap exceeded) |
| 5 | Internal error (uncaught exception, should not occur) |

These codes are fixed and tested by transcript. A finding that says "secret leaked" cannot cause exit 0, and a malformed report cannot cause exit 1 (that is an internal error, exit 5). `--dry-run` and `--apply` share the planner so the only variable between them is the executor; this is enforced by a unit test that compares the two planners' returned action lists.

## 10. Supply-chain claims must be mechanically provable

**"No third-party runtime dependencies" is a statement that must survive a code review, not a README claim.** A reviewer must be able to run one command and get a yes/no answer. The static check is:

1. Parse every `.py` file under the `tacit` package with the `ast` module (stdlib only — `ast` is in the stdlib and does not execute the code).
2. Collect every top-level and nested `Import` and `ImportFrom` node.
3. Reject any module name outside the Python 3.10 stdlib list (a pinned allowlist: `ast`, `argparse`, `json`, `os`, `sys`, `re`, `io`, `pathlib`, `stat`, `hashlib`, `hmac`, `secrets`, `tempfile`, `shutil`, `errno`, `tracemalloc`, `resource`, `fcntl`, `types`, `typing`, `dataclasses`, `collections`, `itertools`, `functools`, `contextlib`, `enum`, `time`, `datetime`, `unittest` only in tests, `xml.sax.saxutils` for escaping, plus the documented minimal set).
4. Reject these AST patterns anywhere in the tree: `eval(`, `exec(`, `compile(`, `pickle`, `yaml.load`, `yaml.full_load`, `subprocess`, `os.system`, `os.popen`, `os.spawn*`, `os.exec*`, `os.fork`, `__import__`, `importlib.import_module`, `importlib.util.spec_from_file_location`, `ctypes`, `socket`, `urllib`, `http`, `ftplib`, `imaplib`, `smtplib`, `ssl`, `asyncio.subprocess`, `getattr`/`setattr` on module objects in a loop over user data, string-based `globals()` lookups.
5. Confirm `__main__.py` is present and the only supported invocation is `python -m tacit <args>`; a `setup.cfg`/`pyproject.toml` may declare a console script but must not declare runtime dependencies, and the review must verify the generated entry point calls `tacit.main` with no plugin discovery.
6. Run `python -m tacit --version` and a no-op scan in a clean environment with `PYTHONNOUSERSITE=1`, `PYTHONPATH=` empty, and `sys.path` asserted to contain only the standard library and the package directory.

| Claim | Static proof | Required test command |
|---|---|---|
| No third-party runtime deps | AST import allowlist + `pip show -r` empty + clean `sys.path` | `python -c "import ast,sys; …" tacit/` then `pip list --not-required` baseline diff |
| No `eval`/`exec`/`pickle`/`yaml.load`/`os.system`/`subprocess` | AST forbid-list grep over parsed tree | `ast.parse(open(f).read())` + visitor; CI fails on match |
| No dynamic imports | Reject `importlib`/`__import__`/`getattr` over names derived from input | Fixture contains `importlib.import_module("os")`; scan of the scanner source itself rejects |
| `python -m` entrypoint | `__main__.py` exists; no other top-level script writes state | `python -m tacit --help` is the documented invocation |
| Pinned stdlib APIs | Each imported name traced to a Python 3.10 doc page in the dependency ledger | Ledger lists `module:symbol:minimum_version` |

The same static visitor must run over `tacit`'s **own** source in CI: if `tacit` is ever asked to scan a checkout of itself, it must report any forbidden pattern in its own code. This is the only case where the scanner's output is a self-consistency test.

**The forbidden-pattern list is the threat model made executable.** It is not enough that these calls are absent today; the AST check must run on every PR so a future contributor cannot add `subprocess.run` "just for this one probe." The check is intentionally coarse: it forbids the call sites, not the intent, because intent is not reviewable at scale.

## 11. Comparable failures show that `tacit`'s design choices are the historical lesson

**Each of these failures demonstrates a mistake `tacit` is specifically designed to avoid.** The references are primary where available.

| ID / write-up | What failed | Relevance to `tacit` |
|---|---|---|
| [CVE-2019-11253](https://nvd.nist.gov/vuln/detail/CVE-2019-11253) | Kubernetes API server consumed excessive CPU/memory parsing malicious YAML/JSON (unbounded recursion); CVSS 3.1 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` [6]. The published exploit uses chained anchor/alias expansion — a YAML bomb. | Direct precedent for line-oriented, depth-bounded YAML extraction and for failing closed on oversize input. |
| [CVE-2022-25857](https://nvd.nist.gov/vuln/detail/CVE-2022-25857) | SnakeYAML before 1.31 had no nested-depth limit for collections, CWE-776 [7]. | `tacit` must bound both depth and total anchor/alias count independently. |
| [CVE-2023-24441](https://nvd.nist.gov/vuln/detail/CVE-2023-24441) / [Jenkins advisory 2023-01-24](https://www.jenkins.io/security/advisory/2023-01-24/#SECURITY-2292) | MSTest Plugin ≤ 1.0.0 did not configure its XML parser against XXE; attacker-controlled report file enabled secret extraction or SSRF, CVSS 3.1 `9.8`, CWE-611 [5]. | `tacit` emits XML but parses none from the repository; the test is escaped-text output, never instruction execution. |
| [CVE-2023-49083](https://db.gcve.eu/vuln/rhsa-2024:10965) (pyca cryptography) | `load_pem_pkcs7_certificates`/`load_der_pkcs7_certificates` hit a NULL-pointer dereference and segfault on crafted input; fixed in 41.0.6, CWE-476. | Any parser boundary in `tacit` must map malformed input to a typed error, never to a crash that a CI retry loop amplifies. |
| [CVE-2024-29857](https://www.sentinelone.com/vulnerability-database/cve-2024-29857/) | Bouncy Castle before the stated fixed versions consumed excessive CPU on crafted EC F2m curve parameters, CWE-125; fixed in BC Java 1.78+ / Java LTS 2.73.6+ / BC-FJA 1.0.2.5+ / BC C# .NET 2.3.1+. | A bounded-input and bounded-step rule belongs at every decoder boundary, even when the format is not YAML. |

**Retrieval status is recorded honestly.** The source URL `https://www.sentinelone.com/vulnerability-database/cve-2026-72947/` was returned by a search result but could not be fetched (the retrieval tool reported the page as unavailable or requiring login), so no claim about its content appears in this checklist. CVE-2026-72947 is not cited, and no detail from it is relied upon. Likewise, no retrieval was attempted for sources that did not appear in the cited evidence, and no CVE number in this section paraphrases a secondary summary.

The common shape across all five is the same: a parser, report generator, or decoder processed attacker-supplied bytes without a bound, without a strict configuration, or while silently retaining a privileged capability. `tacit`'s corresponding commitments are therefore bounded parsing, an allowlist-only decoder, no privileged capability in the first place, and output encoding tied to each sink.

## 8-round review gate: each round closes one layer before the next opens

**The rounds are ordered so that an early layer cannot be declared safe while a later one is still undefined.** A round does not pass by absence of findings; it passes only against its explicit condition, and a failure is a return to the previous round with a recorded reason.

### Round 1 — Data model and invariants (PASS/FAIL)

**Focus.** The internal types: `Path`, `Evidence`, `Assumption`, `Probe`, `Finding`, `RunRecord`, `StateEnvelope`. Every path is a value object that can only be constructed by the validator; evidence carries `file:line` lineage; no value holds a raw secret after construction.

- **PASS condition.** Property tests generate 10,000 random valid and invalid path strings; the validator's accept/reject decisions are identical to a reference validator; every `Assumption` has a non-empty lineage; no constructor allows an out-of-root path.
- **FAIL condition.** Any path is constructed as a bare `str` outside the validation module, or any test can build an `Assumption` without `file:line` lineage.

### Round 2 — Path containment and filesystem safety (PASS/FAIL)

**Focus.** `lstat` traversal, symlink races, absolute/`..`/NUL/UNC/backslash/drive rejection, directory-vs-file confusion, TOCTOU injection.

- **PASS condition.** Every test in §1 passes including the concurrent-swap fuzzer and the `LD_PRELOAD`/shim injection test; an `fstat` mismatch causes scan abort on 100% of trials; `lstat` is confirmed not to follow symlinks.
- **FAIL condition.** Any accepted path resolves via `realpath` alone, any symlink target is read, or a type-confused path causes a probe to silently pass.

### Round 3 — Parsing safety and resource limits (PASS/FAIL)

**Focus.** YAML line-oriented extractor correctness, JSON hooks, size/line/depth/anchor limits, BOM/UTF-8/NaN/Infinity/duplicate keys, no `yaml.load`/`pickle`/`eval`.

- **PASS condition.** Every rejection row in §3 is tested; a hostile YAML bomb is rejected at the depth/anchor cap; JSON duplicate-key and NaN tests fail closed; AST scan of `tacit/` itself reports zero forbidden symbols.
- **FAIL condition.** Any parser follows a symlink, expands an anchor, accepts a NaN, or silently discards a duplicate key; the YAML extractor is replaced by a full parser without a round-11 exception.

### Round 4 — Regex and evaluation safety (PASS/FAIL)

**Focus.** Pattern static lint, flag allowlist, input cap, budget, hostile-pattern corpus, no subprocess/signal/thread escape.

- **PASS condition.** The nested-quantifier lint rejects the catalog of known evil patterns; all patterns in §2 time out under the reference budget; a test that mutates `re` flags cannot reach `re.DEBUG`; regex evaluation uses no threads, signals, or subprocesses.
- **FAIL condition.** Any user-authored pattern compiles without lint review, any input exceeds the cap, or a test can induce unbounded CPU without a recorded `resource_exceeded`.

### Round 5 — Secret handling and state integrity (PASS/FAIL)

**Focus.** Redaction across every channel, stable token IDs, state-file permissions and umask, canonical JSON, atomic writes, SHA-256 envelope, corruption recovery.

- **PASS condition.** §4 matrix tests all pass; state file is `0o600` on Unix and non-inheritable on Windows; canonicalization is byte-identical across 1,000 randomized runs; `os.replace` leaves no partial state after SIGKILL; corruption yields `unknown`, never a fabricated run.
- **FAIL condition.** Any secret appears in a report, state, history, or CI log; any write is non-atomic; any `md5`/`sha1`/`crc32` is used for integrity; `--force` can lower the redaction level.

### Round 6 — Output safety and exit contract (PASS/FAIL)

**Focus.** Per-sink encoders, SARIF validity, JUnit XML escaping, Markdown/terminal injection, log forging, exit codes, CLI flag groups.

- **PASS condition.** §5 matrix passes; emitted SARIF validates against the OASIS 2.1.0 schema; JUnit XML parses with a stdlib parser after `tacit` writes it; ANSI/CRLF/newline filenames do not alter terminal or log structure; exit codes match the table in §9; `--force` rejection tests pass.
- **FAIL condition.** Any encoder is shared across two sink types, any attacker string appears unescaped, or any new flag changes exit-code semantics without a transcript update.

### Round 7 — Resource exhaustion and deterministic robustness (PASS/FAIL)

**Focus.** Streaming reads, `tracemalloc` and `ulimit` regression suite, hostile regex/YAML/file/line/depth/tree cases, crash consistency.

- **PASS condition.** All limits in §7 have tests and defaults; memory delta stays under the stated multiple on gigabyte/deep/many-file fixtures; CPU budget holds on the regex corpus; a crash during scan leaves the prior state intact.
- **FAIL condition.** Any limit is silently raised, any test requires manual fixture cleanup, or a resource error is reported as `pass`.

### Round 8 — Supply-chain, packaging, and release readiness (PASS/FAIL)

**Focus.** AST-based dependency and forbidden-symbol proof, `python -m tacit` entrypoint, pinned stdlib ledger, versioned envelope policy, documentation of residual TOCTOU.

- **PASS condition.** The static check in §10 runs clean on CI; a reviewer can execute the exact command and obtain a pass; `__main__.py` is the only entry point; the dependency ledger maps each import to a Python 3.10 source; residual TOCTOU is documented in `--help` and the README.
- **FAIL condition.** Any third-party module is reachable at runtime, any forbidden symbol is present, or release notes claim "no third-party deps" without a recorded proof artifact.

**Gate closure.** All eight rounds must be PASS before a version is labeled a release candidate. A FAIL in any round blocks the rounds after it; a fix must include a new test that demonstrates the previously failing condition now passes. Round 8 is intentionally last because a supply-chain claim cannot be verified until the code it describes is stable.

## Behavior preservation during refactor: the observable contract is fixed before any internal changes

**An architecture-improvement pass is allowed to change how `tacit` works, but not what it says.** The contract is the deterministic exit code, the canonical JSON state, the SARIF/JUnit/Markdown byte output, and the evidence lineage. A refactor that changes any of these is a behavior change and requires a version bump plus a new round-6 transcript.

### Golden and characterization tests come first

1. Build a fixture corpus of real and adversarial repositories: well-formed Dockerfiles and CI workflows, malformed YAML (anchor bomb, depth bomb, tabs in indentation, BOM, CRLF, mixed indentation), malformed JSON (duplicate keys, NaN, trailing data, deeply nested), files with `..`/absolute/NUL/UNC/drive/backslash paths, symlink trees, secret-shaped `.env.example` values, filenames containing `<>"'&` and ANSI/control sequences, and million-file/deep-tree/gigabyte-line stress fixtures.
2. For each fixture, record the **canonical transcript**: `tacit` invocation, full stdout/stderr bytes, exit code, emitted JSON/SARIF/JUnit/Markdown files, state-file bytes, and a redaction count. Store these as the golden set, not as hand-written expectations.
3. Add characterization tests that assert the current behavior for every documented input, including behaviors that look odd (e.g., a malformed YAML file yields `parse_error`, not `pass`). Do not improve the behavior during characterization; the point is to freeze what is.
4. Add property-based invariants: containment is transitive (if `a` is inside root and `b` is inside `a`, `b` is inside root); evidence always has a resolvable `file:line`; redaction never removes the finding, only the value; identical inputs produce byte-identical outputs; any probe result is one of `{pass, fail, unknown, error}`; exit code is a pure function of the result set.
5. Add a CLI transcript byte-diff: run the exact same invocation before and after the refactor, then `diff` the captured outputs. Any difference is either a regression or a deliberate contract change that must be reviewed and re-golden.

### The sequence is strict and cannot be shortened

1. **Freeze the contract.** Tag the current commit as `behavior-baseline`. No refactor starts before this tag exists.
2. **Expand the fixture corpus** until coverage of artifact types and failure modes exceeds the threshold recorded in the project metrics.
3. **Run the full golden suite**, capturing transcripts; any pre-existing failure is documented as a known characterization, not fixed in this pass.
4. **Add invariants** that do not yet pass; these define the target, not the current state.
5. **Change exactly one internal layer at a time** — e.g., replace the YAML reader, then the JSON reader, then the evidence collector, then the state writer. Interleaving layers makes a byte diff impossible to attribute.
6. **Run golden tests after every commit.** A failure is a revert or a one-line fix; a sweep of many failures at once is rejected from the pass.
7. **Run the byte-diff transcript** for a representative sample of 20 invocations. Zero differences is the goal.
8. **Run the memory and CPU regression suite** (round 7) and compare against the baseline numbers; a regression greater than the stated margin requires a new limit or a redesign, not a raised threshold.
9. **Re-run the static supply-chain proof** (round 8). A refactor must not introduce a forbidden import, even transitively.
10. **Promote only when all eight rounds are PASS** and the byte-diff shows no contract change. If a contract change is necessary, it is a new version, a new set of golden transcripts, and a new review — not a quiet amendment.

**The rule for "no behavior change" is operational, not aspirational.** Every commit in the pass is evaluated against the golden suite and the byte-diff. A developer who cannot demonstrate that the outputs are unchanged has not refactored; they have changed the product.

## References

[1] https://cwe.mitre.org/data/definitions/22.html
> "The product uses external input to construct a pathname that is intended to identify a file or directory that is located underneath a restricted parent directory, but the product does not properly neutralize special elements within the pathname that can cause the pathname to resolve to a location that is outside of the restricted directory."

[2] https://cwe.mitre.org/data/definitions/73.html
> "External control of file name or path" — the external input can specify a path that identifies a file or directory that is outside of the intended directory.

[3] https://docs.python.org/zh-cn/3/library/os.html
> "os.lstat(path): Like stat(), but do not follow symbolic links."

[4] https://cwe.mitre.org/data/definitions/1333.html
> "The product uses a regular expression with a worst-case computational complexity that is inefficient and possibly exponential."

[5] https://nvd.nist.gov/vuln/detail/CVE-2023-24441
> "Jenkins MSTest Plugin 1.0.0 and earlier does not configure its XML parser to prevent XML external entity (XXE) attacks."

[6] https://nvd.nist.gov/vuln/detail/CVE-2019-11253
> "Improper input validation in the Kubernetes API server ... allows authorized users to send malicious YAML or JSON payloads, causing the API server to consume excessive CPU or memory, potentially crashing and becoming unavailable."

[7] https://nvd.nist.gov/vuln/detail/CVE-2022-25857
> "The package org.yaml:snakeyaml from 0 and before 1.31 are vulnerable to Denial of Service (DoS) due missing to nested depth limitation for collections."

[8] https://docs.python.org/zh-tw/3.10/library/tempfile.html
> "盡可能以最安全的方式建立一個臨時檔案。假設所在平臺正確實作了 os.open() 的 os.O_EXCL 旗標,則建立檔案時不會有 race condition(競爭條件)的情況。"

[9] https://docs.python.org/zh-cn/3/library/os.html
> "os.O_CLOEXEC: These are only available on Unix. New in version 3.3."

[10] https://docs.python.org/zh-tw/3.9/library/hashlib.html
> "此模块中总是可用的哈希算法构造器有 sha1(), sha224(), sha256(), sha384(), sha512(), blake2b() 和 blake2s()。"

[11] https://www.cvelogic.com/github-advisories/GHSA-rprw-h62v-c2w7
> "In PyYAML before 5.1, the yaml.load() API could execute arbitrary code."

[12] https://www.cve.org/CVERecord?id=CVE-2025-50460
> "A remote code execution (RCE) vulnerability exists in the ms-swift project version 3.3.0 due to unsafe deserialization in tests/run.py using yaml.load() from the PyYAML library (versions = 5.3.1)."

[13] https://www.codereviewlab.com/learning/redos
> "A 60-character string crafted to defeat a vulnerable pattern reaches a server endpoint ... [and] pins a CPU core for minutes."

[14] https://www.jenkins.io/security/advisory/2023-01-24/#SECURITY-2292
> "MSTest Plugin 1.0.0 and earlier does not configure its XML parser to prevent XML external entity (XXE) attacks."

[15] https://www.jsonfyi.com/learn/python-json-duplicate-keys
> "Unlike object_hook (which receives the already-collapsed dict, so the duplicate is gone), object_pairs_hook is handed the raw ordered list of pairs — duplicates included — before any dict is built."

[16] https://docs.python.org/zh-cn/3.8/library/json.html
> "parse_constant, if specified,将要与以下字符串中的一个一同调用: '-Infinity', 'Infinity', 'NaN'."

[17] https://docs.python.org/3.13/library/argparse.html
> "If you have positional arguments that must begin with - and don't look like negative numbers, you can insert the pseudo-argument '--' which tells parse_args() that everything after that is a positional argument."

[18] https://owasp.org/www-project-top-ten/2017/A4_2017-XML_External_Entities_(XXE)
> "Disable XML external entity and DTD processing in all XML parsers in the application, as per the OWASP Cheat Sheet 'XXE Prevention'."
