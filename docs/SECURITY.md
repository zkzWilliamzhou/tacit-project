# Security model

`tacit` is designed to run in CI on **untrusted pull-request content**. The
repository it scans is hostile input. The CLI arguments are the trusted
operator's choices.

## Trust boundary

| Input | Trust | Handling |
|---|---|---|
| Repository files | **untrusted data** | Never imported, executed, evaluated or interpolated into a command. Read through one safe reader. |
| `assumptions.json` | **untrusted data** | Closed schema, forbidden executable-looking keys, closed probe-type set, every path re-validated. |
| `state.json` | **untrusted data** | Checksummed envelope, duplicate-key and NaN rejection, size cap; corruption → exit 3, never a fabricated run. |
| CLI paths (`--repo`, `--assumptions`, `--state`, `--input`, `--out`, `--emit-manifest`) | operator choice | Opened `O_NOFOLLOW`, size-bounded, atomic writes with explicit modes. Deliberately **not** rooted (see Accepted limitations). |

## Containment

- `LogicalPath.parse` is the single validator. It rejects: absolute paths,
  `//`, drive prefixes, UNC, `..`, `.`, empty segments, `./`, non-canonical
  spellings, backslashes, NUL, control characters, over-long paths, over-deep
  paths, non-string values, and any path whose NFKC form changes its segment
  structure (Unicode compatibility dots/slashes).
- `Root` is resolved once with `os.path.realpath`. All joins go through
  `Root.join(LogicalPath)`; nothing concatenates a raw string with the root.
- `authorize()` checks `commonpath` **and** `lstat`s every ancestor, requiring
  a real directory and rejecting symlinked parents.
- `safe_open_fd()` uses `O_NOFOLLOW` + `O_CLOEXEC`, then `fstat` to require a
  regular file.
- `walk_artifacts()` is iterative and `lstat`-only: symlinks and special files
  are recorded in `unsupported` and skipped, never followed.
- A hard-link is indistinguishable from a regular file to `lstat`; its content
  is inside the root and is still treated as inert data, so it is allowed.

## Secret handling

- Default exclude-list: `.env*`, `.npmrc`, `.pypirc`, `.netrc`, `credentials*`,
  `service-account.json`, private-key names, `.pem`/`.key`/`.pfx`/`.p12`/
  `.secret`/`.keystore`, `.aws/**`, `.ssh/**`. Only `.env.example`,
  `.env.sample`, `.env.dist` are read.
- Content signatures: GitHub/Slack/AWS tokens, private-key headers, bearer
  headers, JWTs, and generic `api_key`/`secret`/`password` assignments are
  replaced by `[REDACTED:<kind>:<sha256[:12]>]`. The token is stable so two
  redactions can be correlated without exposing the value.
- Every renderer funnels untrusted strings through `tacit/display.py` →
  `redact.safe_display` (secret redaction + ANSI/control stripping). Per-sink
  encoders are separate: terminal text, XML text, XML attribute, CDATA, URI.
- The state file is written atomically with mode `0600` in a `0700` directory.

## ReDoS

Python's `re` has no timeout. Rather than guessing a timeout, catastrophic
work is made unrepresentable:

- Static lint rejects nested quantifiers `(a+)+`, quantified alternation
  `(a|a)*`, adjacent quantified atoms, backreferences, lookarounds,
  atomic/conditional groups, inline flags `(?i)`, unbounded repeats `{n,}`,
  and repeat bounds above 4096.
- Pattern length ≤ 512 bytes; input length ≤ 256 KiB; flags restricted to
  `MULTILINE`/`IGNORECASE`/`DOTALL`/`ASCII` and resolved through an explicit
  dictionary (no dynamic attribute lookup).
- `file_contains` and `regex_match` both go through the same `safe_search`.

## Resource limits (all fail closed)

`LimitPolicy` owns independent bounds: per-file size, total bytes, file count,
depth, path length, line length, regex input/pattern, JSON depth, YAML depth,
evidence count, state/report size, events per assumption, runs retained.
`check_file()` runs **before** reading. Exceeding a bound raises a typed
`ResourceError` (exit 2); nothing is silently truncated.

## State integrity

Canonical JSON, `object_pairs_hook` duplicate-key rejection,
`parse_constant` NaN/Infinity rejection, SHA-256 over the canonical payload,
byte-length cross-check, envelope version check, atomic replace, directory
fsync where supported. A missing state is an empty state; a corrupt state is
exit 3.

## Determinism

`now_iso()` returns `TACIT_NOW` (RFC 3339), else `SOURCE_DATE_EPOCH`, else the
fixed epoch `1970-01-01T00:00:00Z`. `run_id` is derived from a content
fingerprint plus the run count. All JSON uses `sort_keys=True`,
`allow_nan=False`; all evidence and conflicts are sorted.

## Supply-chain proof

`tools/prove_stdlib.py` parses every module's AST and fails on:
non-allowlisted imports, forbidden modules (`subprocess`, `socket`, `urllib`,
`pickle`, `yaml`, `importlib`, …), forbidden names (`eval`, `exec`, `compile`,
`__import__`, `input`, `breakpoint`), dangerous attributes (`system`, `popen`,
`execv`, `urlopen`, …), and `getattr`-style lookups whose target is anything
other than an explicitly allowlisted literal.

## Verified attack matrix

| Attack | Result |
|---|---|
| `../`, absolute, drive/UNC, NUL, control chars in probe target | rejected (exit 2) |
| NFKC compatibility traversal (`．．/`, `／..／`) | rejected (exit 2) |
| symlinked parent or final component | rejected; outside content never appears |
| directory symlink in tree | recorded as unsupported, never followed |
| `.env` / `.pem` as probe target | refused by default secret policy |
| manifest keys `command`/`script`/`exec`/`url` | schema error |
| `(a+)+$`, `(a|a)*b`, `(?i)`, huge `{n,}` | probe error before compilation |
| 256 KiB+ regex input, 9 MiB file, 70 KiB line | resource error |
| GitHub token in `.env.example` | absent from text/json/junit/sarif/state; `REDACTED` marker present |
| XML metacharacters, `]]>`, ANSI escapes in filenames/evidence | escaped or sanitized; JUnit parses |
| tampered checksum / truncated / duplicate-key state | exit 3 |
| `--apply` absent | no state write |

## Accepted limitations (explicit, not hidden)

- CLI-supplied paths are not rooted. If an operator passes `--out
  /etc/cron.d/x`, the tool writes there with that process's permissions. This
  is ordinary CLI behavior (like `--output` on a compiler), not a repository
  escape: repository-derived content can never choose that path. Containing
  CLI paths would break legitimate CI layouts that write reports to a
  separate artifact directory.
- `O_NOFOLLOW` is required; on a platform without it, artifact reads fail
  closed rather than falling back to a symlink-following open.
- High-confidence redaction is signature-based, not a guarantee against every
  possible secret encoding. Do not point `tacit` at files containing real
  credentials.
- The checksum is integrity detection, not authentication. Anyone who can
  write the state file can recompute it.
- Workflow YAML is a conservative line reader; it rejects anchors/aliases/tags
  rather than interpreting them.
