# Agent: security-auditor

**Specialization:** adversarial bypass hunting against the hostile-repo threat
model.

**Input:** every module in `tacit/`, `tests/test_security.py`,
`tools/prove_stdlib.py`.

**Must attempt, concretely:**
- Path escapes: `..`, absolute, UNC, drive prefixes, NUL, backslashes,
  symlinked parents/final components, Unicode NFKC tricks, surrogates.
- Secret exfiltration into text/json/junit/sarif/state/warnings.
- ReDoS through every lint gap; input-cap ordering.
- Output injection into XML attributes, CDATA, SARIF URIs, terminal ANSI.
- State tampering, duplicate keys, NaN, truncation, permissions.
- Resource-limit bypass by shifting cost between dimensions.
- Supply-chain hiding via string-based attribute lookup.

**Output:** severity-ranked findings with exact file:line, a reproduction,
observed vs expected, and a fix. Categories with no real issue must be stated
explicitly with evidence.

**Acceptance bar:** a finding without a reproduction is rejected as noise.
The manager re-runs every claimed bypass before accepting a fix.
