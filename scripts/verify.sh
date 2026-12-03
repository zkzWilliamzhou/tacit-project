#!/usr/bin/env bash
# One-shot verification: supply-chain proof, full suite, golden transcripts,
# and a real before/after falsification on the demo fixture.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== 1/5 stdlib + no-execution AST proof =="
python3 tools/prove_stdlib.py

echo "== 2/5 full unittest suite =="
python3 -m unittest discover -s tests

echo "== 3/5 golden byte-identical output contract =="
python3 -m unittest tests.test_outputs.GoldenTranscriptTests -v

echo "== 4/5 automatic derivation is runnable =="
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cp demo/Dockerfile demo/.nvmrc demo/.env.example demo/package.json "$TMP/"
mkdir -p "$TMP/.github/workflows"
cp demo/.github/workflows/ci.yml "$TMP/.github/workflows/"
python3 -m tacit scan --repo "$TMP" --format json --emit-manifest "$TMP/assumptions.json" > "$TMP/scan.json"
python3 -c "import json,sys; d=json.load(open(sys.argv[1])); assert d['scan']['proposed_manifest']['assumptions']" "$TMP/scan.json"
python3 -m tacit check --repo "$TMP" --assumptions "$TMP/assumptions.json" \
  --format json --out "$TMP/report.json" || true
python3 -c "import json,sys; d=json.load(open(sys.argv[1])); assert any(c['fact']=='runtime.node.version' for c in d['conflicts'])" "$TMP/report.json"

echo "== 5/5 baseline -> falsification diff =="
STATE="$TMP/state.json"
python3 -m tacit check --repo demo/baseline \
  --assumptions demo/baseline/assumptions.json --state "$STATE" --apply > /dev/null
set +e
python3 -m tacit check --repo demo \
  --assumptions demo/assumptions.json --state "$STATE" --format json \
  --out "$TMP/after.json"
RC=$?
set -e
[ "$RC" -eq 1 ] || { echo "expected exit 1, got $RC"; exit 1; }
python3 -c "import json,sys; d=json.load(open(sys.argv[1])); assert d['assumptions'][0]['falsification_diff']['reason']; assert d['summary']['falsified']==1" "$TMP/after.json"

echo "ALL CHECKS PASSED"
