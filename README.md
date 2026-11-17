# The before/after fixture

Two ordinary repositories. Nothing here is exotic — that is the point.

| Path | Role |
|---|---|
| `baseline/` | All five artifacts say **Node 20**. Everything verifies. |
| `./` | Only `Dockerfile` was bumped to `node:22-alpine`. Everything else still says 20. |

Artifacts in each: `Dockerfile`, `.nvmrc`,
`.github/workflows/ci.yml`, `package.json`, `.env.example`, `assumptions.json`.

```bash
# 1. Establish the verified truth state
python3 -m tacit check --repo demo/baseline \
  --assumptions demo/baseline/assumptions.json \
  --state demo/.tacit/state.json --apply
# exit 0, state=verified

# 2. Re-check the bumped repository
python3 -m tacit check --repo demo \
  --assumptions demo/assumptions.json \
  --state demo/.tacit/state.json
# exit 1, state=falsified, one live conflict, one falsification diff
```

The second run still reports all five sources with `file:line` lineage, marks
the Dockerfile as the outlier, and explains which probe changed from PASS to
FAIL. `--apply` is omitted on purpose: checking a PR must be read-only.

To derive the manifest instead of reading the hand-written one:

```bash
python3 -m tacit scan --repo demo --emit-manifest /tmp/derived.json
python3 -m tacit check --repo demo --assumptions /tmp/derived.json
```
