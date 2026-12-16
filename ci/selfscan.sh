#!/usr/bin/env bash
# Build the CLI, scan a local vulnerable fixture, and require that the evidence
# ledger verifies and the known-vulnerable findings came back confirmed.
set -euo pipefail
cd "$(dirname "$0")/.."

rm -f ci.ledger.jsonl ci-report.json
go build -o provenstrike ./cmd/provenstrike
go run ci/fixture.go &
fixture=$!
trap 'kill "$fixture" 2>/dev/null || true' EXIT
sleep 2

./provenstrike scan -policy ci/policy.json -format json -ledger ci.ledger.jsonl > ci-report.json 2>/dev/null
./provenstrike verify -ledger ci.ledger.jsonl

python3 - <<'PY'
import json
r = json.load(open("ci-report.json"))
types = {f["type"]: f["confidence"] for f in r["findings"]}
for want in ("reflected-xss", "sqli-error"):
    assert types.get(want) == "confirmed", f"{want} not confirmed: {types}"
print("self-scan OK:", types)
PY
