#!/usr/bin/env bash
# Build provenstrike, launch the bundled vulnerable demo app on loopback, scan
# it, and write a self-contained HTML report (plus JSON) into this directory.
# The HTML report is the portfolio showcase: open docs/demo/sample-report.html.
set -euo pipefail
cd "$(dirname "$0")/../.."

out_html="docs/demo/sample-report.html"
out_json="docs/demo/sample-report.json"
ledger="docs/demo/demo.ledger.jsonl"

rm -f "$ledger"
go build -o provenstrike ./cmd/provenstrike
# Build the fixture to a real binary and run that directly, so the trap can kill
# it by PID (a backgrounded `go run` would leave the compiled child orphaned).
fixture_bin="$(mktemp -t ps-demo-fixture.XXXXXX)"
go build -o "$fixture_bin" docs/demo/fixture.go
"$fixture_bin" &
fixture=$!
trap 'kill "$fixture" 2>/dev/null || true; rm -f "$fixture_bin"' EXIT
sleep 2

./provenstrike scan -policy docs/demo/policy.json \
  -goal "prove high-impact, chainable web vulnerabilities on the demo app" \
  -format html -out "$out_html" -ledger "$ledger" -store ""
./provenstrike scan -policy docs/demo/policy.json \
  -format json -out "$out_json" -ledger "docs/demo/demo-json.ledger.jsonl" -store "" 2>/dev/null

./provenstrike verify -ledger "$ledger"
echo "report: $out_html"
