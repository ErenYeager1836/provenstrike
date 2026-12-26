#!/usr/bin/env bash
# Reproduces the hero demo GIF (docs/demo.gif) against DVGA.
# Requires: docker, asciinema, agg, and a built `provenstrike` on PATH.
set -e
docker run --rm -d --name dvga -e WEB_HOST=0.0.0.0 -e WEB_PORT=5013 \
  -p 127.0.0.1:5013:5013 dolevf/dvga:latest >/dev/null
sleep 20
cat > /tmp/demo.json <<'JSON'
{ "engagement": {"id":"DEMO","authorized_by":"local lab","statement":"demo","expires":"2999-01-01"},
  "targets": ["http://127.0.0.1:5013/graphql"],
  "allow_hosts": ["127.0.0.1"], "allow_ports": [5013],
  "rate_per_second": 60, "max_requests": 60, "max_depth": 0 }
JSON
provenstrike scan   -policy /tmp/demo.json -ledger /tmp/demo.ledger.jsonl -store '' -format json -out /tmp/demo.report.json
provenstrike verify -ledger /tmp/demo.ledger.jsonl
provenstrike keygen -o /tmp/demo -force
provenstrike attest sign   -ledger /tmp/demo.ledger.jsonl -key /tmp/demo.key -report /tmp/demo.report.json
provenstrike attest verify -bundle /tmp/demo.ledger.attestation.json -ledger /tmp/demo.ledger.jsonl -pubkey /tmp/demo.pub
docker rm -f dvga >/dev/null
