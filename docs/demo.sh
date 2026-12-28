#!/usr/bin/env bash
# Reproduces the hero demo GIF (docs/demo.gif).
#
# Records the real provenstrike pipeline against the bundled, deliberately
# vulnerable demo fixture (docs/demo/) on loopback — no Docker required — and
# renders it to docs/demo.gif: a scan that streams high-signal findings,
# correlates them into attack chains, verifies the evidence ledger, then signs
# and verifies a cryptographic attestation.
#
# Requires: asciinema (>=3) and agg on PATH. Run from the repo root.
set -euo pipefail
cd "$(dirname "$0")/.."
repo="$PWD"

work="$(mktemp -d -t ps-herogif.XXXXXX)"
trap 'kill "${fixture:-0}" 2>/dev/null || true; rm -rf "$work"' EXIT

go build -o "$work/provenstrike" ./cmd/provenstrike
go build -o "$work/fixture" ./docs/demo/fixture.go
cp docs/demo/policy.json "$work/policy.json"

"$work/fixture" >/dev/null 2>&1 &
fixture=$!
sleep 2

# Driver: the recorded session. Types each command, then runs it. The scan's
# live log is de-duplicated to one line per finding title so the stream stays
# high-signal; the true totals line is left untouched.
cat > "$work/drive.sh" <<'DRIVE'
#!/usr/bin/env bash
set -e
cd "$WORK"
export PATH="$PWD:$PATH" TERM=xterm-256color
G=$'\033[1;32m'; R=$'\033[0m'
p(){ printf '%s$%s ' "$G" "$R"; local s="$1" i; for ((i=0;i<${#s};i++)); do printf '%s' "${s:i:1}"; sleep 0.018; done; printf '\n'; }
sleep 0.4
p 'provenstrike version'; provenstrike version; echo; sleep 0.7
p 'provenstrike scan -policy policy.json -goal "prove chainable web vulns" \'
printf '      -format json -out report.json -ledger demo.ledger.jsonl\n'; sleep 0.2
provenstrike scan -policy policy.json -goal "prove chainable web vulns" \
  -format json -out report.json -ledger demo.ledger.jsonl -store "" 2>&1 | awk '
    /Detector .* stopped/ {next}
    /^\[finding\] Attack chain:/ {print; next}
    /^\[finding\]/ {t=$0; sub(/ @.*/,"",t); if (seen[t]++) next; print; next}
    /^report written/ {next} /^evidence ledger/ {next} {print}'
echo; sleep 0.9
p 'provenstrike verify -ledger demo.ledger.jsonl'; provenstrike verify -ledger demo.ledger.jsonl 2>&1 | head -1; echo; sleep 0.9
p 'provenstrike keygen -o demo -force'; provenstrike keygen -o demo -force 2>&1 | head -1; echo; sleep 0.7
p 'provenstrike attest sign -ledger demo.ledger.jsonl -key demo.key -report report.json'
provenstrike attest sign -ledger demo.ledger.jsonl -key demo.key -report report.json 2>&1 | head -1; echo; sleep 0.7
p 'provenstrike attest verify -bundle demo.ledger.attestation.json -ledger demo.ledger.jsonl -pubkey demo.pub'
provenstrike attest verify -bundle demo.ledger.attestation.json -ledger demo.ledger.jsonl -pubkey demo.pub 2>&1 | head -2
sleep 2.0
DRIVE

# asciinema needs a controlling TTY to record real timing; give it one.
WORK="$work" python3 -I -c "import os,sys,pty; os.environ['WORK']=sys.argv[1]; \
  raise SystemExit(pty.spawn(['asciinema','rec','--overwrite','--window-size','108x30','-c','bash '+sys.argv[1]+'/drive.sh', sys.argv[1]+'/demo.cast']))" "$work" >/dev/null

agg --cols 108 --rows 30 --theme asciinema --font-size 14 \
    --speed 1.1 --idle-time-limit 1.2 --last-frame-duration 4 --fps-cap 20 \
    "$work/demo.cast" "$repo/docs/demo.gif"

echo "wrote $repo/docs/demo.gif"
