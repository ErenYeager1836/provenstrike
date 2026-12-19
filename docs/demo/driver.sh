#!/usr/bin/env bash
# Demo driver — run from docs/demo with the fixture (xss-on) already listening
# on 127.0.0.1:9095, and a provenstrike binary at ./provenstrike or on PATH.
BIN="${BIN:-provenstrike}"
C="\033[36m"; B="\033[1m"; M="\033[1;35m"; DIM="\033[2m"; G="\033[1;32m"; R="\033[0m"
prompt(){ printf "\n${C}\$${R} ${B}%s${R}\n" "$1"; sleep 0.7; }
note(){ printf "${DIM}%s${R}\n" "$1"; sleep 0.6; }

clear
printf "${M}provenstrike${R} — autonomous web pentest that ${B}proves every finding${R}\n"
printf "${DIM}scope-bound at the socket - replay-verified - tamper-evident evidence ledger${R}\n"
sleep 1.4

prompt "provenstrike scan -policy policy.json"
"$BIN" scan -policy policy.json -store dstore -ledger demo.ledger.jsonl -format json -out report.json
sleep 1.4
note "# every finding was reproduced with a fresh marker; a benign control did not fire."
note "# dropped candidates never reach the report. the last line is the diff vs the previous scan."
sleep 1.4

prompt "provenstrike verify -ledger demo.ledger.jsonl"
"$BIN" verify -ledger demo.ledger.jsonl 2>&1 | head -1
sleep 1.3

prompt "# an attacker edits ONE captured response in the evidence log:"
printf "${C}\$${R} ${B}sed -i 's/link preview/l1nk preview/' demo.ledger.jsonl${R}\n"
sed -i '0,/link preview/s//l1nk preview/' demo.ledger.jsonl
sleep 1.0
prompt "provenstrike verify -ledger demo.ledger.jsonl"
"$BIN" verify -ledger demo.ledger.jsonl 2>&1 | head -1
sleep 1.8
printf "\n${G}Proven findings. Tamper-evident evidence. Regression-aware.${R}\n"
sleep 2.2
