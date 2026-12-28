// Command provenstrike is an autonomous, scope-bound, evidence-backed web
// penetration-testing tool.
//
//	provenstrike init    scaffold an engagement policy
//	provenstrike scan    run a headless scan from a policy
//	provenstrike serve   run a scan with a live web console
//	provenstrike history list past runs recorded in the local store
//	provenstrike diff    show what changed between two runs (new / fixed)
//	provenstrike verify  check an evidence ledger's hash chain
//	provenstrike report  render a report from a finished run's artifacts
//	provenstrike keygen  create an Ed25519 signing keypair
//	provenstrike attest  sign / verify a portable, offline-verifiable attestation
//
// It never acts outside the engagement declared in the policy, and it refuses
// to run a policy with no authorisation statement.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

var version = "0.5.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "scan":
		err = cmdScan(ctx, os.Args[2:])
	case "serve":
		err = cmdServe(ctx, os.Args[2:])
	case "proxy":
		err = cmdProxy(ctx, os.Args[2:])
	case "history":
		err = cmdHistory(os.Args[2:])
	case "diff":
		err = cmdDiff(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	case "report":
		err = cmdReport(os.Args[2:])
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "attest":
		err = cmdAttest(os.Args[2:])
	case "init":
		err = cmdInit(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("provenstrike %s\n", version)
		return
	case "help", "-h", "--help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "provenstrike: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `provenstrike `+version+` — autonomous, evidence-backed penetration testing

Usage:
  provenstrike init    [-o policy.json]
  provenstrike scan    -policy policy.json [-goal ...] [-format text|json|md|sarif|html]
                       [-out file] [-ledger file] [-tools] [-safe] [-rounds N] [-fail-on sev]
  provenstrike history [-store .provenstrike/history]
  provenstrike diff    [-store .provenstrike/history] [-from id] [-to id]
  provenstrike serve   -policy policy.json [-addr 127.0.0.1:8787] [-tools] [-safe]
  provenstrike proxy   -policy policy.json [-addr 127.0.0.1:8080] [-ca-dir dir] [-ledger file]
  provenstrike verify  -ledger file.ledger.jsonl
  provenstrike report  -ledger file.ledger.jsonl   (verifies then prints a summary)
  provenstrike keygen  [-o provenstrike]            (writes <prefix>.key and <prefix>.pub)
  provenstrike attest  sign   -ledger f.jsonl -key provenstrike.key [-report r.json] [-out a.json]
  provenstrike attest  verify -bundle a.json [-ledger f.jsonl] [-pubkey provenstrike.pub]

Scope is declared in the policy file; provenstrike cannot act outside it.
Configure an optional LLM planner with PROVENSTRIKE_LLM_PROVIDER / _MODEL / _API_KEY / _BASE_URL.
Seal the evidence ledger with an HMAC key via PROVENSTRIKE_LEDGER_KEY.
`)
}
