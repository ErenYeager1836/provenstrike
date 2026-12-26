package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ErenYeager1836/provenstrike/internal/attest"
	"github.com/ErenYeager1836/provenstrike/internal/ledger"
)

// TestVerifiesRealProvenstrikeBundle proves this independent, stdlib-only
// verifier accepts a genuine provenstrike attestation byte-for-byte: it signs a
// real ledger with the attest package, then verifies the bundle and the ledger
// through this command's own code path.
func TestVerifiesRealProvenstrikeBundle(t *testing.T) {
	dir := t.TempDir()
	ledgerPath := filepath.Join(dir, "run.ledger.jsonl")
	l, err := ledger.Create(ledgerPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	l.Append("request", map[string]any{"url": "http://127.0.0.1/"})
	l.Append("finding", map[string]any{"type": "sqli-error"})
	l.Close()

	pub, priv, err := attest.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ref, err := attest.DigestLedger(ledgerPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := attest.Sign(attest.Statement{
		Type: attest.StatementType, Tool: "provenstrike", Version: "test",
		ProducedAt: "2026-01-01T00:00:00Z", Ledger: ref,
	}, priv)
	if err != nil {
		t.Fatal(err)
	}

	bundlePath := filepath.Join(dir, "run.ledger.attestation.json")
	f, _ := os.Create(bundlePath)
	if err := attest.WriteBundle(f, b); err != nil {
		t.Fatal(err)
	}
	f.Close()
	pubPath := filepath.Join(dir, "signer.pub")
	os.WriteFile(pubPath, attest.MarshalPublic(pub), 0o644)

	// The independent verifier must accept it, including the pinned key and the
	// ledger re-check.
	if err := run(bundlePath, ledgerPath, pubPath); err != nil {
		t.Fatalf("independent verifier rejected a genuine bundle: %v", err)
	}

	// Tamper the ledger: the SHA-256 (and chain) check must now fail even though
	// the signature is still valid.
	fh, _ := os.OpenFile(ledgerPath, os.O_APPEND|os.O_WRONLY, 0o600)
	fh.WriteString(`{"seq":3,"kind":"tamper"}` + "\n")
	fh.Close()
	if err := run(bundlePath, ledgerPath, ""); err == nil {
		t.Fatal("independent verifier accepted a tampered ledger")
	}
}
