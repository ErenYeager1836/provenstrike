package attest

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/ErenYeager1836/provenstrike/internal/ledger"
)

func sampleStatement() Statement {
	return Statement{
		Type:       StatementType,
		Tool:       "provenstrike",
		Version:    "test",
		ProducedAt: "2026-01-01T00:00:00Z",
		Engagement: "ENG-TEST",
		Ledger: LedgerRef{
			Name: "x.ledger.jsonl", SHA256: "abc", Entries: 3, Head: "deadbeef",
			Kinds: map[string]int{"request": 2, "finding": 1},
		},
		Findings: &FindSummary{
			Counts:    map[string]int{"critical": 1, "low": 2},
			Confirmed: []ConfirmedRef{{Type: "sqli-error", Severity: "critical", Location: "/x", Param: "q", CWE: "CWE-89"}},
		},
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	pub, priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := Sign(sampleStatement(), priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Verify(nil); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := b.Verify(pub); err != nil {
		t.Fatalf("verify with correct pin: %v", err)
	}
	if b.Signature.KeyID != KeyID(pub) {
		t.Fatal("keyid mismatch")
	}
}

func TestTamperedStatementFails(t *testing.T) {
	_, priv, _ := GenerateKey()
	b, _ := Sign(sampleStatement(), priv)
	b.Statement.Ledger.Head = "0000" // flip a committed value
	if err := b.Verify(nil); err == nil {
		t.Fatal("expected tampered statement to fail verification")
	}
}

func TestWrongKeyPinFails(t *testing.T) {
	_, priv, _ := GenerateKey()
	otherPub, _, _ := GenerateKey()
	b, _ := Sign(sampleStatement(), priv)
	if err := b.Verify(otherPub); err != ErrWrongKey {
		t.Fatalf("expected ErrWrongKey, got %v", err)
	}
}

func TestBundleSurvivesReformatting(t *testing.T) {
	_, priv, _ := GenerateKey()
	b, _ := Sign(sampleStatement(), priv)
	var buf bytes.Buffer
	if err := WriteBundle(&buf, b); err != nil {
		t.Fatal(err)
	}
	got, err := ReadBundle(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Verify(nil); err != nil {
		t.Fatalf("verify after write/read (indented JSON): %v", err)
	}
}

func TestKeyPEMRoundTrip(t *testing.T) {
	pub, priv, _ := GenerateKey()
	gotPriv, err := ParsePrivate(MarshalPrivate(priv))
	if err != nil {
		t.Fatal(err)
	}
	gotPub, err := ParsePublic(MarshalPublic(pub))
	if err != nil {
		t.Fatal(err)
	}
	// A statement signed with the re-parsed key must verify against the
	// re-parsed public key.
	b, _ := Sign(sampleStatement(), gotPriv)
	if err := b.Verify(gotPub); err != nil {
		t.Fatalf("verify with round-tripped keys: %v", err)
	}
}

func TestDigestAndCheckLedger(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x.ledger.jsonl")
	l, err := ledger.Create(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = l.Append("request", map[string]any{"url": "http://x/"})
	_, _ = l.Append("finding", map[string]any{"type": "sqli-error"})
	head := l.Head()
	l.Close()

	ref, err := DigestLedger(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ref.Entries != 2 || ref.Head != head {
		t.Fatalf("unexpected ref: %+v (head %s)", ref, head)
	}

	// Unmodified file still matches.
	if err := ref.CheckLedger(path, nil); err != nil {
		t.Fatalf("check unmodified: %v", err)
	}

	// Append a line out of band: SHA-256 (and head/entries) must now mismatch.
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString(`{"seq":3,"kind":"tamper"}` + "\n")
	f.Close()
	if err := ref.CheckLedger(path, nil); err == nil {
		t.Fatal("expected mismatch after out-of-band append")
	}
}
