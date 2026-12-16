package ledger

import (
	"bytes"
	"strings"
	"testing"
)

func TestAppendAndVerify(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, nil)
	for i := 0; i < 5; i++ {
		if _, err := l.Append("exchange", map[string]int{"i": i}); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Verify(strings.NewReader(buf.String()), nil)
	if err != nil {
		t.Fatalf("clean ledger failed to verify: %v", err)
	}
	if res.Entries != 5 {
		t.Fatalf("want 5 entries, got %d", res.Entries)
	}
	if res.Head != l.Head() {
		t.Fatal("verified head does not match writer head")
	}
}

func TestTamperBreaksChain(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, nil)
	l.Append("a", map[string]string{"v": "one"})
	l.Append("b", map[string]string{"v": "two"})
	l.Append("c", map[string]string{"v": "three"})

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	lines[1] = strings.Replace(lines[1], "two", "TWO", 1) // edit entry 2's data
	tampered := strings.Join(lines, "\n")

	res, err := Verify(strings.NewReader(tampered), nil)
	if err == nil {
		t.Fatal("tampered ledger verified clean")
	}
	if res.Entries != 1 {
		t.Fatalf("verification should stop at entry 2, got %d good entries", res.Entries)
	}
}

func TestReorderBreaksChain(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, nil)
	l.Append("a", 1)
	l.Append("b", 2)
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	swapped := lines[1] + "\n" + lines[0]
	if _, err := Verify(strings.NewReader(swapped), nil); err == nil {
		t.Fatal("reordered ledger verified clean")
	}
}

func TestHMACKeyRequired(t *testing.T) {
	var buf bytes.Buffer
	key := []byte("secret")
	l := New(&buf, key)
	l.Append("x", "data")

	if _, err := Verify(strings.NewReader(buf.String()), key); err != nil {
		t.Fatalf("correct key failed: %v", err)
	}
	if _, err := Verify(strings.NewReader(buf.String()), []byte("wrong")); err == nil {
		t.Fatal("wrong key verified an HMAC ledger")
	}
	if _, err := Verify(strings.NewReader(buf.String()), nil); err == nil {
		t.Fatal("no key verified an HMAC ledger")
	}
}
