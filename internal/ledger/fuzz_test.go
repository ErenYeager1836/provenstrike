package ledger

import (
	"bytes"
	"testing"
)

// FuzzVerify feeds arbitrary bytes to the evidence-ledger chain verifier. The
// ledger file is exactly the thing an attacker would tamper with, so the
// verifier must survive any input without panicking — returning a result or an
// error, never crashing.
func FuzzVerify(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte("{}\n"))
	f.Add([]byte(`{"seq":1,"digest":"deadbeef"}` + "\n"))
	f.Add([]byte("not json at all\n\n\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		res, err := Verify(bytes.NewReader(data), nil)
		if err == nil && res == nil {
			t.Fatal("Verify returned nil result and nil error")
		}
		_, _ = Verify(bytes.NewReader(data), []byte("k")) // HMAC path too
	})
}
