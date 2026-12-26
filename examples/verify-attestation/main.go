// Command verify-attestation independently verifies a provenstrike attestation
// bundle using ONLY the Go standard library — zero dependency on provenstrike
// itself. Copy this single file anywhere and run it to check that a signed
// attestation is authentic and that the evidence ledger it commits to has not
// changed. The point is that a client or auditor does not have to trust (or
// even install) provenstrike to verify its results.
//
//	go run . -bundle run.ledger.attestation.json -ledger run.ledger.jsonl -pubkey signer.pub
//
// Exit status is 0 only when every requested check passes.
//
// The bundle format and the canonical signing bytes are specified in
// ATTESTATION.md; this file is a complete, independent implementation of it.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"strconv"
)

// --- the attestation schema (mirrors provenstrike's; order matters) ---
//
// The signed bytes are the compact JSON encoding of Statement with HTML escaping
// disabled and no trailing newline. Struct fields serialise in declaration
// order and map keys are sorted by encoding/json, so these bytes are
// reproducible by any conforming implementation.

type Statement struct {
	Type       string       `json:"_type"`
	Tool       string       `json:"tool"`
	Version    string       `json:"version"`
	ProducedAt string       `json:"produced_at"`
	Engagement string       `json:"engagement,omitempty"`
	Ledger     LedgerRef    `json:"ledger"`
	Findings   *FindSummary `json:"findings,omitempty"`
}

type LedgerRef struct {
	Name    string         `json:"name"`
	SHA256  string         `json:"sha256"`
	Entries int            `json:"entries"`
	Head    string         `json:"head"`
	HMAC    bool           `json:"hmac_keyed"`
	Kinds   map[string]int `json:"kinds,omitempty"`
}

type FindSummary struct {
	Counts    map[string]int `json:"counts"`
	Confirmed []ConfirmedRef `json:"confirmed,omitempty"`
}

type ConfirmedRef struct {
	Type     string   `json:"type"`
	Severity string   `json:"severity"`
	Location string   `json:"location"`
	Param    string   `json:"param,omitempty"`
	CWE      string   `json:"cwe,omitempty"`
	Evidence []string `json:"evidence,omitempty"`
}

type Signature struct {
	Alg    string `json:"alg"`
	KeyID  string `json:"keyid"`
	Public string `json:"public"`
	Sig    string `json:"sig"`
}

type Bundle struct {
	Statement Statement `json:"statement"`
	Signature Signature `json:"signature"`
}

// canonical returns the exact bytes that were signed.
func canonical(s Statement) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func keyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// verifySignature checks the Ed25519 signature over the canonical statement and
// returns the signing public key.
func verifySignature(b Bundle) (ed25519.PublicKey, error) {
	if b.Signature.Alg != "ed25519" {
		return nil, fmt.Errorf("unsupported algorithm %q", b.Signature.Alg)
	}
	pub, err := base64.StdEncoding.DecodeString(b.Signature.Public)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("malformed public key")
	}
	if keyID(pub) != b.Signature.KeyID {
		return nil, fmt.Errorf("keyid does not match the embedded public key")
	}
	sig, err := base64.StdEncoding.DecodeString(b.Signature.Sig)
	if err != nil {
		return nil, fmt.Errorf("malformed signature")
	}
	msg, err := canonical(b.Statement)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		return nil, fmt.Errorf("signature does not verify")
	}
	return ed25519.PublicKey(pub), nil
}

// --- ledger recomputation (matches provenstrike's hash chain) ---

type entry struct {
	Seq  int             `json:"seq"`
	Time string          `json:"time"`
	Kind string          `json:"kind"`
	Prev string          `json:"prev"`
	Hash string          `json:"hash"`
	Data json.RawMessage `json:"data"`
}

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// recomputeChain walks a plain SHA-256 ledger and returns (entries, head). It
// fails at the first entry that does not link to its predecessor. HMAC-keyed
// ledgers cannot be recomputed without the key — for those, the SHA-256 match
// of the whole file already proves it is byte-identical to what was signed.
func recomputeChain(data []byte) (int, string, error) {
	lines := bytes.Split(data, []byte("\n"))
	prev := genesis
	n := 0
	for _, line := range lines {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var e entry
		if err := json.Unmarshal(line, &e); err != nil {
			return n, prev, fmt.Errorf("entry %d is not valid JSON: %w", n+1, err)
		}
		if e.Seq != n+1 {
			return n, prev, fmt.Errorf("expected seq %d, found %d", n+1, e.Seq)
		}
		if e.Prev != prev {
			return n, prev, fmt.Errorf("entry %d does not link to entry %d", e.Seq, e.Seq-1)
		}
		h := sha256.New()
		h.Write([]byte("provenstrike-ledger-v1\n"))
		h.Write([]byte(strconv.Itoa(e.Seq) + "\n"))
		h.Write([]byte(e.Time + "\n"))
		h.Write([]byte(e.Kind + "\n"))
		h.Write([]byte(e.Prev + "\n"))
		h.Write(e.Data)
		if got := hex.EncodeToString(h.Sum(nil)); got != e.Hash {
			return n, prev, fmt.Errorf("entry %d (%s) was modified", e.Seq, e.Kind)
		}
		n++
		prev = e.Hash
	}
	return n, prev, nil
}

func parsePublicPEM(data []byte) (ed25519.PublicKey, error) {
	blk, _ := pem.Decode(data)
	if blk == nil || blk.Type != "PROVENSTRIKE PUBLIC KEY" {
		return nil, fmt.Errorf("not a provenstrike public key PEM")
	}
	if len(blk.Bytes) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key is %d bytes, want %d", len(blk.Bytes), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(blk.Bytes), nil
}

func main() {
	bundlePath := flag.String("bundle", "", "attestation bundle to verify (required)")
	ledgerPath := flag.String("ledger", "", "optional: re-check this ledger matches the attestation")
	pubPath := flag.String("pubkey", "", "optional: require the signer to be this public key (PEM)")
	flag.Parse()
	if *bundlePath == "" {
		fmt.Fprintln(os.Stderr, "usage: verify-attestation -bundle b.json [-ledger l.jsonl] [-pubkey k.pub]")
		os.Exit(2)
	}
	if err := run(*bundlePath, *ledgerPath, *pubPath); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
}

func run(bundlePath, ledgerPath, pubPath string) error {
	raw, err := os.ReadFile(bundlePath)
	if err != nil {
		return err
	}
	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return fmt.Errorf("parse bundle: %w", err)
	}
	pub, err := verifySignature(b)
	if err != nil {
		return err
	}
	fmt.Printf("SIGNATURE OK — signed by key id %s\n", b.Signature.KeyID)

	if pubPath != "" {
		pin, err := parsePublicPEM(mustRead(pubPath))
		if err != nil {
			return err
		}
		if !bytes.Equal(pin, pub) {
			return fmt.Errorf("signed by a different key than the pinned -pubkey")
		}
		fmt.Println("  signer matches the pinned public key")
	}

	st := b.Statement
	fmt.Printf("  tool %s %s, produced %s\n", st.Tool, st.Version, st.ProducedAt)
	if st.Engagement != "" {
		fmt.Printf("  engagement %s\n", st.Engagement)
	}
	fmt.Printf("  attests ledger %s — %d entries, head %s\n", st.Ledger.Name, st.Ledger.Entries, st.Ledger.Head)

	if ledgerPath != "" {
		data, err := os.ReadFile(ledgerPath)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != st.Ledger.SHA256 {
			return fmt.Errorf("ledger SHA-256 does not match the attestation")
		}
		fmt.Println("  ledger SHA-256 matches the attestation (file is byte-identical to what was signed)")
		if st.Ledger.HMAC {
			fmt.Println("  note: ledger is HMAC-keyed; chain not recomputed (SHA-256 match already proves the bytes)")
		} else {
			n, head, err := recomputeChain(data)
			if err != nil {
				return fmt.Errorf("ledger chain: %w", err)
			}
			if n != st.Ledger.Entries || head != st.Ledger.Head {
				return fmt.Errorf("recomputed chain (%d, %s) does not match the attestation", n, head)
			}
			fmt.Printf("  ledger hash chain recomputed OK — %d entries, head %s\n", n, head)
		}
		fmt.Println("LEDGER OK — evidence matches the attestation")
	} else {
		fmt.Println("note: pass -ledger to confirm the evidence file still matches what was signed.")
	}
	return nil
}

func mustRead(path string) []byte {
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
	return data
}
