// Package attest turns a finished run's evidence into a portable, signed
// attestation that anyone can verify OFFLINE, with no trust in provenstrike and
// no network access.
//
// The evidence ledger already proves integrity: its hash chain commits to every
// request and decision, and `provenstrike verify` recomputes it. But a hash
// chain only says "these entries were not altered" — it does not say WHO
// produced them. An attestation closes that gap. It is a small JSON document
// that commits to the ledger (its SHA-256, entry count and chain head) and the
// run's findings summary, signed with an Ed25519 key. A third party — a client,
// an auditor, a CI gate — verifies the signature with the signer's public key
// and then re-checks that the ledger on disk still matches what was signed.
//
// The whole scheme is stdlib only (crypto/ed25519, crypto/sha256,
// encoding/pem): no external signing library, no go.sum, nothing to trust in
// the supply chain beyond the Go toolchain itself.
package attest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/ErenYeager1836/provenstrike/internal/ledger"
)

// StatementType identifies the attestation schema in the signed payload.
const StatementType = "https://provenstrike.dev/attestation/v1"

const (
	privatePEMType = "PROVENSTRIKE PRIVATE KEY"
	publicPEMType  = "PROVENSTRIKE PUBLIC KEY"
)

// Statement is the signed payload. It is marshalled deterministically (plain
// structs in declaration order; maps are key-sorted by encoding/json), so the
// exact bytes can be reproduced on any machine and re-verified.
type Statement struct {
	Type       string       `json:"_type"`
	Tool       string       `json:"tool"`
	Version    string       `json:"version"`
	ProducedAt string       `json:"produced_at"`
	Engagement string       `json:"engagement,omitempty"`
	Ledger     LedgerRef    `json:"ledger"`
	Findings   *FindSummary `json:"findings,omitempty"`
}

// LedgerRef commits to the evidence ledger the attestation is about.
type LedgerRef struct {
	Name    string         `json:"name"`
	SHA256  string         `json:"sha256"`
	Entries int            `json:"entries"`
	Head    string         `json:"head"`
	HMAC    bool           `json:"hmac_keyed"`
	Kinds   map[string]int `json:"kinds,omitempty"`
}

// FindSummary is an optional commitment to the run's results.
type FindSummary struct {
	Counts    map[string]int `json:"counts"`
	Confirmed []ConfirmedRef `json:"confirmed,omitempty"`
}

// ConfirmedRef is one replay-confirmed finding, with the ledger entries that
// are its evidence.
type ConfirmedRef struct {
	Type     string   `json:"type"`
	Severity string   `json:"severity"`
	Location string   `json:"location"`
	Param    string   `json:"param,omitempty"`
	CWE      string   `json:"cwe,omitempty"`
	Evidence []string `json:"evidence,omitempty"`
}

// Signature is the Ed25519 signature over the canonical statement bytes. The
// public key travels with the bundle so it verifies offline; a verifier that
// wants to trust a SPECIFIC signer pins the expected public key and checks it.
type Signature struct {
	Alg    string `json:"alg"`
	KeyID  string `json:"keyid"`
	Public string `json:"public"`
	Sig    string `json:"sig"`
}

// Bundle is the attestation written to disk: statement plus signature.
type Bundle struct {
	Statement Statement `json:"statement"`
	Signature Signature `json:"signature"`
}

// ErrBadSignature is returned when a bundle's signature does not verify.
var ErrBadSignature = errors.New("attestation signature does not verify")

// ErrWrongKey is returned when a bundle is validly signed but not by the pinned
// key the verifier expected.
var ErrWrongKey = errors.New("attestation signed by a different key than expected")

// Canonical returns the exact bytes that are signed and verified: compact JSON
// of the statement, with no insignificant whitespace.
func Canonical(s Statement) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	// Encode appends a trailing newline; drop it so the signed bytes are stable.
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// KeyID is a short, stable identifier for a public key: hex(sha256(pub)).
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// GenerateKey returns a fresh Ed25519 keypair.
func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// Sign produces a signed bundle for the statement.
func Sign(s Statement, priv ed25519.PrivateKey) (Bundle, error) {
	msg, err := Canonical(s)
	if err != nil {
		return Bundle{}, err
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return Bundle{}, errors.New("private key has no ed25519 public key")
	}
	sig := ed25519.Sign(priv, msg)
	return Bundle{
		Statement: s,
		Signature: Signature{
			Alg:    "ed25519",
			KeyID:  KeyID(pub),
			Public: base64.StdEncoding.EncodeToString(pub),
			Sig:    base64.StdEncoding.EncodeToString(sig),
		},
	}, nil
}

// Verify checks the bundle's signature against the public key embedded in it.
// If pin is non-nil, it additionally requires that embedded key to equal pin,
// so a verifier can insist the attestation came from a signer they trust.
func (b Bundle) Verify(pin ed25519.PublicKey) error {
	if b.Signature.Alg != "ed25519" {
		return fmt.Errorf("%w: unsupported algorithm %q", ErrBadSignature, b.Signature.Alg)
	}
	pub, err := base64.StdEncoding.DecodeString(b.Signature.Public)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: malformed public key", ErrBadSignature)
	}
	if KeyID(pub) != b.Signature.KeyID {
		return fmt.Errorf("%w: keyid does not match the embedded public key", ErrBadSignature)
	}
	sig, err := base64.StdEncoding.DecodeString(b.Signature.Sig)
	if err != nil {
		return fmt.Errorf("%w: malformed signature", ErrBadSignature)
	}
	msg, err := Canonical(b.Statement)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		return ErrBadSignature
	}
	if pin != nil && !bytes.Equal(pin, pub) {
		return ErrWrongKey
	}
	return nil
}

// Signer returns the public key that signed the bundle (after a successful
// Verify, this is who produced it).
func (b Bundle) Signer() (ed25519.PublicKey, error) {
	pub, err := base64.StdEncoding.DecodeString(b.Signature.Public)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: malformed public key", ErrBadSignature)
	}
	return ed25519.PublicKey(pub), nil
}

// DigestLedger reads a ledger file, computes its SHA-256, and re-verifies its
// hash chain, returning a LedgerRef that commits to all of it. key is the
// optional HMAC key (PROVENSTRIKE_LEDGER_KEY).
func DigestLedger(path string, key []byte) (LedgerRef, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return LedgerRef{}, err
	}
	res, err := ledger.Verify(bytes.NewReader(data), key)
	if err != nil {
		return LedgerRef{}, fmt.Errorf("ledger does not verify (%d entries): %w", res.Entries, err)
	}
	sum := sha256.Sum256(data)
	return LedgerRef{
		Name:    baseName(path),
		SHA256:  hex.EncodeToString(sum[:]),
		Entries: res.Entries,
		Head:    res.Head,
		HMAC:    len(key) > 0,
		Kinds:   res.Kinds,
	}, nil
}

// CheckLedger re-verifies that the ledger file on disk still matches what the
// attestation committed to: same SHA-256, same chain head, same entry count.
func (ref LedgerRef) CheckLedger(path string, key []byte) error {
	got, err := DigestLedger(path, key)
	if err != nil {
		return err
	}
	if got.SHA256 != ref.SHA256 {
		return fmt.Errorf("ledger SHA-256 mismatch: attested %s, on disk %s", short(ref.SHA256), short(got.SHA256))
	}
	if got.Head != ref.Head {
		return fmt.Errorf("ledger head mismatch: attested %s, on disk %s", short(ref.Head), short(got.Head))
	}
	if got.Entries != ref.Entries {
		return fmt.Errorf("ledger entry count mismatch: attested %d, on disk %d", ref.Entries, got.Entries)
	}
	return nil
}

// --- key file encoding (PEM, stdlib only) ---

// MarshalPrivate encodes a private key as a PEM block holding its 32-byte seed.
func MarshalPrivate(priv ed25519.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: privatePEMType, Bytes: priv.Seed()})
}

// MarshalPublic encodes a public key as a PEM block.
func MarshalPublic(pub ed25519.PublicKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: publicPEMType, Bytes: pub})
}

// ParsePrivate decodes a private key PEM block produced by MarshalPrivate.
func ParsePrivate(data []byte) (ed25519.PrivateKey, error) {
	blk, _ := pem.Decode(data)
	if blk == nil || blk.Type != privatePEMType {
		return nil, errors.New("not a provenstrike private key PEM")
	}
	if len(blk.Bytes) != ed25519.SeedSize {
		return nil, fmt.Errorf("private key seed is %d bytes, want %d", len(blk.Bytes), ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(blk.Bytes), nil
}

// ParsePublic decodes a public key PEM block produced by MarshalPublic.
func ParsePublic(data []byte) (ed25519.PublicKey, error) {
	blk, _ := pem.Decode(data)
	if blk == nil || blk.Type != publicPEMType {
		return nil, errors.New("not a provenstrike public key PEM")
	}
	if len(blk.Bytes) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key is %d bytes, want %d", len(blk.Bytes), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(blk.Bytes), nil
}

// WriteBundle writes a bundle as indented JSON. Indentation is cosmetic: Verify
// re-derives the signed bytes from the parsed statement, so reformatting the
// file does not break verification.
func WriteBundle(w io.Writer, b Bundle) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(b)
}

// ReadBundle parses a bundle from JSON.
func ReadBundle(r io.Reader) (Bundle, error) {
	var b Bundle
	if err := json.NewDecoder(r).Decode(&b); err != nil {
		return Bundle{}, err
	}
	return b, nil
}

func baseName(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' || path[i] == '\\' {
			return path[i+1:]
		}
	}
	return path
}

func short(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}
