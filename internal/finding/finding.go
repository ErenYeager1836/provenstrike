// Package finding is the vocabulary for what provenstrike reports. A finding
// is never created directly by a detector: a detector proposes a Candidate,
// the verifier reproduces it, and only a reproduced candidate becomes a
// Finding. Every finding points at the ledger entries (by hash) that prove it,
// so a reader can pull the exact request and response out of the evidence log.
package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Severity is the impact band of a finding.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var sevNames = [...]string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < Info || int(s) >= len(sevNames) {
		return "unknown"
	}
	return sevNames[s]
}

// ParseSeverity is the inverse of String.
func ParseSeverity(s string) (Severity, bool) {
	for i, n := range sevNames {
		if strings.EqualFold(n, s) {
			return Severity(i), true
		}
	}
	return Info, false
}

// MarshalJSON renders a severity as its name.
func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// UnmarshalJSON accepts a severity name or its numeric value.
func (s *Severity) UnmarshalJSON(b []byte) error {
	var str string
	if err := json.Unmarshal(b, &str); err == nil {
		if v, ok := ParseSeverity(str); ok {
			*s = v
			return nil
		}
		return fmt.Errorf("unknown severity %q", str)
	}
	var n int
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*s = Severity(n)
	return nil
}

// Confidence records how sure provenstrike is. Only Confirmed findings are
// reported by default; Firm is a candidate that passed detection but could not
// be put through the full replay (for example a non-idempotent action behind an
// approval gate that was declined).
type Confidence int

const (
	Tentative Confidence = iota // detector signal only; not reported
	Firm                        // detected, partially verified
	Confirmed                   // reproduced with a fresh marker and a passing negative control
)

var confNames = [...]string{"tentative", "firm", "confirmed"}

func (c Confidence) String() string {
	if c < Tentative || int(c) >= len(confNames) {
		return "unknown"
	}
	return confNames[c]
}

// MarshalJSON renders a confidence as its name.
func (c Confidence) MarshalJSON() ([]byte, error) { return json.Marshal(c.String()) }

// UnmarshalJSON accepts a confidence name or its numeric value.
func (c *Confidence) UnmarshalJSON(b []byte) error {
	var str string
	if err := json.Unmarshal(b, &str); err == nil {
		for i, n := range confNames {
			if strings.EqualFold(n, str) {
				*c = Confidence(i)
				return nil
			}
		}
		return fmt.Errorf("unknown confidence %q", str)
	}
	var n int
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*c = Confidence(n)
	return nil
}

// Verification is the record of how a candidate was proven, attached to every
// confirmed finding so the proof travels with the claim.
type Verification struct {
	Method      string   `json:"method"`       // e.g. "reflected-marker-replay"
	Marker      string   `json:"marker"`       // the random token that was injected
	PositiveIDs []string `json:"positive_ids"` // ledger hashes where the marker triggered
	ControlIDs  []string `json:"control_ids"`  // ledger hashes of the negative control (must NOT trigger)
	Note        string   `json:"note,omitempty"`
	At          string   `json:"at"`
}

// Finding is a confirmed (or firm) result.
type Finding struct {
	ID          string        `json:"id"`
	Type        string        `json:"type"` // stable detector key, e.g. "reflected-xss"
	Title       string        `json:"title"`
	Severity    Severity      `json:"severity"`
	Confidence  Confidence    `json:"confidence"`
	CWE         string        `json:"cwe,omitempty"`   // e.g. "CWE-79"
	OWASP       string        `json:"owasp,omitempty"` // e.g. "A03:2021"
	Asset       string        `json:"asset"`           // host or origin
	Location    string        `json:"location"`        // URL / param the finding is bound to
	Param       string        `json:"param,omitempty"`
	Summary     string        `json:"summary"`
	Evidence    []string      `json:"evidence"` // ledger entry hashes
	Verify      *Verification `json:"verification,omitempty"`
	Remediation string        `json:"remediation,omitempty"`
	References  []string      `json:"references,omitempty"`
	FirstSeen   string        `json:"first_seen"`
}

// Candidate is what a detector emits. It carries everything the verifier needs
// to try to reproduce the signal without the detector having to talk to the
// verifier directly.
type Candidate struct {
	Type        string
	Title       string
	Severity    Severity
	CWE         string
	OWASP       string
	Asset       string
	Location    string
	Param       string
	Summary     string
	Remediation string
	References  []string

	// Evidence collected during detection (ledger hashes).
	Evidence []string

	// Verify, when non-nil, is a reproduction recipe the verifier will run.
	// A candidate with no recipe can only ever reach Firm confidence.
	Verify *Recipe
}

// Recipe tells the verifier how to reproduce a candidate. It is deliberately
// data, not code: the verifier owns the replay loop so every verification is
// uniform and auditable.
type Recipe struct {
	// Kind selects the verification strategy in the verify package.
	Kind string
	// Inject builds the request that carries the marker.
	Inject func(marker string) (method, url string, headers map[string]string, body string)
	// Trigger reports whether the response proves the vulnerability for the
	// given marker. It must be specific to the marker so a generic page that
	// echoes everything does not pass.
	Trigger func(marker string, status int, header func(string) string, body string) bool
	// Control, when non-nil, builds a benign request that must NOT trigger. If
	// it does, the signal is environmental noise and the candidate is dropped.
	Control func(marker string) (method, url string, headers map[string]string, body string)
	// Observe, when non-nil, reports an out-of-band signal tied to the marker
	// (for example: the target made a request to our collaborator sink). The
	// verifier consults it after sending the inject request, so a vulnerability
	// whose proof arrives off the HTTP response channel — SSRF above all — can
	// still be confirmed. When Observe is set, Trigger may be nil: the marker
	// fires if Trigger fires OR Observe reports the interaction.
	Observe func(marker string) bool
}

// Key is a stable identity for deduplication: same type + location + param is
// the same finding even if seen on several requests.
func (c Candidate) Key() string {
	sum := sha256.Sum256([]byte(c.Type + "\x00" + c.Location + "\x00" + c.Param))
	return hex.EncodeToString(sum[:8])
}

// Finalize turns a candidate into a finding with the given confidence.
func (c Candidate) Finalize(conf Confidence, v *Verification) Finding {
	ev := append([]string(nil), c.Evidence...)
	sort.Strings(ev)
	return Finding{
		ID:          c.Key(),
		Type:        c.Type,
		Title:       c.Title,
		Severity:    c.Severity,
		Confidence:  conf,
		CWE:         c.CWE,
		OWASP:       c.OWASP,
		Asset:       c.Asset,
		Location:    c.Location,
		Param:       c.Param,
		Summary:     c.Summary,
		Evidence:    ev,
		Verify:      v,
		Remediation: c.Remediation,
		References:  c.References,
		FirstSeen:   time.Now().UTC().Format(time.RFC3339),
	}
}

// Set is a deduplicating collection of findings, highest severity first.
type Set struct {
	byKey map[string]Finding
}

// NewSet makes an empty set.
func NewSet() *Set { return &Set{byKey: map[string]Finding{}} }

// Add inserts a finding, keeping the higher-confidence copy on a collision.
func (s *Set) Add(f Finding) {
	if existing, ok := s.byKey[f.ID]; ok {
		if f.Confidence < existing.Confidence {
			return
		}
		// merge evidence
		seen := map[string]bool{}
		for _, e := range existing.Evidence {
			seen[e] = true
		}
		for _, e := range f.Evidence {
			if !seen[e] {
				existing.Evidence = append(existing.Evidence, e)
			}
		}
		f.Evidence = existing.Evidence
	}
	s.byKey[f.ID] = f
}

// List returns findings sorted by severity (desc) then type.
func (s *Set) List() []Finding {
	out := make([]Finding, 0, len(s.byKey))
	for _, f := range s.byKey {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].Location < out[j].Location
	})
	return out
}

// Len is the number of distinct findings.
func (s *Set) Len() int { return len(s.byKey) }

// Counts tallies findings by severity.
func (s *Set) Counts() map[string]int {
	m := map[string]int{}
	for _, f := range s.byKey {
		m[f.Severity.String()]++
	}
	return m
}

// Highest returns the most severe confirmed severity, or Info if empty.
func (s *Set) Highest() Severity {
	h := Info
	for _, f := range s.byKey {
		if f.Confidence == Confirmed && f.Severity > h {
			h = f.Severity
		}
	}
	return h
}

// String is a one-line summary for logs.
func (s *Set) String() string {
	c := s.Counts()
	return fmt.Sprintf("%d findings (crit=%d high=%d med=%d low=%d info=%d)",
		s.Len(), c["critical"], c["high"], c["medium"], c["low"], c["info"])
}
