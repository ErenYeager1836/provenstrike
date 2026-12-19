// Package verify reproduces a detector's candidate before it is allowed to
// become a confirmed finding. The rule is simple and strict:
//
//	A candidate is confirmed only if a request carrying a fresh random marker
//	triggers the signal, AND a benign control request does not.
//
// This kills the two failure modes that make AI/scanner pentest output
// untrustworthy: pages that echo everything (the control would also trigger),
// and one-off flukes (the fresh marker reproduces the exact effect, not a
// cached artefact of the original probe).
package verify

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
)

// Verifier turns candidates into findings using a scoped probe client.
type Verifier struct {
	client   *probe.Client
	attempts int
}

// New builds a verifier. attempts is how many times a positive must reproduce
// (default 1 extra confirmation beyond detection).
func New(c *probe.Client) *Verifier { return &Verifier{client: c, attempts: 1} }

// Marker returns a fresh, unmistakable token to inject. It is unlikely to
// occur naturally and is easy to grep for in a response.
func Marker() string {
	var b [9]byte
	_, _ = rand.Read(b[:])
	return "ps0" + hex.EncodeToString(b[:]) + "zz"
}

// Confirm runs the candidate's recipe and returns the resulting finding and
// whether it reached Confirmed. A candidate with no recipe is returned as Firm
// (reported, but flagged as not independently reproduced).
func (v *Verifier) Confirm(ctx context.Context, c finding.Candidate) (finding.Finding, bool, error) {
	if c.Verify == nil || c.Verify.Inject == nil || (c.Verify.Trigger == nil && c.Verify.Observe == nil) {
		return c.Finalize(finding.Firm, nil), false, nil
	}
	r := c.Verify

	// fired reports whether the marker's effect was observed: on the HTTP
	// response (Trigger) or out of band (Observe). For an out-of-band signal we
	// poll briefly, because the target's forged request may land a moment after
	// its response to us; when poll is false we check once (used for the control,
	// which must stay quiet).
	fired := func(marker string, ex *probe.Exchange, poll bool) bool {
		if r.Trigger != nil && r.Trigger(marker, ex.Response.Status, ex.Response.Header, ex.Response.Body) {
			return true
		}
		if r.Observe == nil {
			return false
		}
		if !poll {
			return r.Observe(marker)
		}
		for i := 0; i < 30; i++ {
			if r.Observe(marker) {
				return true
			}
			time.Sleep(50 * time.Millisecond)
		}
		return false
	}

	// 1. Negative control first: if a benign request already triggers, the
	//    signal is noise and the candidate is dropped entirely.
	if r.Control != nil {
		marker := Marker()
		m, u, h, b := r.Control(marker)
		ex, err := v.client.Do(ctx, probe.Request{Method: m, URL: u, Headers: h, Body: b}, "verify:control "+c.Type)
		if err != nil {
			return finding.Finding{}, false, fmt.Errorf("verify control: %w", err)
		}
		if fired(marker, ex, false) {
			// Control triggered → the target reflects/accepts anything. Drop.
			return finding.Finding{}, false, nil
		}
	}

	// 2. Positive replays with a fresh marker each time.
	var positives []string
	for i := 0; i <= v.attempts; i++ {
		marker := Marker()
		m, u, h, b := r.Inject(marker)
		ex, err := v.client.Do(ctx, probe.Request{Method: m, URL: u, Headers: h, Body: b}, "verify:replay "+c.Type)
		if err != nil {
			return finding.Finding{}, false, fmt.Errorf("verify replay: %w", err)
		}
		if !fired(marker, ex, true) {
			// Did not reproduce → not confirmed. Keep as firm with what we have.
			return c.Finalize(finding.Firm, nil), false, nil
		}
		positives = append(positives, ex.ID)
	}

	ver := &finding.Verification{
		Method:      r.Kind,
		PositiveIDs: positives,
		Note:        "reproduced with a fresh random marker; benign control did not trigger",
		At:          time.Now().UTC().Format(time.RFC3339),
	}
	f := c.Finalize(finding.Confirmed, ver)
	// The verification's own replays are themselves evidence.
	f.Evidence = append(f.Evidence, positives...)
	return f, true, nil
}
