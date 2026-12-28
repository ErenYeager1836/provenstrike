package detect

import (
	"context"
	"regexp"

	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
)

// SecretExposure scans a response body for high-confidence secret material —
// cloud keys, provider tokens and private-key blocks — served to any client.
// It only reports patterns whose shape is specific enough that a match is a
// real key, not prose, and it holds to the same confirm-or-drop contract as the
// other detectors: the secret must reappear on a fresh replay AND a sibling
// path that should not exist must not return it, so a catch-all page that
// echoes the same body everywhere is dropped rather than reported.
//
// A confirmed secret-exposure grants the correlation engine the same
// "secret-material" capability as an exposed dotfile, so it feeds the
// credential-leak chain when the host is also shown to be an authenticated app.
type SecretExposure struct{}

func (SecretExposure) Key() string                { return "secret-exposure" }
func (SecretExposure) Severity() finding.Severity { return finding.High }
func (SecretExposure) NeedsParams() bool          { return false }

// secretSig is one named class of secret with a shape-specific pattern. The
// patterns are deliberately narrow to keep false positives near zero.
type secretSig struct {
	kind string
	re   *regexp.Regexp
}

var secretSigs = []secretSig{
	{"an AWS access key id", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"a Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`)},
	{"a Slack token", regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,48}\b`)},
	{"a Stripe secret key", regexp.MustCompile(`\bsk_live_[0-9A-Za-z]{24,}\b`)},
	{"a GitHub personal access token", regexp.MustCompile(`\bghp_[0-9A-Za-z]{36}\b`)},
	{"a GitHub fine-grained token", regexp.MustCompile(`\bgithub_pat_[0-9A-Za-z_]{40,}\b`)},
	{"a private key block", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`)},
	{"a Google service-account private key", regexp.MustCompile(`"private_key":\s*"-----BEGIN`)},
}

func (d SecretExposure) Run(ctx context.Context, c *probe.Client, t Target) ([]finding.Candidate, error) {
	ex, err := c.Do(ctx, probe.Request{Method: "GET", URL: t.URL}, "secret-exposure")
	if err != nil {
		return nil, err
	}
	sig, ok := firstSecret(ex.Response.Body)
	if !ok {
		return nil, nil
	}
	url, re, kind := t.URL, sig.re, sig.kind
	cand := finding.Candidate{
		Type: "secret-exposure", Title: "Secret material exposed in response",
		Severity: finding.High, CWE: "CWE-200", OWASP: "A05:2021",
		Asset: hostOf(url), Location: url,
		Summary:     "The response body contains " + kind + " — live secret material served to any client, usable for direct compromise of the systems it authenticates to.",
		Remediation: "Remove the secret from the response and the codebase, then rotate it; keep secrets in a server-side secret store and never render them to clients.",
		References:  []string{"https://cwe.mitre.org/data/definitions/200.html"},
		Evidence:    []string{ex.ID},
	}
	cand.Verify = &finding.Recipe{
		Kind: "secret-pattern-match",
		Inject: func(string) (string, string, map[string]string, string) {
			return "GET", url, nil, ""
		},
		// The same class of secret must still be present on a fresh fetch.
		Trigger: func(_ string, _ int, _ func(string) string, body string) bool {
			return re.MatchString(body)
		},
		// Control: a path that should not exist must not return the secret,
		// ruling out a catch-all that serves the same body everywhere.
		Control: func(marker string) (string, string, map[string]string, string) {
			return "GET", originOf(url) + "/" + marker, nil, ""
		},
	}
	return []finding.Candidate{cand}, nil
}

// firstSecret returns the first secret signature that matches the body.
func firstSecret(body string) (secretSig, bool) {
	for _, s := range secretSigs {
		if s.re.MatchString(body) {
			return s, true
		}
	}
	return secretSig{}, false
}
