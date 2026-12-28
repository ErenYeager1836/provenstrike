package detect

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
)

// JWTWeakness detects a JSON Web Token issued by the application whose header
// algorithm is "none" — an unsigned token. An unsigned JWT carries no
// signature to verify, so any client can mint one with arbitrary claims
// (impersonating any user). Unlike generic alg-confusion, this is provable from
// the token alone: the server chose to issue a token that cannot be verified.
//
// It looks for JWTs in Set-Cookie values and in the response body, decodes the
// header, and reports only when the algorithm is "none". The confirmation is
// structural (the reissued token is unsigned again on a fresh fetch), so there
// is no benign control — the weakness is a property of the token, not a
// reflection of attacker input.
//
// A confirmed unsigned session token grants the correlation engine a session
// foothold on an authenticated application, so it composes like the other
// session-handling findings (for example with an IDOR into a cross-tenant
// breach).
type JWTWeakness struct{}

func (JWTWeakness) Key() string                { return "jwt-weakness" }
func (JWTWeakness) Severity() finding.Severity { return finding.High }
func (JWTWeakness) NeedsParams() bool          { return false }

// jwtRe matches a JWT-shaped string: three base64url segments separated by
// dots. The signature segment may be empty (as it is for alg:none tokens).
var jwtRe = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*`)

func (d JWTWeakness) Run(ctx context.Context, c *probe.Client, t Target) ([]finding.Candidate, error) {
	ex, err := c.Do(ctx, probe.Request{Method: "GET", URL: t.URL}, "jwt-weakness")
	if err != nil {
		return nil, err
	}
	src := strings.Join(ex.Response.HeaderValues("Set-Cookie"), "\n") + "\n" + ex.Response.Body
	if !hasUnsignedJWT(src) {
		return nil, nil
	}
	url := t.URL
	cand := finding.Candidate{
		Type: "jwt-weakness", Title: "Unsigned (alg:none) JWT issued",
		Severity: finding.High, CWE: "CWE-347", OWASP: "A02:2021",
		Asset: hostOf(url), Location: url,
		Summary:     "The application issues a JSON Web Token whose header algorithm is \"none\": the token is unsigned, so any client can forge a token with arbitrary claims and be accepted as any user.",
		Remediation: "Reject tokens with alg:none; pin the expected algorithm server-side and verify the signature with a secret or public key.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html", "https://cwe.mitre.org/data/definitions/347.html"},
		Evidence:    []string{ex.ID},
	}
	cand.Verify = &finding.Recipe{
		Kind: "jwt-alg-none",
		Inject: func(string) (string, string, map[string]string, string) {
			return "GET", url, nil, ""
		},
		// The reissued token must again be unsigned. Both the Set-Cookie headers
		// and the body are searched, so wherever the token is carried it is seen.
		Trigger: func(_ string, _ int, header func(string) string, body string) bool {
			return hasUnsignedJWT(header("Set-Cookie") + "\n" + body)
		},
	}
	return []finding.Candidate{cand}, nil
}

// hasUnsignedJWT reports whether src contains a JWT whose header declares the
// "none" algorithm.
func hasUnsignedJWT(src string) bool {
	for _, tok := range jwtRe.FindAllString(src, -1) {
		seg := strings.SplitN(tok, ".", 3)
		if len(seg) < 2 {
			continue
		}
		raw, err := jwtDecode(seg[0])
		if err != nil {
			continue
		}
		var hdr struct {
			Alg string `json:"alg"`
		}
		if json.Unmarshal(raw, &hdr) != nil {
			continue
		}
		if strings.EqualFold(hdr.Alg, "none") {
			return true
		}
	}
	return false
}

// jwtDecode decodes a base64url JWT segment, tolerating missing padding.
func jwtDecode(seg string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(seg); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(seg)
}
