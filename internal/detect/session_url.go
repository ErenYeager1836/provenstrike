package detect

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
)

// sessionParamName matches parameter names that carry a session identifier.
var sessionParamName = regexp.MustCompile(`(?i)^(.*sess.*|.*sid|phpsessid|jsessionid|sessionid|session_id|auth_?token|access_?token|session_?key|sesskey)$`)

// tokenLike matches a value that looks like a session token: a long, opaque,
// high-entropy-ish string rather than a human-readable word.
var tokenLike = regexp.MustCompile(`^[A-Za-z0-9._%+\-/=]{12,}$`)

// SessionInURL flags a session identifier carried in a URL (query string). Such
// identifiers leak through Referer headers, browser history, proxy and server
// logs, and shared links (CWE-598). It is an observational finding: the session
// id in the URL is itself the weakness, so there is nothing to reproduce.
type SessionInURL struct{}

func (SessionInURL) Key() string                { return "session-in-url" }
func (SessionInURL) Severity() finding.Severity { return finding.Medium }
func (SessionInURL) NeedsParams() bool          { return true }

func (SessionInURL) Run(_ context.Context, _ *probe.Client, t Target) ([]finding.Candidate, error) {
	var out []finding.Candidate
	for _, name := range t.ParamNames() {
		val := t.Params[name]
		if !sessionParamName.MatchString(name) {
			continue
		}
		// Require a token-like value so we do not flag a benign ?session=login
		// style switch; an empty sample value still counts (the name alone is
		// strong), but a short word does not.
		if val != "" && !tokenLike.MatchString(val) && !strings.ContainsAny(val, "=./%") {
			continue
		}
		param := name
		cand := finding.Candidate{
			Type: "session-in-url", Title: "Session identifier exposed in URL via " + param,
			Severity: finding.Medium, CWE: "CWE-598", OWASP: "A07:2021",
			Asset: hostOf(t.URL), Location: t.URL, Param: param,
			Summary:     fmt.Sprintf("The %q parameter carries a session identifier in the URL. URLs leak through Referer headers, browser and proxy history, server logs, and copied links, so the session token can be captured and replayed.", param),
			Remediation: "Carry session identifiers only in cookies with HttpOnly, Secure and SameSite set; never in the query string or path. Rotate any token that has appeared in a URL.",
			References:  []string{"https://cwe.mitre.org/data/definitions/598.html"},
			Evidence:    nil,
		}
		out = append(out, cand)
	}
	return out, nil
}
