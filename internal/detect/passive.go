package detect

import (
	"context"
	"fmt"
	"strings"

	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
)

// SecurityHeaders reports missing or weak response security headers. These are
// deterministic observations of a single response, so they are reported at
// Firm confidence (nothing to replay) — the evidence is the response itself.
type SecurityHeaders struct{}

func (SecurityHeaders) Key() string                { return "security-headers" }
func (SecurityHeaders) Severity() finding.Severity { return finding.Low }
func (SecurityHeaders) NeedsParams() bool          { return false }

func (d SecurityHeaders) Run(ctx context.Context, c *probe.Client, t Target) ([]finding.Candidate, error) {
	ex, err := c.Do(ctx, probe.Request{Method: "GET", URL: t.URL}, "security-headers")
	if err != nil {
		return nil, err
	}
	var out []finding.Candidate
	add := func(typ, title string, sev finding.Severity, cwe, summary, fix string) {
		out = append(out, finding.Candidate{
			Type: typ, Title: title, Severity: sev, CWE: cwe, OWASP: "A05:2021",
			Asset: hostOf(t.URL), Location: t.URL, Summary: summary, Remediation: fix,
			Evidence: []string{ex.ID},
		})
	}
	h := ex.Response.Header
	https := strings.HasPrefix(strings.ToLower(t.URL), "https://")

	if https && h("Strict-Transport-Security") == "" {
		add("missing-hsts", "HSTS header not set", finding.Low, "CWE-319",
			"The HTTPS response did not set Strict-Transport-Security, so a user's first request can be downgraded to HTTP.",
			"Add 'Strict-Transport-Security: max-age=63072000; includeSubDomains' on all HTTPS responses.")
	}
	if h("Content-Security-Policy") == "" {
		add("missing-csp", "Content-Security-Policy not set", finding.Low, "CWE-1021",
			"No Content-Security-Policy was returned, removing a key defence-in-depth control against injected script.",
			"Define a Content-Security-Policy; start in report-only mode and tighten script-src.")
	}
	if h("X-Content-Type-Options") == "" {
		add("missing-xcto", "X-Content-Type-Options not set", finding.Info, "CWE-116",
			"X-Content-Type-Options: nosniff was not returned; browsers may MIME-sniff responses.",
			"Return 'X-Content-Type-Options: nosniff'.")
	}
	if h("X-Frame-Options") == "" && !strings.Contains(strings.ToLower(h("Content-Security-Policy")), "frame-ancestors") {
		add("missing-framing", "Clickjacking protection not set", finding.Low, "CWE-1021",
			"Neither X-Frame-Options nor a CSP frame-ancestors directive was returned; the page can be framed.",
			"Set 'X-Frame-Options: DENY' or a CSP 'frame-ancestors' directive.")
	}
	if server := h("Server"); server != "" && strings.ContainsAny(server, "0123456789") {
		add("version-disclosure", "Server version disclosed", finding.Info, "CWE-200",
			fmt.Sprintf("The Server header disclosed a version string (%q), aiding targeted exploitation.", server),
			"Suppress or genericise the Server header.")
	}
	if xp := h("X-Powered-By"); xp != "" {
		add("tech-disclosure", "Technology disclosed via X-Powered-By", finding.Info, "CWE-200",
			fmt.Sprintf("X-Powered-By disclosed the backend technology (%q).", xp),
			"Remove the X-Powered-By header.")
	}
	return out, nil
}

// CookieFlags reports cookies missing Secure/HttpOnly/SameSite.
type CookieFlags struct{}

func (CookieFlags) Key() string                { return "cookie-flags" }
func (CookieFlags) Severity() finding.Severity { return finding.Low }
func (CookieFlags) NeedsParams() bool          { return false }

func (d CookieFlags) Run(ctx context.Context, c *probe.Client, t Target) ([]finding.Candidate, error) {
	ex, err := c.Do(ctx, probe.Request{Method: "GET", URL: t.URL}, "cookie-flags")
	if err != nil {
		return nil, err
	}
	https := strings.HasPrefix(strings.ToLower(t.URL), "https://")
	var out []finding.Candidate
	for _, sc := range ex.Response.HeaderValues("Set-Cookie") {
		name, _, _ := strings.Cut(sc, "=")
		name = strings.TrimSpace(name)
		low := strings.ToLower(sc)
		var missing []string
		if https && !strings.Contains(low, "secure") {
			missing = append(missing, "Secure")
		}
		if !strings.Contains(low, "httponly") {
			missing = append(missing, "HttpOnly")
		}
		if !strings.Contains(low, "samesite") {
			missing = append(missing, "SameSite")
		}
		if len(missing) == 0 {
			continue
		}
		cand := finding.Candidate{
			Type: "insecure-cookie", Title: "Cookie missing " + strings.Join(missing, "/") + " flag",
			Severity: finding.Low, CWE: "CWE-614", OWASP: "A05:2021",
			Asset: hostOf(t.URL), Location: t.URL, Param: name,
			Summary:     fmt.Sprintf("Cookie %q was set without the %s attribute(s).", name, strings.Join(missing, ", ")),
			Remediation: "Set Secure, HttpOnly and SameSite on session cookies.",
			Evidence:    []string{ex.ID},
		}
		// The missing-flag property is a deterministic property of the reissued
		// cookie, so it is replay-confirmable: on a fresh fetch the same cookie is
		// set and still lacks the attribute(s). This is what lets the correlation
		// engine use a script-readable (HttpOnly-less) cookie as a chain hop.
		name, https := name, https
		cand.Verify = &finding.Recipe{
			Kind: "cookie-flags-replay",
			Inject: func(string) (string, string, map[string]string, string) {
				return "GET", t.URL, nil, ""
			},
			Trigger: func(_ string, _ int, header func(string) string, _ string) bool {
				return cookieStillInsecure(header("Set-Cookie"), name, https)
			},
		}
		out = append(out, cand)
	}
	return out, nil
}

// cookieStillInsecure reports whether the named cookie in a Set-Cookie header is
// still set and still missing at least one protective attribute.
func cookieStillInsecure(setCookie, name string, https bool) bool {
	cn, _, _ := strings.Cut(setCookie, "=")
	if !strings.EqualFold(strings.TrimSpace(cn), name) {
		return false
	}
	low := strings.ToLower(setCookie)
	if https && !strings.Contains(low, "secure") {
		return true
	}
	return !strings.Contains(low, "httponly") || !strings.Contains(low, "samesite")
}
