package correlate

import (
	"testing"

	"github.com/ErenYeager1836/provenstrike/internal/finding"
)

func f(typ, host, loc string, sev finding.Severity, conf finding.Confidence, title string, ev ...string) finding.Finding {
	c := finding.Candidate{Type: typ, Title: title, Severity: sev, Asset: host, Location: loc, Evidence: ev}
	return c.Finalize(conf, nil)
}

func chainByRule(cs []Chain, rule string) (Chain, bool) {
	for _, c := range cs {
		if c.Rule == rule {
			return c, true
		}
	}
	return Chain{}, false
}

func TestXSSPlusScriptableCookieChainsToATO(t *testing.T) {
	fs := []finding.Finding{
		f("reflected-xss", "app.test", "https://app.test/search", finding.High, finding.Confirmed, "Reflected XSS via q", "e1"),
		f("insecure-cookie", "app.test", "https://app.test/", finding.Low, finding.Confirmed, "Cookie missing HttpOnly/Secure flag", "e2"),
	}
	chains := Correlate(fs)
	c, ok := chainByRule(chains, "xss-to-account-takeover")
	if !ok {
		t.Fatalf("expected an xss-to-account-takeover chain, got %d chains", len(chains))
	}
	if c.Severity != finding.Critical {
		t.Errorf("chain severity = %s, want critical", c.Severity)
	}
	if len(c.Steps) != 2 {
		t.Fatalf("want 2 hops, got %d", len(c.Steps))
	}
	if c.Steps[0].Role != RoleEntry || c.Steps[0].Type != "reflected-xss" {
		t.Errorf("first hop = %+v, want entry reflected-xss", c.Steps[0])
	}
	if len(c.Evidence) != 2 {
		t.Errorf("evidence = %v, want the union of both hops", c.Evidence)
	}
}

func TestCookieWithoutHTTPOnlyMissingDoesNotChain(t *testing.T) {
	// A cookie finding that is only missing Secure (not HttpOnly) cannot be read
	// from script, so there is no XSS-to-ATO chain.
	fs := []finding.Finding{
		f("reflected-xss", "app.test", "https://app.test/search", finding.High, finding.Confirmed, "Reflected XSS via q", "e1"),
		f("insecure-cookie", "app.test", "https://app.test/", finding.Low, finding.Confirmed, "Cookie missing Secure flag", "e2"),
	}
	if _, ok := chainByRule(Correlate(fs), "xss-to-account-takeover"); ok {
		t.Fatal("did not expect a chain when the cookie keeps HttpOnly")
	}
}

func TestWeakSessionPlusIDOR(t *testing.T) {
	fs := []finding.Finding{
		f("idor-bola", "api.test", "https://api.test/doc?id=1", finding.High, finding.Confirmed, "Broken object-level authorization", "e1"),
		f("session-fixation", "api.test", "https://api.test/login", finding.Medium, finding.Confirmed, "Session fixation", "e2"),
	}
	c, ok := chainByRule(Correlate(fs), "weak-session-to-mass-idor")
	if !ok {
		t.Fatal("expected a weak-session-to-mass-idor chain")
	}
	if c.Steps[0].Type != "session-fixation" || c.Steps[1].Type != "idor-bola" {
		t.Errorf("hop order = %s,%s; want session then idor", c.Steps[0].Type, c.Steps[1].Type)
	}
}

func TestSQLiInAuthenticatedApp(t *testing.T) {
	fs := []finding.Finding{
		f("graphql-sqli", "api.test", "https://api.test/graphql", finding.Critical, finding.Confirmed, "SQL injection via GraphQL argument user(id)", "e1"),
		f("session-invalidation", "api.test", "https://api.test/logout", finding.Medium, finding.Confirmed, "Session not invalidated on logout", "e2"),
	}
	if _, ok := chainByRule(Correlate(fs), "sqli-to-credential-store"); !ok {
		t.Fatal("expected a sqli-to-credential-store chain")
	}
}

func TestNoChainAcrossDifferentHosts(t *testing.T) {
	fs := []finding.Finding{
		f("reflected-xss", "a.test", "https://a.test/search", finding.High, finding.Confirmed, "Reflected XSS via q", "e1"),
		f("insecure-cookie", "b.test", "https://b.test/", finding.Low, finding.Confirmed, "Cookie missing HttpOnly flag", "e2"),
	}
	if cs := Correlate(fs); len(cs) != 0 {
		t.Fatalf("findings on different hosts must not chain, got %d", len(cs))
	}
}

func TestUnconfirmedHopIsIneligible(t *testing.T) {
	// The XSS is only Firm: a chain may not rest on an unproven hop.
	fs := []finding.Finding{
		f("reflected-xss", "app.test", "https://app.test/search", finding.High, finding.Firm, "Reflected XSS via q", "e1"),
		f("insecure-cookie", "app.test", "https://app.test/", finding.Low, finding.Confirmed, "Cookie missing HttpOnly flag", "e2"),
	}
	if cs := Correlate(fs); len(cs) != 0 {
		t.Fatalf("an unconfirmed hop must not form a chain, got %d", len(cs))
	}
}

func TestSingleFindingDoesNotChain(t *testing.T) {
	fs := []finding.Finding{
		f("reflected-xss", "app.test", "https://app.test/search", finding.High, finding.Confirmed, "Reflected XSS via q", "e1"),
	}
	if cs := Correlate(fs); len(cs) != 0 {
		t.Fatalf("a lone finding is not a chain, got %d", len(cs))
	}
}

func TestDeterministicIDs(t *testing.T) {
	fs := []finding.Finding{
		f("idor-bola", "api.test", "https://api.test/doc?id=1", finding.High, finding.Confirmed, "Broken object-level authorization", "e1"),
		f("session-in-url", "api.test", "https://api.test/", finding.Medium, finding.Confirmed, "Session identifier exposed in URL", "e2"),
	}
	a := Correlate(fs)
	b := Correlate(fs)
	if len(a) != 1 || len(b) != 1 || a[0].ID != b[0].ID {
		t.Fatalf("correlation must be deterministic: %v vs %v", a, b)
	}
}
