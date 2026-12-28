package correlate

import (
	"strings"
	"testing"

	"github.com/ErenYeager1836/provenstrike/internal/finding"
)

func f(typ, host, loc string, sev finding.Severity, conf finding.Confidence, title string, ev ...string) finding.Finding {
	c := finding.Candidate{Type: typ, Title: title, Severity: sev, Asset: host, Location: loc, Evidence: ev}
	return c.Finalize(conf, nil)
}

func conf(typ, host, loc string, sev finding.Severity, title string, ev ...string) finding.Finding {
	return f(typ, host, loc, sev, finding.Confirmed, title, ev...)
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
		conf("reflected-xss", "app.test", "https://app.test/search", finding.High, "Reflected XSS via q", "e1"),
		conf("insecure-cookie", "app.test", "https://app.test/", finding.Low, "Cookie missing HttpOnly/Secure flag", "e2"),
	}
	c, ok := chainByRule(Correlate(fs), "account-takeover")
	if !ok {
		t.Fatal("expected an account-takeover chain")
	}
	if c.Severity != finding.Critical {
		t.Errorf("severity = %s, want critical", c.Severity)
	}
	if len(c.Steps) != 2 {
		t.Fatalf("want 2 hops, got %d", len(c.Steps))
	}
	if c.Steps[0].Role != RoleEntry || c.Steps[0].Type != "reflected-xss" {
		t.Errorf("entry hop = %+v, want reflected-xss entry", c.Steps[0])
	}
	if len(c.Evidence) != 2 {
		t.Errorf("evidence = %v, want both hops", c.Evidence)
	}
}

func TestCookieWithoutHTTPOnlyMissingDoesNotChain(t *testing.T) {
	fs := []finding.Finding{
		conf("reflected-xss", "app.test", "https://app.test/search", finding.High, "Reflected XSS via q", "e1"),
		conf("insecure-cookie", "app.test", "https://app.test/", finding.Low, "Cookie missing Secure flag", "e2"),
	}
	if _, ok := chainByRule(Correlate(fs), "account-takeover"); ok {
		t.Fatal("no account-takeover chain without a script-readable cookie")
	}
}

func TestWeakSessionPlusIDOR(t *testing.T) {
	fs := []finding.Finding{
		conf("idor-bola", "api.test", "https://api.test/doc?id=1", finding.High, "Broken object-level authorization", "e1"),
		conf("session-fixation", "api.test", "https://api.test/login", finding.Medium, "Session fixation", "e2"),
	}
	c, ok := chainByRule(Correlate(fs), "cross-tenant-data-breach")
	if !ok {
		t.Fatal("expected a cross-tenant-data-breach chain")
	}
	types := map[string]bool{c.Steps[0].Type: true, c.Steps[1].Type: true}
	if !types["idor-bola"] || !types["session-fixation"] {
		t.Errorf("hops = %v, want idor + session", types)
	}
}

func TestSQLiInAuthenticatedAppIsMultiLevel(t *testing.T) {
	fs := []finding.Finding{
		conf("graphql-sqli", "api.test", "https://api.test/graphql", finding.Critical, "SQL injection via GraphQL argument user(id)", "e1"),
		conf("session-invalidation", "api.test", "https://api.test/logout", finding.Medium, "Session not invalidated on logout", "e2"),
	}
	c, ok := chainByRule(Correlate(fs), "credential-store-compromise")
	if !ok {
		t.Fatal("expected a credential-store-compromise chain")
	}
	// The engine inferred through an intermediate database-read capability.
	if !strings.Contains(c.Rationale, "read arbitrary rows") {
		t.Errorf("rationale missing the database-read step: %q", c.Rationale)
	}
	if c.Steps[0].Type != "graphql-sqli" || c.Steps[0].Role != RoleEntry {
		t.Errorf("entry = %+v, want graphql-sqli entry", c.Steps[0])
	}
}

func TestSSRFPlusOpenRedirectReachesInternal(t *testing.T) {
	fs := []finding.Finding{
		conf("ssrf", "app.test", "https://app.test/fetch", finding.High, "Server-side request forgery via url", "e1"),
		conf("open-redirect", "app.test", "https://app.test/go", finding.Medium, "Open redirect via next", "e2"),
	}
	c, ok := chainByRule(Correlate(fs), "internal-network-access")
	if !ok {
		t.Fatal("expected an internal-network-access chain (SSRF + open redirect)")
	}
	if c.Severity != finding.High {
		t.Errorf("severity = %s, want high", c.Severity)
	}
}

func TestOpenRedirectPlusAuthEnablesPhishing(t *testing.T) {
	fs := []finding.Finding{
		conf("open-redirect", "app.test", "https://app.test/go", finding.Medium, "Open redirect via next", "e1"),
		conf("session-in-url", "app.test", "https://app.test/", finding.Medium, "Session identifier exposed in URL", "e2"),
	}
	if _, ok := chainByRule(Correlate(fs), "credential-phishing"); !ok {
		t.Fatal("expected a credential-phishing chain")
	}
}

func TestExposedSecretOnAuthAppLeaksCredentials(t *testing.T) {
	fs := []finding.Finding{
		conf("exposed-file", "app.test", "https://app.test/.env", finding.High, "Exposed .env file", "e1"),
		conf("insecure-cookie", "app.test", "https://app.test/", finding.Low, "Cookie missing HttpOnly flag", "e2"),
	}
	if _, ok := chainByRule(Correlate(fs), "credential-leak"); !ok {
		t.Fatal("expected a credential-leak chain")
	}
}

func TestSSRFAloneIsNotAChain(t *testing.T) {
	fs := []finding.Finding{
		conf("ssrf", "app.test", "https://app.test/fetch", finding.High, "Server-side request forgery via url", "e1"),
	}
	if cs := Correlate(fs); len(cs) != 0 {
		t.Fatalf("a lone SSRF is not a chain, got %d", len(cs))
	}
}

func TestNoChainAcrossDifferentHosts(t *testing.T) {
	fs := []finding.Finding{
		conf("reflected-xss", "a.test", "https://a.test/search", finding.High, "Reflected XSS via q", "e1"),
		conf("insecure-cookie", "b.test", "https://b.test/", finding.Low, "Cookie missing HttpOnly flag", "e2"),
	}
	if cs := Correlate(fs); len(cs) != 0 {
		t.Fatalf("findings on different hosts must not chain, got %d", len(cs))
	}
}

func TestUnconfirmedHopIsIneligible(t *testing.T) {
	fs := []finding.Finding{
		f("reflected-xss", "app.test", "https://app.test/search", finding.High, finding.Firm, "Reflected XSS via q", "e1"),
		conf("insecure-cookie", "app.test", "https://app.test/", finding.Low, "Cookie missing HttpOnly flag", "e2"),
	}
	if cs := Correlate(fs); len(cs) != 0 {
		t.Fatalf("an unconfirmed hop must not form a chain, got %d", len(cs))
	}
}

func TestSingleFindingDoesNotChain(t *testing.T) {
	fs := []finding.Finding{
		conf("reflected-xss", "app.test", "https://app.test/search", finding.High, "Reflected XSS via q", "e1"),
	}
	if cs := Correlate(fs); len(cs) != 0 {
		t.Fatalf("a lone finding is not a chain, got %d", len(cs))
	}
}

func TestMultipleDistinctChainsOnOneHost(t *testing.T) {
	// A rich host should yield several independent attack paths.
	fs := []finding.Finding{
		conf("reflected-xss", "app.test", "https://app.test/search", finding.High, "Reflected XSS via q", "e1"),
		conf("insecure-cookie", "app.test", "https://app.test/", finding.Low, "Cookie missing HttpOnly flag", "e2"),
		conf("sqli-error", "app.test", "https://app.test/item", finding.Critical, "Error-based SQL injection via id", "e3"),
		conf("idor-bola", "app.test", "https://app.test/doc?id=1", finding.High, "Broken object-level authorization", "e4"),
		conf("session-fixation", "app.test", "https://app.test/login", finding.Medium, "Session fixation", "e5"),
	}
	cs := Correlate(fs)
	for _, want := range []string{"account-takeover", "credential-store-compromise", "cross-tenant-data-breach"} {
		if _, ok := chainByRule(cs, want); !ok {
			t.Errorf("expected a %s chain among %d chains", want, len(cs))
		}
	}
}

func TestSSTIPlusSessionChainsToServerCompromise(t *testing.T) {
	fs := []finding.Finding{
		conf("ssti", "app.test", "https://app.test/render", finding.Critical, "Server-side template injection via name", "e1"),
		conf("session-invalidation", "app.test", "https://app.test/logout", finding.Medium, "Session not invalidated on logout", "e2"),
	}
	c, ok := chainByRule(Correlate(fs), "server-compromise")
	if !ok {
		t.Fatal("expected a server-compromise chain (SSTI -> RCE on an authenticated app)")
	}
	if c.Severity != finding.Critical {
		t.Errorf("severity = %s, want critical", c.Severity)
	}
	if !strings.Contains(c.Rationale, "code execution") {
		t.Errorf("rationale missing the RCE escalation: %q", c.Rationale)
	}
	if c.Steps[0].Type != "ssti" || c.Steps[0].Role != RoleEntry {
		t.Errorf("entry = %+v, want ssti entry", c.Steps[0])
	}
}

func TestLoneSSTIDoesNotChain(t *testing.T) {
	fs := []finding.Finding{
		conf("ssti", "app.test", "https://app.test/render", finding.Critical, "Server-side template injection via name", "e1"),
	}
	if cs := Correlate(fs); len(cs) != 0 {
		t.Fatalf("a lone SSTI is a finding, not a chain, got %d", len(cs))
	}
}

// corsCred builds a confirmed CORS finding whose summary marks it as
// credentialed (the property provides() keys on).
func corsCred(host, loc, summary string) finding.Finding {
	c := finding.Candidate{
		Type: "cors-misconfiguration", Title: "Permissive CORS policy",
		Severity: finding.High, Asset: host, Location: loc, Summary: summary, Evidence: []string{"ec"},
	}
	return c.Finalize(finding.Confirmed, nil)
}

func TestCORSWithCredentialsStealsCrossOriginData(t *testing.T) {
	fs := []finding.Finding{
		corsCred("app.test", "https://app.test/api", "reflects an attacker Origin AND allows credentials, so a malicious site can read authenticated responses"),
		conf("insecure-cookie", "app.test", "https://app.test/", finding.Low, "Cookie missing HttpOnly flag", "e2"),
	}
	c, ok := chainByRule(Correlate(fs), "cross-origin-data-theft")
	if !ok {
		t.Fatal("expected a cross-origin-data-theft chain")
	}
	if c.Steps[0].Type != "cors-misconfiguration" || c.Steps[0].Role != RoleEntry {
		t.Errorf("entry = %+v, want cors entry", c.Steps[0])
	}
}

func TestCORSReflectOnlyDoesNotChain(t *testing.T) {
	fs := []finding.Finding{
		corsCred("app.test", "https://app.test/api", "reflected an arbitrary Origin into Access-Control-Allow-Origin"),
		conf("insecure-cookie", "app.test", "https://app.test/", finding.Low, "Cookie missing HttpOnly flag", "e2"),
	}
	if _, ok := chainByRule(Correlate(fs), "cross-origin-data-theft"); ok {
		t.Fatal("a reflect-only CORS policy (no credentials) must not chain")
	}
}

func TestExposedSecretResponseLeaksCredentials(t *testing.T) {
	fs := []finding.Finding{
		conf("secret-exposure", "app.test", "https://app.test/config.js", finding.High, "Secret material exposed in response", "e1"),
		conf("session-fixation", "app.test", "https://app.test/login", finding.Medium, "Session fixation", "e2"),
	}
	if _, ok := chainByRule(Correlate(fs), "credential-leak"); !ok {
		t.Fatal("expected a credential-leak chain from an exposed secret on an authenticated app")
	}
}

func TestUnsignedJWTPlusIDORBreachesTenant(t *testing.T) {
	fs := []finding.Finding{
		conf("jwt-weakness", "api.test", "https://api.test/me", finding.High, "Unsigned (alg:none) JWT issued", "e1"),
		conf("idor-bola", "api.test", "https://api.test/doc?id=1", finding.High, "Broken object-level authorization", "e2"),
	}
	if _, ok := chainByRule(Correlate(fs), "cross-tenant-data-breach"); !ok {
		t.Fatal("expected a cross-tenant-data-breach chain (forgeable session + IDOR)")
	}
}

func TestDeterministicIDs(t *testing.T) {
	fs := []finding.Finding{
		conf("idor-bola", "api.test", "https://api.test/doc?id=1", finding.High, "Broken object-level authorization", "e1"),
		conf("session-in-url", "api.test", "https://api.test/", finding.Medium, "Session identifier exposed in URL", "e2"),
	}
	a, b := Correlate(fs), Correlate(fs)
	if len(a) == 0 || len(a) != len(b) || a[0].ID != b[0].ID {
		t.Fatalf("correlation must be deterministic: %v vs %v", a, b)
	}
}
