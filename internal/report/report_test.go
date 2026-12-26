package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/graph"
	"github.com/ErenYeager1836/provenstrike/internal/scope"
)

func sampleReport() Report {
	fs := finding.NewSet()
	fs.Add(finding.Finding{
		ID: "1", Type: "reflected-xss", Title: "Reflected XSS via q", Severity: finding.High,
		Confidence: finding.Confirmed, CWE: "CWE-79", OWASP: "A03:2021",
		Location: "https://x/search", Param: "q", Summary: "reflected",
		Evidence: []string{"aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"},
		Verify:   &finding.Verification{Method: "reflected-marker", Note: "ok"},
	})
	fs.Add(finding.Finding{
		ID: "2", Type: "missing-csp", Title: "No CSP", Severity: finding.Low,
		Confidence: finding.Firm, Location: "https://x/", Summary: "no csp",
	})
	p := &scope.Policy{Engagement: scope.Engagement{ID: "E1", AuthorizedBy: "me", Statement: "ok"}, Targets: []string{"https://x/"}}
	return Build("0.1.0", "test", p, "deadbeef", "x.ledger", fs, graph.Snapshot{}, Stats{RequestsSent: 10})
}

func TestSARIFValid(t *testing.T) {
	var buf bytes.Buffer
	if err := sampleReport().SARIF(&buf); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("SARIF is not valid JSON: %v", err)
	}
	if doc["version"] != "2.1.0" {
		t.Errorf("wrong SARIF version: %v", doc["version"])
	}
	runs := doc["runs"].([]any)
	if len(runs) != 1 {
		t.Fatal("expected one run")
	}
	results := runs[0].(map[string]any)["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
}

func TestMarkdownAndHTMLContainLedgerHead(t *testing.T) {
	r := sampleReport()
	var md, html bytes.Buffer
	if err := r.Markdown(&md); err != nil {
		t.Fatal(err)
	}
	if err := r.HTML(&html); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"markdown": md.String(), "html": html.String()} {
		if !strings.Contains(out, "deadbeef") {
			t.Errorf("%s report missing ledger head", name)
		}
		if !strings.Contains(out, "Reflected XSS") {
			t.Errorf("%s report missing finding title", name)
		}
	}
	if !strings.Contains(html.String(), "confirmed by replay") {
		t.Error("HTML missing the confirmed-by-replay marker")
	}
}

func TestJSONRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := sampleReport().JSON(&buf); err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if len(back.Findings) != 2 || back.LedgerHead != "deadbeef" {
		t.Fatalf("round trip lost data: %+v", back)
	}
}

func chainReport() Report {
	fs := finding.NewSet()
	fs.Add(finding.Finding{
		ID: "x1", Type: "reflected-xss", Title: "Reflected XSS via q", Severity: finding.High,
		Confidence: finding.Confirmed, Asset: "app.test", Location: "https://app.test/search",
		Param: "q", Summary: "reflected", Evidence: []string{"aaaaaaaaaaaaaaaa"},
	})
	fs.Add(finding.Finding{
		ID: "c1", Type: "insecure-cookie", Title: "Cookie missing HttpOnly/Secure flag", Severity: finding.Low,
		Confidence: finding.Confirmed, Asset: "app.test", Location: "https://app.test/",
		Summary: "cookie flags", Evidence: []string{"bbbbbbbbbbbbbbbb"},
	})
	p := &scope.Policy{Engagement: scope.Engagement{ID: "E2", AuthorizedBy: "me", Statement: "ok"}, Targets: []string{"https://app.test/"}}
	return Build("0.1.0", "test", p, "deadbeef", "x.ledger", fs, graph.Snapshot{}, Stats{})
}

func TestReportSurfacesAttackChains(t *testing.T) {
	r := chainReport()
	if len(r.Chains) != 1 {
		t.Fatalf("expected 1 correlated chain, got %d", len(r.Chains))
	}
	if r.Chains[0].Severity != finding.Critical {
		t.Errorf("chain severity = %s, want critical", r.Chains[0].Severity)
	}

	var md, html, sarif bytes.Buffer
	if err := r.Markdown(&md); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md.String(), "## Attack chains") || !strings.Contains(md.String(), "Account takeover") {
		t.Error("markdown is missing the attack-chains section")
	}
	if err := r.HTML(&html); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(html.String(), "Attack chains") || !strings.Contains(html.String(), "chain") {
		t.Error("html is missing the attack-chains section")
	}
	if err := r.SARIF(&sarif); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(sarif.Bytes(), &doc); err != nil {
		t.Fatalf("SARIF invalid: %v", err)
	}
	props := doc["runs"].([]any)[0].(map[string]any)["properties"].(map[string]any)
	if props["attackChains"] == nil {
		t.Error("SARIF properties missing attackChains")
	}
}
