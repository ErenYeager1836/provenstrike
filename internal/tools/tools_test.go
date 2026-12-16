package tools

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/ledger"
	"github.com/ErenYeager1836/provenstrike/internal/scope"
)

func testPolicy(t *testing.T) *scope.Policy {
	t.Helper()
	p, err := scope.Parse([]byte(`{
      "engagement":{"id":"T","authorized_by":"t","statement":"t","expires":"2999-01-01"},
      "targets":["https://in.scope/"],"allow_hosts":["in.scope"],"allow_ports":[443]
    }`))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNmapArgvHasNoShellInjectionSurface(t *testing.T) {
	// Even a hostile host string becomes a single argv element, never a shell.
	args, ok := Nmap{}.Argv("in.scope; rm -rf /", "")
	if !ok {
		t.Fatal("declined")
	}
	last := args[len(args)-1]
	if last != "in.scope; rm -rf /" {
		t.Fatalf("host not passed as one argv element: %q", last)
	}
}

func TestRunnerSkipsMissingBinary(t *testing.T) {
	r := NewRunner(testPolicy(t), ledger.New(&bytes.Buffer{}, nil), time.Second)
	r.lookup = func(string) (string, error) { return "", context.DeadlineExceeded }
	res, err := r.Run(context.Background(), Nmap{}, "in.scope", "")
	if err != ErrSkipped || res.Skipped == "" {
		t.Fatalf("missing tool should be skipped, got err=%v res=%+v", err, res)
	}
}

func TestRunnerRefusesOutOfScopeHost(t *testing.T) {
	r := NewRunner(testPolicy(t), ledger.New(&bytes.Buffer{}, nil), time.Second)
	r.lookup = func(string) (string, error) { return "/usr/bin/nmap", nil } // pretend installed
	_, err := r.Run(context.Background(), Nmap{}, "evil.com", "")
	if err == nil {
		t.Fatal("out-of-scope host was not refused before running the tool")
	}
}

func TestNucleiParse(t *testing.T) {
	line := `{"template-id":"cve-2021-1","info":{"name":"Test CVE","severity":"high","reference":["https://x"]},"matched-at":"https://in.scope/x"}`
	cands := Nuclei{}.Parse("in.scope", "https://in.scope", []byte(line), nil, 0)
	if len(cands) != 1 {
		t.Fatalf("want 1 candidate, got %d", len(cands))
	}
	if cands[0].Severity != finding.High || cands[0].Type != "nuclei:cve-2021-1" {
		t.Fatalf("bad parse: %+v", cands[0])
	}
}

func TestNmapParseOpenPorts(t *testing.T) {
	greppable := "Host: 1.2.3.4 ()\tPorts: 22/open/tcp//ssh//OpenSSH/, 80/open/tcp//http//nginx/, 443/closed/tcp//https///\tIgnored State: ..."
	cands := Nmap{}.Parse("in.scope", "", []byte(greppable), nil, 0)
	if len(cands) != 1 {
		t.Fatalf("want 1 candidate, got %d", len(cands))
	}
	if got := cands[0].Summary; !contains(got, "22/tcp") || !contains(got, "ssh") || !contains(got, "80/tcp") || contains(got, "443") {
		t.Fatalf("open ports mis-parsed: %q", got)
	}
}

func contains(s, sub string) bool { return bytes.Contains([]byte(s), []byte(sub)) }
