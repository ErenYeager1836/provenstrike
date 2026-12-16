package tools

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ErenYeager1836/provenstrike/internal/finding"
)

// Nmap runs a fast, non-intrusive TCP service scan of common ports.
type Nmap struct{}

func (Nmap) Name() string   { return "nmap" }
func (Nmap) Binary() string { return "nmap" }

func (Nmap) Argv(host, _ string) ([]string, bool) {
	if host == "" {
		return nil, false
	}
	// -Pn no ping, -sT connect scan (no raw sockets/root), top common ports,
	// service/version detection, greppable output on stdout.
	return []string{"-Pn", "-sT", "-sV", "--top-ports", "100", "-oG", "-", host}, true
}

func (Nmap) Parse(host, _ string, stdout, _ []byte, _ int) []finding.Candidate {
	var open []string
	for _, line := range trimLines(stdout) {
		i := strings.Index(line, "Ports:")
		if i < 0 {
			continue
		}
		for _, p := range strings.Split(line[i+len("Ports:"):], ",") {
			f := strings.Split(strings.TrimSpace(p), "/")
			if len(f) >= 5 && f[1] == "open" {
				svc := f[4]
				open = append(open, fmt.Sprintf("%s/%s %s", f[0], f[2], svc))
			}
		}
	}
	if len(open) == 0 {
		return nil
	}
	return []finding.Candidate{{
		Type: "open-ports", Title: "Open network services", Severity: finding.Info,
		CWE: "CWE-200", Asset: host, Location: host,
		Summary:     "nmap found open services: " + strings.Join(open, ", ") + ". Review whether each should be internet-reachable.",
		Remediation: "Restrict exposed services to the networks that need them; close or firewall the rest.",
	}}
}

// Httpx probes HTTP(S) on the host and records tech/title/status.
type Httpx struct{}

func (Httpx) Name() string   { return "httpx" }
func (Httpx) Binary() string { return "httpx" }

func (Httpx) Argv(host, _ string) ([]string, bool) {
	if host == "" {
		return nil, false
	}
	return []string{"-silent", "-json", "-title", "-tech-detect", "-status-code", "-u", host}, true
}

func (Httpx) Parse(host, _ string, stdout, _ []byte, _ int) []finding.Candidate {
	var out []finding.Candidate
	for _, line := range trimLines(stdout) {
		var rec struct {
			Tech      []string `json:"tech"`
			Title     string   `json:"title"`
			Status    int      `json:"status_code"`
			Webserver string   `json:"webserver"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		var bits []string
		if rec.Webserver != "" {
			bits = append(bits, "server="+rec.Webserver)
		}
		if len(rec.Tech) > 0 {
			bits = append(bits, "tech="+strings.Join(rec.Tech, "/"))
		}
		if len(bits) == 0 {
			continue
		}
		out = append(out, finding.Candidate{
			Type: "tech-fingerprint", Title: "Technology fingerprint", Severity: finding.Info,
			CWE: "CWE-200", Asset: host, Location: host,
			Summary:     "httpx identified " + strings.Join(bits, ", ") + ". Known versions can be matched to public advisories.",
			Remediation: "Keep identified components patched; suppress unnecessary version disclosure.",
		})
	}
	return out
}

// Nuclei runs community templates and maps results into findings. Severity is
// taken from the template; only medium+ are surfaced to avoid noise.
type Nuclei struct{}

func (Nuclei) Name() string   { return "nuclei" }
func (Nuclei) Binary() string { return "nuclei" }

func (Nuclei) Argv(_, origin string) ([]string, bool) {
	if origin == "" {
		return nil, false
	}
	return []string{"-silent", "-jsonl", "-severity", "medium,high,critical", "-u", origin}, true
}

func (Nuclei) Parse(host, _ string, stdout, _ []byte, _ int) []finding.Candidate {
	var out []finding.Candidate
	for _, line := range trimLines(stdout) {
		var rec struct {
			TemplateID string `json:"template-id"`
			Info       struct {
				Name      string   `json:"name"`
				Severity  string   `json:"severity"`
				Tags      []string `json:"tags"`
				Reference []string `json:"reference"`
			} `json:"info"`
			MatchedAt string `json:"matched-at"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		sev, ok := finding.ParseSeverity(rec.Info.Severity)
		if !ok {
			sev = finding.Medium
		}
		loc := rec.MatchedAt
		if loc == "" {
			loc = host
		}
		out = append(out, finding.Candidate{
			Type: "nuclei:" + rec.TemplateID, Title: rec.Info.Name, Severity: sev,
			Asset: host, Location: loc,
			Summary:     fmt.Sprintf("nuclei template %q (%s) matched at %s.", rec.TemplateID, rec.Info.Severity, loc),
			References:  rec.Info.Reference,
			Remediation: "Review the matched nuclei template's reference material and remediate the underlying issue.",
		})
	}
	return out
}
