// Package report renders a finished run. Every format carries the ledger head
// hash and the engagement, so a reader can tie the report to the tamper-evident
// evidence log and to the authorisation under which it was produced.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/ErenYeager1836/provenstrike/internal/correlate"
	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/graph"
	"github.com/ErenYeager1836/provenstrike/internal/scope"
)

// Report is the full serialisable result of a run.
type Report struct {
	Tool       string            `json:"tool"`
	Version    string            `json:"version"`
	Generated  string            `json:"generated"`
	Engagement scope.Engagement  `json:"engagement"`
	Targets    []string          `json:"targets"`
	Goal       string            `json:"goal"`
	LedgerHead string            `json:"ledger_head"`
	LedgerFile string            `json:"ledger_file,omitempty"`
	Counts     map[string]int    `json:"counts"`
	Findings   []finding.Finding `json:"findings"`
	Chains     []correlate.Chain `json:"attack_chains,omitempty"`
	Graph      graph.Snapshot    `json:"graph"`
	Stats      Stats             `json:"stats"`
}

// Stats are run counters.
type Stats struct {
	RequestsSent    int `json:"requests_sent"`
	RequestsRefused int `json:"requests_refused"`
}

// Build assembles a report.
func Build(version, goal string, p *scope.Policy, head, ledgerFile string, fs *finding.Set, g graph.Snapshot, st Stats) Report {
	findings := fs.List()
	return Report{
		Tool: "provenstrike", Version: version, Generated: time.Now().UTC().Format(time.RFC3339),
		Engagement: p.Engagement, Targets: p.Targets, Goal: goal,
		LedgerHead: head, LedgerFile: ledgerFile,
		Counts: fs.Counts(), Findings: findings, Chains: correlate.Correlate(findings), Graph: g, Stats: st,
	}
}

// Executive returns a one-line, impact-first headline for the run: the most
// severe correlated attack chain if any were found, otherwise the most severe
// standalone finding. It is what a reader should see first.
func (r Report) Executive() string {
	if len(r.Chains) > 0 {
		c := r.Chains[0] // chains are sorted most-severe first
		return fmt.Sprintf("%s (%s) on %s — %s", c.Title, c.Severity, c.Asset, c.Impact)
	}
	order := []string{"critical", "high", "medium", "low"}
	for _, s := range order {
		if n := r.Counts[s]; n > 0 {
			plural := ""
			if n != 1 {
				plural = "s"
			}
			return fmt.Sprintf("%d %s-severity finding%s; no multi-step attack chain was correlated.", n, s, plural)
		}
	}
	return "No findings."
}

// JSON writes the report as indented JSON.
func (r Report) JSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// Markdown writes a human report.
func (r Report) Markdown(w io.Writer) error {
	b := &strings.Builder{}
	fmt.Fprintf(b, "# provenstrike report\n\n")
	fmt.Fprintf(b, "**Engagement:** %s — authorised by %s\n\n", r.Engagement.ID, r.Engagement.AuthorizedBy)
	fmt.Fprintf(b, "> %s\n\n", r.Engagement.Statement)
	fmt.Fprintf(b, "**Targets:** %s\n\n", strings.Join(r.Targets, ", "))
	fmt.Fprintf(b, "**Generated:** %s · **Tool:** %s %s\n\n", r.Generated, r.Tool, r.Version)
	fmt.Fprintf(b, "**Evidence ledger head:** `%s`\n\n", r.LedgerHead)
	fmt.Fprintf(b, "Verify the evidence log with `provenstrike verify` — if the reported head matches, no entry was altered.\n\n")

	fmt.Fprintf(b, "## Executive summary\n\n")
	fmt.Fprintf(b, "**%s**\n\n", r.Executive())
	if len(r.Chains) > 0 {
		fmt.Fprintf(b, "%d attack chain(s) were correlated from confirmed findings, ranked by impact:\n\n", len(r.Chains))
		for i, c := range r.Chains {
			fmt.Fprintf(b, "%d. **%s** — %s on `%s` (%d confirmed hops)\n", i+1, c.Title, c.Severity, c.Asset, len(c.Steps))
		}
		fmt.Fprintf(b, "\n")
	}

	fmt.Fprintf(b, "## Summary\n\n")
	order := []string{"critical", "high", "medium", "low", "info"}
	fmt.Fprintf(b, "| Severity | Count |\n|---|---|\n")
	for _, s := range order {
		fmt.Fprintf(b, "| %s | %d |\n", s, r.Counts[s])
	}
	fmt.Fprintf(b, "\nRequests sent: %d · refused by scope: %d\n\n", r.Stats.RequestsSent, r.Stats.RequestsRefused)

	if len(r.Chains) > 0 {
		fmt.Fprintf(b, "## Attack chains\n\n")
		fmt.Fprintf(b, "Confirmed findings that compose into a larger attack. Every hop below is a finding that was independently reproduced; the chain states the impact they reach together.\n\n")
		for i, c := range r.Chains {
			fmt.Fprintf(b, "### C%d. %s\n\n", i+1, c.Title)
			fmt.Fprintf(b, "- **Severity:** %s · **Host:** %s\n\n", c.Severity, c.Asset)
			fmt.Fprintf(b, "%s\n\n", c.Rationale)
			for j, s := range c.Steps {
				fmt.Fprintf(b, "%d. **%s** (%s, %s) — %s\n", j+1, s.Title, s.Role, s.Type, s.Narrative)
			}
			fmt.Fprintf(b, "\n**Impact:** %s\n\n", c.Impact)
			if len(c.Evidence) > 0 {
				fmt.Fprintf(b, "**Evidence (ledger entries):** `%s`\n\n", strings.Join(c.Evidence, "`, `"))
			}
		}
	}

	fmt.Fprintf(b, "## Findings\n\n")
	if len(r.Findings) == 0 {
		fmt.Fprintf(b, "No findings.\n\n")
	}
	for i, f := range r.Findings {
		fmt.Fprintf(b, "### %d. %s\n\n", i+1, f.Title)
		fmt.Fprintf(b, "- **Severity:** %s · **Confidence:** %s", f.Severity, f.Confidence)
		if f.CWE != "" {
			fmt.Fprintf(b, " · **%s**", f.CWE)
		}
		if f.OWASP != "" {
			fmt.Fprintf(b, " · **OWASP %s**", f.OWASP)
		}
		fmt.Fprintf(b, "\n- **Location:** %s", f.Location)
		if f.Param != "" {
			fmt.Fprintf(b, " (parameter `%s`)", f.Param)
		}
		fmt.Fprintf(b, "\n\n%s\n\n", f.Summary)
		if f.Verify != nil {
			fmt.Fprintf(b, "**Verification:** %s. %s\n\n", f.Verify.Method, f.Verify.Note)
		}
		if f.Remediation != "" {
			fmt.Fprintf(b, "**Remediation:** %s\n\n", f.Remediation)
		}
		if len(f.Evidence) > 0 {
			fmt.Fprintf(b, "**Evidence (ledger entries):** `%s`\n\n", strings.Join(f.Evidence, "`, `"))
		}
		if len(f.References) > 0 {
			fmt.Fprintf(b, "**References:** %s\n\n", strings.Join(f.References, ", "))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// SARIF writes SARIF 2.1.0 for CI/code-scanning ingestion.
func (r Report) SARIF(w io.Writer) error {
	type msg struct {
		Text string `json:"text"`
	}
	type region struct{}
	type artifactLocation struct {
		URI string `json:"uri"`
	}
	type physicalLocation struct {
		ArtifactLocation artifactLocation `json:"artifactLocation"`
	}
	type location struct {
		PhysicalLocation physicalLocation `json:"physicalLocation"`
	}
	type result struct {
		RuleID    string     `json:"ruleId"`
		Level     string     `json:"level"`
		Message   msg        `json:"message"`
		Locations []location `json:"locations"`
	}
	type rule struct {
		ID               string         `json:"id"`
		Name             string         `json:"name"`
		ShortDescription msg            `json:"shortDescription"`
		Properties       map[string]any `json:"properties,omitempty"`
		HelpURI          string         `json:"helpUri,omitempty"`
	}
	levelOf := func(s finding.Severity) string {
		switch s {
		case finding.Critical, finding.High:
			return "error"
		case finding.Medium:
			return "warning"
		case finding.Low:
			return "note"
		default:
			return "none"
		}
	}
	rulesSeen := map[string]bool{}
	var rules []rule
	var results []result
	for _, f := range r.Findings {
		if !rulesSeen[f.Type] {
			rulesSeen[f.Type] = true
			help := ""
			if len(f.References) > 0 {
				help = f.References[0]
			}
			rules = append(rules, rule{
				ID: f.Type, Name: f.Title, ShortDescription: msg{Text: f.Summary},
				Properties: map[string]any{"cwe": f.CWE, "owasp": f.OWASP, "security-severity": secScore(f.Severity)},
				HelpURI:    help,
			})
		}
		results = append(results, result{
			RuleID: f.Type, Level: levelOf(f.Severity),
			Message:   msg{Text: f.Summary + " [confidence: " + f.Confidence.String() + "]"},
			Locations: []location{{PhysicalLocation: physicalLocation{ArtifactLocation: artifactLocation{URI: f.Location}}}},
		})
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	doc := map[string]any{
		"$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{"driver": map[string]any{
				"name": "provenstrike", "version": r.Version,
				"informationUri": "https://github.com/ErenYeager1836/provenstrike",
				"rules":          rules,
			}},
			"results":    results,
			"properties": map[string]any{"ledgerHead": r.LedgerHead, "engagement": r.Engagement.ID, "attackChains": sarifChains(r.Chains)},
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// sarifChains renders correlated chains as a compact, schema-safe list under
// the run's properties, so code-scanning consumers can surface them too.
func sarifChains(chains []correlate.Chain) []map[string]any {
	if len(chains) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(chains))
	for _, c := range chains {
		hops := make([]string, 0, len(c.Steps))
		for _, s := range c.Steps {
			hops = append(hops, s.Type)
		}
		out = append(out, map[string]any{
			"id": c.ID, "rule": c.Rule, "title": c.Title,
			"severity": c.Severity.String(), "host": c.Asset,
			"hops": hops, "impact": c.Impact, "evidence": c.Evidence,
		})
	}
	return out
}

func secScore(s finding.Severity) string {
	switch s {
	case finding.Critical:
		return "9.5"
	case finding.High:
		return "8.0"
	case finding.Medium:
		return "5.5"
	case finding.Low:
		return "3.0"
	default:
		return "0.0"
	}
}
