package detect

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
)

// Template is a declarative, parameter-injection detector loaded from JSON, so
// a detector can be added without writing Go. Unlike a one-shot template in
// other scanners, a provenstrike template is still held to the replay contract:
// the engine builds a reproduction Recipe from it, and a finding is confirmed
// only when the injected payload reproduces the match AND the benign control
// value does not. A template that omits a control can only ever reach Firm —
// it is never silently promoted to Confirmed.
//
// Two placeholders are expanded in Inject, Control and the matcher:
//
//	{{marker}}  a fresh random token, unique per probe (for reflection checks)
//	{{base}}    the parameter's original observed value
type Template struct {
	ID          string        `json:"id"`
	Name        string        `json:"name"`
	Severity    string        `json:"severity"` // info|low|medium|high|critical
	CWE         string        `json:"cwe,omitempty"`
	OWASP       string        `json:"owasp,omitempty"`
	Summary     string        `json:"summary"`
	Remediation string        `json:"remediation,omitempty"`
	References  []string      `json:"references,omitempty"`
	Method      string        `json:"method,omitempty"` // default GET
	Param       string        `json:"param,omitempty"`  // specific param; empty = every param on the target
	Inject      string        `json:"inject"`           // payload to put in the param ({{marker}}/{{base}})
	Match       TemplateMatch `json:"match"`
	Control     string        `json:"control,omitempty"` // benign param value; omit to forgo confirmation
}

// TemplateMatch is the response matcher. All set conditions must hold (AND);
// BodyContainsAny is itself an OR over its entries.
type TemplateMatch struct {
	Status          int               `json:"status,omitempty"`
	BodyContainsAny []string          `json:"body_contains_any,omitempty"` // {{marker}}/{{base}} expanded
	BodyRegex       string            `json:"body_regex,omitempty"`        // {{marker}} expanded (regexp-quoted)
	HeaderEquals    map[string]string `json:"header_equals,omitempty"`     // name -> value ({{marker}} expanded)
}

func (m TemplateMatch) conditions() int {
	n := 0
	if m.Status != 0 {
		n++
	}
	if len(m.BodyContainsAny) > 0 {
		n++
	}
	if m.BodyRegex != "" {
		n++
	}
	n += len(m.HeaderEquals)
	return n
}

func subst(s, marker, base string) string {
	s = strings.ReplaceAll(s, "{{marker}}", marker)
	s = strings.ReplaceAll(s, "{{base}}", base)
	return s
}

func (m TemplateMatch) fire(marker, base string, status int, header func(string) string, body string) bool {
	if m.Status != 0 && status != m.Status {
		return false
	}
	if len(m.BodyContainsAny) > 0 {
		// Case-insensitive, like the built-in error-signature detectors: error
		// strings vary in case across stacks, and a lowercased hex marker is
		// unaffected.
		low := strings.ToLower(body)
		any := false
		for _, s := range m.BodyContainsAny {
			if strings.Contains(low, strings.ToLower(subst(s, marker, base))) {
				any = true
				break
			}
		}
		if !any {
			return false
		}
	}
	if m.BodyRegex != "" {
		pat := strings.ReplaceAll(m.BodyRegex, "{{marker}}", regexp.QuoteMeta(marker))
		pat = strings.ReplaceAll(pat, "{{base}}", regexp.QuoteMeta(base))
		re, err := regexp.Compile(pat)
		if err != nil || !re.MatchString(body) {
			return false
		}
	}
	for name, val := range m.HeaderEquals {
		if header(name) != subst(val, marker, base) {
			return false
		}
	}
	return true
}

// TemplateDetector adapts a Template to the Detector interface.
type TemplateDetector struct {
	t   Template
	sev finding.Severity
}

// ParseTemplate validates raw JSON and returns a detector for it.
func ParseTemplate(raw []byte) (*TemplateDetector, error) {
	var t Template
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return nil, fmt.Errorf("parse template: %w", err)
	}
	if t.ID == "" {
		return nil, fmt.Errorf("template: id is required")
	}
	if t.Inject == "" {
		return nil, fmt.Errorf("template %q: inject is required", t.ID)
	}
	if t.Match.conditions() == 0 {
		return nil, fmt.Errorf("template %q: match needs at least one condition", t.ID)
	}
	sev, ok := finding.ParseSeverity(t.Severity)
	if !ok {
		return nil, fmt.Errorf("template %q: invalid severity %q", t.ID, t.Severity)
	}
	if t.Match.BodyRegex != "" {
		probe := strings.ReplaceAll(t.Match.BodyRegex, "{{marker}}", "MARKER")
		probe = strings.ReplaceAll(probe, "{{base}}", "BASE")
		if _, err := regexp.Compile(probe); err != nil {
			return nil, fmt.Errorf("template %q: bad body_regex: %w", t.ID, err)
		}
	}
	return &TemplateDetector{t: t, sev: sev}, nil
}

func (d *TemplateDetector) Key() string                { return "template:" + d.t.ID }
func (d *TemplateDetector) Severity() finding.Severity { return d.sev }
func (d *TemplateDetector) NeedsParams() bool          { return true }

func (d *TemplateDetector) Run(ctx context.Context, c *probe.Client, t Target) ([]finding.Candidate, error) {
	var out []finding.Candidate
	for _, name := range d.targetParams(t) {
		base := t.Params[name]
		if base == "" {
			base = "1"
		}
		name, base := name, base
		marker := templateMarker()
		value := subst(d.t.Inject, marker, base)
		method := methodOr(d.t.Method, "GET")
		ex, err := c.Do(ctx, probe.Request{Method: method, URL: withParam(t.URL, name, value)}, d.Key()+":"+name)
		if err != nil {
			return out, err
		}
		if !d.t.Match.fire(marker, base, ex.Response.Status, ex.Response.Header, ex.Response.Body) {
			continue
		}
		cand := finding.Candidate{
			Type: "template:" + d.t.ID, Title: d.title(name), Severity: d.sev,
			CWE: d.t.CWE, OWASP: d.t.OWASP, Asset: hostOf(t.URL), Location: t.URL, Param: name,
			Summary: d.t.Summary, Remediation: d.t.Remediation, References: d.t.References,
			Evidence: []string{ex.ID},
		}
		cand.Verify = &finding.Recipe{
			Kind: "template-replay:" + d.t.ID,
			Inject: func(marker string) (string, string, map[string]string, string) {
				return method, withParam(t.URL, name, subst(d.t.Inject, marker, base)), nil, ""
			},
			Trigger: func(marker string, status int, header func(string) string, body string) bool {
				return d.t.Match.fire(marker, base, status, header, body)
			},
		}
		if d.t.Control != "" {
			cand.Verify.Control = func(marker string) (string, string, map[string]string, string) {
				return method, withParam(t.URL, name, subst(d.t.Control, marker, base)), nil, ""
			}
		}
		out = append(out, cand)
	}
	return out, nil
}

func (d *TemplateDetector) targetParams(t Target) []string {
	if d.t.Param != "" {
		if _, ok := t.Params[d.t.Param]; ok {
			return []string{d.t.Param}
		}
		return nil
	}
	return t.ParamNames()
}

func (d *TemplateDetector) title(param string) string {
	if d.t.Name != "" {
		return d.t.Name + " via " + param
	}
	return d.t.ID + " via " + param
}

// LoadTemplates reads every *.json file in dir as a template detector. A dir
// that does not exist is an error; an empty dir yields no detectors.
func LoadTemplates(dir string) ([]Detector, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []Detector
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		d, err := ParseTemplate(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, d)
	}
	return out, nil
}

func templateMarker() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "pstpl" + hex.EncodeToString(b[:])
}
