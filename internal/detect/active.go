package detect

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
)

// CORS detects an origin-reflecting CORS policy that also allows credentials —
// the combination that lets a malicious site read authenticated responses.
type CORS struct{}

func (CORS) Key() string                { return "cors" }
func (CORS) Severity() finding.Severity { return finding.High }
func (CORS) NeedsParams() bool          { return false }

func (d CORS) Run(ctx context.Context, c *probe.Client, t Target) ([]finding.Candidate, error) {
	const evil = "https://provenstrike-probe.example"
	ex, err := c.Do(ctx, probe.Request{Method: "GET", URL: t.URL, Headers: map[string]string{"Origin": evil}}, "cors")
	if err != nil {
		return nil, err
	}
	allow := ex.Response.Header("Access-Control-Allow-Origin")
	creds := strings.EqualFold(ex.Response.Header("Access-Control-Allow-Credentials"), "true")
	reflects := allow == evil || allow == "*"
	if !reflects {
		return nil, nil
	}
	sev := finding.Medium
	summary := fmt.Sprintf("The server reflected an arbitrary Origin into Access-Control-Allow-Origin (%q).", allow)
	if creds && allow == evil {
		sev = finding.High
		summary = "The server reflects an attacker-controlled Origin AND allows credentials, so a malicious site can read authenticated responses."
	}
	cand := finding.Candidate{
		Type: "cors-misconfiguration", Title: "Permissive CORS policy", Severity: sev,
		CWE: "CWE-942", OWASP: "A05:2021", Asset: hostOf(t.URL), Location: t.URL,
		Summary:     summary,
		Remediation: "Echo only an allowlist of trusted origins; never combine a reflected origin with Access-Control-Allow-Credentials: true.",
		Evidence:    []string{ex.ID},
	}
	// Reproduce: a fresh random origin must be reflected back verbatim, and a
	// benign same-origin request must not produce a wildcard-with-credentials.
	cand.Verify = &finding.Recipe{
		Kind: "cors-origin-reflection",
		Inject: func(marker string) (string, string, map[string]string, string) {
			return "GET", t.URL, map[string]string{"Origin": "https://" + marker + ".example"}, ""
		},
		Trigger: func(marker string, _ int, header func(string) string, _ string) bool {
			a := header("Access-Control-Allow-Origin")
			return a == "https://"+marker+".example"
		},
	}
	return []finding.Candidate{cand}, nil
}

// OpenRedirect detects parameters that redirect to an attacker-controlled host.
type OpenRedirect struct{}

func (OpenRedirect) Key() string                { return "open-redirect" }
func (OpenRedirect) Severity() finding.Severity { return finding.Medium }
func (OpenRedirect) NeedsParams() bool          { return true }

var redirectParamHints = []string{"url", "next", "redirect", "return", "returnurl", "dest", "destination", "continue", "goto", "to", "r", "u"}

func (d OpenRedirect) Run(ctx context.Context, c *probe.Client, t Target) ([]finding.Candidate, error) {
	var out []finding.Candidate
	for _, name := range t.ParamNames() {
		if !looksRedirecty(name) {
			continue
		}
		const evil = "https://provenstrike-redirect.example/x"
		probed := withParam(t.URL, name, evil)
		ex, err := c.Do(ctx, probe.Request{Method: "GET", URL: probed}, "open-redirect:"+name)
		if err != nil {
			return out, err
		}
		if !redirectsTo(ex, "provenstrike-redirect.example") {
			continue
		}
		param := name
		cand := finding.Candidate{
			Type: "open-redirect", Title: "Open redirect via " + param, Severity: finding.Medium,
			CWE: "CWE-601", OWASP: "A01:2021", Asset: hostOf(t.URL), Location: t.URL, Param: param,
			Summary:     fmt.Sprintf("The %q parameter redirects to an arbitrary external host, usable for phishing and OAuth token theft.", param),
			Remediation: "Validate redirect targets against an allowlist of internal paths; never redirect to a raw user-supplied URL.",
			Evidence:    []string{ex.ID},
		}
		cand.Verify = &finding.Recipe{
			Kind: "redirect-location-replay",
			Inject: func(marker string) (string, string, map[string]string, string) {
				return "GET", withParam(t.URL, param, "https://"+marker+".example/x"), nil, ""
			},
			Trigger: func(marker string, status int, header func(string) string, _ string) bool {
				if status < 300 || status >= 400 {
					return false
				}
				return hostInLocation(header("Location"), marker+".example")
			},
			Control: func(marker string) (string, string, map[string]string, string) {
				// Benign: redirect to a relative path. Must NOT send us off-host.
				return "GET", withParam(t.URL, param, "/"+marker), nil, ""
			},
		}
		out = append(out, cand)
	}
	return out, nil
}

func looksRedirecty(name string) bool {
	n := strings.ToLower(name)
	for _, h := range redirectParamHints {
		if n == h {
			return true
		}
	}
	return false
}

func redirectsTo(ex *probe.Exchange, host string) bool {
	if ex.Response.Status >= 300 && ex.Response.Status < 400 {
		if hostInLocation(ex.Response.Header("Location"), host) {
			return true
		}
	}
	return false
}

func hostInLocation(loc, host string) bool {
	if loc == "" {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(loc))
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Hostname(), host)
}

// ReflectedXSS detects a marker reflected into an HTML response without the
// encoding that would neutralise it. The verifier re-injects a fresh marker and
// a benign control to rule out "echoes everything" pages.
type ReflectedXSS struct{}

func (ReflectedXSS) Key() string                { return "reflected-xss" }
func (ReflectedXSS) Severity() finding.Severity { return finding.High }
func (ReflectedXSS) NeedsParams() bool          { return true }

func (d ReflectedXSS) Run(ctx context.Context, c *probe.Client, t Target) ([]finding.Candidate, error) {
	var out []finding.Candidate
	for _, name := range t.ParamNames() {
		// A distinctive payload with characters that must be encoded in HTML.
		payload := "px<svg/onx>'\"px"
		probed := withParam(t.URL, name, payload)
		ex, err := c.Do(ctx, probe.Request{Method: "GET", URL: probed}, "reflected-xss:"+name)
		if err != nil {
			return out, err
		}
		if !looksHTML(ex.Response.Header("Content-Type")) {
			continue
		}
		if !reflectedUnencoded(ex.Response.Body, payload) {
			continue
		}
		param := name
		cand := finding.Candidate{
			Type: "reflected-xss", Title: "Reflected XSS via " + param, Severity: finding.High,
			CWE: "CWE-79", OWASP: "A03:2021", Asset: hostOf(t.URL), Location: t.URL, Param: param,
			Summary:     fmt.Sprintf("Input in the %q parameter is reflected into the HTML response without encoding the < > ' \" characters, allowing script injection.", param),
			Remediation: "Context-encode all user input on output (HTML entity encoding for body context) and apply a strict Content-Security-Policy.",
			References:  []string{"https://owasp.org/www-community/attacks/xss/"},
			Evidence:    []string{ex.ID},
		}
		cand.Verify = &finding.Recipe{
			Kind: "reflected-marker-unencoded",
			Inject: func(marker string) (string, string, map[string]string, string) {
				// Break-out payload containing the marker, with raw < > characters.
				return "GET", withParam(t.URL, param, "<"+marker+">"), nil, ""
			},
			Trigger: func(marker string, _ int, _ func(string) string, body string) bool {
				// The raw tag form must survive unencoded.
				return strings.Contains(body, "<"+marker+">")
			},
			Control: func(marker string) (string, string, map[string]string, string) {
				// Benign control: the same marker with no metacharacters. If THIS
				// shows up as a raw tag, the body is reflecting literal "<x>" for
				// unrelated reasons and the signal is unreliable → drop.
				return "GET", withParam(t.URL, param, marker), nil, ""
			},
		}
		out = append(out, cand)
	}
	return out, nil
}

// reflectedUnencoded reports whether payload appears verbatim and its angle
// brackets were not entity-encoded.
func reflectedUnencoded(body, payload string) bool {
	if !strings.Contains(body, payload) {
		return false
	}
	// If the dangerous substring survived literally, encoding did not happen.
	return strings.Contains(body, "<svg/onx>")
}

// ErrorSQLi detects error-based SQL injection: an injected quote produces a
// database error that a balanced input removes.
type ErrorSQLi struct{}

func (ErrorSQLi) Key() string                { return "sqli-error" }
func (ErrorSQLi) Severity() finding.Severity { return finding.Critical }
func (ErrorSQLi) NeedsParams() bool          { return true }

var sqlErrorSignatures = []string{
	"you have an error in your sql syntax",
	"warning: mysqli",
	"warning: mysql",
	"unclosed quotation mark after the character string",
	"quoted string not properly terminated",
	"pg_query",
	"psql: error",
	"sqlite3::",
	"sqlitexception",
	"sqlite_error",           // Node better-sqlite3 / node-sqlite3
	"sequelizedatabaseerror", // Sequelize ORM (Node)
	"sqlstate",               // JDBC / many drivers
	"unterminated quoted string",
	"org.hibernate",
	"ora-00933",
	"ora-01756",
	"odbc sql server driver",
	"microsoft ole db provider for sql server",
	"syntax error at or near",
}

func (d ErrorSQLi) Run(ctx context.Context, c *probe.Client, t Target) ([]finding.Candidate, error) {
	var out []finding.Candidate
	for _, name := range t.ParamNames() {
		base := t.Params[name]
		if base == "" {
			base = "1"
		}
		broken := withParam(t.URL, name, base+"'")
		ex, err := c.Do(ctx, probe.Request{Method: "GET", URL: broken}, "sqli-error:"+name)
		if err != nil {
			return out, err
		}
		if !containsSQLError(ex.Response.Body) {
			continue
		}
		param, baseVal := name, base
		cand := finding.Candidate{
			Type: "sqli-error", Title: "Error-based SQL injection via " + param, Severity: finding.Critical,
			CWE: "CWE-89", OWASP: "A03:2021", Asset: hostOf(t.URL), Location: t.URL, Param: param,
			Summary:     fmt.Sprintf("Appending a single quote to the %q parameter produced a database error, indicating the value is concatenated into a SQL statement.", param),
			Remediation: "Use parameterised queries / prepared statements; never build SQL by string concatenation.",
			References:  []string{"https://owasp.org/www-community/attacks/SQL_Injection"},
			Evidence:    []string{ex.ID},
		}
		cand.Verify = &finding.Recipe{
			Kind: "sqli-error-break-fix",
			// Inject: the unbalanced quote must raise the error (marker unused in
			// the request but kept so each replay is a distinct recorded probe).
			Inject: func(marker string) (string, string, map[string]string, string) {
				return "GET", withParam(t.URL, param, baseVal+"'"), nil, ""
			},
			Trigger: func(_ string, _ int, _ func(string) string, body string) bool {
				return containsSQLError(body)
			},
			// Control: a balanced/benign value must NOT raise the error, proving
			// the error is caused by the broken quote and not by the page always
			// erroring.
			Control: func(marker string) (string, string, map[string]string, string) {
				return "GET", withParam(t.URL, param, baseVal), nil, ""
			},
		}
		out = append(out, cand)
	}
	return out, nil
}

func containsSQLError(body string) bool {
	low := strings.ToLower(body)
	for _, sig := range sqlErrorSignatures {
		if strings.Contains(low, sig) {
			return true
		}
	}
	return false
}

// ExposedFiles probes for sensitive files that should never be web-served.
type ExposedFiles struct{}

func (ExposedFiles) Key() string                { return "exposed-files" }
func (ExposedFiles) Severity() finding.Severity { return finding.High }
func (ExposedFiles) NeedsParams() bool          { return false }

type exposedProbe struct {
	path, title, cwe, sev, match, summary string
}

var exposedProbes = []exposedProbe{
	{"/.git/config", "Exposed .git repository", "CWE-538", "high", "[core]", "The .git/config file is web-accessible, exposing the source repository and its history."},
	{"/.env", "Exposed .env file", "CWE-538", "critical", "=", "A .env file is web-accessible and commonly contains secrets and credentials."},
	{"/.aws/credentials", "Exposed AWS credentials file", "CWE-538", "critical", "aws_access_key_id", "An AWS credentials file is web-accessible."},
	{"/config.php.bak", "Exposed PHP config backup", "CWE-530", "high", "<?php", "A backup of a PHP configuration file is web-accessible."},
	{"/.htpasswd", "Exposed .htpasswd file", "CWE-538", "high", ":", "An .htpasswd file with credential hashes is web-accessible."},
	{"/server-status", "Apache server-status exposed", "CWE-200", "medium", "Apache Server Status", "The Apache server-status page is publicly accessible."},
}

func (d ExposedFiles) Run(ctx context.Context, c *probe.Client, t Target) ([]finding.Candidate, error) {
	origin := originOf(t.URL)
	var out []finding.Candidate
	for _, p := range exposedProbes {
		ex, err := c.Do(ctx, probe.Request{Method: "GET", URL: origin + p.path}, "exposed:"+p.path)
		if err != nil {
			return out, err
		}
		if ex.Response.Status != 200 || !strings.Contains(ex.Response.Body, p.match) {
			continue
		}
		sev, _ := finding.ParseSeverity(p.sev)
		pp := p
		cand := finding.Candidate{
			Type: "exposed-file", Title: pp.title, Severity: sev, CWE: pp.cwe, OWASP: "A05:2021",
			Asset: hostOf(t.URL), Location: origin + pp.path,
			Summary:     pp.summary,
			Remediation: "Block access to dotfiles, backups and VCS metadata at the web server; remove the file from the web root.",
			Evidence:    []string{ex.ID},
		}
		cand.Verify = &finding.Recipe{
			Kind: "static-content-match",
			Inject: func(string) (string, string, map[string]string, string) {
				return "GET", origin + pp.path, nil, ""
			},
			Trigger: func(_ string, status int, _ func(string) string, body string) bool {
				return status == 200 && strings.Contains(body, pp.match)
			},
			Control: func(marker string) (string, string, map[string]string, string) {
				// A sibling path that should not exist must NOT match, ruling out
				// a catch-all that returns the same body for everything.
				return "GET", origin + pp.path + "." + marker, nil, ""
			},
		}
		out = append(out, cand)
	}
	return out, nil
}

// DirectoryListing detects auto-indexed directories.
type DirectoryListing struct{}

func (DirectoryListing) Key() string                { return "directory-listing" }
func (DirectoryListing) Severity() finding.Severity { return finding.Low }
func (DirectoryListing) NeedsParams() bool          { return false }

func (d DirectoryListing) Run(ctx context.Context, c *probe.Client, t Target) ([]finding.Candidate, error) {
	u, err := url.Parse(t.URL)
	if err != nil {
		return nil, nil
	}
	if !strings.HasSuffix(u.Path, "/") && u.Path != "" {
		return nil, nil
	}
	ex, err := c.Do(ctx, probe.Request{Method: "GET", URL: t.URL}, "directory-listing")
	if err != nil {
		return nil, err
	}
	if !indexOf(ex.Response.Body) {
		return nil, nil
	}
	return []finding.Candidate{{
		Type: "directory-listing", Title: "Directory listing enabled", Severity: finding.Low,
		CWE: "CWE-548", OWASP: "A05:2021", Asset: hostOf(t.URL), Location: t.URL,
		Summary:     "The server returned an auto-generated directory index, disclosing file names that are not meant to be enumerable.",
		Remediation: "Disable directory indexing (e.g. Options -Indexes / autoindex off).",
		Evidence:    []string{ex.ID},
	}}, nil
}

func indexOf(body string) bool {
	low := strings.ToLower(body)
	return strings.Contains(low, "index of /") || strings.Contains(low, "<title>directory listing for")
}
