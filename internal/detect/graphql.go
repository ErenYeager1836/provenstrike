package detect

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
)

// GraphQL finds a GraphQL endpoint and checks two GraphQL-specific
// misconfigurations that classic DAST and form-oriented scanners miss:
// introspection left enabled (the whole schema is downloadable) and field
// suggestions ("Did you mean …") that leak schema names even with introspection
// off. Both are reported only when a fresh replay reproduces them AND a benign
// control query does not — the same confirm-or-drop contract as every other
// provenstrike detector.
//
// It deliberately does NOT send batched/aliased amplification queries: those
// are denial-of-service probes, which provenstrike does not perform.
type GraphQL struct{}

func (GraphQL) Key() string                { return "graphql" }
func (GraphQL) Severity() finding.Severity { return finding.Medium }
func (GraphQL) NeedsParams() bool          { return false }

// commonPaths are the usual places a GraphQL endpoint lives when it is not
// linked from HTML. They are probed only from the site root, so the cost is at
// most one small POST per path per origin.
var graphQLCommonPaths = []string{"/graphql", "/api/graphql", "/v1/graphql", "/query"}

func (d GraphQL) Run(ctx context.Context, c *probe.Client, t Target) ([]finding.Candidate, error) {
	for _, endpoint := range d.endpoints(t) {
		if !d.isGraphQL(ctx, c, endpoint) {
			continue
		}
		var out []finding.Candidate
		if cand, ok := d.introspection(ctx, c, endpoint); ok {
			out = append(out, cand)
		}
		if cand, ok := d.fieldSuggestions(ctx, c, endpoint); ok {
			out = append(out, cand)
		}
		out = append(out, d.argInjection(ctx, c, endpoint)...)
		// One GraphQL endpoint per app is the norm; stop once found.
		return out, nil
	}
	return nil, nil
}

// endpoints returns the URLs to test as GraphQL: always the target itself, plus
// the common endpoint paths when the target is the site root.
func (d GraphQL) endpoints(t Target) []string {
	eps := []string{t.URL}
	u, err := url.Parse(t.URL)
	if err != nil {
		return eps
	}
	if p := u.Path; p == "" || p == "/" {
		origin := u.Scheme + "://" + u.Host
		for _, path := range graphQLCommonPaths {
			eps = append(eps, origin+path)
		}
	}
	return eps
}

// gqlPost sends a GraphQL query and returns the exchange plus the parsed
// top-level JSON object. ok is false when the request failed or the body was
// not a JSON object (so a non-GraphQL endpoint is simply skipped, never fatal).
func gqlPost(ctx context.Context, c *probe.Client, endpoint, query, purpose string) (*probe.Exchange, map[string]any, bool) {
	body, _ := json.Marshal(map[string]string{"query": query})
	ex, err := c.Do(ctx, probe.Request{
		Method: "POST", URL: endpoint,
		Headers: map[string]string{"Content-Type": "application/json", "Accept": "application/json"},
		Body:    string(body),
	}, purpose)
	if err != nil {
		return nil, nil, false
	}
	var obj map[string]any
	if json.Unmarshal([]byte(ex.Response.Body), &obj) != nil {
		return ex, nil, false
	}
	return ex, obj, true
}

// isGraphQL reports whether endpoint speaks GraphQL: a `{__typename}` query
// returns a JSON object with data.__typename as a string.
func (d GraphQL) isGraphQL(ctx context.Context, c *probe.Client, endpoint string) bool {
	_, obj, ok := gqlPost(ctx, c, endpoint, "{__typename}", "graphql:detect")
	if !ok {
		return false
	}
	data, _ := obj["data"].(map[string]any)
	if data != nil {
		if _, isStr := data["__typename"].(string); isStr {
			return true
		}
	}
	return false
}

const introspectionQuery = `{__schema{queryType{name} mutationType{name}}}`

func (d GraphQL) introspection(ctx context.Context, c *probe.Client, endpoint string) (finding.Candidate, bool) {
	ex, _, ok := gqlPost(ctx, c, endpoint, introspectionQuery, "graphql:introspection")
	if !ok || !strings.Contains(ex.Response.Body, "__schema") {
		return finding.Candidate{}, false
	}
	cand := finding.Candidate{
		Type: "graphql-introspection", Title: "GraphQL introspection enabled", Severity: finding.Medium,
		CWE: "CWE-200", OWASP: "A05:2021", Asset: hostOf(endpoint), Location: endpoint,
		Summary:     "The GraphQL endpoint answers introspection queries, exposing the full schema (all types, queries and mutations) to any client.",
		Remediation: "Disable introspection in production, or restrict it to authenticated internal users.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html"},
		Evidence:    []string{ex.ID},
	}
	cand.Verify = &finding.Recipe{
		Kind: "graphql-introspection-replay",
		Inject: func(marker string) (string, string, map[string]string, string) {
			b, _ := json.Marshal(map[string]string{"query": introspectionQuery})
			return "POST", endpoint, map[string]string{"Content-Type": "application/json"}, string(b)
		},
		// The schema must come back on replay.
		Trigger: func(_ string, _ int, _ func(string) string, body string) bool {
			return strings.Contains(body, "__schema")
		},
		// Control: a plain data query must NOT return a schema, proving the
		// signal is introspection and not an endpoint that echoes everything.
		Control: func(marker string) (string, string, map[string]string, string) {
			b, _ := json.Marshal(map[string]string{"query": "{__typename}"})
			return "POST", endpoint, map[string]string{"Content-Type": "application/json"}, string(b)
		},
	}
	return cand, true
}

func (d GraphQL) fieldSuggestions(ctx context.Context, c *probe.Client, endpoint string) (finding.Candidate, bool) {
	// A misspelled root field makes a suggestion-enabled server reply with
	// "Did you mean \"__typename\"", leaking real schema names.
	ex, _, ok := gqlPost(ctx, c, endpoint, "{__typenam}", "graphql:suggestions")
	if !ok || !hasFieldSuggestion(ex.Response.Body) {
		return finding.Candidate{}, false
	}
	cand := finding.Candidate{
		Type: "graphql-field-suggestions", Title: "GraphQL field suggestions leak schema", Severity: finding.Low,
		CWE: "CWE-200", OWASP: "A05:2021", Asset: hostOf(endpoint), Location: endpoint,
		Summary:     "The GraphQL endpoint returns \"Did you mean …\" suggestions for unknown fields, disclosing real schema names even when introspection is disabled.",
		Remediation: "Disable field suggestions in the GraphQL server configuration for production.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html"},
		Evidence:    []string{ex.ID},
	}
	cand.Verify = &finding.Recipe{
		Kind: "graphql-suggestion-replay",
		Inject: func(marker string) (string, string, map[string]string, string) {
			b, _ := json.Marshal(map[string]string{"query": "{__typenam}"})
			return "POST", endpoint, map[string]string{"Content-Type": "application/json"}, string(b)
		},
		Trigger: func(_ string, _ int, _ func(string) string, body string) bool {
			return hasFieldSuggestion(body)
		},
		// Control: a correctly spelled field must NOT elicit a suggestion.
		Control: func(marker string) (string, string, map[string]string, string) {
			b, _ := json.Marshal(map[string]string{"query": "{__typename}"})
			return "POST", endpoint, map[string]string{"Content-Type": "application/json"}, string(b)
		},
	}
	return cand, true
}

func hasFieldSuggestion(body string) bool {
	return strings.Contains(strings.ToLower(body), "did you mean")
}
