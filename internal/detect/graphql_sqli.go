package detect

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
)

// GraphQL argument injection: classic DAST tools fuzz query strings and form
// fields and never see a GraphQL resolver's arguments. provenstrike uses the
// schema (when introspection is enabled) to find Query fields that take a
// String/ID argument, then tests error-based SQL injection *through that
// argument* — held to the same confirm-or-drop contract as every other
// detector: a quote-break must raise a database error and a balanced control
// must not.

// maxGQLInjectFields bounds how many schema fields the argument-injection probe
// touches, so a large schema can't blow the request budget.
const maxGQLInjectFields = 6

// argIntrospectionQuery enumerates Query fields with their return type and
// argument types (ofType chains unrolled a few levels, which covers the usual
// NON_NULL/LIST wrapping).
const argIntrospectionQuery = `{__schema{queryType{fields{name type{kind name ofType{kind name ofType{kind name ofType{kind name}}}} args{name type{kind name ofType{kind name ofType{kind name}}}}}}}}`

type gqlTypeRef struct {
	Kind   string      `json:"kind"`
	Name   string      `json:"name"`
	OfType *gqlTypeRef `json:"ofType"`
}

// base unwraps NON_NULL/LIST wrappers to the underlying named type.
func (t *gqlTypeRef) base() (kind, name string) {
	cur := t
	for cur != nil {
		if cur.Name != "" {
			return cur.Kind, cur.Name
		}
		cur = cur.OfType
	}
	return "", ""
}

func (t *gqlTypeRef) nonNull() bool { return t != nil && t.Kind == "NON_NULL" }

type gqlArgDef struct {
	Name string     `json:"name"`
	Type gqlTypeRef `json:"type"`
}

type gqlFieldDef struct {
	Name string      `json:"name"`
	Type gqlTypeRef  `json:"type"`
	Args []gqlArgDef `json:"args"`
}

type introspectResult struct {
	Data struct {
		Schema struct {
			QueryType struct {
				Fields []gqlFieldDef `json:"fields"`
			} `json:"queryType"`
		} `json:"__schema"`
	} `json:"data"`
}

// injectable is a Query field with a chosen String/ID argument to inject into.
type injectable struct {
	field, arg string
	selection  bool // field returns an object/interface/union, so needs a selection set
}

// argInjection finds injectable fields via introspection and, for each one that
// shows an error-based SQLi differential on an initial probe, returns a
// candidate whose replay recipe re-proves it with a fresh marker.
func (d GraphQL) argInjection(ctx context.Context, c *probe.Client, endpoint string) []finding.Candidate {
	fields := d.injectableFields(ctx, c, endpoint)
	if len(fields) == 0 {
		return nil
	}
	var out []finding.Candidate
	for _, f := range fields {
		if len(out) >= maxGQLInjectFields {
			break
		}
		// Initial differential: a quote-break must raise a DB error and the
		// balanced control must not. Only then is it worth a candidate.
		exBreak, _, okB := gqlPost(ctx, c, endpoint, gqlInjectQuery(f, "provenstrike1'"), "graphql:sqli-probe")
		if !okB || exBreak == nil || !containsSQLError(exBreak.Response.Body) {
			continue
		}
		exCtrl, _, okC := gqlPost(ctx, c, endpoint, gqlInjectQuery(f, "provenstrike1''"), "graphql:sqli-control")
		if okC && exCtrl != nil && containsSQLError(exCtrl.Response.Body) {
			continue // errors even when balanced — not injection
		}
		f := f // capture
		cand := finding.Candidate{
			Type: "graphql-sqli", Title: "SQL injection via GraphQL argument " + f.field + "(" + f.arg + ")",
			Severity: finding.Critical, CWE: "CWE-89", OWASP: "A03:2021",
			Asset: hostOf(endpoint), Location: endpoint,
			Summary:     "A GraphQL Query field passes a String/ID argument into a SQL statement without parameterisation: injecting an unbalanced quote raises a database error that a balanced value does not. The resolver is injectable through the GraphQL API, which form- and query-string-oriented scanners never reach.",
			Remediation: "Use parameterised queries / prepared statements in the resolver; never build SQL by concatenating GraphQL argument values.",
			References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html", "https://cwe.mitre.org/data/definitions/89.html"},
			Evidence:    []string{exBreak.ID},
		}
		cand.Verify = &finding.Recipe{
			Kind: "graphql-arg-sqli-replay",
			Inject: func(marker string) (string, string, map[string]string, string) {
				b, _ := json.Marshal(map[string]string{"query": gqlInjectQuery(f, marker+"'")})
				return "POST", endpoint, map[string]string{"Content-Type": "application/json"}, string(b)
			},
			Trigger: func(_ string, _ int, _ func(string) string, body string) bool {
				return containsSQLError(body)
			},
			// Control: the same argument, quote balanced — must NOT raise a DB
			// error, proving the error is injection and not an always-failing field.
			Control: func(marker string) (string, string, map[string]string, string) {
				b, _ := json.Marshal(map[string]string{"query": gqlInjectQuery(f, marker+"''")})
				return "POST", endpoint, map[string]string{"Content-Type": "application/json"}, string(b)
			},
		}
		out = append(out, cand)
	}
	return out
}

// injectableFields introspects the schema and returns Query fields that take a
// String/ID argument, where every other argument is nullable (so a single-arg
// query is valid and actually reaches the resolver).
func (d GraphQL) injectableFields(ctx context.Context, c *probe.Client, endpoint string) []injectable {
	ex, _, ok := gqlPost(ctx, c, endpoint, argIntrospectionQuery, "graphql:schema")
	if !ok || ex == nil {
		return nil
	}
	var res introspectResult
	if json.Unmarshal([]byte(ex.Response.Body), &res) != nil {
		return nil
	}
	var out []injectable
	for _, f := range res.Data.Schema.QueryType.Fields {
		if strings.HasPrefix(f.Name, "__") || len(f.Args) == 0 {
			continue
		}
		arg := ""
		otherRequired := false
		for _, a := range f.Args {
			_, name := a.Type.base()
			if arg == "" && (name == "String" || name == "ID") {
				arg = a.Name
				continue
			}
			if a.Type.nonNull() {
				otherRequired = true
			}
		}
		// Inject only when there is a String/ID arg and every other arg is
		// nullable, so a single-argument query is valid and reaches the resolver.
		if arg == "" || otherRequired {
			continue
		}
		kind, _ := f.Type.base()
		out = append(out, injectable{
			field:     f.Name,
			arg:       arg,
			selection: kind == "OBJECT" || kind == "INTERFACE" || kind == "UNION",
		})
		if len(out) >= maxGQLInjectFields {
			break
		}
	}
	return out
}

// gqlInjectQuery builds a single-field GraphQL query that passes val to the
// chosen argument, adding a minimal {__typename} selection when the field
// returns an object type (required for the query to be valid).
func gqlInjectQuery(f injectable, val string) string {
	q := "{" + f.field + "(" + f.arg + ": " + strconv.Quote(val) + ")"
	if f.selection {
		q += "{__typename}"
	}
	return q + "}"
}
