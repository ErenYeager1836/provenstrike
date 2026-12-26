package detect_test

import (
	"context"
	"strings"
	"testing"

	"github.com/ErenYeager1836/provenstrike/internal/detect"
	"github.com/ErenYeager1836/provenstrike/internal/finding"
)

func TestGraphQLArgumentSQLiConfirmed(t *testing.T) {
	srv := vulnFixture()
	defer srv.Close()
	c := fixtureClient(t, srv)

	cands, err := detect.GraphQL{}.Run(context.Background(), c, detect.Target{URL: srv.URL + "/graphql-sqli"})
	if err != nil {
		t.Fatal(err)
	}
	got := confirm(t, c, cands)

	sqli, ok := got["graphql-sqli"]
	if !ok || sqli.Confidence != finding.Confirmed {
		t.Fatalf("GraphQL argument SQLi not confirmed: %+v", got)
	}
	if sqli.Severity != finding.Critical || sqli.CWE != "CWE-89" {
		t.Fatalf("unexpected severity/CWE: %s / %s", sqli.Severity, sqli.CWE)
	}
	if !strings.Contains(sqli.Title, "user(id)") {
		t.Fatalf("title does not name the injectable field/arg: %q", sqli.Title)
	}
}

func TestGraphQLArgumentSQLiNotFlaggedWhenParameterised(t *testing.T) {
	srv := vulnFixture()
	defer srv.Close()
	c := fixtureClient(t, srv)

	// The plain /graphql fixture has introspection on but no injectable resolver
	// (its schema exposes no fields), so the argument-injection probe must not
	// produce a graphql-sqli candidate.
	cands, err := detect.GraphQL{}.Run(context.Background(), c, detect.Target{URL: srv.URL + "/graphql"})
	if err != nil {
		t.Fatal(err)
	}
	for _, cand := range cands {
		if cand.Type == "graphql-sqli" {
			t.Fatalf("false positive: graphql-sqli reported on a non-injectable endpoint")
		}
	}
}
