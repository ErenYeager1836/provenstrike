package detect_test

import (
	"context"
	"testing"

	"github.com/ErenYeager1836/provenstrike/internal/detect"
	"github.com/ErenYeager1836/provenstrike/internal/finding"
)

func TestGraphQLIntrospectionAndSuggestionsConfirmed(t *testing.T) {
	srv := vulnFixture()
	defer srv.Close()
	c := fixtureClient(t, srv)

	cands, err := detect.GraphQL{}.Run(context.Background(), c, detect.Target{URL: srv.URL + "/graphql"})
	if err != nil {
		t.Fatal(err)
	}
	got := confirm(t, c, cands)

	intro, ok := got["graphql-introspection"]
	if !ok || intro.Confidence != finding.Confirmed {
		t.Fatalf("introspection not confirmed: %+v", got)
	}
	sug, ok := got["graphql-field-suggestions"]
	if !ok || sug.Confidence != finding.Confirmed {
		t.Fatalf("field suggestions not confirmed: %+v", got)
	}
}

func TestGraphQLDiscoveredFromRoot(t *testing.T) {
	srv := vulnFixture()
	defer srv.Close()
	c := fixtureClient(t, srv)

	// Running on the site root must discover the /graphql endpoint via the
	// common-path probe.
	cands, err := detect.GraphQL{}.Run(context.Background(), c, detect.Target{URL: srv.URL + "/"})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) == 0 {
		t.Fatal("GraphQL endpoint not discovered from the site root")
	}
}

func TestGraphQLHardenedNotFlagged(t *testing.T) {
	srv := vulnFixture()
	defer srv.Close()
	c := fixtureClient(t, srv)

	cands, err := detect.GraphQL{}.Run(context.Background(), c, detect.Target{URL: srv.URL + "/graphql-hardened"})
	if err != nil {
		t.Fatal(err)
	}
	// It is a real GraphQL endpoint, but introspection and suggestions are off:
	// nothing should be reported.
	if len(cands) != 0 {
		t.Fatalf("hardened GraphQL endpoint produced %d candidates: %+v", len(cands), cands)
	}
}

func TestGraphQLNonEndpointIgnored(t *testing.T) {
	srv := vulnFixture()
	defer srv.Close()
	c := fixtureClient(t, srv)

	// /safe returns HTML, not GraphQL JSON → must be ignored.
	cands, err := detect.GraphQL{}.Run(context.Background(), c, detect.Target{URL: srv.URL + "/safe"})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 0 {
		t.Fatalf("non-GraphQL endpoint flagged: %+v", cands)
	}
}
