package plan

import (
	"context"
	"testing"
)

func TestRulePlannerParamGating(t *testing.T) {
	s := State{
		Targets:           []string{"https://a/", "https://a/p"},
		TargetsWithParams: []string{"https://a/p"},
		Detectors:         []string{"security-headers", "reflected-xss", "sqli-error"},
	}
	acts, _ := Rule{}.Next(context.Background(), s)
	// reflected-xss / sqli-error only on the target that has params.
	for _, a := range acts {
		if (a.Ref == "reflected-xss" || a.Ref == "sqli-error") && a.Target == "https://a/" {
			t.Errorf("param detector %s scheduled on param-less target", a.Ref)
		}
	}
	// security-headers runs everywhere.
	var headersOnBoth int
	for _, a := range acts {
		if a.Ref == "security-headers" {
			headersOnBoth++
		}
	}
	if headersOnBoth != 2 {
		t.Errorf("expected security-headers on both targets, got %d", headersOnBoth)
	}
}

func TestRulePlannerSkipsDone(t *testing.T) {
	s := State{
		Targets:   []string{"https://a/"},
		Detectors: []string{"security-headers"},
		Done:      []string{"detect|security-headers|https://a/"},
	}
	acts, _ := Rule{}.Next(context.Background(), s)
	if len(acts) != 0 {
		t.Fatalf("already-done action was re-proposed: %+v", acts)
	}
}

func TestExtractJSONArray(t *testing.T) {
	in := "Sure! Here is the plan:\n```json\n[{\"kind\":\"detect\"}]\n```\nDone."
	got := extractJSONArray(in)
	if got != `[{"kind":"detect"}]` {
		t.Fatalf("bad extraction: %q", got)
	}
	if extractJSONArray("no array here") != "[]" {
		t.Fatal("expected empty array fallback")
	}
}
