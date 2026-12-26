package detect_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/ErenYeager1836/provenstrike/internal/detect"
	"github.com/ErenYeager1836/provenstrike/internal/finding"
)

// A reflection template: the marker must come back unencoded, and a benign
// control value must not — the same contract as the built-in XSS detector.
const reflectTemplate = `{
  "id": "reflected-marker",
  "name": "Reflected marker (template)",
  "severity": "high",
  "cwe": "CWE-79",
  "summary": "Injected marker reflected unencoded.",
  "inject": "<x>{{marker}}</x>",
  "match": { "body_contains_any": ["<x>{{marker}}</x>"] },
  "control": "{{base}}"
}`

// An error-signature template (static signature + control), like SQLi.
const sqliTemplate = `{
  "id": "sqlite-error",
  "name": "SQLite error (template)",
  "severity": "critical",
  "cwe": "CWE-89",
  "summary": "Injected quote raised a SQLite error.",
  "inject": "{{base}}'",
  "match": { "body_contains_any": ["sqlite_error"] },
  "control": "{{base}}"
}`

func TestTemplateReflectionConfirmed(t *testing.T) {
	srv := vulnFixture()
	defer srv.Close()
	c := fixtureClient(t, srv)

	d, err := detect.ParseTemplate([]byte(reflectTemplate))
	if err != nil {
		t.Fatal(err)
	}
	cands, err := d.Run(context.Background(), c, detect.Target{URL: srv.URL + "/search", Params: map[string]string{"q": "x"}})
	if err != nil {
		t.Fatal(err)
	}
	got := confirm(t, c, cands)
	f, ok := got["template:reflected-marker"]
	if !ok || f.Confidence != finding.Confirmed {
		t.Fatalf("template reflection not confirmed: %+v", got)
	}
}

func TestTemplateSQLiConfirmed(t *testing.T) {
	srv := vulnFixture()
	defer srv.Close()
	c := fixtureClient(t, srv)

	d, _ := detect.ParseTemplate([]byte(sqliTemplate))
	cands, _ := d.Run(context.Background(), c, detect.Target{URL: srv.URL + "/dbsearch", Params: map[string]string{"q": "apple"}})
	got := confirm(t, c, cands)
	f, ok := got["template:sqlite-error"]
	if !ok || f.Confidence != finding.Confirmed {
		t.Fatalf("template SQLi not confirmed: %+v", got)
	}
}

func TestTemplateControlDropsFalsePositive(t *testing.T) {
	srv := vulnFixture()
	defer srv.Close()
	c := fixtureClient(t, srv)

	// /safe HTML-encodes angle brackets, so the reflection template must find
	// nothing (the marker never comes back as <x>...</x>).
	d, _ := detect.ParseTemplate([]byte(reflectTemplate))
	cands, _ := d.Run(context.Background(), c, detect.Target{URL: srv.URL + "/safe", Params: map[string]string{"q": "x"}})
	if len(cands) != 0 {
		t.Fatalf("template flagged an encoded reflection: %+v", cands)
	}
}

func TestTemplateValidation(t *testing.T) {
	bad := []string{
		`{"severity":"high","inject":"x","match":{"status":200}}`,                 // no id
		`{"id":"a","severity":"high","match":{"status":200}}`,                     // no inject
		`{"id":"a","severity":"high","inject":"x"}`,                               // no match condition
		`{"id":"a","severity":"nope","inject":"x","match":{"status":200}}`,        // bad severity
		`{"id":"a","severity":"high","inject":"x","match":{"body_regex":"["}}`,    // bad regex
		`{"id":"a","severity":"high","inject":"x","match":{"status":200},"xx":1}`, // unknown field
	}
	for i, raw := range bad {
		if _, err := detect.ParseTemplate([]byte(raw)); err == nil {
			t.Fatalf("case %d: expected parse error for %s", i, raw)
		}
	}
}

func TestLoadTemplatesDir(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.json"), []byte(reflectTemplate), 0o644)
	os.WriteFile(filepath.Join(dir, "b.json"), []byte(sqliTemplate), 0o644)
	os.WriteFile(filepath.Join(dir, "note.txt"), []byte("ignored"), 0o644)

	ds, err := detect.LoadTemplates(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) != 2 {
		t.Fatalf("expected 2 template detectors, got %d", len(ds))
	}
}

func TestLoadTemplatesRepoExamples(t *testing.T) {
	// The templates shipped in the repo must all parse.
	ds, err := detect.LoadTemplates("../../templates")
	if err != nil {
		t.Fatalf("repo templates/: %v", err)
	}
	if len(ds) == 0 {
		t.Fatal("no example templates found in templates/")
	}
}
