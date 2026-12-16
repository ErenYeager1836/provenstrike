package crawl

import "testing"

func TestExtractLinks(t *testing.T) {
	body := `<a href="/a">x</a> <a href='b?q=1'>y</a> <a href="https://other.com/z">ext</a> <a href="javascript:void(0)">no</a>`
	links := extractLinks("https://site.test/dir/", body)
	want := map[string]bool{
		"https://site.test/a":         true,
		"https://site.test/dir/b?q=1": true,
		"https://other.com/z":         true,
	}
	for _, l := range links {
		delete(want, l)
	}
	if len(want) != 0 {
		t.Fatalf("missing links: %v (got %v)", want, links)
	}
	for _, l := range links {
		if l == "javascript:void(0)" {
			t.Fatal("javascript: URL was followed")
		}
	}
}

func TestExtractForms(t *testing.T) {
	body := `<form action="/login" method="post"><input name="user"><input name="pass"><input type="submit"></form>`
	forms := extractForms("https://site.test/", body)
	if len(forms) != 1 {
		t.Fatalf("want 1 form, got %d", len(forms))
	}
	f := forms[0]
	if f.Method != "POST" || f.Action != "https://site.test/login" {
		t.Errorf("bad form parse: %+v", f)
	}
	if len(f.Fields) < 2 {
		t.Errorf("missing fields: %v", f.Fields)
	}
}

func TestQueryParams(t *testing.T) {
	p := queryParams("https://x/path?a=1&b=2")
	if p["a"] != "1" || p["b"] != "2" {
		t.Fatalf("bad params: %v", p)
	}
	if queryParams("https://x/path") != nil {
		t.Fatal("expected nil for no query")
	}
}

func TestCanonicalStripsQuery(t *testing.T) {
	if got := canonical("https://x/p?a=1#frag"); got != "https://x/p" {
		t.Fatalf("canonical = %q", got)
	}
}
