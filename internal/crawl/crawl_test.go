package crawl

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"

	"github.com/ErenYeager1836/provenstrike/internal/detect"
	"github.com/ErenYeager1836/provenstrike/internal/graph"
	"github.com/ErenYeager1836/provenstrike/internal/ledger"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
	"github.com/ErenYeager1836/provenstrike/internal/scope"
)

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

func TestJSEndpointsInline(t *testing.T) {
	// nil client is fine: inline scripts need no fetch.
	cr := &Crawler{maxScripts: 16}
	body := `<html><body><div id=app></div>
<script>
  const API = "https://site.test/api/orders";
  fetch("/api/users?id=1").then(r=>r.json());
  const logo = "/assets/logo.png";
  const ext = "https://evil.example/leak";
  const r = {dashboard:"/app/dashboard", settings:'/app/settings'};
</script></body></html>`
	n := 0
	got := cr.jsEndpoints(nil, "https://site.test/app", body, "site.test", &n)
	set := map[string]bool{}
	for _, g := range got {
		set[g] = true
	}
	for _, want := range []string{
		"https://site.test/api/orders",
		"https://site.test/api/users?id=1",
		"https://site.test/app/dashboard",
		"https://site.test/app/settings",
	} {
		if !set[want] {
			t.Errorf("missing JS endpoint %q (got %v)", want, got)
		}
	}
	for _, unwanted := range []string{"https://site.test/assets/logo.png", "https://evil.example/leak"} {
		if set[unwanted] {
			t.Errorf("should not include %q", unwanted)
		}
	}
}

func TestCrawlDiscoversSPAEndpoints(t *testing.T) {
	// A single-page app: the HTML shell links to nothing; the real endpoints
	// only appear inside an external JS bundle.
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><script src="/static/app.bundle.js"></script></head><body><div id="root"></div></body></html>`)
	})
	mux.HandleFunc("/static/app.bundle.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `const base="/api/v1";fetch(base+"/me");axios.get("/api/v1/orders?status=open");const u="/profile?id=7";`)
	})
	mux.HandleFunc("/api/v1/orders", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "[]") })
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "profile") })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cr := New(spaClient(t, srv), graph.New(), 50)
	targets := cr.Crawl(context.Background(), []string{srv.URL + "/"}, 3)

	byPath := map[string]detect.Target{}
	for _, tg := range targets {
		u, _ := url.Parse(tg.URL)
		byPath[u.Path] = tg
	}
	if _, ok := byPath["/api/v1/orders"]; !ok {
		t.Errorf("did not discover /api/v1/orders from JS (got %v)", keysOf(byPath))
	}
	if p, ok := byPath["/profile"]; !ok || p.Params["id"] != "7" {
		t.Errorf("did not discover /profile?id=7 from JS (got %v)", keysOf(byPath))
	}
}

func keysOf(m map[string]detect.Target) []string {
	var k []string
	for p := range m {
		k = append(k, p)
	}
	return k
}

func spaClient(t *testing.T, srv *httptest.Server) *probe.Client {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	raw := fmt.Sprintf(`{
      "engagement":{"id":"T","authorized_by":"t","statement":"t","expires":"2999-01-01"},
      "targets":[%q],"allow_hosts":[%q],"allow_cidrs":["127.0.0.0/8"],
      "allow_ports":[%s],"rate_per_second":1000,"max_requests":500
    }`, srv.URL+"/", u.Hostname(), u.Port())
	p, err := scope.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	l := ledger.New(&bytes.Buffer{}, nil)
	return probe.New(p, l, probe.Options{
		Resolver: func(_ context.Context, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	})
}
