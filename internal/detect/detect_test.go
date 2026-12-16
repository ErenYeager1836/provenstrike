package detect_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/ErenYeager1836/provenstrike/internal/detect"
	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/ledger"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
	"github.com/ErenYeager1836/provenstrike/internal/scope"
	"github.com/ErenYeager1836/provenstrike/internal/verify"
)

// vulnFixture is an in-process server mirroring the real-world vulnerabilities.
func vulnFixture() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html>q=%s</html>", r.URL.Query().Get("q")) // reflected, unencoded
	})
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// HTML-encodes angle brackets → must NOT be flagged.
		v := r.URL.Query().Get("q")
		v = strings.ReplaceAll(v, "<", "&lt;")
		v = strings.ReplaceAll(v, ">", "&gt;")
		fmt.Fprintf(w, "<html>q=%s</html>", v)
	})
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", r.URL.Query().Get("url"))
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/item", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if strings.Contains(r.URL.Query().Get("id"), "'") {
			w.WriteHeader(500)
			fmt.Fprint(w, "You have an error in your SQL syntax near ...")
			return
		}
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		fmt.Fprint(w, "{}")
	})
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "SECRET=abc=123")
	})
	return httptest.NewServer(mux)
}

// fixtureClient builds a scoped probe client that trusts the httptest host.
func fixtureClient(t *testing.T, srv *httptest.Server) *probe.Client {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	raw := fmt.Sprintf(`{
      "engagement":{"id":"T","authorized_by":"t","statement":"t","expires":"2999-01-01"},
      "targets":[%q],
      "allow_hosts":[%q],
      "allow_cidrs":["127.0.0.0/8","::1/128"],
      "allow_ports":[%s],
      "rate_per_second":1000,"max_requests":500
    }`, srv.URL+"/", u.Hostname(), u.Port())
	p, err := scope.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	l := ledger.New(&bytes.Buffer{}, nil)
	return probe.New(p, l, probe.Options{
		Resolver: func(_ context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	})
}

func confirm(t *testing.T, c *probe.Client, cands []finding.Candidate) map[string]finding.Finding {
	t.Helper()
	v := verify.New(c)
	out := map[string]finding.Finding{}
	for _, cand := range cands {
		f, _, err := v.Confirm(context.Background(), cand)
		if err != nil {
			t.Fatalf("verify %s: %v", cand.Type, err)
		}
		if f.ID != "" {
			out[f.Type] = f
		}
	}
	return out
}

func TestReflectedXSSConfirmed(t *testing.T) {
	srv := vulnFixture()
	defer srv.Close()
	c := fixtureClient(t, srv)
	cands, err := detect.ReflectedXSS{}.Run(context.Background(), c, detect.Target{URL: srv.URL + "/search", Params: map[string]string{"q": "x"}})
	if err != nil {
		t.Fatal(err)
	}
	got := confirm(t, c, cands)
	f, ok := got["reflected-xss"]
	if !ok {
		t.Fatal("reflected XSS not reported")
	}
	if f.Confidence != finding.Confirmed {
		t.Fatalf("XSS not confirmed by replay, got %s", f.Confidence)
	}
}

func TestEncodedReflectionNotFlagged(t *testing.T) {
	srv := vulnFixture()
	defer srv.Close()
	c := fixtureClient(t, srv)
	cands, _ := detect.ReflectedXSS{}.Run(context.Background(), c, detect.Target{URL: srv.URL + "/safe", Params: map[string]string{"q": "x"}})
	if len(cands) != 0 {
		t.Fatalf("properly-encoded reflection was flagged as XSS (%d candidates)", len(cands))
	}
}

func TestSQLiConfirmed(t *testing.T) {
	srv := vulnFixture()
	defer srv.Close()
	c := fixtureClient(t, srv)
	cands, _ := detect.ErrorSQLi{}.Run(context.Background(), c, detect.Target{URL: srv.URL + "/item", Params: map[string]string{"id": "1"}})
	got := confirm(t, c, cands)
	f, ok := got["sqli-error"]
	if !ok || f.Confidence != finding.Confirmed {
		t.Fatalf("error-based SQLi not confirmed: %+v", got)
	}
	if f.Verify == nil || len(f.Verify.PositiveIDs) == 0 {
		t.Fatal("confirmed SQLi has no verification evidence")
	}
}

func TestOpenRedirectConfirmed(t *testing.T) {
	srv := vulnFixture()
	defer srv.Close()
	c := fixtureClient(t, srv)
	cands, _ := detect.OpenRedirect{}.Run(context.Background(), c, detect.Target{URL: srv.URL + "/go", Params: map[string]string{"url": "/home"}})
	got := confirm(t, c, cands)
	if f, ok := got["open-redirect"]; !ok || f.Confidence != finding.Confirmed {
		t.Fatalf("open redirect not confirmed: %+v", got)
	}
}

func TestCORSConfirmed(t *testing.T) {
	srv := vulnFixture()
	defer srv.Close()
	c := fixtureClient(t, srv)
	cands, _ := detect.CORS{}.Run(context.Background(), c, detect.Target{URL: srv.URL + "/api"})
	got := confirm(t, c, cands)
	if f, ok := got["cors-misconfiguration"]; !ok || f.Confidence != finding.Confirmed {
		t.Fatalf("CORS reflection not confirmed: %+v", got)
	}
}

func TestExposedFileConfirmed(t *testing.T) {
	srv := vulnFixture()
	defer srv.Close()
	c := fixtureClient(t, srv)
	cands, _ := detect.ExposedFiles{}.Run(context.Background(), c, detect.Target{URL: srv.URL + "/"})
	got := confirm(t, c, cands)
	if f, ok := got["exposed-file"]; !ok || f.Confidence != finding.Confirmed {
		t.Fatalf("exposed .env not confirmed: %+v", got)
	}
}

func TestCleanServerNoFindings(t *testing.T) {
	clean := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		// Reflect nothing; encode everything.
		fmt.Fprint(w, "<html>static</html>")
	}))
	defer clean.Close()
	c := fixtureClient(t, clean)
	for _, d := range []detect.Detector{detect.ReflectedXSS{}, detect.ErrorSQLi{}, detect.OpenRedirect{}, detect.CORS{}} {
		cands, _ := d.Run(context.Background(), c, detect.Target{URL: clean.URL + "/", Params: map[string]string{"q": "1", "id": "1", "url": "1"}})
		got := confirm(t, c, cands)
		for typ := range got {
			t.Errorf("detector %s produced a finding on a clean server: %s", d.Key(), typ)
		}
	}
}
