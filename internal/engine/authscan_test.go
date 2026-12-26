package engine_test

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
	"github.com/ErenYeager1836/provenstrike/internal/engine"
	"github.com/ErenYeager1836/provenstrike/internal/graph"
	"github.com/ErenYeager1836/provenstrike/internal/ledger"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
	"github.com/ErenYeager1836/provenstrike/internal/scope"
)

// authFixture: a reflected-XSS endpoint (/secret) that is ONLY linked from the
// authenticated page (/account). Unauthenticated, the crawl never discovers it.
func authFixture() *httptest.Server {
	mux := http.NewServeMux()
	authed := func(r *http.Request) bool {
		ck, err := r.Cookie("sid")
		return err == nil && ck.Value == "good"
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<a href="/account">account</a>`)
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "good", Path: "/"})
			fmt.Fprint(w, "ok")
			return
		}
		fmt.Fprint(w, "login form")
	})
	mux.HandleFunc("/account", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if authed(r) {
			fmt.Fprint(w, `Sign out <a href="/secret?q=1">secret</a>`)
			return
		}
		fmt.Fprint(w, "Please log in")
	})
	mux.HandleFunc("/secret", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// Reflected, unencoded — ReflectedXSS confirms it. Reachable only when
		// the crawl found the link on the authenticated /account page.
		fmt.Fprintf(w, "<html>%s</html>", r.URL.Query().Get("q"))
	})
	return httptest.NewServer(mux)
}

func authEngine(t *testing.T, srv *httptest.Server, withAuth bool) *engine.Engine {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	authBlock := ""
	if withAuth {
		authBlock = fmt.Sprintf(`,"auth":{
			"login_url":%q,"method":"POST",
			"fields":{"username":"t","password":"t"},
			"authed_url":%q,"authed_sig":"Sign out","session_cookie":"sid"
		}`, srv.URL+"/login", srv.URL+"/account")
	}
	raw := fmt.Sprintf(`{
	  "engagement":{"id":"AUTH","authorized_by":"t","statement":"t","expires":"2999-01-01"},
	  "targets":[%q],"allow_hosts":[%q],"allow_cidrs":["127.0.0.0/8"],
	  "allow_ports":[%s],"rate_per_second":1000,"max_requests":500,"max_depth":3%s
	}`, srv.URL+"/", u.Hostname(), u.Port(), authBlock)
	p, err := scope.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	l := ledger.New(&bytes.Buffer{}, nil)
	c := probe.New(p, l, probe.Options{Resolver: func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}})
	return engine.New(p, c, l, graph.New(), engine.Options{Detectors: detect.Default(), MaxRounds: 4})
}

func hasXSS(e *engine.Engine) bool {
	for _, f := range e.Findings().List() {
		if f.Type == "reflected-xss" {
			return true
		}
	}
	return false
}

func TestAuthenticatedScanReachesGatedSurface(t *testing.T) {
	srv := authFixture()
	defer srv.Close()

	// With auth: the engine logs in, crawls /account authenticated, finds the
	// /secret link, and confirms the XSS behind it.
	withAuth := authEngine(t, srv, true)
	if err := withAuth.Run(context.Background(), "scan"); err != nil {
		t.Fatal(err)
	}
	if !hasXSS(withAuth) {
		t.Fatal("authenticated scan did not reach the gated /secret endpoint")
	}

	// Without auth: /account shows a login wall, /secret is never linked, so the
	// XSS is never discovered. This proves the finding above came from the
	// authenticated session, not from unauthenticated crawling.
	noAuth := authEngine(t, srv, false)
	if err := noAuth.Run(context.Background(), "scan"); err != nil {
		t.Fatal(err)
	}
	if hasXSS(noAuth) {
		t.Fatal("unauthenticated scan reached a supposedly gated endpoint; fixture is not actually gated")
	}
}
