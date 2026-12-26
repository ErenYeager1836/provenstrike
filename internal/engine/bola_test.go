package engine_test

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
	"github.com/ErenYeager1836/provenstrike/internal/engine"
	"github.com/ErenYeager1836/provenstrike/internal/graph"
	"github.com/ErenYeager1836/provenstrike/internal/ledger"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
	"github.com/ErenYeager1836/provenstrike/internal/scope"
)

// bolaFixture has two users (alpha→sid=tokA, bravo→sid=tokB) and two object
// endpoints:
//
//   - /doc?id=1  is BROKEN: any logged-in user gets user alpha's object. It is
//     access-controlled (unauthenticated requests are refused), but ownership
//     is never checked — a textbook IDOR/BOLA.
//   - /safe?id=2 is CORRECT: it returns the object only to its owner (alpha);
//     bravo gets 403. It must NOT be reported.
func bolaFixture() *httptest.Server {
	mux := http.NewServeMux()
	user := func(r *http.Request) string {
		ck, err := r.Cookie("sid")
		if err != nil {
			return ""
		}
		switch ck.Value {
		case "tokA":
			return "alpha"
		case "tokB":
			return "bravo"
		}
		return ""
	}
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			fmt.Fprint(w, "login form")
			return
		}
		switch r.FormValue("user") {
		case "alpha":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "tokA", Path: "/"})
		case "bravo":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "tokB", Path: "/"})
		}
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/me", func(w http.ResponseWriter, r *http.Request) {
		if user(r) == "" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, "please log in")
			return
		}
		fmt.Fprint(w, "logged-in")
	})
	// BROKEN: any logged-in user gets alpha's object; unauth is refused.
	mux.HandleFunc("/doc", func(w http.ResponseWriter, r *http.Request) {
		if user(r) == "" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, "please log in")
			return
		}
		fmt.Fprintf(w, "secret-document-%s owner=alpha body=confidential-contents", r.URL.Query().Get("id"))
	})
	// CORRECT: only the owner (alpha) may read it; others get 403.
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		switch user(r) {
		case "":
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, "please log in")
		case "alpha":
			fmt.Fprintf(w, "safe-document-%s owner=alpha body=confidential-contents", r.URL.Query().Get("id"))
		default:
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "forbidden: not your object")
		}
	})
	return httptest.NewServer(mux)
}

func bolaEngine(t *testing.T, srv *httptest.Server) *engine.Engine {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	raw := fmt.Sprintf(`{
	  "engagement":{"id":"BOLA","authorized_by":"t","statement":"t","expires":"2999-01-01"},
	  "targets":[%q,%q,%q],
	  "allow_hosts":[%q],"allow_cidrs":["127.0.0.0/8"],
	  "allow_ports":[%s],"rate_per_second":1000,"max_requests":500,"max_depth":1,
	  "auth":{"login_url":%q,"method":"POST","fields":{"user":"alpha"},
	          "authed_url":%q,"authed_sig":"logged-in","session_cookie":"sid"},
	  "auth2":{"login_url":%q,"method":"POST","fields":{"user":"bravo"},
	           "authed_url":%q,"authed_sig":"logged-in","session_cookie":"sid"}
	}`, srv.URL+"/doc?id=1", srv.URL+"/safe?id=2", srv.URL+"/me",
		u.Hostname(), u.Port(),
		srv.URL+"/login", srv.URL+"/me",
		srv.URL+"/login", srv.URL+"/me")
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

func TestBOLAConfirmedAcrossIdentitiesAndTrueNegative(t *testing.T) {
	srv := bolaFixture()
	defer srv.Close()

	e := bolaEngine(t, srv)
	if err := e.Run(context.Background(), "scan"); err != nil {
		t.Fatal(err)
	}

	var bola []string
	for _, f := range e.Findings().List() {
		if f.Type == "idor-bola" {
			bola = append(bola, f.Location)
			if f.Confidence.String() != "confirmed" {
				t.Fatalf("idor-bola finding not confirmed: %s", f.Confidence)
			}
		}
	}
	if len(bola) != 1 {
		t.Fatalf("expected exactly 1 IDOR/BOLA finding, got %d: %v", len(bola), bola)
	}
	if !strings.Contains(bola[0], "/doc?id=1") {
		t.Fatalf("BOLA reported on the wrong endpoint: %s (expected the broken /doc)", bola[0])
	}
}
