package probe_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"

	"github.com/ErenYeager1836/provenstrike/internal/ledger"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
	"github.com/ErenYeager1836/provenstrike/internal/scope"
)

func sessionClient(t *testing.T, srv *httptest.Server) *probe.Client {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	raw := fmt.Sprintf(`{
	  "engagement":{"id":"S","authorized_by":"t","statement":"t","expires":"2999-01-01"},
	  "targets":[%q],"allow_hosts":[%q],"allow_cidrs":["127.0.0.0/8"],
	  "allow_ports":[%s],"rate_per_second":1000,"max_requests":500
	}`, srv.URL+"/", u.Hostname(), u.Port())
	p, err := scope.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	l := ledger.New(&bytes.Buffer{}, nil)
	return probe.New(p, l, probe.Options{Resolver: func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}})
}

func TestSessionHeadersInjectedExceptAuthsession(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Header.Get("Cookie")) // echo the Cookie back
	}))
	defer srv.Close()
	c := sessionClient(t, srv)
	c.SetSessionHeaders(map[string]string{"Cookie": "sid=good"})
	ctx := context.Background()

	// A normal probe carries the session cookie.
	ex, err := c.Do(ctx, probe.Request{Method: "GET", URL: srv.URL + "/"}, "detect:xss")
	if err != nil {
		t.Fatal(err)
	}
	if ex.Response.Body != "sid=good" {
		t.Fatalf("normal probe did not carry the session cookie, got %q", ex.Response.Body)
	}

	// A stateful session-check probe must NOT carry the global session, so its
	// unauthenticated controls stay sound.
	ex, err = c.Do(ctx, probe.Request{Method: "GET", URL: srv.URL + "/"}, "authsession:check")
	if err != nil {
		t.Fatal(err)
	}
	if ex.Response.Body != "" {
		t.Fatalf("authsession probe leaked the global session cookie, got %q", ex.Response.Body)
	}

	// A request that sets its own Cookie overrides the global session.
	ex, err = c.Do(ctx, probe.Request{Method: "GET", URL: srv.URL + "/", Headers: map[string]string{"Cookie": "sid=other"}}, "detect:xss")
	if err != nil {
		t.Fatal(err)
	}
	if ex.Response.Body != "sid=other" {
		t.Fatalf("per-request Cookie did not override the session, got %q", ex.Response.Body)
	}

	// Clearing removes it.
	c.SetSessionHeaders(nil)
	ex, err = c.Do(ctx, probe.Request{Method: "GET", URL: srv.URL + "/"}, "detect:xss")
	if err != nil {
		t.Fatal(err)
	}
	if ex.Response.Body != "" {
		t.Fatalf("session not cleared, got %q", ex.Response.Body)
	}
}
