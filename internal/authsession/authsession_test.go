package authsession_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync"
	"testing"

	"github.com/ErenYeager1836/provenstrike/internal/authsession"
	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/ledger"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
	"github.com/ErenYeager1836/provenstrike/internal/scope"
)

// loginApp is a configurable fake app with a session cookie, a login form, a
// protected page and a logout endpoint. Its two flaws are toggleable so one
// fixture serves both the vulnerable and the secure case.
type loginApp struct {
	mu        sync.Mutex
	authed    map[string]bool // session id -> authenticated
	counter   int
	rotate    bool // issue a fresh session id at login (secure)
	killOnOut bool // destroy the session server-side at logout (secure)
}

func newLoginApp(rotate, killOnOut bool) *loginApp {
	return &loginApp{authed: map[string]bool{}, rotate: rotate, killOnOut: killOnOut}
}

func (a *loginApp) sid(r *http.Request) string {
	if c, err := r.Cookie("sid"); err == nil {
		return c.Value
	}
	return ""
}

func (a *loginApp) newSID(w http.ResponseWriter) string {
	a.counter++
	id := fmt.Sprintf("S%06d", a.counter)
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: id, Path: "/"})
	return id
}

func (a *loginApp) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if r.Method == http.MethodGet {
			if a.sid(r) == "" {
				a.newSID(w) // seed a pre-auth session
			}
			fmt.Fprint(w, "<form>login</form>")
			return
		}
		// POST: authenticate.
		id := a.sid(r)
		if id == "" || a.rotate {
			id = a.newSID(w)
		}
		a.authed[id] = true
		fmt.Fprint(w, "welcome")
	})
	mux.HandleFunc("/account", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.authed[a.sid(r)] {
			fmt.Fprint(w, "ACCOUNT: balance $100 [authenticated]")
			return
		}
		fmt.Fprint(w, "please log in")
	})
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.killOnOut {
			delete(a.authed, a.sid(r)) // destroy server-side session (secure)
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "", Path: "/", MaxAge: -1})
		fmt.Fprint(w, "bye")
	})
	return mux
}

func client(t *testing.T, base string) *probe.Client {
	t.Helper()
	u, _ := url.Parse(base)
	raw := fmt.Sprintf(`{
      "engagement":{"id":"T","authorized_by":"t","statement":"t","expires":"2999-01-01"},
      "targets":[%q],"allow_hosts":[%q],"allow_cidrs":["127.0.0.0/8"],
      "allow_ports":[%s],"safe_methods_only":false,
      "rate_per_second":1000,"max_requests":500
    }`, base+"/", u.Hostname(), u.Port())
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

func auth(base string) *scope.Auth {
	return &scope.Auth{
		LoginURL:      base + "/login",
		LoginPageURL:  base + "/login",
		Fields:        map[string]string{"user": "alice", "pass": "secret"},
		AuthedURL:     base + "/account",
		AuthedSig:     "[authenticated]",
		SessionCookie: "sid",
		LogoutURL:     base + "/logout",
	}
}

func typesOf(fs []finding.Finding) map[string]finding.Finding {
	m := map[string]finding.Finding{}
	for _, f := range fs {
		m[f.Type] = f
	}
	return m
}

func TestVulnerableAppConfirmsBothFlaws(t *testing.T) {
	srv := httptest.NewServer(newLoginApp(false, false).handler()) // no rotation, no server-side kill
	defer srv.Close()
	fs, err := authsession.Check(context.Background(), client(t, srv.URL), auth(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	got := typesOf(fs)
	if f, ok := got["session-fixation"]; !ok || f.Confidence != finding.Confirmed || f.CWE != "CWE-384" {
		t.Errorf("session fixation not confirmed: %+v", got)
	}
	if f, ok := got["session-invalidation"]; !ok || f.Confidence != finding.Confirmed || f.CWE != "CWE-613" {
		t.Errorf("logout invalidation not confirmed: %+v", got)
	}
	for _, f := range fs {
		if len(f.Evidence) == 0 {
			t.Errorf("%s has no evidence", f.Type)
		}
	}
}

func TestSecureAppNoFindings(t *testing.T) {
	srv := httptest.NewServer(newLoginApp(true, true).handler()) // rotates at login, kills session at logout
	defer srv.Close()
	fs, err := authsession.Check(context.Background(), client(t, srv.URL), auth(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("secure app produced findings: %+v", typesOf(fs))
	}
}

func TestNoAuthBlockNoOp(t *testing.T) {
	srv := httptest.NewServer(newLoginApp(false, false).handler())
	defer srv.Close()
	fs, err := authsession.Check(context.Background(), client(t, srv.URL), nil)
	if err != nil || len(fs) != 0 {
		t.Fatalf("nil auth should do nothing, got %d findings err=%v", len(fs), err)
	}
}
