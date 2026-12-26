package detect_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/ErenYeager1836/provenstrike/internal/detect"
	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/ledger"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
	"github.com/ErenYeager1836/provenstrike/internal/scope"
	"github.com/ErenYeager1836/provenstrike/internal/verify"
)

var tmplRe = regexp.MustCompile(`\{\{(\d+)\*(\d+)\}\}`)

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
	mux.HandleFunc("/dbsearch", func(w http.ResponseWriter, r *http.Request) {
		// Mirrors OWASP Juice Shop (Node + Sequelize + SQLite): an unbalanced
		// quote surfaces a SQLITE_ERROR. Regression target for the Node-style
		// error signatures.
		w.Header().Set("Content-Type", "text/html")
		if strings.Contains(r.URL.Query().Get("q"), "'") {
			w.WriteHeader(500)
			fmt.Fprint(w, `<title>Error: SQLITE_ERROR: near "'%'": syntax error</title>`)
			return
		}
		fmt.Fprint(w, `{"status":"success","data":[]}`)
	})
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		fmt.Fprint(w, "{}")
	})
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		// A GraphQL endpoint with introspection AND field suggestions enabled.
		w.Header().Set("Content-Type", "application/json")
		var in struct {
			Query string `json:"query"`
		}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &in)
		switch {
		case strings.Contains(in.Query, "__schema"):
			fmt.Fprint(w, `{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":{"name":"Mutation"}}}}`)
		case strings.Contains(in.Query, "__typenam}"): // misspelled field
			fmt.Fprint(w, `{"errors":[{"message":"Cannot query field \"__typenam\" on type \"Query\". Did you mean \"__typename\"?"}]}`)
		case strings.Contains(in.Query, "__typename"):
			fmt.Fprint(w, `{"data":{"__typename":"Query"}}`)
		default:
			fmt.Fprint(w, `{"errors":[{"message":"bad query"}]}`)
		}
	})
	mux.HandleFunc("/graphql-sqli", func(w http.ResponseWriter, r *http.Request) {
		// GraphQL whose user(id: ID) resolver concatenates the id into SQL: an
		// unbalanced quote (odd number of ') raises a DB error; balanced does not.
		w.Header().Set("Content-Type", "application/json")
		var in struct {
			Query string `json:"query"`
		}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &in)
		switch {
		case strings.Contains(in.Query, "__schema"):
			fmt.Fprint(w, `{"data":{"__schema":{"queryType":{"fields":[`+
				`{"name":"user","type":{"kind":"OBJECT","name":"User","ofType":null},`+
				`"args":[{"name":"id","type":{"kind":"SCALAR","name":"ID","ofType":null}}]}`+
				`]}}}}`)
		case strings.Contains(in.Query, "user("):
			if strings.Count(in.Query, "'")%2 == 1 { // unbalanced quote reaches SQL
				fmt.Fprint(w, `{"errors":[{"message":"unterminated quoted string at or near near the user query"}]}`)
				return
			}
			fmt.Fprint(w, `{"data":{"user":{"__typename":"User"}}}`)
		case strings.Contains(in.Query, "__typename"):
			fmt.Fprint(w, `{"data":{"__typename":"Query"}}`)
		default:
			fmt.Fprint(w, `{"errors":[{"message":"bad query"}]}`)
		}
	})
	mux.HandleFunc("/graphql-hardened", func(w http.ResponseWriter, r *http.Request) {
		// GraphQL with introspection AND suggestions disabled: must NOT be flagged.
		w.Header().Set("Content-Type", "application/json")
		var in struct {
			Query string `json:"query"`
		}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &in)
		if strings.Contains(in.Query, "__typename") && !strings.Contains(in.Query, "__typenam}") && !strings.Contains(in.Query, "__schema") {
			fmt.Fprint(w, `{"data":{"__typename":"Query"}}`)
			return
		}
		// Introspection and unknown fields are rejected flatly, no suggestion.
		fmt.Fprint(w, `{"errors":[{"message":"GraphQL introspection is not allowed"}]}`)
	})
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "SECRET=abc=123")
	})
	mux.HandleFunc("/file", func(w http.ResponseWriter, r *http.Request) {
		// Naive LFI: reflects the file's "contents" for a traversal path.
		name := r.URL.Query().Get("name")
		if strings.Contains(name, "etc/passwd") {
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin")
			return
		}
		fmt.Fprintf(w, "contents of %s", name)
	})
	mux.HandleFunc("/tmpl", func(w http.ResponseWriter, r *http.Request) {
		// Naive SSTI: evaluates {{a*b}} arithmetic.
		name := r.URL.Query().Get("name")
		if m := tmplRe.FindStringSubmatch(name); m != nil {
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			name = tmplRe.ReplaceAllString(name, strconv.Itoa(a*b))
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html>Hello %s</html>", name)
	})
	mux.HandleFunc("/hdr", func(w http.ResponseWriter, r *http.Request) {
		// Naive CRLF: reflects a param into a response header unsanitised, the
		// way a vulnerable framework splits on CR/LF.
		ref := r.URL.Query().Get("ref")
		// Only segments AFTER a real CR/LF become headers (a value with a colon
		// but no CRLF is just data) — the realistic response-splitting behaviour.
		parts := strings.Split(ref, "\r\n")
		for _, line := range parts[1:] {
			if i := strings.Index(line, ":"); i > 0 {
				w.Header().Set(strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:]))
			}
		}
		fmt.Fprint(w, "ok")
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

func TestSQLiConfirmedSQLiteNode(t *testing.T) {
	srv := vulnFixture()
	defer srv.Close()
	c := fixtureClient(t, srv)
	cands, _ := detect.ErrorSQLi{}.Run(context.Background(), c, detect.Target{URL: srv.URL + "/dbsearch", Params: map[string]string{"q": "apple"}})
	got := confirm(t, c, cands)
	f, ok := got["sqli-error"]
	if !ok || f.Confidence != finding.Confirmed {
		t.Fatalf("Node/SQLite error-based SQLi not confirmed: %+v", got)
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

func TestPathTraversalConfirmed(t *testing.T) {
	srv := vulnFixture()
	defer srv.Close()
	c := fixtureClient(t, srv)
	cands, _ := detect.PathTraversal{}.Run(context.Background(), c, detect.Target{URL: srv.URL + "/file", Params: map[string]string{"name": "a"}})
	got := confirm(t, c, cands)
	if f, ok := got["path-traversal"]; !ok || f.Confidence != finding.Confirmed {
		t.Fatalf("path traversal not confirmed: %+v", got)
	}
}

func TestSSTIConfirmed(t *testing.T) {
	srv := vulnFixture()
	defer srv.Close()
	c := fixtureClient(t, srv)
	cands, _ := detect.SSTI{}.Run(context.Background(), c, detect.Target{URL: srv.URL + "/tmpl", Params: map[string]string{"name": "x"}})
	got := confirm(t, c, cands)
	if f, ok := got["ssti"]; !ok || f.Confidence != finding.Confirmed {
		t.Fatalf("SSTI not confirmed: %+v", got)
	}
}

func TestCRLFConfirmed(t *testing.T) {
	srv := vulnFixture()
	defer srv.Close()
	c := fixtureClient(t, srv)
	cands, _ := detect.CRLFInjection{}.Run(context.Background(), c, detect.Target{URL: srv.URL + "/hdr", Params: map[string]string{"ref": "x"}})
	got := confirm(t, c, cands)
	if f, ok := got["crlf-injection"]; !ok || f.Confidence != finding.Confirmed {
		t.Fatalf("CRLF injection not confirmed: %+v", got)
	}
}

func TestInjectionDetectorsCleanServer(t *testing.T) {
	clean := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// Echo input HTML-encoded; never evaluate, never read files, never split headers.
		v := r.URL.Query().Get("name")
		v = strings.ReplaceAll(v, "<", "&lt;")
		fmt.Fprintf(w, "<html>%s</html>", v)
	}))
	defer clean.Close()
	c := fixtureClient(t, clean)
	for _, d := range []detect.Detector{detect.PathTraversal{}, detect.SSTI{}, detect.CRLFInjection{}} {
		cands, _ := d.Run(context.Background(), c, detect.Target{URL: clean.URL + "/", Params: map[string]string{"name": "1", "ref": "1"}})
		got := confirm(t, c, cands)
		for typ := range got {
			t.Errorf("detector %s produced a finding on a clean server: %s", d.Key(), typ)
		}
	}
}

func TestSessionInURLFlagged(t *testing.T) {
	// Passive detector: no server interaction needed.
	cands, err := detect.SessionInURL{}.Run(context.Background(), nil,
		detect.Target{URL: "http://app.test/dash?sid=a1b2c3d4e5f6g7h8", Params: map[string]string{"sid": "a1b2c3d4e5f6g7h8"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 || cands[0].Type != "session-in-url" || cands[0].CWE != "CWE-598" {
		t.Fatalf("expected one session-in-url (CWE-598) candidate, got %+v", cands)
	}
}

func TestSessionInURLIgnoresBenign(t *testing.T) {
	// A non-session param, and a session-named param with a short benign word.
	for _, tc := range []detect.Target{
		{URL: "http://app.test/p?page=2", Params: map[string]string{"page": "2"}},
		{URL: "http://app.test/p?session=new", Params: map[string]string{"session": "new"}},
	} {
		cands, err := detect.SessionInURL{}.Run(context.Background(), nil, tc)
		if err != nil {
			t.Fatal(err)
		}
		if len(cands) != 0 {
			t.Errorf("%s should not be flagged, got %+v", tc.URL, cands)
		}
	}
}
