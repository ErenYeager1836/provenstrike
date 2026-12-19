package detect_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"testing"

	"github.com/ErenYeager1836/provenstrike/internal/detect"
	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/oob"
)

// ssrfFetcher is a server-side-request-forgery-vulnerable endpoint: it fetches
// whatever URL the caller puts in ?url= and reports success. A benign, non-URL
// value is not fetched.
func ssrfFetcher() *httptest.Server {
	client := &http.Client{Timeout: 2 * time.Second}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("url")
		if u == "" || (len(u) < 4 || u[:4] != "http") {
			fmt.Fprint(w, "nothing to fetch")
			return
		}
		resp, err := client.Get(u)
		if err != nil {
			fmt.Fprint(w, "fetch failed")
			return
		}
		resp.Body.Close()
		fmt.Fprint(w, "fetched ok")
	}))
}

func TestSSRFConfirmedViaOOB(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sink := oob.New()
	if err := sink.Start(ctx); err != nil {
		t.Fatalf("sink: %v", err)
	}
	srv := ssrfFetcher()
	defer srv.Close()
	c := fixtureClient(t, srv)

	d := detect.SSRF{Sink: sink}
	cands, err := d.Run(ctx, c, detect.Target{URL: srv.URL + "/fetch", Params: map[string]string{"url": "http://example"}})
	if err != nil {
		t.Fatal(err)
	}
	got := confirm(t, c, cands)
	f, ok := got["ssrf"]
	if !ok || f.Confidence != finding.Confirmed {
		t.Fatalf("SSRF not confirmed via out-of-band callback: %+v", got)
	}
	if f.CWE != "CWE-918" {
		t.Errorf("want CWE-918, got %q", f.CWE)
	}
}

func TestSSRFCleanServerNoFinding(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sink := oob.New()
	if err := sink.Start(ctx); err != nil {
		t.Fatalf("sink: %v", err)
	}
	// This server echoes the url param but never fetches it.
	clean := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "you asked for %s", r.URL.Query().Get("url"))
	}))
	defer clean.Close()
	c := fixtureClient(t, clean)

	d := detect.SSRF{Sink: sink}
	cands, err := d.Run(ctx, c, detect.Target{URL: clean.URL + "/", Params: map[string]string{"url": "http://example"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 0 {
		t.Fatalf("clean server produced %d SSRF candidates", len(cands))
	}
	got := confirm(t, c, cands)
	if len(got) != 0 {
		t.Fatalf("clean server produced findings: %+v", got)
	}
}

func TestSSRFNoSinkNoOp(t *testing.T) {
	srv := ssrfFetcher()
	defer srv.Close()
	c := fixtureClient(t, srv)
	// No sink wired → the detector must do nothing (no false positives).
	cands, err := detect.SSRF{}.Run(context.Background(), c, detect.Target{URL: srv.URL + "/fetch", Params: map[string]string{"url": "http://example"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 0 {
		t.Fatalf("SSRF with no sink produced %d candidates", len(cands))
	}
}
