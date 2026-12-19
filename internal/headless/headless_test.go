package headless

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"
)

// TestWSFrameCodec exercises the masked write / unmask read path over an
// in-memory pipe, with no browser — so it runs anywhere, including CI.
func TestWSFrameCodec(t *testing.T) {
	a, b := net.Pipe()
	wa := &wsConn{conn: a, br: bufio.NewReader(a)}
	wb := &wsConn{conn: b, br: bufio.NewReader(b)}
	msgs := []string{"hi", "a slightly longer control message with symbols {}[]\"", string(make([]byte, 200))}
	go func() {
		for _, m := range msgs {
			_ = wa.WriteText([]byte(m))
		}
	}()
	for _, want := range msgs {
		got, err := wb.ReadMessage()
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if string(got) != want {
			t.Fatalf("roundtrip mismatch: got %d bytes, want %d", len(got), len(want))
		}
	}
}

func TestResolverRules(t *testing.T) {
	if got := resolverRules([]string{"app.example.com", "127.0.0.1"}); got != "MAP * 0.0.0.0,EXCLUDE app.example.com,EXCLUDE 127.0.0.1" {
		t.Fatalf("rules = %q", got)
	}
	if got := resolverRules([]string{"*.example.com"}); got != "" {
		t.Fatalf("wildcard-only should not lock resolver, got %q", got)
	}
}

// TestHeadlessDiscoversJSInjectedLink drives a real headless browser. It is
// skipped when no browser is installed.
func TestHeadlessDiscoversJSInjectedLink(t *testing.T) {
	// Opt-in: driving a real browser depends on the environment (a sandboxed CI
	// runner may ship a Chrome that cannot launch), so this never gates the
	// build. Run it with PROVENSTRIKE_HEADLESS_E2E=1.
	if os.Getenv("PROVENSTRIKE_HEADLESS_E2E") == "" {
		t.Skip("set PROVENSTRIKE_HEADLESS_E2E=1 to run the real-browser test")
	}
	bin, ok := Find("")
	if !ok {
		t.Skip("no chrome/chromium installed")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// The link to /secret/panel exists ONLY after JavaScript runs.
		fmt.Fprint(w, `<html><body><div id=app></div>
<script>document.getElementById('app').innerHTML =
  '<a href="/secret/panel?token=abc">dashboard</a>';</script></body></html>`)
	}))
	defer srv.Close()

	host := mustHost(t, srv.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	urls, err := Discover(ctx, bin, []string{srv.URL + "/"}, []string{host}, 12*time.Second)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	found := false
	for _, u := range urls {
		if pu, _ := url.Parse(u); pu != nil && pu.Path == "/secret/panel" {
			found = true
		}
	}
	if !found {
		t.Fatalf("headless did not find the JS-injected /secret/panel link; got %v", urls)
	}
}

func mustHost(t *testing.T, raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Hostname()
}
