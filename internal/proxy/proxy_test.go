package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ErenYeager1836/provenstrike/internal/ledger"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
	"github.com/ErenYeager1836/provenstrike/internal/scope"
)

func fixturePolicy(t *testing.T, target string) *scope.Policy {
	t.Helper()
	u, _ := url.Parse(target)
	raw := fmt.Sprintf(`{
      "engagement":{"id":"PX","authorized_by":"t","statement":"t","expires":"2999-01-01"},
      "targets":[%q],"allow_hosts":[%q,"blocked.test"],"deny_hosts":["blocked.test"],
      "allow_cidrs":["127.0.0.0/8","::1/128"],"allow_ports":[%s],
      "rate_per_second":1000,"max_requests":500
    }`, target, u.Hostname(), u.Port())
	p, err := scope.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func localResolver(_ context.Context, _ string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

// startProxy runs the proxy on an ephemeral port and returns its address + ledger buffer.
func startProxy(t *testing.T, p *scope.Policy, insecure bool) (string, *bytes.Buffer, *Proxy, *CA) {
	t.Helper()
	buf := &bytes.Buffer{}
	l := ledger.New(buf, nil)
	ca, err := NewCA()
	if err != nil {
		t.Fatal(err)
	}
	px := New(p, l, ca, Options{InsecureUpstreamTLS: insecure, Resolver: localResolver})
	ln := httptest.NewServer(px)
	t.Cleanup(ln.Close)
	return ln.URL, buf, px, ca
}

func TestProxyForwardsHTTPAndRecords(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello %s", r.URL.Query().Get("x"))
	}))
	defer upstream.Close()

	p := fixturePolicy(t, upstream.URL+"/")
	proxyURL, buf, px, _ := startProxy(t, p, false)

	pu, _ := url.Parse(proxyURL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	resp, err := client.Get(upstream.URL + "/page?x=world")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello world" {
		t.Fatalf("body = %q", body)
	}
	if px.Count() != 1 {
		t.Fatalf("expected 1 recorded exchange, got %d", px.Count())
	}
	if res, err := ledger.Verify(bytes.NewReader(buf.Bytes()), nil); err != nil || res.Kinds["proxy_exchange"] != 1 {
		t.Fatalf("ledger: err=%v kinds=%v", err, res.Kinds)
	}
}

func TestProxyMITMInterceptsHTTPS(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "secret page %s", r.Header.Get("X-Test"))
	}))
	defer upstream.Close()

	p := fixturePolicy(t, upstream.URL+"/")
	proxyURL, buf, px, ca := startProxy(t, p, true) // insecure upstream (self-signed httptest cert)

	// The downstream client trusts our CA and proxies through us.
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM()) {
		t.Fatal("could not load CA")
	}
	pu, _ := url.Parse(proxyURL)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(pu),
		TLSClientConfig: &tls.Config{RootCAs: pool},
	}}
	req, _ := http.NewRequest("GET", upstream.URL+"/area", nil)
	req.Header.Set("X-Test", "abc")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("MITM request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "secret page abc") {
		t.Fatalf("intercepted body wrong: %q", body)
	}
	if px.Count() == 0 {
		t.Fatal("HTTPS exchange was not recorded")
	}
	if res, err := ledger.Verify(bytes.NewReader(buf.Bytes()), nil); err != nil || res.Kinds["proxy_exchange"] == 0 {
		t.Fatalf("HTTPS exchange not in ledger: err=%v kinds=%v", err, res.Kinds)
	}
}

func TestProxyRefusesOutOfScopeConnect(t *testing.T) {
	// Policy allows only 127.0.0.1; a CONNECT to blocked.test must be refused.
	p := fixturePolicy(t, "http://127.0.0.1:1/")
	proxyURL, buf, _, ca := startProxy(t, p, true)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.CertPEM())
	pu, _ := url.Parse(proxyURL)
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool}},
	}
	_, err := client.Get("https://blocked.test/secret")
	if err == nil {
		t.Fatal("CONNECT to out-of-scope host was allowed")
	}
	if res, _ := ledger.Verify(bytes.NewReader(buf.Bytes()), nil); res.Kinds["proxy_refused"] == 0 {
		t.Error("out-of-scope CONNECT was not recorded as refused")
	}
}

func TestProxyRedactsSecretsInLedger(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "topsecret"})
		fmt.Fprint(w, "ok")
	}))
	defer upstream.Close()
	p := fixturePolicy(t, upstream.URL+"/")
	proxyURL, buf, _, _ := startProxy(t, p, false)
	pu, _ := url.Parse(proxyURL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	req, _ := http.NewRequest("GET", upstream.URL+"/", nil)
	req.Header.Set("Authorization", "Bearer sk-live-123")
	resp, _ := client.Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	logged := buf.String()
	if strings.Contains(logged, "sk-live-123") || strings.Contains(logged, "topsecret") {
		t.Fatal("secret credential or cookie value was written to the evidence ledger")
	}
	if !strings.Contains(logged, "[REDACTED]") {
		t.Error("expected redaction markers in the ledger")
	}
}

var _ = probe.DefaultResolver
