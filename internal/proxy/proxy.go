package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ErenYeager1836/provenstrike/internal/ledger"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
	"github.com/ErenYeager1836/provenstrike/internal/scope"
)

// maxBody bounds how much of a body is recorded.
const maxBody = 512 << 10

// Proxy is a recording, scope-bound intercepting proxy.
type Proxy struct {
	policy    *scope.Policy
	ledger    *ledger.Ledger
	ca        *CA
	transport *http.Transport
	onRecord  func(method, url string, status int, id string)

	mu    sync.Mutex
	count int
}

// Options configure a proxy.
type Options struct {
	InsecureUpstreamTLS bool // don't verify upstream certs (lab targets)
	Resolver            probe.Resolver
	OnRecord            func(method, url string, status int, id string)
}

// New builds a proxy that records to the ledger and enforces the policy.
func New(p *scope.Policy, l *ledger.Ledger, ca *CA, o Options) *Proxy {
	tr := &http.Transport{
		Proxy:               nil, // forward directly; scope is enforced at dial time
		DialContext:         probe.ScopedDialer(p, o.Resolver),
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: o.InsecureUpstreamTLS}, //nolint:gosec // opt-in for lab targets
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     30 * time.Second,
		ForceAttemptHTTP2:   false,
	}
	return &Proxy{policy: p, ledger: l, ca: ca, transport: tr, onRecord: o.OnRecord}
}

// Count is how many exchanges have been recorded.
func (p *Proxy) Count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.count
}

// ServeHTTP implements the proxy. CONNECT is MITM-intercepted; everything else
// is treated as a plain forward-proxy request. A direct (non-proxy) GET for the
// CA cert is served so the operator can trust it.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	if !r.URL.IsAbs() {
		p.handleLocal(w, r)
		return
	}
	p.forward(w, r, r.URL.String())
}

// handleLocal answers requests addressed to the proxy itself (not a forward
// request): a small landing page and the CA download.
func (p *Proxy) handleLocal(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/provenstrike-ca.pem", "/ca", "/cert":
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", `attachment; filename="provenstrike-ca.pem"`)
		_, _ = w.Write(p.ca.CertPEM())
	default:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><title>provenstrike proxy</title>
<h1>provenstrike recording proxy</h1>
<p>Set this as your browser's HTTP/HTTPS proxy, then
<a href="/provenstrike-ca.pem">download the CA certificate</a> and trust it in
that browser to intercept HTTPS. Every in-scope request is recorded to the
evidence ledger.</p>`)
	}
}

// handleConnect performs HTTPS man-in-the-middle for an in-scope host.
func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		host, port = r.Host, "443"
	}
	// Scope check the target host and port before intercepting anything.
	if err := p.policy.CheckHost(host); err != nil {
		p.recordRefusal("CONNECT", r.Host, err)
		http.Error(w, "out of scope", http.StatusForbidden)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	leaf, err := p.ca.LeafFor(host)
	if err != nil {
		return
	}
	tlsConn := tls.Server(clientConn, &tls.Config{Certificates: []tls.Certificate{*leaf}})
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()

	// Serve HTTP/1.x requests off the decrypted connection, forwarding each.
	br := bufio.NewReader(tlsConn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		absURL := "https://" + net.JoinHostPort(host, port) + req.URL.RequestURI()
		if port == "443" {
			absURL = "https://" + host + req.URL.RequestURI()
		}
		resp, body, err := p.roundTripAndRecord(req, absURL)
		if err != nil {
			writeRawError(tlsConn, err)
			return
		}
		if err := writeResponse(tlsConn, resp, body); err != nil {
			return
		}
		if req.Close || resp.Close {
			return
		}
	}
}

// forward handles a plain (non-CONNECT) proxy request.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, absURL string) {
	resp, body, err := p.roundTripAndRecord(r, absURL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
}

// roundTripAndRecord scope-checks, forwards the request through the scoped
// transport, records the exchange, and returns the response with its (capped)
// body already read.
func (p *Proxy) roundTripAndRecord(req *http.Request, absURL string) (*http.Response, []byte, error) {
	method := req.Method
	if err := p.policy.CheckURL(mustParse(absURL)); err != nil {
		p.recordRefusal(method, absURL, err)
		return nil, nil, err
	}
	if err := p.policy.CheckMethod(method); err != nil {
		p.recordRefusal(method, absURL, err)
		return nil, nil, err
	}

	var reqBody []byte
	if req.Body != nil {
		reqBody, _ = io.ReadAll(io.LimitReader(req.Body, maxBody))
		req.Body.Close()
	}
	out, err := http.NewRequestWithContext(context.Background(), method, absURL, strings.NewReader(string(reqBody)))
	if err != nil {
		return nil, nil, err
	}
	copyHeaders(out.Header, req.Header)
	out.Header.Del("Proxy-Connection")

	resp, err := p.transport.RoundTrip(out)
	if err != nil {
		p.recordError(method, absURL, err)
		return nil, nil, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	resp.Body.Close()
	truncated := len(body) > maxBody
	if truncated {
		body = body[:maxBody]
	}

	id, _ := p.ledger.Append("proxy_exchange", map[string]any{
		"method":      method,
		"url":         absURL,
		"req_headers": redactHeaders(req.Header),
		"status":      resp.StatusCode,
		"res_headers": redactHeaders(resp.Header),
		"body":        string(body),
		"truncated":   truncated,
	})
	p.mu.Lock()
	p.count++
	p.mu.Unlock()
	if p.onRecord != nil {
		p.onRecord(method, absURL, resp.StatusCode, id)
	}
	// Give the caller a response whose body can be re-read.
	resp.Body = io.NopCloser(strings.NewReader(string(body)))
	return resp, body, nil
}

func (p *Proxy) recordRefusal(method, url string, err error) {
	_, _ = p.ledger.Append("proxy_refused", map[string]any{"method": method, "url": url, "reason": err.Error()})
}

func (p *Proxy) recordError(method, url string, err error) {
	_, _ = p.ledger.Append("proxy_error", map[string]any{"method": method, "url": url, "error": err.Error()})
}

// --- helpers ---

var secretHeaders = map[string]bool{"authorization": true, "cookie": true, "set-cookie": true, "proxy-authorization": true, "x-api-key": true}

func redactHeaders(h http.Header) map[string][]string {
	out := make(map[string][]string, len(h))
	for k, v := range h {
		if secretHeaders[strings.ToLower(k)] {
			out[k] = []string{"[REDACTED]"}
			continue
		}
		out[k] = append([]string(nil), v...)
	}
	return out
}

func copyHeaders(dst, src http.Header) {
	for k, vs := range src {
		if strings.EqualFold(k, "Proxy-Connection") || strings.EqualFold(k, "Connection") {
			continue
		}
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

func writeResponse(w io.Writer, resp *http.Response, body []byte) error {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", resp.StatusCode, http.StatusText(resp.StatusCode))
	resp.Header.Del("Transfer-Encoding")
	for k, vs := range resp.Header {
		for _, v := range vs {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	fmt.Fprintf(&b, "Connection: keep-alive\r\n\r\n")
	if _, err := io.WriteString(w, b.String()); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

func writeRawError(w io.Writer, err error) {
	msg := err.Error()
	fmt.Fprintf(w, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(msg), msg)
}

func mustParse(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil {
		return &url.URL{}
	}
	return u
}
