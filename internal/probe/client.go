// Package probe is the only way provenstrike talks to a target. Every request
// passes the scope policy (URL, method, resolved IP at dial time), the rate
// limiter and the request budget, and every exchange is written to the
// ledger before the caller sees it.
package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ErenYeager1836/provenstrike/internal/ledger"
	"github.com/ErenYeager1836/provenstrike/internal/scope"
)

// MaxBody is how much of a response body is kept (and recorded).
const MaxBody = 512 << 10

// Request describes one HTTP request.
type Request struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// Response is what came back.
type Response struct {
	Status    int                 `json:"status"`
	Headers   map[string][]string `json:"headers"`
	Body      string              `json:"body"`
	Truncated bool                `json:"truncated,omitempty"`
	Millis    int64               `json:"millis"`
}

// Exchange is a recorded request/response pair. ID is its ledger hash.
type Exchange struct {
	ID       string   `json:"id"`
	Purpose  string   `json:"purpose"`
	Request  Request  `json:"request"`
	Response Response `json:"response"`
}

// Header returns the first value of a response header, case-insensitively.
func (r *Response) Header(name string) string {
	for k, v := range r.Headers {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

// HeaderValues returns every value of a response header.
func (r *Response) HeaderValues(name string) []string {
	var out []string
	for k, v := range r.Headers {
		if strings.EqualFold(k, name) {
			out = append(out, v...)
		}
	}
	return out
}

// ErrBudget is returned once the request or time budget is spent.
var ErrBudget = errors.New("budget exhausted")

// Client is the scoped, rate-limited, recording HTTP client.
type Client struct {
	policy   *scope.Policy
	ledger   *ledger.Ledger
	http     *http.Client
	deadline time.Time

	mu       sync.Mutex
	sent     int
	refused  int
	interval time.Duration
	next     time.Time
	resolver func(ctx context.Context, host string) ([]netip.Addr, error)
	sessHdr  map[string]string // headers carried on every probe (authenticated scan)
}

// SetSessionHeaders installs headers added to every subsequent request (used by
// authenticated scanning to carry a logged-in session cookie). Passing nil
// clears them. The stateful session checks are exempt (see Do): they manage
// their own cookies, so a global session never pollutes their controls. A
// request's own Headers still override these.
func (c *Client) SetSessionHeaders(h map[string]string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if h == nil {
		c.sessHdr = nil
		return
	}
	c.sessHdr = make(map[string]string, len(h))
	for k, v := range h {
		c.sessHdr[k] = v
	}
}

func (c *Client) sessionHeaders() map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.sessHdr) == 0 {
		return nil
	}
	out := make(map[string]string, len(c.sessHdr))
	for k, v := range c.sessHdr {
		out[k] = v
	}
	return out
}

// Options tune a client; zero values are fine.
type Options struct {
	InsecureTLS bool
	Timeout     time.Duration
	Resolver    func(ctx context.Context, host string) ([]netip.Addr, error)
}

// New builds a client bound to a policy and a ledger.
func New(p *scope.Policy, l *ledger.Ledger, o Options) *Client {
	if o.Timeout == 0 {
		o.Timeout = 15 * time.Second
	}
	c := &Client{
		policy:   p,
		ledger:   l,
		deadline: time.Now().Add(p.Duration()),
		interval: time.Duration(float64(time.Second) / p.RatePerSecond),
		resolver: o.Resolver,
	}
	if c.resolver == nil {
		c.resolver = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	tr := &http.Transport{
		Proxy:               nil, // never route around the dial-time scope check
		DialContext:         ScopedDialer(p, c.resolver),
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: o.InsecureTLS}, //nolint:gosec // opt-in for lab targets
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
		DisableCompression:  false,
	}
	c.http = &http.Client{
		Transport: tr,
		Timeout:   o.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // callers follow redirects themselves, through Do
		},
	}
	return c
}

// Stats reports what the client did.
func (c *Client) Stats() (sent, refused int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sent, c.refused
}

// Remaining is the number of requests left in the budget.
func (c *Client) Remaining() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.policy.MaxRequests - c.sent
}

// Policy exposes the scope the client enforces.
func (c *Client) Policy() *scope.Policy { return c.policy }

func (c *Client) reserve(ctx context.Context) error {
	c.mu.Lock()
	if c.sent >= c.policy.MaxRequests {
		c.mu.Unlock()
		return fmt.Errorf("%w: %d requests sent (max_requests)", ErrBudget, c.sent)
	}
	if time.Now().After(c.deadline) {
		c.mu.Unlock()
		return fmt.Errorf("%w: max_duration reached", ErrBudget)
	}
	c.sent++
	now := time.Now()
	at := c.next
	if at.Before(now) {
		at = now
	}
	c.next = at.Add(c.interval)
	c.mu.Unlock()
	if wait := time.Until(at); wait > 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return nil
}

func (c *Client) refuse(req Request, purpose string, err error) error {
	c.mu.Lock()
	c.refused++
	c.mu.Unlock()
	_, _ = c.ledger.Append("refused", map[string]any{"purpose": purpose, "request": req, "reason": err.Error()})
	return err
}

// Do sends one request (no redirect following) and records the exchange.
func (c *Client) Do(ctx context.Context, req Request, purpose string) (*Exchange, error) {
	if req.Method == "" {
		req.Method = http.MethodGet
	}
	u, err := url.Parse(req.URL)
	if err != nil {
		return nil, fmt.Errorf("probe: %w", err)
	}
	if err := c.policy.CheckURL(u); err != nil {
		return nil, c.refuse(req, purpose, err)
	}
	if err := c.policy.CheckMethod(req.Method); err != nil {
		return nil, c.refuse(req, purpose, err)
	}
	if err := c.reserve(ctx); err != nil {
		return nil, err
	}
	var body io.Reader
	if req.Body != "" {
		body = strings.NewReader(req.Body)
	}
	hr, err := http.NewRequestWithContext(ctx, req.Method, u.String(), body)
	if err != nil {
		return nil, err
	}
	hr.Header.Set("User-Agent", "provenstrike/0.1 (+authorised security test)")
	for k, v := range c.policy.Headers {
		hr.Header.Set(k, v)
	}
	// Authenticated-scan session headers, carried on every probe EXCEPT the
	// stateful session checks, which manage their own cookies and rely on
	// unauthenticated controls (a global cookie would make those unsound).
	if !strings.HasPrefix(purpose, "authsession:") && !strings.HasPrefix(purpose, "bola:") {
		for k, v := range c.sessionHeaders() {
			hr.Header.Set(k, v)
		}
	}
	for k, v := range req.Headers {
		if strings.EqualFold(k, "Host") {
			continue // the Host header is part of scope; it cannot be overridden
		}
		hr.Header.Set(k, v)
	}
	start := time.Now()
	resp, err := c.http.Do(hr)
	if err != nil {
		if errors.Is(err, scope.ErrOutOfScope) {
			return nil, c.refuse(req, purpose, err)
		}
		_, _ = c.ledger.Append("transport_error", map[string]any{"purpose": purpose, "request": redact(req), "error": err.Error()})
		return nil, err
	}
	defer resp.Body.Close()
	buf, _ := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	ex := &Exchange{
		Purpose: purpose,
		Request: redact(req),
		Response: Response{
			Status:    resp.StatusCode,
			Headers:   map[string][]string(resp.Header.Clone()),
			Body:      string(bytes.ToValidUTF8(trim(buf), []byte("�"))),
			Truncated: len(buf) > MaxBody,
			Millis:    time.Since(start).Milliseconds(),
		},
	}
	recorded := *ex
	recorded.Response.Headers = redactSetCookie(ex.Response.Headers)
	id, err := c.ledger.Append("exchange", &recorded)
	if err != nil {
		return nil, err
	}
	ex.ID = id
	ex.Request = req // callers see the unredacted request they sent
	return ex, nil
}

func trim(b []byte) []byte {
	if len(b) > MaxBody {
		return b[:MaxBody]
	}
	return b
}

var secretHeaders = map[string]bool{"authorization": true, "cookie": true, "proxy-authorization": true, "x-api-key": true}

// redact removes credentials from a request before it is written to the
// ledger: evidence is shared with clients, session tokens are not.
func redact(r Request) Request {
	if len(r.Headers) == 0 {
		return r
	}
	out := r
	out.Headers = make(map[string]string, len(r.Headers))
	keys := make([]string, 0, len(r.Headers))
	for k := range r.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if secretHeaders[strings.ToLower(k)] {
			out.Headers[k] = "[REDACTED]"
		} else {
			out.Headers[k] = r.Headers[k]
		}
	}
	return out
}

// redactSetCookie keeps cookie names and attributes (the evidence for flag
// findings) but not the values, which are often live session tokens.
func redactSetCookie(h map[string][]string) map[string][]string {
	out := make(map[string][]string, len(h))
	for k, v := range h {
		if !strings.EqualFold(k, "Set-Cookie") {
			out[k] = v
			continue
		}
		vals := make([]string, len(v))
		for i, c := range v {
			name, rest, _ := strings.Cut(c, "=")
			_, attrs, hasAttrs := strings.Cut(rest, ";")
			vals[i] = name + "=[REDACTED]"
			if hasAttrs {
				vals[i] += ";" + attrs
			}
		}
		out[k] = vals
	}
	return out
}
