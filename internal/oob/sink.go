// Package oob provides an out-of-band interaction collaborator: a small local
// HTTP listener that records requests made TO it. It exists to confirm
// server-side request forgery (SSRF). SSRF cannot be proven from the HTTP
// response the scanner receives, because the forged request leaves the target
// on a different channel. The sink is that channel: the scanner injects a URL
// pointing at the sink, and a candidate is confirmed only when the target
// actually calls the sink carrying the exact marker.
//
// The listener binds to loopback. It is reachable by a target that can route
// back to the scanner host (the usual case for an internal engagement or a
// local fixture); where the target cannot reach it, SSRF simply goes
// unconfirmed — never falsely confirmed.
package oob

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Interaction is one request the sink received.
type Interaction struct {
	At     time.Time `json:"at"`
	Method string    `json:"method"`
	URI    string    `json:"uri"`
	Host   string    `json:"host"`
	Remote string    `json:"remote"`
	Agent  string    `json:"agent,omitempty"`
}

// Sink is a running out-of-band collaborator.
type Sink struct {
	mu   sync.Mutex
	hits []Interaction
	ln   net.Listener
	srv  *http.Server
	base string
}

// New creates a sink. Call Start before use.
func New() *Sink { return &Sink{} }

// Start binds a loopback listener and serves until ctx is cancelled. It is
// safe to call once; a second call is a no-op.
func (s *Sink) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.ln != nil {
		s.mu.Unlock()
		return nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("oob listen: %w", err)
	}
	s.ln = ln
	s.base = "http://" + ln.Addr().String()
	s.srv = &http.Server{
		Handler:           http.HandlerFunc(s.handle),
		ReadHeaderTimeout: 5 * time.Second,
	}
	s.mu.Unlock()

	go func() { _ = s.srv.Serve(ln) }()
	go func() {
		<-ctx.Done()
		_ = s.srv.Close()
	}()
	return nil
}

func (s *Sink) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.hits = append(s.hits, Interaction{
		At:     time.Now().UTC(),
		Method: r.Method,
		URI:    r.URL.RequestURI(),
		Host:   r.Host,
		Remote: r.RemoteAddr,
		Agent:  r.Header.Get("User-Agent"),
	})
	s.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte("provenstrike-oob"))
}

// BaseURL is the sink's base http URL, e.g. http://127.0.0.1:54321. Empty
// until Start succeeds.
func (s *Sink) BaseURL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.base
}

// Ready reports whether the sink is listening.
func (s *Sink) Ready() bool { return s.BaseURL() != "" }

// URLFor returns a sink URL that carries token in its path, for injection.
func (s *Sink) URLFor(token string) string {
	return s.BaseURL() + "/x/" + token
}

// Seen reports whether any received request carried token (in path or host),
// i.e. the target made the forged request for this marker.
func (s *Sink) Seen(token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.hits {
		if strings.Contains(h.URI, token) || strings.Contains(h.Host, token) {
			return true
		}
	}
	return false
}

// Interactions returns the requests that carried token.
func (s *Sink) Interactions(token string) []Interaction {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Interaction
	for _, h := range s.hits {
		if strings.Contains(h.URI, token) || strings.Contains(h.Host, token) {
			out = append(out, h)
		}
	}
	return out
}
