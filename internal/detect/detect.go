// Package detect holds the built-in web detectors. A detector receives a
// Target and the scoped probe client, sends its own probes (every one recorded
// in the ledger), and returns Candidates. A detector never decides a finding is
// real: it attaches a reproduction Recipe and lets the verifier judge.
package detect

import (
	"context"
	"net/url"
	"sort"
	"strings"

	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
)

// Target is one thing to test: a URL, optionally with the request parameters
// discovered for it by the crawler.
type Target struct {
	URL    string            // absolute http(s) URL
	Params map[string]string // query/body params observed, name->sample value
	Method string            // observed method, default GET
	Forms  []Form            // HTML forms discovered at this URL
}

// Form is a discovered HTML form.
type Form struct {
	Action string
	Method string
	Fields []string
}

// ParamNames returns the target's parameter names, sorted.
func (t Target) ParamNames() []string {
	out := make([]string, 0, len(t.Params))
	for k := range t.Params {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Detector is one check. Key is a stable identifier used by the planner.
type Detector interface {
	Key() string
	Severity() finding.Severity
	// NeedsParams reports whether the detector is only useful on a target that
	// has request parameters (so the planner can skip it otherwise).
	NeedsParams() bool
	Run(ctx context.Context, c *probe.Client, t Target) ([]finding.Candidate, error)
}

// Registry is the set of available detectors, keyed by Key().
type Registry struct {
	order []string
	byKey map[string]Detector
}

// NewRegistry builds a registry from detectors.
func NewRegistry(ds ...Detector) *Registry {
	r := &Registry{byKey: map[string]Detector{}}
	for _, d := range ds {
		if _, dup := r.byKey[d.Key()]; dup {
			continue
		}
		r.order = append(r.order, d.Key())
		r.byKey[d.Key()] = d
	}
	return r
}

// Default is every built-in detector.
func Default() *Registry {
	return NewRegistry(
		SecurityHeaders{},
		CookieFlags{},
		CORS{},
		OpenRedirect{},
		ReflectedXSS{},
		ErrorSQLi{},
		PathTraversal{},
		SSTI{},
		CRLFInjection{},
		SessionInURL{},
		ExposedFiles{},
		DirectoryListing{},
		SecretExposure{},
		JWTWeakness{},
		GraphQL{},
	)
}

// Keys lists detector keys in registration order.
func (r *Registry) Keys() []string { return append([]string(nil), r.order...) }

// Get returns a detector by key.
func (r *Registry) Get(key string) (Detector, bool) { d, ok := r.byKey[key]; return d, ok }

// All returns detectors in registration order.
func (r *Registry) All() []Detector {
	out := make([]Detector, 0, len(r.order))
	for _, k := range r.order {
		out = append(out, r.byKey[k])
	}
	return out
}

// --- shared helpers ---

func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Scheme + "://" + u.Host
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Hostname()
}

// withParam returns raw with query parameter name set to value.
func withParam(raw, name, value string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	q := u.Query()
	q.Set(name, value)
	u.RawQuery = q.Encode()
	return u.String()
}

func methodOr(m, def string) string {
	if m == "" {
		return def
	}
	return strings.ToUpper(m)
}

// looksHTML reports whether a response is HTML by content type.
func looksHTML(contentType string) bool {
	return strings.Contains(strings.ToLower(contentType), "html")
}
