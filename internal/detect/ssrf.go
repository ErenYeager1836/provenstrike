package detect

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/oob"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
)

// SSRF detects server-side request forgery: a parameter whose value the server
// fetches as a URL. It is the one class that cannot be proven from the HTTP
// response, so confirmation runs out of band — the server must call our
// collaborator sink carrying a fresh marker, while a benign control value must
// not. Without a reachable sink the detector does nothing (no false positives).
type SSRF struct {
	Sink *oob.Sink
}

func (SSRF) Key() string                { return "ssrf" }
func (SSRF) Severity() finding.Severity { return finding.High }
func (SSRF) NeedsParams() bool          { return true }

// fetchableParam reports whether a parameter is a plausible URL/fetch sink,
// either by name or because its sample value already looks like a URL.
func fetchableParam(name, value string) bool {
	n := strings.ToLower(name)
	for _, k := range []string{
		"url", "uri", "link", "src", "source", "dest", "destination",
		"redirect", "callback", "webhook", "hook", "image", "img", "img_url",
		"imageurl", "avatar", "icon", "fetch", "load", "proxy", "feed", "rss",
		"target", "domain", "host", "site", "page", "path", "file", "document",
		"continue", "return", "next", "data", "resource", "endpoint", "upstream",
	} {
		if n == k || strings.Contains(n, k) {
			return true
		}
	}
	v := strings.ToLower(value)
	return strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") || strings.HasPrefix(v, "//")
}

func ssrfToken() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "ssrf" + hex.EncodeToString(b[:])
}

func (d SSRF) Run(ctx context.Context, c *probe.Client, t Target) ([]finding.Candidate, error) {
	var out []finding.Candidate
	if d.Sink == nil || !d.Sink.Ready() {
		return out, nil
	}
	for _, name := range t.ParamNames() {
		if !fetchableParam(name, t.Params[name]) {
			continue
		}
		token := ssrfToken()
		ex, err := c.Do(ctx, probe.Request{Method: "GET", URL: withParam(t.URL, name, d.Sink.URLFor(token))}, "ssrf:"+name)
		if err != nil {
			return out, err
		}
		if !d.sinkSeen(ctx, token, 1500*time.Millisecond) {
			continue
		}
		param := name
		cand := finding.Candidate{
			Type: "ssrf", Title: "Server-side request forgery via " + param,
			Severity: finding.High, CWE: "CWE-918", OWASP: "A10:2021",
			Asset: hostOf(t.URL), Location: t.URL, Param: param,
			Summary:     fmt.Sprintf("The %q parameter is fetched server-side: supplying a URL made the server issue a request to an attacker-controlled host. This can reach internal services, cloud metadata, and other hosts the server can route to.", param),
			Remediation: "Do not fetch arbitrary user-supplied URLs. Resolve and validate the host against an allowlist, reject private/link-local/metadata addresses after DNS resolution, disable redirects, and fetch through an egress proxy that enforces the allowlist.",
			References:  []string{"https://owasp.org/www-community/attacks/Server_Side_Request_Forgery"},
			Evidence:    []string{ex.ID},
		}
		cand.Verify = &finding.Recipe{
			Kind: "ssrf-oob-callback",
			Inject: func(marker string) (string, string, map[string]string, string) {
				return "GET", withParam(t.URL, param, d.Sink.URLFor(marker)), nil, ""
			},
			// No response-side proof for SSRF; confirmation is the sink hit.
			Observe: func(marker string) bool { return d.Sink.Seen(marker) },
			Control: func(marker string) (string, string, map[string]string, string) {
				// A plain, non-URL value must not cause any outbound fetch, so
				// the sink never records the control marker.
				return "GET", withParam(t.URL, param, "ps-benign-"+marker), nil, ""
			},
		}
		out = append(out, cand)
	}
	return out, nil
}

// sinkSeen polls the collaborator for a marker up to d, so an asynchronous
// server-side fetch has time to arrive.
func (d SSRF) sinkSeen(ctx context.Context, token string, d2 time.Duration) bool {
	deadline := time.Now().Add(d2)
	for {
		if d.Sink.Seen(token) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(50 * time.Millisecond):
		}
	}
}
