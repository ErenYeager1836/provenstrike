// Package crawl walks a target within scope, discovering endpoints, query
// parameters and HTML forms. Every fetch goes through the scoped probe client,
// so the crawler can never leave the engagement. Discoveries are returned as
// detect.Targets and mirrored into the asset graph.
package crawl

import (
	"context"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/ErenYeager1836/provenstrike/internal/detect"
	"github.com/ErenYeager1836/provenstrike/internal/graph"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
)

// Crawler performs a breadth-first, scope-bound crawl.
type Crawler struct {
	client     *probe.Client
	graph      *graph.Graph
	maxPages   int
	maxScripts int
}

// New builds a crawler. maxPages caps how many pages are fetched (independent
// of the global request budget, which still applies).
func New(c *probe.Client, g *graph.Graph, maxPages int) *Crawler {
	if maxPages <= 0 {
		maxPages = 50
	}
	return &Crawler{client: c, graph: g, maxPages: maxPages, maxScripts: 16}
}

var (
	hrefRe   = regexp.MustCompile(`(?i)(?:href|src|action)\s*=\s*["']([^"'#>]+)["']`)
	formRe   = regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form>`)
	actionRe = regexp.MustCompile(`(?i)action\s*=\s*["']([^"']*)["']`)
	methodRe = regexp.MustCompile(`(?i)method\s*=\s*["']([^"']*)["']`)
	nameRe   = regexp.MustCompile(`(?i)(?:name|id)\s*=\s*["']([^"']+)["']`)
	inputRe  = regexp.MustCompile(`(?is)<(?:input|textarea|select)\b[^>]*>`)

	// JavaScript endpoint discovery: <script> blocks, their src attribute, and
	// quoted URL / root-relative path literals inside JS (fetch/XHR targets,
	// route tables, API bases) that a single-page app never puts in HTML links.
	scriptBlockRe = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	srcAttrRe     = regexp.MustCompile(`(?i)\bsrc\s*=\s*["']([^"']+)["']`)
	jsEndpointRe  = regexp.MustCompile("[\"'`]((?:https?:)?//[^\"'`\\s]+|/[A-Za-z0-9_][^\"'`\\s<>]*)[\"'`]")
)

// Crawl starts from seeds and returns the discovered targets. depth bounds how
// many link-hops from a seed are followed.
func (cr *Crawler) Crawl(ctx context.Context, seeds []string, depth int) []detect.Target {
	if depth < 0 {
		depth = 0
	}
	type item struct {
		url   string
		depth int
	}
	seen := map[string]bool{}
	targets := map[string]*detect.Target{}
	queue := []item{}
	for _, s := range seeds {
		if n := normalise(s); n != "" && !seen[n] {
			seen[n] = true
			queue = append(queue, item{n, 0})
		}
	}
	scopeHost := ""
	if len(seeds) > 0 {
		scopeHost = hostOf(seeds[0])
	}
	pages := 0
	scripts := 0
	for len(queue) > 0 && pages < cr.maxPages {
		cur := queue[0]
		queue = queue[1:]
		pages++

		ex, err := cr.client.Do(ctx, probe.Request{Method: "GET", URL: cur.url}, "crawl")
		if err != nil {
			continue
		}
		cr.recordEndpoint(cur.url, ex)
		tgt := cr.targetFor(targets, cur.url, ex)

		if !looksHTML(ex.Response.Header("Content-Type")) {
			continue
		}
		body := ex.Response.Body

		// Forms → params + form assets.
		for _, fm := range extractForms(cur.url, body) {
			tgt.Forms = append(tgt.Forms, fm)
			for _, f := range fm.Fields {
				if tgt.Params == nil {
					tgt.Params = map[string]string{}
				}
				tgt.Params[f] = "test"
			}
			cr.graph.UpsertAsset("form:"+fm.Action, graph.KindForm, strings.ToUpper(fm.Method)+" "+fm.Action)
			cr.graph.Link("endpoint:"+canonical(cur.url), "form:"+fm.Action)
		}

		if cur.depth >= depth {
			continue
		}
		links := extractLinks(cur.url, body)
		links = append(links, cr.jsEndpoints(ctx, cur.url, body, scopeHost, &scripts)...)
		for _, link := range links {
			if hostOf(link) != scopeHost {
				continue
			}
			// Record params found in the link's query string.
			if q := queryParams(link); len(q) > 0 {
				lt := cr.targetFor(targets, stripQuery(link), nil)
				if lt.Params == nil {
					lt.Params = map[string]string{}
				}
				for k, v := range q {
					lt.Params[k] = v
				}
			}
			n := normalise(link)
			if n == "" || seen[n] {
				continue
			}
			seen[n] = true
			queue = append(queue, item{n, cur.depth + 1})
		}
	}

	out := make([]detect.Target, 0, len(targets))
	for _, t := range targets {
		if t.Method == "" {
			t.Method = "GET"
		}
		out = append(out, *t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URL < out[j].URL })
	return out
}

func (cr *Crawler) targetFor(m map[string]*detect.Target, raw string, ex *probe.Exchange) *detect.Target {
	key := canonical(raw)
	t, ok := m[key]
	if !ok {
		t = &detect.Target{URL: stripQuery(raw), Params: map[string]string{}, Method: "GET"}
		m[key] = t
	}
	if q := queryParams(raw); len(q) > 0 {
		for k, v := range q {
			t.Params[k] = v
		}
	}
	return t
}

func (cr *Crawler) recordEndpoint(raw string, ex *probe.Exchange) {
	host := hostOf(raw)
	cr.graph.UpsertAsset("host:"+host, graph.KindHost, host)
	id := "endpoint:" + canonical(raw)
	a := cr.graph.UpsertAsset(id, graph.KindEndpoint, stripQuery(raw))
	cr.graph.Link("host:"+host, id)
	if ex != nil {
		a.Attrs["status"] = itoa(ex.Response.Status)
		if ct := ex.Response.Header("Content-Type"); ct != "" {
			a.Attrs["content_type"] = ct
		}
		if sv := ex.Response.Header("Server"); sv != "" {
			cr.graph.UpsertAsset("tech:"+sv, graph.KindTech, sv)
			cr.graph.Link("host:"+host, "tech:"+sv)
		}
	}
	for k := range queryParams(raw) {
		pid := "param:" + canonical(raw) + "?" + k
		cr.graph.UpsertAsset(pid, graph.KindParam, k)
		cr.graph.Link(id, pid)
	}
}

// --- parsing helpers ---

func extractLinks(base, body string) []string {
	bu, err := url.Parse(base)
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range hrefRe.FindAllStringSubmatch(body, -1) {
		raw := strings.TrimSpace(m[1])
		if raw == "" || strings.HasPrefix(strings.ToLower(raw), "javascript:") || strings.HasPrefix(strings.ToLower(raw), "mailto:") || strings.HasPrefix(strings.ToLower(raw), "data:") {
			continue
		}
		ref, err := url.Parse(raw)
		if err != nil {
			continue
		}
		abs := bu.ResolveReference(ref)
		if abs.Scheme == "http" || abs.Scheme == "https" {
			out = append(out, abs.String())
		}
	}
	return out
}

// jsEndpoints discovers endpoints that live only in JavaScript: it scans the
// page's inline scripts and fetches its same-origin external bundles (up to a
// cap, through the scoped client), then extracts in-scope URL/path literals.
// This reaches the hidden API of a single-page app without executing it, so no
// headless browser — and no external dependency — is needed.
func (cr *Crawler) jsEndpoints(ctx context.Context, pageURL, body, scopeHost string, scripts *int) []string {
	bu, err := url.Parse(pageURL)
	if err != nil {
		return nil
	}
	var code []string
	for _, m := range scriptBlockRe.FindAllStringSubmatch(body, -1) {
		attrs, inner := m[1], m[2]
		if sm := srcAttrRe.FindStringSubmatch(attrs); sm != nil {
			ref, err := url.Parse(strings.TrimSpace(sm[1]))
			if err != nil {
				continue
			}
			src := bu.ResolveReference(ref)
			if (src.Scheme != "http" && src.Scheme != "https") || src.Hostname() != scopeHost {
				continue
			}
			if *scripts >= cr.maxScripts {
				continue
			}
			*scripts++
			ex, err := cr.client.Do(ctx, probe.Request{Method: "GET", URL: src.String()}, "crawl:js")
			if err != nil {
				continue
			}
			cr.recordEndpoint(src.String(), ex)
			code = append(code, ex.Response.Body)
		} else if s := strings.TrimSpace(inner); s != "" {
			code = append(code, s)
		}
	}

	seen := map[string]bool{}
	var out []string
	for _, js := range code {
		for _, m := range jsEndpointRe.FindAllStringSubmatch(js, -1) {
			ref, err := url.Parse(m[1])
			if err != nil {
				continue
			}
			abs := bu.ResolveReference(ref)
			if abs.Scheme != "http" && abs.Scheme != "https" {
				continue
			}
			if abs.Hostname() != scopeHost || isAssetPath(abs.Path) {
				continue
			}
			s := abs.String()
			if seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
			if len(out) >= 60 {
				return out
			}
		}
	}
	return out
}

// isAssetPath reports whether a path is a static asset not worth probing.
func isAssetPath(p string) bool {
	p = strings.ToLower(p)
	for _, ext := range []string{".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm", ".pdf"} {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

func extractForms(base, body string) []detect.Form {
	bu, _ := url.Parse(base)
	var out []detect.Form
	for _, raw := range formRe.FindAllString(body, -1) {
		fm := detect.Form{Method: "GET", Action: base}
		if m := actionRe.FindStringSubmatch(raw); m != nil && strings.TrimSpace(m[1]) != "" {
			if ref, err := url.Parse(strings.TrimSpace(m[1])); err == nil && bu != nil {
				fm.Action = bu.ResolveReference(ref).String()
			}
		}
		if m := methodRe.FindStringSubmatch(raw); m != nil {
			fm.Method = strings.ToUpper(strings.TrimSpace(m[1]))
		}
		fieldSeen := map[string]bool{}
		for _, in := range inputRe.FindAllString(raw, -1) {
			if m := nameRe.FindStringSubmatch(in); m != nil {
				name := strings.TrimSpace(m[1])
				if name != "" && !fieldSeen[name] {
					fieldSeen[name] = true
					fm.Fields = append(fm.Fields, name)
				}
			}
		}
		sort.Strings(fm.Fields)
		out = append(out, fm)
	}
	return out
}

func queryParams(raw string) map[string]string {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	q := u.Query()
	if len(q) == 0 {
		return nil
	}
	out := make(map[string]string, len(q))
	for k, v := range q {
		if len(v) > 0 {
			out[k] = v[0]
		} else {
			out[k] = ""
		}
	}
	return out
}

func stripQuery(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// canonical is a stable key for an endpoint: scheme://host/path (no query).
func canonical(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	return u.Scheme + "://" + u.Host + path
}

func normalise(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	u.Fragment = ""
	return u.String()
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func looksHTML(ct string) bool { return strings.Contains(strings.ToLower(ct), "html") }

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
