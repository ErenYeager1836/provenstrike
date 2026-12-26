// Package scope loads an engagement policy and decides, for every outbound
// request and every resolved IP address, whether provenstrike may touch it.
//
// The policy is enforced below the HTTP client (at dial time) as well as at
// request time, so redirects, DNS rebinding and hostnames that resolve into
// denied ranges cannot carry a scan outside the authorised scope.
package scope

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"
)

// Engagement records who authorised the test. A policy without one is refused.
type Engagement struct {
	ID           string `json:"id"`
	AuthorizedBy string `json:"authorized_by"`
	Statement    string `json:"statement"`
	Expires      string `json:"expires"` // YYYY-MM-DD, inclusive
}

// Auth optionally describes how to log in, so the session detectors can test
// session fixation and logout invalidation. All of its URLs are still subject
// to scope at request time. It is opt-in: without it, those checks do not run.
type Auth struct {
	LoginURL      string            `json:"login_url"`                // where credentials are submitted
	Method        string            `json:"method,omitempty"`         // default POST
	Fields        map[string]string `json:"fields"`                   // form fields, including credentials
	ContentType   string            `json:"content_type,omitempty"`   // default application/x-www-form-urlencoded
	AuthedURL     string            `json:"authed_url"`               // a URL whose body proves the auth state
	AuthedSig     string            `json:"authed_sig"`               // substring present only when authenticated
	SessionCookie string            `json:"session_cookie,omitempty"` // session cookie name (auto-detected if empty)
	LoginPageURL  string            `json:"login_page_url,omitempty"` // GET first to seed a pre-auth session (fixation)
	LogoutURL     string            `json:"logout_url,omitempty"`     // enables the logout-invalidation check
}

// Policy is the on-disk scope file.
type Policy struct {
	Engagement      Engagement        `json:"engagement"`
	Targets         []string          `json:"targets"`
	AllowHosts      []string          `json:"allow_hosts"`
	AllowCIDRs      []string          `json:"allow_cidrs"`
	DenyHosts       []string          `json:"deny_hosts"`
	DenyCIDRs       []string          `json:"deny_cidrs"`
	AllowPorts      []int             `json:"allow_ports"`
	DenyPaths       []string          `json:"deny_paths"`
	SafeMethodsOnly bool              `json:"safe_methods_only"`
	RatePerSecond   float64           `json:"rate_per_second"`
	MaxRequests     int               `json:"max_requests"`
	MaxDuration     string            `json:"max_duration"`
	MaxDepth        int               `json:"max_depth"`
	Headers         map[string]string `json:"headers"`
	Auth            *Auth             `json:"auth,omitempty"`
	Auth2           *Auth             `json:"auth2,omitempty"` // second identity, enables the IDOR/BOLA check

	allowNets []netip.Prefix
	denyNets  []netip.Prefix
	ports     map[int]bool
	duration  time.Duration
	expires   time.Time
}

// alwaysDenied are ranges that are never in scope unless an allow_cidrs entry
// names them exactly: cloud metadata services and other link-local targets.
var alwaysDenied = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fd00:ec2::/32"),
}

// Load reads and validates a policy file.
func Load(file string) (*Policy, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

// Parse validates a policy from JSON bytes.
func Parse(raw []byte) (*Policy, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("scope: %w", err)
	}
	if err := p.compile(time.Now()); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *Policy) compile(now time.Time) error {
	var problems []string
	e := p.Engagement
	if strings.TrimSpace(e.ID) == "" || strings.TrimSpace(e.AuthorizedBy) == "" || strings.TrimSpace(e.Statement) == "" {
		problems = append(problems, "engagement.id, engagement.authorized_by and engagement.statement are required: provenstrike only runs against systems you are authorised to test")
	}
	if e.Expires == "" {
		problems = append(problems, "engagement.expires is required (YYYY-MM-DD)")
	} else if t, err := time.Parse("2006-01-02", e.Expires); err != nil {
		problems = append(problems, "engagement.expires must be YYYY-MM-DD")
	} else {
		p.expires = t.Add(24*time.Hour - time.Nanosecond)
		if now.After(p.expires) {
			problems = append(problems, fmt.Sprintf("engagement %s expired on %s", e.ID, e.Expires))
		}
	}
	if len(p.Targets) == 0 {
		problems = append(problems, "at least one target is required")
	}
	for _, c := range p.AllowCIDRs {
		pr, err := netip.ParsePrefix(c)
		if err != nil {
			problems = append(problems, fmt.Sprintf("allow_cidrs: %q is not a CIDR", c))
			continue
		}
		p.allowNets = append(p.allowNets, pr.Masked())
	}
	for _, c := range p.DenyCIDRs {
		pr, err := netip.ParsePrefix(c)
		if err != nil {
			problems = append(problems, fmt.Sprintf("deny_cidrs: %q is not a CIDR", c))
			continue
		}
		p.denyNets = append(p.denyNets, pr.Masked())
	}
	p.ports = map[int]bool{}
	for _, port := range p.AllowPorts {
		if port < 1 || port > 65535 {
			problems = append(problems, fmt.Sprintf("allow_ports: %d is not a port", port))
		}
		p.ports[port] = true
	}
	if p.RatePerSecond <= 0 {
		p.RatePerSecond = 5
	}
	if p.MaxRequests <= 0 {
		p.MaxRequests = 2000
	}
	if p.MaxDepth <= 0 {
		p.MaxDepth = 3
	}
	if p.MaxDuration == "" {
		p.duration = 15 * time.Minute
	} else if d, err := time.ParseDuration(p.MaxDuration); err != nil || d <= 0 {
		problems = append(problems, "max_duration must be a positive Go duration such as 15m")
	} else {
		p.duration = d
	}
	for k := range p.Headers {
		if strings.ContainsAny(k, " \r\n:") {
			problems = append(problems, fmt.Sprintf("headers: invalid header name %q", k))
		}
	}
	for _, t := range p.Targets {
		u, err := url.Parse(t)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			problems = append(problems, fmt.Sprintf("target %q must be an absolute http(s) URL", t))
			continue
		}
		if err := p.CheckURL(u); err != nil {
			problems = append(problems, fmt.Sprintf("target %q is outside its own scope: %v", t, err))
		}
	}
	for name, a := range map[string]*Auth{"auth": p.Auth, "auth2": p.Auth2} {
		if a == nil {
			continue
		}
		if strings.TrimSpace(a.LoginURL) == "" {
			problems = append(problems, name+".login_url is required when "+name+" is set")
		}
		if len(a.Fields) == 0 {
			problems = append(problems, name+".fields is required when "+name+" is set (the credentials to submit)")
		}
		if strings.TrimSpace(a.AuthedURL) == "" || strings.TrimSpace(a.AuthedSig) == "" {
			problems = append(problems, name+".authed_url and "+name+".authed_sig are required: they prove whether a session is authenticated")
		}
		for label, raw := range map[string]string{name + ".login_url": a.LoginURL, name + ".authed_url": a.AuthedURL, name + ".login_page_url": a.LoginPageURL, name + ".logout_url": a.LogoutURL} {
			if raw == "" {
				continue
			}
			if u, err := url.Parse(raw); err != nil || u.Host == "" {
				problems = append(problems, fmt.Sprintf("%s must be an absolute http(s) URL", label))
			} else if err := p.CheckURL(u); err != nil {
				problems = append(problems, fmt.Sprintf("%s is outside scope: %v", label, err))
			}
		}
	}
	if p.Auth2 != nil && p.Auth == nil {
		problems = append(problems, "auth2 (second identity for the IDOR/BOLA check) requires auth to be set as the first identity")
	}
	if len(problems) > 0 {
		return errors.New("scope: " + strings.Join(problems, "; "))
	}
	return nil
}

// Duration is the wall-clock budget for a run.
func (p *Policy) Duration() time.Duration { return p.duration }

// ErrOutOfScope is wrapped by every refusal.
var ErrOutOfScope = errors.New("out of scope")

func refuse(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrOutOfScope, fmt.Sprintf(format, a...))
}

// CheckURL decides whether a URL may be requested (before DNS resolution).
func (p *Policy) CheckURL(u *url.URL) error {
	if u.Scheme != "http" && u.Scheme != "https" {
		return refuse("scheme %q", u.Scheme)
	}
	if u.User != nil {
		return refuse("URLs with embedded credentials are not followed")
	}
	host := strings.ToLower(u.Hostname())
	port, err := portOf(u)
	if err != nil {
		return refuse("%v", err)
	}
	if err := p.checkPort(port); err != nil {
		return err
	}
	if err := p.CheckHost(host); err != nil {
		return err
	}
	clean := path.Clean("/" + u.EscapedPath())
	for _, d := range p.DenyPaths {
		if matchPath(d, clean) {
			return refuse("path %s matches deny_paths entry %s", clean, d)
		}
	}
	return nil
}

// CheckMethod enforces safe_methods_only.
func (p *Policy) CheckMethod(m string) error {
	if !p.SafeMethodsOnly {
		return nil
	}
	switch strings.ToUpper(m) {
	case "GET", "HEAD", "OPTIONS":
		return nil
	}
	return refuse("method %s is not allowed when safe_methods_only is set", m)
}

// CheckHost decides on a hostname or IP literal.
func (p *Policy) CheckHost(host string) error {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, d := range p.DenyHosts {
		if matchHost(strings.ToLower(d), host) {
			return refuse("host %s matches deny_hosts entry %s", host, d)
		}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if err := p.CheckIP(ip); err != nil {
			return err
		}
		for _, a := range p.AllowHosts {
			if strings.EqualFold(a, host) {
				return nil
			}
		}
		for _, n := range p.allowNets {
			if n.Contains(ip.Unmap()) {
				return nil
			}
		}
		return refuse("IP %s is not in allow_hosts or allow_cidrs", host)
	}
	for _, a := range p.AllowHosts {
		if matchHost(strings.ToLower(a), host) {
			return nil
		}
	}
	return refuse("host %s is not in allow_hosts", host)
}

// CheckIP decides on a resolved address. It is called at dial time for every
// connection, so a permitted hostname that resolves into a denied range is
// still refused.
func (p *Policy) CheckIP(ip netip.Addr) error {
	ip = ip.Unmap()
	for _, n := range p.denyNets {
		if n.Contains(ip) {
			return refuse("address %s is in deny_cidrs %s", ip, n)
		}
	}
	for _, n := range alwaysDenied {
		if n.Contains(ip) && !p.explicitlyAllowed(n) {
			return refuse("address %s is in the always-denied range %s (cloud metadata / link-local)", ip, n)
		}
	}
	if ip.IsUnspecified() || ip.IsMulticast() {
		return refuse("address %s cannot be a target", ip)
	}
	return nil
}

// CheckResolved is the dial-time decision: the hostname must be allowed and
// the address it resolved to must not be denied. An IP outside allow_cidrs is
// accepted for an allowed hostname, except loopback and private addresses,
// which must be listed in allow_cidrs (or be the literal host) so a public
// hostname cannot be rebound onto internal infrastructure.
func (p *Policy) CheckResolved(host string, ip netip.Addr) error {
	if err := p.CheckHost(host); err != nil {
		return err
	}
	if err := p.CheckIP(ip); err != nil {
		return err
	}
	ip = ip.Unmap()
	if lit, err := netip.ParseAddr(host); err == nil && lit.Unmap() == ip {
		return nil
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		for _, n := range p.allowNets {
			if n.Contains(ip) {
				return nil
			}
		}
		if strings.EqualFold(host, "localhost") && ip.IsLoopback() {
			return nil
		}
		return refuse("host %s resolved to internal address %s, which is not in allow_cidrs (DNS rebinding guard)", host, ip)
	}
	return nil
}

func (p *Policy) checkPort(port int) error {
	if len(p.ports) == 0 {
		if port == 80 || port == 443 {
			return nil
		}
		for _, t := range p.Targets {
			if u, err := url.Parse(t); err == nil {
				if tp, err := portOf(u); err == nil && tp == port {
					return nil
				}
			}
		}
		return refuse("port %d is not a target port and allow_ports is empty", port)
	}
	if !p.ports[port] {
		return refuse("port %d is not in allow_ports", port)
	}
	return nil
}

func (p *Policy) explicitlyAllowed(n netip.Prefix) bool {
	for _, a := range p.allowNets {
		if a == n || (n.Contains(a.Addr()) && a.Bits() >= n.Bits()) {
			return true
		}
	}
	return false
}

func portOf(u *url.URL) (int, error) {
	if s := u.Port(); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 65535 {
			return 0, fmt.Errorf("bad port %q", s)
		}
		return n, nil
	}
	if u.Scheme == "https" {
		return 443, nil
	}
	return 80, nil
}

// matchHost supports exact names and a leading "*." wildcard, which matches
// subdomains only (not the apex).
func matchHost(pattern, host string) bool {
	if strings.HasPrefix(pattern, "*.") {
		return strings.HasSuffix(host, pattern[1:]) && len(host) > len(pattern)-1
	}
	return pattern == host
}

// matchPath matches a deny_paths entry against a cleaned request path:
//   - "/a/b/*" matches the subtree /a/b and anything under /a/b/
//   - "/admin*" matches any path beginning with /admin (prefix glob)
//   - "/exact" matches only /exact
func matchPath(pattern, p string) bool {
	switch {
	case strings.HasSuffix(pattern, "/*"):
		base := strings.TrimSuffix(pattern, "/*")
		return p == base || strings.HasPrefix(p, base+"/")
	case strings.HasSuffix(pattern, "*"):
		return strings.HasPrefix(p, strings.TrimSuffix(pattern, "*"))
	default:
		return path.Clean(pattern) == p
	}
}

// SplitHostPort is a small helper used by the dialer.
func SplitHostPort(addr string) (string, string, error) { return net.SplitHostPort(addr) }
