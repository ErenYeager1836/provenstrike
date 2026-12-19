package scope

import (
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func goodPolicy() []byte {
	return []byte(`{
      "engagement":{"id":"E1","authorized_by":"me","statement":"ok","expires":"2999-01-01"},
      "targets":["https://app.example.com/"],
      "allow_hosts":["app.example.com","*.example.com"],
      "allow_cidrs":["203.0.113.0/24"],
      "deny_hosts":["secret.example.com"],
      "deny_cidrs":["10.0.0.0/8"],
      "allow_ports":[443],
      "deny_paths":["/logout","/admin/*","/kill*"]
    }`)
}

func TestParseRejectsMissingEngagement(t *testing.T) {
	_, err := Parse([]byte(`{"targets":["https://a.example.com/"],"allow_hosts":["a.example.com"],"allow_ports":[443]}`))
	if err == nil || !strings.Contains(err.Error(), "engagement") {
		t.Fatalf("expected engagement error, got %v", err)
	}
}

func TestParseRejectsExpired(t *testing.T) {
	raw := strings.Replace(string(goodPolicy()), "2999-01-01", "2000-01-01", 1)
	if _, err := Parse([]byte(raw)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expiry error, got %v", err)
	}
}

func TestCheckHostAllowDeny(t *testing.T) {
	p, err := Parse(goodPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.CheckHost("app.example.com"); err != nil {
		t.Errorf("allowed host refused: %v", err)
	}
	if err := p.CheckHost("foo.example.com"); err != nil {
		t.Errorf("wildcard subdomain refused: %v", err)
	}
	if err := p.CheckHost("example.com"); err == nil {
		t.Error("apex should not match *.example.com")
	}
	if err := p.CheckHost("secret.example.com"); err == nil {
		t.Error("deny_hosts not enforced")
	}
	if err := p.CheckHost("evil.com"); err == nil {
		t.Error("unlisted host allowed")
	}
}

func TestCheckURLPortAndPath(t *testing.T) {
	p, _ := Parse(goodPolicy())
	mustURL := func(s string) *url.URL { u, _ := url.Parse(s); return u }
	if err := p.CheckURL(mustURL("https://app.example.com/ok")); err != nil {
		t.Errorf("valid URL refused: %v", err)
	}
	if err := p.CheckURL(mustURL("https://app.example.com:8080/")); err == nil {
		t.Error("port not in allow_ports accepted")
	}
	for _, denied := range []string{"https://app.example.com/logout", "https://app.example.com/admin/x", "https://app.example.com/killnow"} {
		if err := p.CheckURL(mustURL(denied)); err == nil {
			t.Errorf("deny_paths did not block %s", denied)
		}
	}
}

func TestCheckResolvedRebindGuard(t *testing.T) {
	p, _ := Parse(goodPolicy())
	// A permitted public hostname that resolves to a private IP must be refused
	// unless that IP is explicitly in allow_cidrs.
	priv := netip.MustParseAddr("10.1.2.3")
	if err := p.CheckResolved("app.example.com", priv); err == nil {
		t.Error("DNS-rebinding onto a private address was allowed")
	}
	// A public address for an allowed host is fine.
	pub := netip.MustParseAddr("203.0.113.10")
	if err := p.CheckResolved("app.example.com", pub); err != nil {
		t.Errorf("public address for allowed host refused: %v", err)
	}
}

func TestMetadataAlwaysDenied(t *testing.T) {
	p, _ := Parse(goodPolicy())
	meta := netip.MustParseAddr("169.254.169.254")
	if err := p.CheckIP(meta); err == nil || !errors.Is(err, ErrOutOfScope) {
		t.Errorf("cloud metadata IP must be denied, got %v", err)
	}
}

func TestSafeMethodsOnly(t *testing.T) {
	raw := strings.Replace(string(goodPolicy()), `"allow_ports":[443]`, `"allow_ports":[443],"safe_methods_only":true`, 1)
	p, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.CheckMethod("GET"); err != nil {
		t.Errorf("GET refused in safe mode: %v", err)
	}
	if err := p.CheckMethod("DELETE"); err == nil {
		t.Error("DELETE allowed in safe mode")
	}
}

func TestUnknownFieldRejected(t *testing.T) {
	raw := strings.Replace(string(goodPolicy()), `"targets"`, `"oops":1,"targets"`, 1)
	if _, err := Parse([]byte(raw)); err == nil {
		t.Error("unknown field accepted; typos in a policy should be caught")
	}
}

func TestAuthBlockValidation(t *testing.T) {
	base := `{
      "engagement":{"id":"E1","authorized_by":"me","statement":"ok","expires":"2999-01-01"},
      "targets":["https://app.example.com/"],
      "allow_hosts":["app.example.com"],"allow_ports":[443],%s}`

	// Valid auth block parses and is retained.
	good := `"auth":{"login_url":"https://app.example.com/login","fields":{"u":"x"},"authed_url":"https://app.example.com/me","authed_sig":"hi"}`
	p, err := Parse([]byte(strings_Replace(base, good)))
	if err != nil {
		t.Fatalf("valid auth rejected: %v", err)
	}
	if p.Auth == nil || p.Auth.LoginURL == "" {
		t.Fatal("auth block not retained")
	}

	// Missing required fields is rejected.
	bad := `"auth":{"login_url":"https://app.example.com/login"}`
	if _, err := Parse([]byte(strings_Replace(base, bad))); err == nil {
		t.Fatal("auth missing fields/authed_url should be rejected")
	}

	// An out-of-scope auth URL is rejected.
	oos := `"auth":{"login_url":"https://evil.example.org/login","fields":{"u":"x"},"authed_url":"https://app.example.com/me","authed_sig":"hi"}`
	if _, err := Parse([]byte(strings_Replace(base, oos))); err == nil {
		t.Fatal("out-of-scope auth.login_url should be rejected")
	}
}

func strings_Replace(base, auth string) string {
	return strings.Replace(base, "%s", auth, 1)
}
