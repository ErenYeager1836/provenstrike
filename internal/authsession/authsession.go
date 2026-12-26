// Package authsession runs the stateful session checks that the per-endpoint
// detectors cannot: session fixation (the session id is not rotated when
// privilege rises at login) and insufficient logout invalidation (a session
// stays valid server-side after logout). They are stateful and multi-step, so
// they do their own reproduction and controls here rather than through the
// generic replay recipe — but they keep the same rule: a finding is Confirmed
// only when the vulnerable condition reproduces AND a sound control holds (an
// unauthenticated session must not satisfy the auth signal, so we never mistake
// an always-present banner for a live session).
//
// It runs only when the policy carries an auth block, and every request still
// goes through the scoped client.
package authsession

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
	"github.com/ErenYeager1836/provenstrike/internal/scope"
)

// Check runs the configured session checks and returns confirmed findings.
// A nil auth block yields nothing.
func Check(ctx context.Context, c *probe.Client, a *scope.Auth) ([]finding.Finding, error) {
	if a == nil {
		return nil, nil
	}
	var out []finding.Finding

	f, err := checkFixation(ctx, c, a)
	if err != nil {
		return out, err
	}
	if f != nil {
		out = append(out, *f)
	}
	if a.LogoutURL != "" {
		f, err := checkInvalidation(ctx, c, a)
		if err != nil {
			return out, err
		}
		if f != nil {
			out = append(out, *f)
		}
	}
	return out, nil
}

// Login authenticates through the scoped client and returns the session cookie
// as a "name=value" Cookie header value, confirmed against the policy's auth
// signal. ok is false (with no error) when login did not yield an authenticated
// session — the caller then simply scans unauthenticated. It is used by the
// engine to carry a logged-in session across the whole scan.
func Login(ctx context.Context, c *probe.Client, a *scope.Auth) (cookie string, ok bool, err error) {
	if a == nil || a.LoginURL == "" {
		return "", false, nil
	}
	exLogin, err := login(ctx, c, a, "")
	if err != nil {
		return "", false, err
	}
	name, val := sessionNV(a, exLogin)
	if name == "" {
		name = cookieName(a)
	}
	if val == "" {
		return "", false, nil
	}
	ck := nv(name, val)
	if a.AuthedURL == "" || a.AuthedSig == "" {
		return ck, true, nil // no signal to check against; trust the login response
	}
	authed, _, err := authedEx(ctx, c, a, ck)
	if err != nil {
		return "", false, err
	}
	return ck, authed, nil
}

// Authed reports whether the given "name=value" session cookie still
// authenticates against the policy's auth signal. The engine uses it to keep a
// scan's session alive and re-login when it drops.
func Authed(ctx context.Context, c *probe.Client, a *scope.Auth, cookie string) (bool, error) {
	if a == nil || a.AuthedURL == "" || a.AuthedSig == "" {
		return false, nil
	}
	ok, _, err := authedEx(ctx, c, a, cookie)
	return ok, err
}

// --- broken object-level authorization (IDOR / BOLA) ---

// BOLATarget is an object reference discovered while crawling as the first
// identity: a URL and the id value that makes it object-specific.
type BOLATarget struct {
	URL string
	ID  string
}

// CheckBOLA tests broken object-level authorization across two identities. It
// logs in as A and B, then for each object URL that A can fetch it checks
// whether B — a different user — can retrieve A's exact object. The control is
// an unauthenticated request: if that returns the same body the object is
// public, not access-controlled, so nothing is reported. A finding is Confirmed
// only when A's object is object-specific (its body echoes the id), is NOT
// reachable unauthenticated, and is returned byte-for-byte to B, reproduced.
//
// All requests use the "bola:" purpose so the engine's global session is not
// injected — this check drives every cookie explicitly.
func CheckBOLA(ctx context.Context, c *probe.Client, a, b *scope.Auth, targets []BOLATarget) ([]finding.Finding, error) {
	if a == nil || b == nil || len(targets) == 0 {
		return nil, nil
	}
	ckA, okA, err := Login(ctx, c, a)
	if err != nil || !okA || ckA == "" {
		return nil, err
	}
	ckB, okB, err := Login(ctx, c, b)
	if err != nil || !okB || ckB == "" {
		return nil, err
	}
	if ckA == ckB {
		return nil, nil // same session: not two distinct identities
	}

	var out []finding.Finding
	seen := map[string]bool{}
	for _, t := range targets {
		if t.URL == "" || seen[t.URL] {
			continue
		}
		seen[t.URL] = true
		f, err := bolaOne(ctx, c, t, ckA, ckB)
		if err != nil {
			return out, err
		}
		if f != nil {
			out = append(out, *f)
		}
	}
	return out, nil
}

func bolaOne(ctx context.Context, c *probe.Client, t BOLATarget, ckA, ckB string) (*finding.Finding, error) {
	get := func(url, cookie, purpose string) (int, string, string, error) {
		ex, err := c.Do(ctx, probe.Request{Method: "GET", URL: url, Headers: hdr(cookie, "")}, purpose)
		if err != nil {
			return 0, "", "", err
		}
		return ex.Response.Status, ex.Response.Body, ex.ID, nil
	}

	// A fetches its own object. It must be object-specific: a non-trivial body
	// that echoes the id, not a shared dashboard the same for everyone.
	stA, bodyA, exA, err := get(t.URL, ckA, "bola:owner")
	if err != nil {
		return nil, err
	}
	normA := normBody(bodyA)
	if stA != http.StatusOK || len(normA) < 24 || t.ID == "" || !strings.Contains(bodyA, t.ID) {
		return nil, nil
	}

	// Control: unauthenticated. If it returns A's object, the resource is public
	// — not an access-control failure — so this is not a finding.
	stU, bodyU, exU, err := get(t.URL, "", "bola:control-unauth")
	if err != nil {
		return nil, err
	}
	if stU == http.StatusOK && normBody(bodyU) == normA {
		return nil, nil
	}

	// B — a different authenticated user — fetches A's object. BOLA if B gets
	// A's exact object back. Reproduce once to meet the replay bar.
	cross := func() (bool, string, error) {
		st, body, ex, err := get(t.URL, ckB, "bola:cross")
		if err != nil {
			return false, "", err
		}
		return st == http.StatusOK && normBody(body) == normA, ex, nil
	}
	first, exB1, err := cross()
	if err != nil || !first {
		return nil, err
	}
	second, exB2, err := cross()
	if err != nil || !second {
		return nil, err
	}

	cand := finding.Candidate{
		Type: "idor-bola", Title: "Broken object-level authorization (IDOR): another user's object is accessible",
		Severity: finding.High, CWE: "CWE-639", OWASP: "A01:2021",
		Asset: hostOf(t.URL), Location: t.URL,
		Summary:     "An object owned by one authenticated user is returned, byte for byte, to a different authenticated user who makes the same request. The object is access-controlled (an unauthenticated request does not get it), yet ownership is not enforced — any logged-in user can read another user's object by its identifier.",
		Remediation: "Enforce object-level authorization on every request: check that the authenticated principal owns, or is explicitly granted access to, the object named by the identifier. Do not rely on the identifier being unguessable.",
		References:  []string{"https://cwe.mitre.org/data/definitions/639.html", "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"},
		Evidence:    dedup([]string{exA, exU, exB1, exB2}),
	}
	ver := &finding.Verification{
		Method: "cross-identity-replay",
		Note:   "identity B received identity A's exact object (same body) twice; the same request without a session did not, so the object is access-controlled but not owner-scoped",
		At:     time.Now().UTC().Format(time.RFC3339),
	}
	f := cand.Finalize(finding.Confirmed, ver)
	return &f, nil
}

func normBody(s string) string {
	return strings.TrimSpace(s)
}

// --- session fixation ---

func checkFixation(ctx context.Context, c *probe.Client, a *scope.Auth) (*finding.Finding, error) {
	// Discover the session cookie name from a seed request.
	name, _, _, err := seedSession(ctx, c, a)
	if err != nil {
		return nil, err
	}
	if name == "" {
		name = cookieName(a)
	}

	// Soundness control: a random, never-issued session id must NOT look
	// authenticated. If it does, the auth signal is always present and the whole
	// check is unsound — bail rather than report noise.
	ctrl, _, err := authedEx(ctx, c, a, nv(name, randID()))
	if err != nil {
		return nil, err
	}
	if ctrl {
		return nil, nil
	}

	var evidence []string
	fixated := func() (bool, error) {
		_, pre, ex1, err := seedSession(ctx, c, a)
		if err != nil {
			return false, err
		}
		if ex1 != "" {
			evidence = append(evidence, ex1)
		}
		if pre == "" {
			return false, nil // no pre-auth session to fixate
		}
		exLogin, err := login(ctx, c, a, nv(name, pre))
		if err != nil {
			return false, err
		}
		evidence = append(evidence, exLogin.ID)
		_, post := sessionNV(a, exLogin)
		if post != "" && post != pre {
			return false, nil // rotated at login — good
		}
		// Not rotated: is the ORIGINAL pre-auth id now authenticated?
		ok, exChk, err := authedEx(ctx, c, a, nv(name, pre))
		if err != nil {
			return false, err
		}
		evidence = append(evidence, exChk)
		return ok, nil
	}

	first, err := fixated()
	if err != nil || !first {
		return nil, err
	}
	second, err := fixated() // reproduce with a fresh pre-auth session
	if err != nil || !second {
		return nil, err
	}

	cand := finding.Candidate{
		Type: "session-fixation", Title: "Session fixation: session id is not rotated at login",
		Severity: finding.High, CWE: "CWE-384", OWASP: "A07:2021",
		Asset: hostOf(a.LoginURL), Location: a.LoginURL,
		Summary:     "A session identifier issued before authentication stays valid and becomes authenticated after login, without being rotated. An attacker who plants a known session id in a victim's browser can ride the victim's authenticated session.",
		Remediation: "Issue a fresh session identifier on every privilege change, especially at login, and invalidate the pre-authentication session.",
		References:  []string{"https://owasp.org/www-community/attacks/Session_fixation"},
		Evidence:    dedup(evidence),
	}
	ver := &finding.Verification{
		Method: "stateful-session-replay",
		Note:   "pre-authentication session id stayed valid and became authenticated after login, twice; a random session id did not authenticate",
		At:     time.Now().UTC().Format(time.RFC3339),
	}
	f := cand.Finalize(finding.Confirmed, ver)
	return &f, nil
}

// --- logout invalidation ---

func checkInvalidation(ctx context.Context, c *probe.Client, a *scope.Auth) (*finding.Finding, error) {
	// Soundness control: an unauthenticated request must not satisfy the signal.
	noCookie, _, err := authedEx(ctx, c, a, "")
	if err != nil {
		return nil, err
	}
	if noCookie {
		return nil, nil
	}

	var evidence []string
	survives := func() (bool, error) {
		exLogin, err := login(ctx, c, a, "")
		if err != nil {
			return false, err
		}
		evidence = append(evidence, exLogin.ID)
		name, sess := sessionNV(a, exLogin)
		if name == "" {
			name = cookieName(a)
		}
		if sess == "" {
			return false, nil
		}
		ok, exA, err := authedEx(ctx, c, a, nv(name, sess))
		if err != nil {
			return false, err
		}
		evidence = append(evidence, exA)
		if !ok {
			return false, nil // login didn't actually authenticate; inconclusive
		}
		exOut, err := c.Do(ctx, probe.Request{Method: "POST", URL: a.LogoutURL, Headers: hdr(nv(name, sess), "")}, "authsession:logout")
		if err != nil {
			return false, err
		}
		evidence = append(evidence, exOut.ID)
		// Reuse the OLD cookie: still authenticated ⇒ not invalidated server-side.
		still, exR, err := authedEx(ctx, c, a, nv(name, sess))
		if err != nil {
			return false, err
		}
		evidence = append(evidence, exR)
		return still, nil
	}

	first, err := survives()
	if err != nil || !first {
		return nil, err
	}
	second, err := survives()
	if err != nil || !second {
		return nil, err
	}

	cand := finding.Candidate{
		Type: "session-invalidation", Title: "Session not invalidated on logout",
		Severity: finding.Medium, CWE: "CWE-613", OWASP: "A07:2021",
		Asset: hostOf(a.LogoutURL), Location: a.LogoutURL,
		Summary:     "After calling logout, the previous session cookie still authenticates to a protected resource. Logout clears the client cookie but the session is not destroyed server-side, so a stolen or logged session token keeps working.",
		Remediation: "Destroy the server-side session on logout (and on password/email change), not only the client cookie; rotate the identifier and reject the old one.",
		References:  []string{"https://cwe.mitre.org/data/definitions/613.html"},
		Evidence:    dedup(evidence),
	}
	ver := &finding.Verification{
		Method: "stateful-session-replay",
		Note:   "the pre-logout session cookie still authenticated after logout, twice; an unauthenticated request did not",
		At:     time.Now().UTC().Format(time.RFC3339),
	}
	f := cand.Finalize(finding.Confirmed, ver)
	return &f, nil
}

// --- primitives ---

// seedSession GETs the login page (or login URL) with no cookie and returns the
// session cookie name and value it hands out (if any) plus the exchange id.
func seedSession(ctx context.Context, c *probe.Client, a *scope.Auth) (string, string, string, error) {
	seed := a.LoginPageURL
	if seed == "" {
		seed = a.LoginURL
	}
	ex, err := c.Do(ctx, probe.Request{Method: "GET", URL: seed}, "authsession:seed")
	if err != nil {
		return "", "", "", err
	}
	name, val := sessionNV(a, ex)
	return name, val, ex.ID, nil
}

func login(ctx context.Context, c *probe.Client, a *scope.Auth, ck string) (*probe.Exchange, error) {
	method := a.Method
	if method == "" {
		method = "POST"
	}
	ct := a.ContentType
	if ct == "" {
		ct = "application/x-www-form-urlencoded"
	}
	form := url.Values{}
	for k, v := range a.Fields {
		form.Set(k, v)
	}
	return c.Do(ctx, probe.Request{
		Method: method, URL: a.LoginURL, Headers: hdr(ck, ct), Body: form.Encode(),
	}, "authsession:login")
}

func authedEx(ctx context.Context, c *probe.Client, a *scope.Auth, ck string) (bool, string, error) {
	ex, err := c.Do(ctx, probe.Request{Method: "GET", URL: a.AuthedURL, Headers: hdr(ck, "")}, "authsession:check")
	if err != nil {
		return false, "", err
	}
	return strings.Contains(ex.Response.Body, a.AuthedSig), ex.ID, nil
}

// sessionNV extracts the session cookie (name, value) from a response's
// Set-Cookie headers, using the configured name or a session-like heuristic.
func sessionNV(a *scope.Auth, ex *probe.Exchange) (string, string) {
	resp := &http.Response{Header: http.Header(ex.Response.Headers)}
	cookies := resp.Cookies()
	if a.SessionCookie != "" {
		for _, ck := range cookies {
			if ck.Name == a.SessionCookie {
				return ck.Name, ck.Value
			}
		}
		return "", ""
	}
	for _, ck := range cookies {
		if looksSession(ck.Name) {
			return ck.Name, ck.Value
		}
	}
	if len(cookies) > 0 {
		return cookies[0].Name, cookies[0].Value
	}
	return "", ""
}

func looksSession(name string) bool {
	n := strings.ToLower(name)
	for _, k := range []string{"sess", "sid", "phpsessid", "jsessionid", "asp.net_sessionid", "connect.sid", "auth", "token"} {
		if strings.Contains(n, k) {
			return true
		}
	}
	return false
}

func cookieName(a *scope.Auth) string {
	if a.SessionCookie != "" {
		return a.SessionCookie
	}
	return "session"
}

func nv(name, value string) string {
	if value == "" || name == "" {
		return ""
	}
	return name + "=" + value
}

func hdr(ck, contentType string) map[string]string {
	h := map[string]string{}
	if ck != "" {
		h["Cookie"] = ck
	}
	if contentType != "" {
		h["Content-Type"] = contentType
	}
	if len(h) == 0 {
		return nil
	}
	return h
}

func randID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "ps" + hex.EncodeToString(b[:])
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Hostname()
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
