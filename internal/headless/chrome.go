package headless

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// candidateBinaries are the browser executables we try, in order.
var candidateBinaries = []string{
	"chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome", "brave-browser",
}

// Find returns a usable Chrome/Chromium path. If pref is set it is used when it
// exists; otherwise PATH is searched. ok is false when no browser is available,
// in which case the caller skips headless discovery.
func Find(pref string) (path string, ok bool) {
	if pref != "" {
		if _, err := os.Stat(pref); err == nil {
			return pref, true
		}
		if p, err := exec.LookPath(pref); err == nil {
			return p, true
		}
		return "", false
	}
	for _, b := range candidateBinaries {
		if p, err := exec.LookPath(b); err == nil {
			return p, true
		}
	}
	return "", false
}

// chrome is a launched headless browser process.
type chrome struct {
	cmd     *exec.Cmd
	userDir string
	port    string
}

// launch starts headless Chrome with a scoped host resolver so it can only
// reach the hosts the engagement authorises; everything else resolves to an
// unroutable address. Discovery is for finding endpoints — the actual probing
// still goes back through the scoped client.
func launch(ctx context.Context, binary string, scopeHosts []string) (*chrome, error) {
	userDir, err := os.MkdirTemp("", "provenstrike-chrome-")
	if err != nil {
		return nil, err
	}
	rules := resolverRules(scopeHosts)
	args := []string{
		"--headless=new", "--disable-gpu", "--no-sandbox", "--no-first-run",
		"--no-default-browser-check", "--disable-extensions", "--disable-sync",
		"--disable-background-networking", "--metrics-recording-only", "--mute-audio",
		"--remote-debugging-port=0", "--user-data-dir=" + userDir,
	}
	if rules != "" {
		args = append(args, "--host-resolver-rules="+rules)
	}
	args = append(args, "about:blank")

	cmd := exec.CommandContext(ctx, binary, args...)
	if err := cmd.Start(); err != nil {
		os.RemoveAll(userDir)
		return nil, err
	}
	c := &chrome{cmd: cmd, userDir: userDir}

	// Chrome writes the chosen debugging port to DevToolsActivePort once ready.
	portFile := filepath.Join(userDir, "DevToolsActivePort")
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(portFile); err == nil {
			if line, _, ok := strings.Cut(string(b), "\n"); ok {
				c.port = strings.TrimSpace(line)
				return c, nil
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	c.Close()
	return nil, fmt.Errorf("headless: chrome did not become ready")
}

func (c *chrome) Close() {
	if c.cmd != nil && c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
		_ = c.cmd.Wait()
	}
	if c.userDir != "" {
		os.RemoveAll(c.userDir)
	}
}

// newPage opens a fresh tab and returns its id and page-level WebSocket URL.
func (c *chrome) newPage() (id, wsURL string, err error) {
	endpoint := "http://127.0.0.1:" + c.port + "/json/new?url=about:blank"
	// Modern Chrome requires PUT for /json/new; older accepts GET.
	for _, method := range []string{http.MethodPut, http.MethodGet} {
		req, _ := http.NewRequest(method, endpoint, nil)
		resp, e := http.DefaultClient.Do(req)
		if e != nil {
			err = e
			continue
		}
		body := new(bytes.Buffer)
		_, _ = body.ReadFrom(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			err = fmt.Errorf("headless: /json/new %s -> %d", method, resp.StatusCode)
			continue
		}
		var t struct {
			ID                   string `json:"id"`
			WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
		}
		if err = json.Unmarshal(body.Bytes(), &t); err != nil {
			continue
		}
		return t.ID, t.WebSocketDebuggerURL, nil
	}
	return "", "", err
}

func (c *chrome) closePage(id string) {
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+c.port+"/json/close/"+id, nil)
	if resp, err := http.DefaultClient.Do(req); err == nil {
		resp.Body.Close()
	}
}

// Discover launches a headless browser, visits each in-scope seed, and returns
// the absolute URLs the rendered DOM references (restricted to the scope
// hosts). Any failure returns what was gathered so far with the error, never a
// panic: headless discovery is best-effort and additive.
func Discover(ctx context.Context, binary string, seeds, scopeHosts []string, pageTimeout time.Duration) ([]string, error) {
	if pageTimeout <= 0 {
		pageTimeout = 12 * time.Second
	}
	ch, err := launch(ctx, binary, scopeHosts)
	if err != nil {
		return nil, err
	}
	defer ch.Close()

	allow := map[string]bool{}
	for _, h := range scopeHosts {
		allow[strings.ToLower(h)] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, seed := range seeds {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		id, wsURL, err := ch.newPage()
		if err != nil {
			return out, err
		}
		links, err := visit(wsURL, seed, pageTimeout)
		ch.closePage(id)
		if err != nil {
			continue
		}
		for _, l := range links {
			u, err := url.Parse(l)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
				continue
			}
			if len(allow) > 0 && !allow[strings.ToLower(u.Hostname())] {
				continue
			}
			if seen[l] {
				continue
			}
			seen[l] = true
			out = append(out, l)
		}
	}
	return out, nil
}

func visit(wsURL, target string, timeout time.Duration) ([]string, error) {
	cdp, err := newCDP(wsURL, timeout)
	if err != nil {
		return nil, err
	}
	defer cdp.close()
	if err := cdp.navigate(target, timeout); err != nil {
		return nil, err
	}
	return cdp.evalStrings(collectLinksJS, timeout)
}

// resolverRules builds a Chrome --host-resolver-rules value that lets only the
// scope hosts resolve normally and sends everything else to an unroutable
// address, so the browser's own subresource loads stay inside scope.
func resolverRules(scopeHosts []string) string {
	if len(scopeHosts) == 0 {
		return ""
	}
	parts := []string{"MAP * 0.0.0.0"}
	for _, h := range scopeHosts {
		h = strings.TrimSpace(h)
		if h == "" || strings.ContainsAny(h, "*") {
			continue // wildcard hosts can't be excluded precisely; skip
		}
		parts = append(parts, "EXCLUDE "+h)
	}
	if len(parts) == 1 {
		return "" // only wildcards in scope: don't lock the resolver
	}
	return strings.Join(parts, ",")
}
