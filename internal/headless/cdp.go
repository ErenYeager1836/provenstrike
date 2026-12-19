package headless

import (
	"encoding/json"
	"fmt"
	"time"
)

// cdpConn speaks the Chrome DevTools Protocol over one page-level WebSocket.
// The flow this package needs is sequential (navigate, wait, evaluate), so
// calls are synchronous: send a command, then read messages until the matching
// id comes back, discarding events in between.
type cdpConn struct {
	ws *wsConn
	id int
}

func newCDP(wsURL string, timeout time.Duration) (*cdpConn, error) {
	ws, err := wsDial(wsURL, timeout)
	if err != nil {
		return nil, err
	}
	return &cdpConn{ws: ws}, nil
}

func (c *cdpConn) close() { _ = c.ws.Close() }

type cdpResult struct {
	ID     int             `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// call sends a command and returns its result, waiting up to timeout.
func (c *cdpConn) call(method string, params map[string]any, timeout time.Duration) (json.RawMessage, error) {
	c.id++
	id := c.id
	body, err := json.Marshal(map[string]any{"id": id, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	c.ws.SetDeadline(time.Now().Add(timeout))
	if err := c.ws.WriteText(body); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("cdp %s: timed out", method)
		}
		raw, err := c.ws.ReadMessage()
		if err != nil {
			return nil, err
		}
		var m cdpResult
		if json.Unmarshal(raw, &m) != nil || m.ID != id {
			continue // an event or an unrelated reply
		}
		if m.Error != nil {
			return nil, fmt.Errorf("cdp %s: %s", method, m.Error.Message)
		}
		return m.Result, nil
	}
}

// navigate loads url and waits until the document is complete (best effort).
func (c *cdpConn) navigate(url string, timeout time.Duration) error {
	if _, err := c.call("Page.navigate", map[string]any{"url": url}, timeout); err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		state, err := c.evalString("document.readyState", 3*time.Second)
		if err == nil && state == "complete" {
			// brief settle for XHR-driven content
			time.Sleep(400 * time.Millisecond)
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return nil // return what rendered even if not fully "complete"
}

// evalString evaluates a JS expression expected to yield a string.
func (c *cdpConn) evalString(expr string, timeout time.Duration) (string, error) {
	res, err := c.call("Runtime.evaluate", map[string]any{
		"expression": expr, "returnByValue": true,
	}, timeout)
	if err != nil {
		return "", err
	}
	var r struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	if err := json.Unmarshal(res, &r); err != nil {
		return "", err
	}
	return r.Result.Value, nil
}

// evalStrings evaluates a JS expression expected to yield an array of strings.
func (c *cdpConn) evalStrings(expr string, timeout time.Duration) ([]string, error) {
	res, err := c.call("Runtime.evaluate", map[string]any{
		"expression": expr, "returnByValue": true,
	}, timeout)
	if err != nil {
		return nil, err
	}
	var r struct {
		Result struct {
			Value []string `json:"value"`
		} `json:"result"`
	}
	if err := json.Unmarshal(res, &r); err != nil {
		return nil, err
	}
	return r.Result.Value, nil
}

// collectLinksJS gathers every absolute URL the rendered DOM references.
const collectLinksJS = `(() => {
  const out = new Set();
  const add = u => { try { out.add(new URL(u, location.href).href); } catch(e){} };
  for (const a of document.querySelectorAll('a[href]')) add(a.href);
  for (const f of document.querySelectorAll('form[action]')) add(f.action);
  for (const e of document.querySelectorAll('[src]')) add(e.src);
  for (const e of document.querySelectorAll('[data-href],[data-url]')) { add(e.getAttribute('data-href')); add(e.getAttribute('data-url')); }
  return Array.from(out);
})()`
