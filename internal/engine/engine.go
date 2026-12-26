// Package engine is the autonomous loop: crawl to discover, plan to prioritise,
// execute detectors and external tools, verify every candidate, and write the
// result into the two graphs and the evidence ledger — repeating until the goal
// is met or a budget runs out. Intrusive actions pass an approval gate first.
package engine

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ErenYeager1836/provenstrike/internal/authsession"
	"github.com/ErenYeager1836/provenstrike/internal/correlate"
	"github.com/ErenYeager1836/provenstrike/internal/crawl"
	"github.com/ErenYeager1836/provenstrike/internal/detect"
	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/graph"
	"github.com/ErenYeager1836/provenstrike/internal/headless"
	"github.com/ErenYeager1836/provenstrike/internal/ledger"
	"github.com/ErenYeager1836/provenstrike/internal/oob"
	"github.com/ErenYeager1836/provenstrike/internal/plan"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
	"github.com/ErenYeager1836/provenstrike/internal/scope"
	"github.com/ErenYeager1836/provenstrike/internal/tools"
	"github.com/ErenYeager1836/provenstrike/internal/verify"
)

// Approver decides whether an intrusive action may run. ApproveAll and
// ApproveNone are provided; a UI supplies an interactive one.
type Approver interface {
	Approve(a plan.Action) bool
}

// ApproveAll allows everything (default for an explicitly authorised run).
type ApproveAll struct{}

func (ApproveAll) Approve(plan.Action) bool { return true }

// ApproveSafe allows passive detectors and crawling, denies external tools and
// the higher-impact active detectors unless the policy opted in.
type ApproveSafe struct{}

func (ApproveSafe) Approve(a plan.Action) bool {
	if a.Kind == plan.ActTool {
		return false
	}
	switch a.Ref {
	case "sqli-error":
		return false
	}
	return true
}

// Event is a progress event emitted during a run (consumed by the CLI and the
// web UI's SSE stream).
type Event struct {
	Time    string `json:"time"`
	Kind    string `json:"kind"` // "phase","action","finding","note","done"
	Message string `json:"message"`
	Detail  string `json:"detail,omitempty"`
}

// Engine runs one scan.
type Engine struct {
	policy    *scope.Policy
	client    *probe.Client
	ledger    *ledger.Ledger
	graph     *graph.Graph
	detectors *detect.Registry
	runner    *tools.Runner
	adapters  []tools.Adapter
	planner   plan.Planner
	approver  Approver
	maxRounds int
	oob       *oob.Sink

	headless   bool
	chromePath string

	authCookie string // active authenticated-scan session ("name=value"), if any

	mu       sync.Mutex
	findings *finding.Set
	events   []Event
	emit     func(Event)
}

// Options configure an engine.
type Options struct {
	Detectors *detect.Registry
	Adapters  []tools.Adapter
	Runner    *tools.Runner
	Planner   plan.Planner
	Approver  Approver
	MaxRounds int
	OnEvent   func(Event)
	// OOB, when non-nil, is an out-of-band collaborator sink. The engine starts
	// it for the run and registers the SSRF detector that uses it.
	OOB *oob.Sink
	// Headless enables optional endpoint discovery through a real headless
	// browser (Chrome/Chromium over CDP), for JavaScript-rendered pages. It is
	// skipped silently when no browser is installed. ChromePath overrides the
	// browser binary that is searched for on PATH.
	Headless   bool
	ChromePath string
	// ExtraDetectors are appended to the registry (for example, detectors loaded
	// from declarative templates).
	ExtraDetectors []detect.Detector
}

// New builds an engine.
func New(p *scope.Policy, c *probe.Client, l *ledger.Ledger, g *graph.Graph, o Options) *Engine {
	if o.Detectors == nil {
		o.Detectors = detect.Default()
	}
	if o.OOB != nil {
		// Register the SSRF detector that calls back to the collaborator sink.
		o.Detectors = detect.NewRegistry(append(o.Detectors.All(), detect.SSRF{Sink: o.OOB})...)
	}
	if len(o.ExtraDetectors) > 0 {
		o.Detectors = detect.NewRegistry(append(o.Detectors.All(), o.ExtraDetectors...)...)
	}
	if o.Planner == nil {
		o.Planner = plan.Rule{}
	}
	if o.Approver == nil {
		o.Approver = ApproveAll{}
	}
	if o.MaxRounds <= 0 {
		o.MaxRounds = 4
	}
	e := &Engine{
		policy: p, client: c, ledger: l, graph: g,
		detectors: o.Detectors, adapters: o.Adapters, runner: o.Runner,
		planner: o.Planner, approver: o.Approver, maxRounds: o.MaxRounds,
		findings: finding.NewSet(), emit: o.OnEvent, oob: o.OOB,
		headless: o.Headless, chromePath: o.ChromePath,
	}
	return e
}

func (e *Engine) event(kind, msg, detail string) {
	ev := Event{Time: time.Now().UTC().Format(time.RFC3339), Kind: kind, Message: msg, Detail: detail}
	e.mu.Lock()
	e.events = append(e.events, ev)
	e.mu.Unlock()
	if e.emit != nil {
		e.emit(ev)
	}
}

// Findings returns the current finding set.
func (e *Engine) Findings() *finding.Set { return e.findings }

// Events returns a copy of the emitted events.
func (e *Engine) Events() []Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]Event(nil), e.events...)
}

// Run executes the loop against the policy's targets with the given goal.
func (e *Engine) Run(ctx context.Context, goal string) error {
	if goal == "" {
		goal = "find and prove web vulnerabilities on the in-scope targets"
	}
	_, _ = e.ledger.Append("run_start", map[string]any{
		"goal":       goal,
		"engagement": e.policy.Engagement,
		"targets":    e.policy.Targets,
		"planner":    e.planner.Name(),
	})
	e.graph.AddStep(graph.Step{Phase: graph.PhasePlan, Title: "run started", Detail: goal})
	e.event("phase", "Scan started", goal)

	// Bring up the out-of-band collaborator so the SSRF detector can confirm
	// callbacks. If it cannot bind, SSRF simply goes unconfirmed.
	if e.oob != nil {
		if err := e.oob.Start(ctx); err != nil {
			e.event("note", "Out-of-band collaborator unavailable", err.Error())
		} else {
			e.event("note", "Out-of-band collaborator listening", e.oob.BaseURL())
		}
	}

	// Authenticated scan: log in before crawling so the crawl and every
	// detector reach the authenticated surface. The session cookie is carried on
	// all probes except the stateful session checks (which manage their own).
	e.authenticate(ctx)

	// Discover.
	cr := crawl.New(e.client, e.graph, e.policy.MaxRequests/2)
	e.event("phase", "Crawling in-scope targets", "")
	discovered := cr.Crawl(ctx, e.policy.Targets, e.policy.MaxDepth)
	byURL := map[string]detect.Target{}
	for _, t := range discovered {
		byURL[t.URL] = t
	}
	e.event("note", fmt.Sprintf("Discovered %d endpoints", len(discovered)), "")

	// Optional: drive a real headless browser to surface endpoints that only
	// appear after a page's JavaScript runs. Discovery is additive and never
	// fatal; the endpoints it finds are re-crawled through the scoped client, so
	// scope and evidence recording are enforced exactly as for the static crawl.
	if e.headless {
		if bin, ok := headless.Find(e.chromePath); ok {
			e.event("phase", "Headless browser discovery", bin)
			hosts := e.scopeHosts()
			extra, err := headless.Discover(ctx, bin, e.policy.Targets, hosts, 0)
			if err != nil {
				e.event("note", "Headless discovery incomplete", err.Error())
			}
			if len(extra) > 0 {
				added := 0
				for _, t := range cr.Crawl(ctx, extra, 1) {
					if _, seen := byURL[t.URL]; !seen {
						byURL[t.URL] = t
						added++
					}
				}
				if added > 0 {
					discovered = discovered[:0]
					for _, t := range byURL {
						discovered = append(discovered, t)
					}
				}
				e.event("note", fmt.Sprintf("Headless browser added %d endpoint(s)", added), "")
			}
		} else {
			e.event("note", "Headless requested but no browser found", "install chromium or pass -chrome")
		}
	}

	done := map[string]bool{}
	var doneList []string
	availTools := e.availableToolNames()

	for round := 0; round < e.maxRounds; round++ {
		if ctx.Err() != nil {
			break
		}
		e.ensureSession(ctx) // keep the authenticated session alive across rounds
		st := e.state(goal, discovered, availTools, doneList)
		if st.RequestsLeft <= 0 {
			e.event("note", "Request budget exhausted", "")
			break
		}
		actions, err := e.planner.Next(ctx, st)
		if err != nil {
			e.event("note", "Planner error; using deterministic order", err.Error())
		}
		if len(actions) == 0 {
			e.event("note", "No further actions proposed", "")
			break
		}
		e.event("phase", fmt.Sprintf("Round %d: %d actions planned", round+1, len(actions)), "")

		progressed := false
		for _, a := range actions {
			if ctx.Err() != nil || e.client.Remaining() <= 0 {
				break
			}
			if done[actionSig(a)] {
				continue
			}
			if !e.approver.Approve(a) {
				e.event("note", "Action declined by approval gate", fmt.Sprintf("%s %s on %s", a.Kind, a.Ref, a.Target))
				done[actionSig(a)] = true
				doneList = append(doneList, actionSig(a))
				continue
			}
			done[actionSig(a)] = true
			doneList = append(doneList, actionSig(a))
			progressed = true
			e.execute(ctx, a, byURL)
		}
		if !progressed {
			break
		}
		// New endpoints may have appeared via tool output in future; re-read.
		discovered = e.refreshTargets(byURL)
	}

	e.runSessionChecks(ctx)
	e.runBOLAChecks(ctx, byURL)
	e.correlateChains()

	e.finish(goal)
	return nil
}

// correlateChains composes the confirmed findings into attack chains and
// records each one in the ledger and the exploration graph, so the chains
// travel with the same tamper-evident evidence as the findings they rest on.
// Correlation is deterministic, so the report later recomputes the identical
// set for display.
func (e *Engine) correlateChains() {
	chains := correlate.Correlate(e.findings.List())
	if len(chains) == 0 {
		return
	}
	e.event("phase", fmt.Sprintf("Correlated %d attack chain(s)", len(chains)), "composing confirmed findings into attack paths")
	for _, c := range chains {
		_, _ = e.ledger.Append("attack_chain", c)
		e.graph.AddStep(graph.Step{
			Phase: graph.PhaseFinding, Title: "chain: " + c.Title,
			Detail: c.Severity.String(), AssetID: "host:" + c.Asset,
			Evidence: c.Evidence, Outcome: "correlated",
		})
		e.event("finding", "Attack chain: "+c.Title, fmt.Sprintf("%s @ %s", c.Severity, c.Asset))
	}
}

// authenticate logs in once (when the policy carries an auth block) and installs
// the session cookie on the client so the whole scan runs authenticated. A
// failed or unauthenticated login is not fatal: the scan proceeds unauthenticated.
func (e *Engine) authenticate(ctx context.Context) {
	if e.policy.Auth == nil || e.policy.Auth.LoginURL == "" {
		return
	}
	ck, ok, err := authsession.Login(ctx, e.client, e.policy.Auth)
	if err != nil {
		e.event("note", "Authenticated scan: login failed", err.Error())
		return
	}
	if !ok {
		e.event("note", "Authenticated scan: login did not authenticate", "scanning unauthenticated")
		return
	}
	e.authCookie = ck
	e.client.SetSessionHeaders(map[string]string{"Cookie": ck})
	e.event("note", "Authenticated scan: logged in", "session carried on all probes")
	_, _ = e.ledger.Append("auth_login", map[string]any{"login_url": e.policy.Auth.LoginURL, "authed_url": e.policy.Auth.AuthedURL})
}

// ensureSession re-logs-in if the authenticated session has dropped, so a scan
// that outlives its session keeps covering the authenticated surface.
func (e *Engine) ensureSession(ctx context.Context) {
	if e.authCookie == "" {
		return
	}
	ok, err := authsession.Authed(ctx, e.client, e.policy.Auth, e.authCookie)
	if err == nil && ok {
		return
	}
	ck, ok, err := authsession.Login(ctx, e.client, e.policy.Auth)
	if err != nil || !ok {
		e.event("note", "Authenticated scan: session lost, re-login failed", "continuing with remaining access")
		return
	}
	e.authCookie = ck
	e.client.SetSessionHeaders(map[string]string{"Cookie": ck})
	e.event("note", "Authenticated scan: re-authenticated", "session had dropped")
	_, _ = e.ledger.Append("auth_relogin", map[string]any{"login_url": e.policy.Auth.LoginURL})
}

// maxBOLATargets bounds how many object URLs the cross-identity check probes
// (each costs a handful of requests).
const maxBOLATargets = 40

// runBOLAChecks runs the two-identity IDOR/BOLA check when the policy carries a
// second identity (auth2). It collects the object URLs that A discovered while
// crawling authenticated, then asks whether B can reach A's objects.
func (e *Engine) runBOLAChecks(ctx context.Context, byURL map[string]detect.Target) {
	if e.policy.Auth == nil || e.policy.Auth2 == nil {
		return
	}
	targets := collectBOLATargets(byURL)
	if len(targets) == 0 {
		return
	}
	if len(targets) > maxBOLATargets {
		targets = targets[:maxBOLATargets]
	}
	e.event("phase", "Testing object-level authorization", fmt.Sprintf("two identities, %d object URLs", len(targets)))
	fs, err := authsession.CheckBOLA(ctx, e.client, e.policy.Auth, e.policy.Auth2, targets)
	if err != nil {
		e.event("note", "IDOR/BOLA check stopped", err.Error())
		return
	}
	for _, f := range fs {
		e.findings.Add(f)
		e.graph.AddStep(graph.Step{Phase: graph.PhaseFinding, Title: f.Title, Detail: f.Severity.String(), AssetID: "endpoint:" + f.Location, Evidence: f.Evidence, Outcome: "confirmed"})
		_, _ = e.ledger.Append("finding", f)
		e.event("finding", f.Title, fmt.Sprintf("%s (%s) @ %s", f.Severity, f.Confidence, f.Location))
	}
}

// collectBOLATargets picks, from the discovered endpoints, URLs that carry an
// object identifier in a query parameter — those are the candidates for a
// cross-identity access-control test. The crawler keeps the query in Params and
// strips it from URL, so the object URL is rebuilt here. The returned id value
// is what makes the object specific, used to confirm the response is object
// content.
func collectBOLATargets(byURL map[string]detect.Target) []authsession.BOLATarget {
	var out []authsession.BOLATarget
	for _, t := range byURL {
		if len(t.Params) == 0 {
			continue
		}
		idVal := ""
		keys := make([]string, 0, len(t.Params))
		for k := range t.Params {
			keys = append(keys, k)
		}
		sort.Strings(keys) // deterministic id pick
		for _, k := range keys {
			if idLikeParam(k, t.Params[k]) {
				idVal = t.Params[k]
				break
			}
		}
		if idVal == "" {
			continue
		}
		q := url.Values{}
		for k, v := range t.Params {
			q.Set(k, v)
		}
		out = append(out, authsession.BOLATarget{URL: t.URL + "?" + q.Encode(), ID: idVal})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URL < out[j].URL })
	return out
}

// idLikeParam reports whether a query parameter looks like an object reference:
// either its name is an id-ish name, or its value is a bare integer or a UUID.
func idLikeParam(name, value string) bool {
	n := strings.ToLower(name)
	switch n {
	case "id", "uid", "uuid", "guid", "user", "userid", "user_id", "account",
		"account_id", "accountid", "order", "order_id", "orderid", "invoice",
		"invoice_id", "doc", "docid", "doc_id", "document", "file", "fileid",
		"file_id", "object", "object_id", "objectid", "record", "ref", "pid",
		"item", "item_id", "itemid", "cart", "cart_id", "msg", "message_id":
		if value != "" {
			return true
		}
	}
	return isIntID(value) || isUUID(value)
}

func isIntID(s string) bool {
	if s == "" || len(s) > 18 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if r != '-' {
				return false
			}
			continue
		}
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

// runSessionChecks runs the stateful auth/session checks when the policy carries
// an auth block, and records any confirmed findings.
func (e *Engine) runSessionChecks(ctx context.Context) {
	if e.policy.Auth == nil {
		return
	}
	e.event("phase", "Testing session handling", "login, fixation and logout invalidation")
	fs, err := authsession.Check(ctx, e.client, e.policy.Auth)
	if err != nil {
		e.event("note", "Session checks stopped", err.Error())
		return
	}
	for _, f := range fs {
		e.findings.Add(f)
		e.graph.AddStep(graph.Step{Phase: graph.PhaseFinding, Title: f.Title, Detail: f.Severity.String(), AssetID: "endpoint:" + f.Location, Evidence: f.Evidence, Outcome: "confirmed"})
		_, _ = e.ledger.Append("finding", f)
		e.event("finding", f.Title, fmt.Sprintf("%s (%s) @ %s", f.Severity, f.Confidence, f.Location))
	}
}

func (e *Engine) execute(ctx context.Context, a plan.Action, byURL map[string]detect.Target) {
	switch a.Kind {
	case plan.ActDetect:
		e.runDetector(ctx, a, byURL)
	case plan.ActTool:
		e.runTool(ctx, a)
	}
}

func (e *Engine) runDetector(ctx context.Context, a plan.Action, byURL map[string]detect.Target) {
	d, ok := e.detectors.Get(a.Ref)
	if !ok {
		return
	}
	t := byURL[a.Target]
	if t.URL == "" {
		t = detect.Target{URL: a.Target, Method: "GET"}
	}
	stepID := e.graph.AddStep(graph.Step{Phase: graph.PhaseProbe, Title: a.Ref, Detail: a.Target, AssetID: "endpoint:" + a.Target})
	cands, err := d.Run(ctx, e.client, t)
	if err != nil {
		e.event("note", "Detector "+a.Ref+" stopped", err.Error())
		return
	}
	e.verifyAll(ctx, cands, stepID)
}

func (e *Engine) runTool(ctx context.Context, a plan.Action) {
	var adapter tools.Adapter
	for _, ad := range e.adapters {
		if ad.Name() == a.Ref {
			adapter = ad
		}
	}
	if adapter == nil || e.runner == nil {
		return
	}
	origin := e.originForHost(a.Target)
	e.event("action", "Running tool "+a.Ref, "host "+a.Target)
	res, err := e.runner.Run(ctx, adapter, a.Target, origin)
	if err != nil || res.Skipped != "" {
		if res != nil && res.Skipped != "" {
			e.event("note", "Tool "+a.Ref+" skipped", res.Skipped)
		}
		return
	}
	stepID := e.graph.AddStep(graph.Step{Phase: graph.PhaseProbe, Title: "tool:" + a.Ref, Detail: a.Target, AssetID: "host:" + a.Target, Evidence: []string{res.StdoutHash}})
	// Tool findings are not replayable by the HTTP verifier; they are recorded
	// as Firm with the tool's raw output as evidence.
	for _, c := range res.Candidates {
		f := c.Finalize(finding.Firm, nil)
		e.findings.Add(f)
		e.graph.AddStep(graph.Step{Phase: graph.PhaseFinding, Title: f.Title, Detail: f.Severity.String(), AssetID: "host:" + a.Target, Evidence: f.Evidence, Outcome: "firm"})
		e.event("finding", f.Title, f.Severity.String()+" ("+f.Confidence.String()+")")
	}
	_ = stepID
}

func (e *Engine) verifyAll(ctx context.Context, cands []finding.Candidate, stepID string) {
	v := verify.New(e.client)
	for _, c := range cands {
		f, confirmed, err := v.Confirm(ctx, c)
		if err != nil {
			e.event("note", "Verification error for "+c.Type, err.Error())
			continue
		}
		if f.ID == "" {
			// Dropped by the negative control.
			e.graph.AddStep(graph.Step{Phase: graph.PhaseVerify, Title: "dropped " + c.Type, Detail: "control triggered or did not reproduce", AssetID: "endpoint:" + c.Location, Outcome: "dropped"})
			e.event("note", "Candidate dropped ("+c.Type+")", "did not survive verification")
			continue
		}
		e.findings.Add(f)
		outcome := "firm"
		if confirmed {
			outcome = "confirmed"
		}
		e.graph.AddStep(graph.Step{Phase: graph.PhaseFinding, Title: f.Title, Detail: f.Severity.String(), AssetID: "endpoint:" + c.Location, Evidence: f.Evidence, Outcome: outcome})
		_, _ = e.ledger.Append("finding", f)
		e.event("finding", f.Title, fmt.Sprintf("%s (%s) @ %s", f.Severity, f.Confidence, f.Location))
	}
}

func (e *Engine) state(goal string, discovered []detect.Target, availTools, done []string) plan.State {
	var targets, withParams, hosts []string
	seenHost := map[string]bool{}
	for _, t := range discovered {
		targets = append(targets, t.URL)
		if len(t.Params) > 0 {
			withParams = append(withParams, t.URL)
		}
		if h := hostOf(t.URL); h != "" && !seenHost[h] {
			seenHost[h] = true
			hosts = append(hosts, h)
		}
	}
	var fnames []string
	for _, f := range e.findings.List() {
		fnames = append(fnames, f.Type+" @ "+f.Location)
	}
	return plan.State{
		Goal: goal, Targets: targets, TargetsWithParams: withParams, Hosts: hosts,
		Detectors: e.detectors.Keys(), Tools: availTools,
		FindingsSoFar: fnames, RequestsLeft: e.client.Remaining(), Done: done,
	}
}

func (e *Engine) refreshTargets(byURL map[string]detect.Target) []detect.Target {
	out := make([]detect.Target, 0, len(byURL))
	for _, t := range byURL {
		out = append(out, t)
	}
	return out
}

func (e *Engine) availableToolNames() []string {
	if e.runner == nil || len(e.adapters) == 0 {
		return nil
	}
	return e.runner.Available(e.adapters)
}

// scopeHosts lists the hostnames the headless browser may reach: the policy's
// allowed hosts plus the hosts of the targets themselves.
func (e *Engine) scopeHosts() []string {
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	for _, h := range e.policy.AllowHosts {
		add(h)
	}
	for _, t := range e.policy.Targets {
		add(hostOf(t))
	}
	return out
}

func (e *Engine) originForHost(host string) string {
	for _, t := range e.policy.Targets {
		if hostOf(t) == host {
			return originOf(t)
		}
	}
	return "https://" + host
}

func (e *Engine) finish(goal string) {
	sent, refused := e.client.Stats()
	head := e.ledger.Head()
	_, _ = e.ledger.Append("run_end", map[string]any{
		"goal":             goal,
		"findings":         e.findings.Counts(),
		"requests_sent":    sent,
		"requests_refused": refused,
		"ledger_head":      head,
	})
	e.graph.AddStep(graph.Step{Phase: graph.PhasePlan, Title: "run complete", Detail: e.findings.String()})
	e.event("done", "Scan complete: "+e.findings.String(), fmt.Sprintf("%d requests sent, %d refused", sent, refused))
}

func actionSig(a plan.Action) string { return string(a.Kind) + "|" + a.Ref + "|" + a.Target }
