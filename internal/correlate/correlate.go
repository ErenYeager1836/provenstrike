// Package correlate composes individual findings into attack chains: ordered
// paths in which one confirmed weakness enables another, so the whole reaches
// an impact that no single finding carries alone.
//
// It works by forward-chaining inference over capabilities. Each confirmed
// finding grants the attacker one or more abstract capabilities (run script in
// the origin, read arbitrary objects, execute SQL, make the server fetch a
// URL, …). A small, curated set of composition rules says which capabilities,
// taken together, yield a new — and usually greater — capability. The engine
// applies those rules to a fixed point; whenever it reaches a terminal
// capability that represents real impact (account takeover, a cross-tenant
// data breach, credential-store compromise, internal-network access, …) it
// reconstructs the chain of confirmed findings that got there.
//
// The design keeps provenstrike's central promise intact. A chain never
// introduces a new, unproven claim: every hop is a finding already reproduced
// with a fresh marker and a passing negative control, and only findings at
// Confirmed confidence are eligible — a chain is only as sound as its weakest
// hop. Inference adds interpretation ("these proven facts compose into this
// attack"), not evidence; the impact a chain names is a stated consequence of
// its hops, never a hop presented as if it, too, had been proven.
//
// Correlation is a pure, deterministic function of the finding set, so the
// chains written to the tamper-evident ledger at the end of a run and the
// chains rendered in the report are always identical.
package correlate

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"

	"github.com/ErenYeager1836/provenstrike/internal/finding"
)

// Role names what a hop does inside a chain.
type Role string

const (
	RoleEntry      Role = "entry"      // the attacker's initial foothold
	RoleEscalation Role = "escalation" // extends the foothold toward the impact
	RoleAmplifier  Role = "amplifier"  // corroborates or widens the blast radius
)

// Step is one hop of a chain: a reference to a confirmed finding plus the part
// it plays in the attack. It never carries a claim of its own — FindingID
// points at the finding (and through it, the ledger evidence) that proves it.
type Step struct {
	FindingID string           `json:"finding_id"`
	Type      string           `json:"type"`
	Title     string           `json:"title"`
	Location  string           `json:"location"`
	Severity  finding.Severity `json:"severity"`
	Role      Role             `json:"role"`
	Narrative string           `json:"narrative"`
}

// Chain is a correlated attack path over confirmed findings.
type Chain struct {
	ID        string           `json:"id"`
	Rule      string           `json:"rule"`
	Title     string           `json:"title"`
	Severity  finding.Severity `json:"severity"`
	Asset     string           `json:"asset"` // host the chain plays out on
	Rationale string           `json:"rationale"`
	Impact    string           `json:"impact"`
	Steps     []Step           `json:"steps"`
	Evidence  []string         `json:"evidence"` // union of hop evidence (ledger hashes)
}

// Correlate returns the attack chains that the confirmed findings support,
// most severe first. Findings below Confirmed confidence are ignored.
func Correlate(all []finding.Finding) []Chain {
	var confirmed []finding.Finding
	for _, f := range all {
		if f.Confidence == finding.Confirmed {
			confirmed = append(confirmed, f)
		}
	}
	var chains []Chain
	seen := map[string]bool{}
	for _, h := range groupByHost(confirmed) {
		for _, c := range solve(h) {
			if !seen[c.ID] {
				seen[c.ID] = true
				chains = append(chains, c)
			}
		}
	}
	sort.Slice(chains, func(i, j int) bool {
		if chains[i].Severity != chains[j].Severity {
			return chains[i].Severity > chains[j].Severity
		}
		if chains[i].Title != chains[j].Title {
			return chains[i].Title < chains[j].Title
		}
		return chains[i].ID < chains[j].ID
	})
	return withEvidence(chains, confirmed)
}

// ---- capabilities ---------------------------------------------------------

// capability is an abstract attacker ability. Primitives are granted directly
// by findings; the rest are derived by composition rules.
type capability string

const (
	capScriptInOrigin  capability = "script-execution-in-origin"
	capCookieReadable  capability = "script-readable-session-cookie"
	capFoothold        capability = "foothold-session"
	capCrossUserRead   capability = "cross-user-object-read"
	capSQLExec         capability = "sql-execution"
	capSSRF            capability = "server-side-request-egress"
	capOpenRedirect    capability = "open-redirect-primitive"
	capFileRead        capability = "local-file-read"
	capSecretMaterial  capability = "secret-material"
	capCrossOriginRead capability = "cross-origin-authenticated-read"
	capTemplateEval    capability = "server-template-evaluation"
	capAuthApp         capability = "authenticated-application" // context only

	// derived (intermediate)
	capSessionTheft capability = "session-theft"
	capDBRead       capability = "database-read"
	capSSRFBypass   capability = "allowlist-bypassed-ssrf"
	capRCE          capability = "remote-code-execution"

	// terminal (reportable impact)
	capAccountTakeover  capability = "account-takeover"
	capTenantBreach     capability = "cross-tenant-data-breach"
	capCredStore        capability = "credential-store-compromise"
	capInternalAccess   capability = "internal-network-access"
	capPhishing         capability = "credential-phishing"
	capCredLeak         capability = "credential-leak"
	capServerCompromise capability = "server-compromise"
	capCrossOriginData  capability = "cross-origin-data-theft"
)

// contextCaps are capabilities that only corroborate (never an entry exploit):
// a finding whose sole contribution is one of these plays the amplifier role.
var contextCaps = map[capability]bool{capAuthApp: true}

// capDesc describes, attacker-side, what a primitive capability grants. Used to
// narrate the finding that provides it.
var capDesc = map[capability]string{
	capScriptInOrigin:  "runs attacker-controlled script in a victim's browser within this origin",
	capCookieReadable:  "leaves the session cookie readable from script (no HttpOnly), so it can be stolen",
	capFoothold:        "lets an attacker obtain or hold onto a valid authenticated session",
	capCrossUserRead:   "returns other users' objects by identifier — object ownership is not enforced",
	capSQLExec:         "runs attacker-controlled SQL against the application's database",
	capSSRF:            "makes the server issue attacker-controlled outbound requests",
	capOpenRedirect:    "redirects users from a trusted URL to an attacker-chosen destination",
	capFileRead:        "reads arbitrary files from the server's filesystem",
	capSecretMaterial:  "discloses secret material (configuration, source, keys, or dotfiles)",
	capCrossOriginRead: "lets a malicious website read this origin's authenticated responses — the CORS policy reflects an arbitrary origin and allows credentials",
	capTemplateEval:    "evaluates attacker-supplied server-side template expressions, the foothold for server-side code execution",
	capAuthApp:         "confirms this host runs an authenticated, multi-user session",
}

// provides returns the capabilities a confirmed finding grants.
func provides(f finding.Finding) []capability {
	switch f.Type {
	case "reflected-xss":
		return []capability{capScriptInOrigin}
	case "insecure-cookie":
		caps := []capability{capAuthApp}
		if strings.Contains(f.Title, "HttpOnly") {
			caps = append(caps, capCookieReadable)
		}
		return caps
	case "session-fixation", "session-invalidation", "session-in-url":
		return []capability{capFoothold, capAuthApp}
	case "idor-bola":
		return []capability{capCrossUserRead, capAuthApp}
	case "sqli-error", "graphql-sqli":
		return []capability{capSQLExec}
	case "ssrf":
		return []capability{capSSRF}
	case "open-redirect":
		return []capability{capOpenRedirect}
	case "path-traversal":
		return []capability{capFileRead}
	case "exposed-file", "secret-exposure":
		return []capability{capSecretMaterial}
	case "ssti":
		return []capability{capTemplateEval}
	case "cors-misconfiguration":
		// Only a credentialed, origin-reflecting policy lets another site read
		// authenticated responses; a reflect-only policy is not a chain primitive.
		if strings.Contains(f.Summary, "credential") {
			return []capability{capCrossOriginRead}
		}
		return nil
	case "jwt-weakness":
		// An unsigned (alg:none) session token is forgeable, so it is a session
		// foothold on an authenticated application, like the session-family findings.
		return []capability{capFoothold, capAuthApp}
	}
	return nil
}

// ---- composition rules ----------------------------------------------------

type compRule struct {
	id        string
	inputs    []capability
	output    capability
	narrative string // how the inputs combine to yield the output
}

// rules are applied in order, to a fixed point. Each is a textbook composition;
// breadth here is a trap, because an unsound chain is worse than none.
var rules = []compRule{
	{"xss-steals-cookie", []capability{capScriptInOrigin, capCookieReadable}, capSessionTheft,
		"the cross-site script reads the HttpOnly-less session cookie and exfiltrates it"},
	{"session-theft-to-ato", []capability{capSessionTheft}, capAccountTakeover,
		"with the victim's session the attacker acts as that user"},
	{"foothold-plus-idor", []capability{capFoothold, capCrossUserRead}, capTenantBreach,
		"the foothold session is used to walk object identifiers and read other users' data"},
	{"sqli-reads-db", []capability{capSQLExec}, capDBRead,
		"the injection is used to read arbitrary rows from the database"},
	{"db-is-credential-store", []capability{capDBRead, capAuthApp}, capCredStore,
		"because the database backs an authenticated application, it holds the credential and session store, which the attacker reads"},
	{"redirect-bypasses-ssrf-filter", []capability{capSSRF, capOpenRedirect}, capSSRFBypass,
		"the open redirect is chained to defeat the SSRF destination allowlist"},
	{"ssrf-reaches-internal", []capability{capSSRFBypass}, capInternalAccess,
		"the filter-bypassed SSRF reaches internal-only network services"},
	{"redirect-enables-phishing", []capability{capOpenRedirect, capAuthApp}, capPhishing,
		"the application's own trusted domain is used to redirect its users to attacker infrastructure"},
	{"file-read-yields-secrets", []capability{capFileRead}, capSecretMaterial,
		"the file read retrieves configuration and secret files"},
	{"secrets-are-credentials", []capability{capSecretMaterial, capAuthApp}, capCredLeak,
		"the disclosed secrets belong to an authenticated application and are likely to include live credentials"},
	{"ssti-yields-rce", []capability{capTemplateEval}, capRCE,
		"the evaluated template expression is escalated to arbitrary code execution on the server"},
	{"rce-reads-files", []capability{capRCE}, capFileRead,
		"the code-execution primitive reads arbitrary files, including application source and configuration"},
	{"rce-is-server-compromise", []capability{capRCE, capAuthApp}, capServerCompromise,
		"code execution on the host behind an authenticated application yields full control of the server and the data it holds"},
	{"cors-reads-authenticated-data", []capability{capCrossOriginRead, capAuthApp}, capCrossOriginData,
		"a malicious origin uses the credentialed CORS policy to read a logged-in victim's authenticated responses from this application"},
}

// terminals are the capabilities worth reporting as an impact, with the chain's
// title, impact statement, and severity.
type terminal struct {
	title    string
	impact   string
	severity finding.Severity
}

var terminals = map[capability]terminal{
	capAccountTakeover: {
		title:    "Account takeover via session hijack",
		severity: finding.Critical,
		impact:   "An attacker can fully impersonate a logged-in victim — account takeover — without ever knowing their password.",
	},
	capTenantBreach: {
		title:    "Cross-tenant data breach",
		severity: finding.Critical,
		impact:   "A single foothold session becomes bulk access to other users' objects across the entire user base.",
	},
	capCredStore: {
		title:    "Credential-store compromise via SQL injection",
		severity: finding.Critical,
		impact:   "An attacker can read the credential and session store behind the login and authenticate as any user, bypassing authentication entirely.",
	},
	capInternalAccess: {
		title:    "Internal-network access via SSRF with an allowlist bypass",
		severity: finding.High,
		impact:   "The open redirect defeats the SSRF destination filter, so the server can be driven to reach internal-only services and cloud metadata endpoints.",
	},
	capPhishing: {
		title:    "Credential phishing from a trusted open redirect",
		severity: finding.High,
		impact:   "The application's own domain redirects victims to attacker infrastructure, lending its credibility to credential or OAuth-token phishing against its users.",
	},
	capCredLeak: {
		title:    "Credential leak from an exposed secret on an authenticated app",
		severity: finding.High,
		impact:   "Secrets disclosed from this authenticated application are likely to include database or session credentials, enabling direct compromise.",
	},
	capServerCompromise: {
		title:    "Server compromise via template injection to code execution",
		severity: finding.Critical,
		impact:   "Server-side template injection is escalated to arbitrary code execution, giving an attacker full control of the application server and all the data it holds.",
	},
	capCrossOriginData: {
		title:    "Cross-origin theft of authenticated data via CORS",
		severity: finding.High,
		impact:   "A malicious website can read this application's authenticated responses in a logged-in victim's browser, exfiltrating their private data across origins.",
	},
}

// ---- solver ---------------------------------------------------------------

// deriv records how a capability was obtained: as a leaf (a finding) or by a
// rule over input capabilities.
type deriv struct {
	rule      string
	findingID string
	inputs    []capability
}

// solve runs the inference for one host and returns its chains.
func solve(h hostView) []Chain {
	have := map[capability]deriv{}
	byID := map[string]finding.Finding{}

	// Seed leaves in a deterministic order.
	for _, f := range h.findings {
		byID[f.ID] = f
		for _, c := range provides(f) {
			if _, ok := have[c]; !ok {
				have[c] = deriv{findingID: f.ID}
			}
		}
	}

	// Forward-chain to a fixed point.
	for changed := true; changed; {
		changed = false
		for _, r := range rules {
			if _, done := have[r.output]; done {
				continue
			}
			if hasAll(have, r.inputs) {
				have[r.output] = deriv{rule: r.id, inputs: r.inputs}
				changed = true
			}
		}
	}

	var out []Chain
	for cap, term := range terminals {
		if _, ok := have[cap]; !ok {
			continue
		}
		if c, ok := buildChain(cap, term, have, byID, h.host); ok {
			out = append(out, c)
		}
	}
	return out
}

func hasAll(have map[capability]deriv, caps []capability) bool {
	for _, c := range caps {
		if _, ok := have[c]; !ok {
			return false
		}
	}
	return true
}

// buildChain reconstructs the chain that reaches a terminal capability: the
// contributing confirmed findings (ordered entry→impact), the composed
// rationale, and the impact. It returns false unless at least two distinct
// findings contribute — a single finding is not a chain.
func buildChain(cap capability, term terminal, have map[capability]deriv, byID map[string]finding.Finding, host string) (Chain, bool) {
	leafDepth := map[string]int{}      // finding ID -> greatest depth at which it contributes
	leafCap := map[string]capability{} // finding ID -> a primitive cap it provided (for narration)
	ruleAt := map[string]int{}         // rule id -> depth of its output cap
	var walk func(c capability, depth int)
	walk = func(c capability, depth int) {
		d := have[c]
		if d.findingID != "" {
			if depth >= leafDepth[d.findingID] {
				leafDepth[d.findingID] = depth
				if _, ok := leafCap[d.findingID]; !ok || !contextCaps[c] {
					leafCap[d.findingID] = c
				}
			}
			return
		}
		ruleAt[d.rule] = depth
		for _, in := range d.inputs {
			walk(in, depth+1)
		}
	}
	walk(cap, 0)

	if len(leafDepth) < 2 {
		return Chain{}, false
	}

	// Order the contributing findings entry→impact. Exploit primitives come
	// before context-only (amplifier) hops so the entry always reads first;
	// within each group, the deepest and most severe reads as the lead.
	type lf struct {
		id    string
		depth int
	}
	var lfs []lf
	for id, d := range leafDepth {
		lfs = append(lfs, lf{id, d})
	}
	sort.Slice(lfs, func(i, j int) bool {
		ci, cj := contextCaps[leafCap[lfs[i].id]], contextCaps[leafCap[lfs[j].id]]
		if ci != cj {
			return !ci // non-context (exploit) hops first
		}
		if lfs[i].depth != lfs[j].depth {
			return lfs[i].depth > lfs[j].depth
		}
		if byID[lfs[i].id].Severity != byID[lfs[j].id].Severity {
			return byID[lfs[i].id].Severity > byID[lfs[j].id].Severity
		}
		return lfs[i].id < lfs[j].id
	})

	var steps []Step
	ids := make([]string, 0, len(lfs))
	entryAssigned := false
	for _, l := range lfs {
		f := byID[l.id]
		pc := leafCap[l.id]
		role := RoleEscalation
		switch {
		case contextCaps[pc]:
			role = RoleAmplifier
		case !entryAssigned:
			role = RoleEntry
			entryAssigned = true
		}
		steps = append(steps, Step{
			FindingID: f.ID, Type: f.Type, Title: f.Title, Location: f.Location,
			Severity: f.Severity, Role: role, Narrative: upperFirst(capDesc[pc]) + ".",
		})
		ids = append(ids, f.ID)
	}

	// Rationale: the rule narratives along the path, entry→impact (deepest
	// output first), prefixed by the confirmed hops.
	type rd struct {
		id    string
		depth int
	}
	var rds []rd
	for id, d := range ruleAt {
		rds = append(rds, rd{id, d})
	}
	sort.Slice(rds, func(i, j int) bool {
		if rds[i].depth != rds[j].depth {
			return rds[i].depth > rds[j].depth
		}
		return rds[i].id < rds[j].id
	})
	byRule := map[string]compRule{}
	for _, r := range rules {
		byRule[r.id] = r
	}
	parts := make([]string, 0, len(rds))
	for _, r := range rds {
		parts = append(parts, byRule[r.id].narrative)
	}
	titles := make([]string, 0, len(steps))
	for _, s := range steps {
		titles = append(titles, s.Title)
	}
	rationale := joinHops(titles) + " were each confirmed on this host. Composed: " +
		upperFirst(strings.Join(parts, "; ")) + "."

	sort.Strings(ids)
	sum := sha256.Sum256([]byte(string(cap) + "\x00" + strings.Join(ids, "\x00")))
	return Chain{
		ID: hex.EncodeToString(sum[:8]), Rule: string(cap), Title: term.title,
		Severity: term.severity, Asset: host, Rationale: rationale,
		Impact: term.impact, Steps: steps,
	}, true
}

// ---- grouping & helpers ---------------------------------------------------

type hostView struct {
	host     string
	findings []finding.Finding
}

func groupByHost(fs []finding.Finding) []hostView {
	m := map[string][]finding.Finding{}
	var order []string
	for _, f := range fs {
		host := f.Asset
		if host == "" {
			host = hostOf(f.Location)
		}
		if host == "" {
			continue
		}
		if _, ok := m[host]; !ok {
			order = append(order, host)
		}
		m[host] = append(m[host], f)
	}
	sort.Strings(order)
	out := make([]hostView, 0, len(order))
	for _, h := range order {
		fs := m[h]
		sort.Slice(fs, func(i, j int) bool { return fs[i].ID < fs[j].ID })
		out = append(out, hostView{host: h, findings: fs})
	}
	return out
}

// withEvidence fills each chain's Evidence with the union of its hops' ledger
// hashes, so a chain points at exactly the evidence that proves its hops.
func withEvidence(chains []Chain, all []finding.Finding) []Chain {
	byID := map[string]finding.Finding{}
	for _, f := range all {
		byID[f.ID] = f
	}
	for i := range chains {
		set := map[string]bool{}
		var ev []string
		for _, s := range chains[i].Steps {
			for _, e := range byID[s.FindingID].Evidence {
				if !set[e] {
					set[e] = true
					ev = append(ev, e)
				}
			}
		}
		sort.Strings(ev)
		chains[i].Evidence = ev
	}
	return chains
}

func joinHops(titles []string) string {
	switch len(titles) {
	case 0:
		return ""
	case 1:
		return titles[0]
	case 2:
		return titles[0] + " and " + titles[1]
	default:
		return strings.Join(titles[:len(titles)-1], ", ") + ", and " + titles[len(titles)-1]
	}
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Hostname()
}
