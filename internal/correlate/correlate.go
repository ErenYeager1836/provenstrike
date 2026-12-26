// Package correlate composes individual findings into attack chains: ordered
// paths in which one confirmed weakness enables another, so the whole reaches
// an impact that no single finding carries alone.
//
// The design keeps provenstrike's central promise intact. A chain never
// introduces a new, unproven claim: every hop in a chain is a finding that was
// already reproduced with a fresh marker and a passing negative control, and
// only findings at Confirmed confidence are eligible. Correlation adds
// interpretation — "these proven facts compose into this attack" — not new
// evidence. The impact a chain names is a consequence of its hops, stated in
// the chain's narrative, never a hop presented as if it, too, had been proven.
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
	RoleEntry      Role = "entry"      // gives the attacker their initial foothold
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
// most severe first. Findings below Confirmed confidence are ignored: a chain
// is only as sound as its weakest hop, so every hop must be proven.
func Correlate(all []finding.Finding) []Chain {
	var confirmed []finding.Finding
	for _, f := range all {
		if f.Confidence == finding.Confirmed {
			confirmed = append(confirmed, f)
		}
	}
	views := groupByHost(confirmed)

	var chains []Chain
	seen := map[string]bool{}
	for _, h := range views {
		for _, r := range rules {
			if c, ok := r(h); ok && !seen[c.ID] {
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

// hostView is the confirmed findings on one host, indexed for the rules.
type hostView struct {
	host   string
	byType map[string][]finding.Finding
}

func (h hostView) first(types ...string) (finding.Finding, bool) {
	for _, t := range types {
		if fs := h.byType[t]; len(fs) > 0 {
			return fs[0], true
		}
	}
	return finding.Finding{}, false
}

// scriptReadableCookie returns an insecure-cookie finding whose missing flags
// include HttpOnly — the precondition for a cookie to be readable from script.
func (h hostView) scriptReadableCookie() (finding.Finding, bool) {
	for _, f := range h.byType["insecure-cookie"] {
		if strings.Contains(f.Title, "HttpOnly") {
			return f, true
		}
	}
	return finding.Finding{}, false
}

func groupByHost(fs []finding.Finding) []hostView {
	m := map[string]map[string][]finding.Finding{}
	var order []string
	for _, f := range fs {
		host := f.Asset
		if host == "" {
			host = hostOf(f.Location)
		}
		if host == "" {
			continue
		}
		if m[host] == nil {
			m[host] = map[string][]finding.Finding{}
			order = append(order, host)
		}
		m[host][f.Type] = append(m[host][f.Type], f)
	}
	sort.Strings(order)
	// Keep each type's findings in a stable order so chain IDs are deterministic.
	for _, byType := range m {
		for _, group := range byType {
			sort.Slice(group, func(i, j int) bool { return group[i].ID < group[j].ID })
		}
	}
	out := make([]hostView, 0, len(order))
	for _, h := range order {
		out = append(out, hostView{host: h, byType: m[h]})
	}
	return out
}

// rule tries to build one chain from a host's findings.
type rule func(hostView) (Chain, bool)

// The rule set is deliberately small and every rule is a textbook composition:
// each fires only when all of its hops are present as confirmed findings on the
// same host, and each names an impact that genuinely exceeds the sum of its
// hops. Breadth here is a trap — an unsound chain is worse than none.
var rules = []rule{xssToAccountTakeover, weakSessionToMassIDOR, sqlInjectionToCredentialStore}

// xssToAccountTakeover: reflected XSS + a session cookie without HttpOnly.
// Script injected through the XSS runs in the authenticated origin and can read
// the session cookie, so a victim's session can be exfiltrated and replayed.
func xssToAccountTakeover(h hostView) (Chain, bool) {
	xss, ok := h.first("reflected-xss")
	if !ok {
		return Chain{}, false
	}
	cookie, ok := h.scriptReadableCookie()
	if !ok {
		return Chain{}, false
	}
	steps := []Step{
		step(xss, RoleEntry, "Attacker-controlled script executes in a victim's browser within this origin."),
		step(cookie, RoleEscalation, "The session cookie is set without HttpOnly, so that script can read it via document.cookie and exfiltrate it."),
	}
	return build("xss-to-account-takeover",
		"Session hijack: reflected XSS reads a script-exposed session cookie",
		h.host,
		"A reflected XSS and a session cookie missing HttpOnly were both confirmed on this host. Neither is account takeover on its own, but together they are: the XSS runs attacker script in the authenticated origin, and the missing HttpOnly flag lets that script read and steal the session cookie.",
		"An attacker can steal a logged-in victim's session and act fully as that user — account takeover — without ever knowing the victim's password.",
		steps), true
}

// weakSessionToMassIDOR: broken object-level authorization + a session-handling
// weakness. The session weakness yields or preserves a foothold session; the
// IDOR then turns that one session into access to every user's objects.
func weakSessionToMassIDOR(h hostView) (Chain, bool) {
	idor, ok := h.first("idor-bola")
	if !ok {
		return Chain{}, false
	}
	sess, ok := h.first("session-fixation", "session-invalidation", "session-in-url")
	if !ok {
		return Chain{}, false
	}
	steps := []Step{
		step(sess, RoleEntry, "The session-handling weakness lets an attacker obtain or hold onto a valid authenticated session."),
		step(idor, RoleEscalation, "With any authenticated session, object identifiers can be walked to read other users' objects — ownership is not enforced."),
	}
	return build("weak-session-to-mass-idor",
		"Mass cross-user data access: weak session handling feeds broken object authorization",
		h.host,
		"Broken object-level authorization and a session-handling weakness were both confirmed on this host. The session weakness gives an attacker a usable session; the IDOR then removes the one barrier that would have kept that session to a single account's data.",
		"A single foothold session becomes bulk data exposure: an attacker can read arbitrary users' objects by enumerating identifiers, across the whole user base.",
		steps), true
}

// sqlInjectionToCredentialStore: SQL injection (classic or through a GraphQL
// argument) on a host that other confirmed findings show is an authenticated,
// multi-user application. The injection reaches the store behind that login.
func sqlInjectionToCredentialStore(h hostView) (Chain, bool) {
	sqli, ok := h.first("sqli-error", "graphql-sqli")
	if !ok {
		return Chain{}, false
	}
	ctxF, ok := h.first("idor-bola", "session-fixation", "session-invalidation", "session-in-url", "insecure-cookie")
	if !ok {
		return Chain{}, false
	}
	steps := []Step{
		step(sqli, RoleEntry, "An injectable query lets an attacker run arbitrary SQL against the application's database."),
		step(ctxF, RoleAmplifier, "Other confirmed findings show this host runs an authenticated, multi-user session — so the database behind it holds credentials and session material."),
	}
	return build("sqli-to-credential-store",
		"Credential-store compromise: SQL injection in an authenticated application",
		h.host,
		"A SQL injection and independent evidence of an authenticated, multi-user session were both confirmed on this host. The injection therefore reaches the credential and session store behind the login, not a throwaway database.",
		"An attacker can read the credential store directly, recover or forge session material, and authenticate as any user — bypassing the login entirely and compromising every account.",
		steps), true
}

func step(f finding.Finding, role Role, narrative string) Step {
	return Step{
		FindingID: f.ID, Type: f.Type, Title: f.Title, Location: f.Location,
		Severity: f.Severity, Role: role, Narrative: narrative,
	}
}

// build assembles a chain, unions the hop evidence, and derives a stable ID.
// Chain severity is Critical: every rule in this package composes to full
// account, tenant, or credential compromise.
func build(ruleID, title, host, rationale, impact string, steps []Step) Chain {
	ids := make([]string, 0, len(steps))
	for _, s := range steps {
		ids = append(ids, s.FindingID)
	}
	sort.Strings(ids)
	sum := sha256.Sum256([]byte(ruleID + "\x00" + strings.Join(ids, "\x00")))
	return Chain{
		ID: hex.EncodeToString(sum[:8]), Rule: ruleID, Title: title,
		Severity: finding.Critical, Asset: host, Rationale: rationale,
		Impact: impact, Steps: steps,
	}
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

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Hostname()
}
