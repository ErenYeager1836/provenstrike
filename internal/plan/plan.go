// Package plan decides what provenstrike does next. The planner is given the
// current state (what has been discovered, what has been run, what is left in
// the budget) and returns an ordered list of Actions drawn ONLY from a fixed
// menu. An LLM, when configured, reorders and prioritises that menu; without
// one, a deterministic policy does. Either way the LLM can never invent an
// action outside the menu, so it cannot escape scope.
package plan

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/ErenYeager1836/provenstrike/internal/llm"
)

// ActionKind is the type of a planned action.
type ActionKind string

const (
	ActCrawl  ActionKind = "crawl"  // expand the asset graph from a seed
	ActDetect ActionKind = "detect" // run a detector against a target
	ActTool   ActionKind = "tool"   // run an external tool against a host
)

// Action is one unit of work the engine can execute.
type Action struct {
	Kind   ActionKind `json:"kind"`
	Ref    string     `json:"ref"`    // detector key, tool name, or "" for crawl
	Target string     `json:"target"` // URL or host the action applies to
	Reason string     `json:"reason,omitempty"`
}

// State is the planner's view of the world.
type State struct {
	Goal              string   `json:"goal"`
	Targets           []string `json:"discovered_targets"`
	TargetsWithParams []string `json:"targets_with_params"`
	Hosts             []string `json:"hosts"`
	Detectors         []string `json:"available_detectors"`
	Tools             []string `json:"available_tools"`
	FindingsSoFar     []string `json:"findings_so_far"`
	RequestsLeft      int      `json:"requests_left"`
	Done              []string `json:"-"` // action signatures already executed
}

// Planner proposes actions.
type Planner interface {
	Next(ctx context.Context, s State) ([]Action, error)
	Name() string
}

// Rule is the deterministic planner. It is the default and the fallback when an
// LLM errors, and it defines the canonical "menu" the LLM is asked to reorder.
type Rule struct{}

func (Rule) Name() string { return "rule-based" }

// Next proposes every sensible action for the current state, deduplicated
// against what has already run, in a fixed priority order.
func (Rule) Next(_ context.Context, s State) ([]Action, error) {
	done := map[string]bool{}
	for _, d := range s.Done {
		done[d] = true
	}
	var acts []Action
	add := func(a Action) {
		if !done[sig(a)] {
			acts = append(acts, a)
		}
	}
	withParams := map[string]bool{}
	for _, t := range s.TargetsWithParams {
		withParams[t] = true
	}
	// Detectors on each target: parameter-hungry detectors only where there are
	// params; passive/active-origin detectors everywhere.
	paramDetectors := map[string]bool{
		"reflected-xss": true, "sqli-error": true, "open-redirect": true,
		"path-traversal": true, "ssti": true, "crlf-injection": true,
		"ssrf": true, "session-in-url": true,
	}
	for _, t := range s.Targets {
		for _, d := range s.Detectors {
			if paramDetectors[d] && !withParams[t] {
				continue
			}
			add(Action{Kind: ActDetect, Ref: d, Target: t, Reason: "check " + d + " on discovered endpoint"})
		}
	}
	// External tools per host.
	for _, h := range s.Hosts {
		for _, tool := range s.Tools {
			add(Action{Kind: ActTool, Ref: tool, Target: h, Reason: "run " + tool + " against host"})
		}
	}
	return acts, nil
}

// LLM wraps a deterministic Rule planner with an LLM that re-ranks its menu and
// adds short rationale. It never executes the LLM's output blindly: any action
// the LLM returns that is not in the Rule menu is discarded.
type LLM struct {
	client llm.Client
	rule   Rule
}

// NewLLM builds an LLM-backed planner.
func NewLLM(c llm.Client) *LLM { return &LLM{client: c} }

func (p *LLM) Name() string { return "llm:" + p.client.Name() + "/" + p.client.Model() }

const plannerSystem = `You are the planning component of provenstrike, an authorised, scope-bound web
penetration-testing tool. You are given the current state of a test and a menu
of candidate actions. Your ONLY job is to return a JSON array of the actions
from the menu that should run next, most valuable first. You may drop actions
that are redundant or low-value. You MUST NOT invent actions, targets, tools or
detectors that are not in the menu. You never execute anything yourself. Reply
with ONLY a JSON array of objects {"kind","ref","target","reason"}.`

// Next asks the Rule planner for the legal menu, has the LLM re-rank it, and
// intersects the result back with the menu so nothing outside scope survives.
func (p *LLM) Next(ctx context.Context, s State) ([]Action, error) {
	menu, _ := p.rule.Next(ctx, s)
	if len(menu) <= 1 {
		return menu, nil
	}
	legal := map[string]Action{}
	for _, a := range menu {
		legal[sig(a)] = a
	}
	stateJSON, _ := json.MarshalIndent(s, "", "  ")
	menuJSON, _ := json.Marshal(menu)
	user := fmt.Sprintf("Current state:\n%s\n\nMenu of legal actions:\n%s\n\nReturn the prioritised JSON array.", stateJSON, menuJSON)

	out, err := p.client.Complete(ctx, plannerSystem, []llm.Message{{Role: "user", Content: user}})
	if err != nil {
		return menu, nil // fall back to the deterministic order
	}
	var proposed []Action
	if err := json.Unmarshal([]byte(extractJSONArray(out)), &proposed); err != nil {
		return menu, nil
	}
	var ranked []Action
	used := map[string]bool{}
	for _, a := range proposed {
		key := sig(a)
		if orig, ok := legal[key]; ok && !used[key] {
			used[key] = true
			if a.Reason != "" {
				orig.Reason = a.Reason
			}
			ranked = append(ranked, orig)
		}
	}
	// Append any legal action the LLM omitted, so coverage never shrinks.
	for _, a := range menu {
		if !used[sig(a)] {
			ranked = append(ranked, a)
		}
	}
	return ranked, nil
}

func sig(a Action) string { return string(a.Kind) + "|" + a.Ref + "|" + a.Target }

// extractJSONArray pulls the first [...] block out of an LLM reply that may be
// wrapped in prose or a code fence.
func extractJSONArray(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "["); i >= 0 {
		if j := strings.LastIndex(s, "]"); j > i {
			return s[i : j+1]
		}
	}
	return "[]"
}

// Sort stabilises an action slice for deterministic tests.
func Sort(a []Action) { sort.SliceStable(a, func(i, j int) bool { return sig(a[i]) < sig(a[j]) }) }
