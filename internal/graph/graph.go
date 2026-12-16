// Package graph holds the two linked graphs that ARTEX-style tools keep: the
// asset graph (what exists about the target) and the exploration graph (what
// the test tried and what it produced). They are linked by anchors: an
// exploration node names the asset node it acted on. Both are in-memory and
// serialise to JSON for the report and the web UI.
package graph

import (
	"sort"
	"sync"
	"time"
)

// AssetKind classifies an asset node.
type AssetKind string

const (
	KindHost     AssetKind = "host"
	KindEndpoint AssetKind = "endpoint"
	KindParam    AssetKind = "param"
	KindForm     AssetKind = "form"
	KindTech     AssetKind = "tech"
	KindService  AssetKind = "service"
)

// Asset is a node in the asset graph.
type Asset struct {
	ID    string            `json:"id"`
	Kind  AssetKind         `json:"kind"`
	Label string            `json:"label"`
	Attrs map[string]string `json:"attrs,omitempty"`
	Edges []string          `json:"edges,omitempty"` // IDs of related assets
}

// Phase is where an exploration node sits in the loop.
type Phase string

const (
	PhasePlan    Phase = "plan"
	PhaseProbe   Phase = "probe"
	PhaseVerify  Phase = "verify"
	PhaseFinding Phase = "finding"
)

// Step is a node in the exploration graph: one thing the engine decided or did.
type Step struct {
	ID       string   `json:"id"`
	Phase    Phase    `json:"phase"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail,omitempty"`
	AssetID  string   `json:"asset_id,omitempty"` // anchor into the asset graph
	Evidence []string `json:"evidence,omitempty"` // ledger hashes
	Outcome  string   `json:"outcome,omitempty"`
	At       string   `json:"at"`
}

// Graph is the combined store.
type Graph struct {
	mu     sync.Mutex
	assets map[string]*Asset
	order  []string
	steps  []Step
	seq    int
}

// New makes an empty graph.
func New() *Graph { return &Graph{assets: map[string]*Asset{}} }

// Snapshot is the JSON-serialisable view used by the report and UI.
type Snapshot struct {
	Assets []Asset `json:"assets"`
	Steps  []Step  `json:"steps"`
}

// UpsertAsset adds or updates an asset by ID and returns it.
func (g *Graph) UpsertAsset(id string, kind AssetKind, label string) *Asset {
	g.mu.Lock()
	defer g.mu.Unlock()
	a, ok := g.assets[id]
	if !ok {
		a = &Asset{ID: id, Kind: kind, Label: label, Attrs: map[string]string{}}
		g.assets[id] = a
		g.order = append(g.order, id)
	}
	if label != "" {
		a.Label = label
	}
	return a
}

// SetAttr sets an attribute on an asset (creating it if needed).
func (g *Graph) SetAttr(id string, kind AssetKind, label, key, val string) {
	a := g.UpsertAsset(id, kind, label)
	g.mu.Lock()
	defer g.mu.Unlock()
	if a.Attrs == nil {
		a.Attrs = map[string]string{}
	}
	a.Attrs[key] = val
}

// Link adds a directed edge from -> to between assets.
func (g *Graph) Link(from, to string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	a, ok := g.assets[from]
	if !ok {
		return
	}
	for _, e := range a.Edges {
		if e == to {
			return
		}
	}
	a.Edges = append(a.Edges, to)
}

// AddStep records an exploration step and returns its ID.
func (g *Graph) AddStep(s Step) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.seq++
	if s.At == "" {
		s.At = time.Now().UTC().Format(time.RFC3339Nano)
	}
	s.ID = "s" + itoa(g.seq)
	g.steps = append(g.steps, s)
	return s.ID
}

// Snapshot returns a stable copy.
func (g *Graph) Snapshot() Snapshot {
	g.mu.Lock()
	defer g.mu.Unlock()
	assets := make([]Asset, 0, len(g.order))
	for _, id := range g.order {
		a := g.assets[id]
		cp := *a
		cp.Edges = append([]string(nil), a.Edges...)
		attrs := make(map[string]string, len(a.Attrs))
		for k, v := range a.Attrs {
			attrs[k] = v
		}
		cp.Attrs = attrs
		assets = append(assets, cp)
	}
	sort.Slice(assets, func(i, j int) bool {
		if assets[i].Kind != assets[j].Kind {
			return assets[i].Kind < assets[j].Kind
		}
		return assets[i].ID < assets[j].ID
	})
	steps := append([]Step(nil), g.steps...)
	return Snapshot{Assets: assets, Steps: steps}
}

// Counts reports how many assets of each kind exist.
func (g *Graph) Counts() map[AssetKind]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	m := map[AssetKind]int{}
	for _, a := range g.assets {
		m[a.Kind]++
	}
	return m
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
