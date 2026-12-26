// Package run assembles a complete scan from a policy file: the evidence
// ledger, the scoped probe client, the dual graph, the detector registry, the
// external-tool runner and the planner (LLM-backed when configured, otherwise
// deterministic). Both the CLI and the web server build runs through here so
// their behaviour is identical.
package run

import (
	"context"
	"os"
	"time"

	"github.com/ErenYeager1836/provenstrike/internal/detect"
	"github.com/ErenYeager1836/provenstrike/internal/engine"
	"github.com/ErenYeager1836/provenstrike/internal/graph"
	"github.com/ErenYeager1836/provenstrike/internal/ledger"
	"github.com/ErenYeager1836/provenstrike/internal/llm"
	"github.com/ErenYeager1836/provenstrike/internal/oob"
	"github.com/ErenYeager1836/provenstrike/internal/plan"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
	"github.com/ErenYeager1836/provenstrike/internal/report"
	"github.com/ErenYeager1836/provenstrike/internal/scope"
	"github.com/ErenYeager1836/provenstrike/internal/tools"
)

// Config controls a run.
type Config struct {
	PolicyFile  string
	Goal        string
	LedgerFile  string
	Version     string
	SafeMode    bool
	UseTools    bool
	Isolate     bool   // run external tools in hardened containers
	Runtime     string // container runtime ("docker"/"podman"/""=auto)
	Network     string // container network mode ("bridge"/"host")
	MaxRounds   int
	InsecureTLS bool
	NoOOB       bool   // disable the out-of-band collaborator (SSRF confirmation)
	Headless    bool   // discover endpoints via a real headless browser (CDP)
	ChromePath  string // override the Chrome/Chromium binary for headless discovery
	TemplateDir string // load declarative detector templates from this directory
	OnEvent     func(engine.Event)
}

// Run holds everything a scan produced.
type Run struct {
	Policy *scope.Policy
	Engine *engine.Engine
	Graph  *graph.Graph
	Ledger *ledger.Ledger
	client *probe.Client
	cfg    Config
}

// Prepare loads the policy and wires an engine. It does not start scanning.
func Prepare(cfg Config) (*Run, error) {
	p, err := scope.Load(cfg.PolicyFile)
	if err != nil {
		return nil, err
	}
	var key []byte
	if k := os.Getenv("PROVENSTRIKE_LEDGER_KEY"); k != "" {
		key = []byte(k)
	}
	if cfg.LedgerFile == "" {
		cfg.LedgerFile = "provenstrike-" + time.Now().Format("20060102-150405") + ".ledger.jsonl"
	}
	led, err := ledger.Create(cfg.LedgerFile, key)
	if err != nil {
		return nil, err
	}
	client := probe.New(p, led, probe.Options{InsecureTLS: cfg.InsecureTLS})
	g := graph.New()

	var planner plan.Planner = plan.Rule{}
	if c, err := llm.FromEnv(); err == nil {
		planner = plan.NewLLM(c)
	}

	var runner *tools.Runner
	var adapters []tools.Adapter
	if cfg.UseTools {
		var iso tools.Isolator = tools.Direct{}
		if cfg.Isolate {
			iso = &tools.Container{Runtime: cfg.Runtime, Network: cfg.Network}
		}
		runner = tools.NewRunnerWithIsolator(p, led, 90*time.Second, iso)
		adapters = tools.Default()
	}
	var approver engine.Approver = engine.ApproveAll{}
	if cfg.SafeMode {
		approver = engine.ApproveSafe{}
	}
	var sink *oob.Sink
	if !cfg.NoOOB {
		sink = oob.New()
	}
	var extra []detect.Detector
	if cfg.TemplateDir != "" {
		extra, err = detect.LoadTemplates(cfg.TemplateDir)
		if err != nil {
			led.Close()
			return nil, err
		}
	}
	eng := engine.New(p, client, led, g, engine.Options{
		Detectors:      detect.Default(),
		Adapters:       adapters,
		Runner:         runner,
		Planner:        planner,
		Approver:       approver,
		MaxRounds:      cfg.MaxRounds,
		OOB:            sink,
		Headless:       cfg.Headless,
		ChromePath:     cfg.ChromePath,
		ExtraDetectors: extra,
		OnEvent:        cfg.OnEvent,
	})
	return &Run{Policy: p, Engine: eng, Graph: g, Ledger: led, client: client, cfg: cfg}, nil
}

// Execute runs the scan to completion.
func (r *Run) Execute(ctx context.Context) error {
	defer r.Ledger.Close()
	return r.Engine.Run(ctx, r.cfg.Goal)
}

// Report builds the report from the finished run.
func (r *Run) Report() report.Report {
	sent, refused := r.client.Stats()
	return report.Build(r.cfg.Version, r.cfg.Goal, r.Policy, r.Ledger.Head(), r.cfg.LedgerFile,
		r.Engine.Findings(), r.Graph.Snapshot(), report.Stats{RequestsSent: sent, RequestsRefused: refused})
}

// PlannerName reports which planner is in use (for the UI/CLI banner).
func (r *Run) PlannerName() string {
	if c, err := llm.FromEnv(); err == nil {
		return "llm:" + c.Name() + "/" + c.Model()
	}
	return "rule-based (offline)"
}

// LedgerFile is where evidence was written.
func (r *Run) LedgerFile() string { return r.cfg.LedgerFile }
