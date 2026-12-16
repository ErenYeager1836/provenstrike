// Package tools runs external security tools as workers, the way ARTEX drives
// nmap/httpx/nuclei. The difference is the leash:
//
//   - A tool is run only through a registered Adapter with a fixed argv
//     template. There is no shell, no string interpolation into a command
//     line, and no caller-supplied flags — the engine passes a target, the
//     adapter decides the exact argv.
//   - The target host is checked against the scope policy before the tool
//     runs, so an out-of-scope host is never handed to an external process.
//   - Every invocation (argv, exit code, stdout/stderr, parsed findings) is
//     written to the evidence ledger.
//   - A tool that is not installed is skipped, not an error, so provenstrike
//     runs with whatever subset of tools the host has.
package tools

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"strings"
	"time"

	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/ledger"
	"github.com/ErenYeager1836/provenstrike/internal/scope"
)

// Adapter wraps one external tool.
type Adapter interface {
	// Name is the stable tool key (e.g. "nmap").
	Name() string
	// Binary is the executable looked up on PATH.
	Binary() string
	// Argv returns the exact arguments (after the binary) for a target host.
	// It returns ok=false to decline a target it cannot handle.
	Argv(host, origin string) (args []string, ok bool)
	// Parse converts tool output into candidate findings.
	Parse(host, origin string, stdout, stderr []byte, exit int) []finding.Candidate
}

// Result is the record of one tool run.
type Result struct {
	Tool       string              `json:"tool"`
	Argv       []string            `json:"argv"`
	Exit       int                 `json:"exit"`
	Millis     int64               `json:"millis"`
	Skipped    string              `json:"skipped,omitempty"`
	Isolation  string              `json:"isolation,omitempty"`
	StdoutHash string              `json:"stdout_id,omitempty"`
	Candidates []finding.Candidate `json:"-"`
}

// Runner executes adapters under the policy, recording to the ledger.
type Runner struct {
	policy   *scope.Policy
	ledger   *ledger.Ledger
	timeout  time.Duration
	lookup   func(string) (string, error) // overridable for tests
	isolator Isolator
}

// NewRunner builds a runner that runs tools directly on the host.
func NewRunner(p *scope.Policy, l *ledger.Ledger, timeout time.Duration) *Runner {
	return NewRunnerWithIsolator(p, l, timeout, Direct{})
}

// NewRunnerWithIsolator builds a runner with an explicit isolation mode.
func NewRunnerWithIsolator(p *scope.Policy, l *ledger.Ledger, timeout time.Duration, iso Isolator) *Runner {
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	if iso == nil {
		iso = Direct{}
	}
	return &Runner{policy: p, ledger: l, timeout: timeout, lookup: exec.LookPath, isolator: iso}
}

// Isolation names the current isolation mode.
func (r *Runner) Isolation() string { return r.isolator.Name() }

// imageFor returns the container image for a tool when the isolator is a
// Container, else "".
func (r *Runner) imageFor(tool string) string {
	if c, ok := r.isolator.(*Container); ok {
		return c.ImageFor(tool)
	}
	return ""
}

// Available reports which of the given adapters can actually run under the
// current isolation mode: in Direct mode the tool binary must be on PATH; in
// Container mode the runtime must be present and the tool must have an image.
func (r *Runner) Available(adapters []Adapter) []string {
	var out []string
	if !r.isolator.Available(r.lookup) {
		return nil
	}
	_, container := r.isolator.(*Container)
	for _, a := range adapters {
		if container {
			if r.imageFor(a.Name()) != "" {
				out = append(out, a.Name())
			}
			continue
		}
		if _, err := r.lookup(a.Binary()); err == nil {
			out = append(out, a.Name())
		}
	}
	return out
}

// ErrSkipped means the tool did not run (not installed, or declined target).
var ErrSkipped = errors.New("tool skipped")

// Run executes one adapter against a host within origin. It never returns a
// transport/exec error as fatal: a missing tool yields a Skipped result.
func (r *Runner) Run(ctx context.Context, a Adapter, host, origin string) (*Result, error) {
	res := &Result{Tool: a.Name(), Isolation: r.isolator.Name()}
	if !r.isolator.Available(r.lookup) {
		res.Skipped = r.isolator.Name() + " unavailable"
		_, _ = r.ledger.Append("tool_skipped", map[string]any{"tool": a.Name(), "reason": res.Skipped})
		return res, ErrSkipped
	}
	// Scope first: an out-of-scope host is never handed to a tool or a
	// container, regardless of isolation mode.
	if err := r.policy.CheckHost(host); err != nil {
		res.Skipped = "host out of scope"
		_, _ = r.ledger.Append("tool_refused", map[string]any{"tool": a.Name(), "host": host, "reason": err.Error()})
		return res, err
	}
	args, ok := a.Argv(host, origin)
	if !ok {
		res.Skipped = "adapter declined target"
		return res, ErrSkipped
	}
	bin, argv, ok := r.isolator.Wrap(a.Name(), a.Binary(), r.imageFor(a.Name()), args)
	if !ok {
		res.Skipped = "no image for tool under " + r.isolator.Name()
		_, _ = r.ledger.Append("tool_skipped", map[string]any{"tool": a.Name(), "reason": res.Skipped})
		return res, ErrSkipped
	}
	if _, err := r.lookup(bin); err != nil {
		res.Skipped = bin + " not installed"
		_, _ = r.ledger.Append("tool_skipped", map[string]any{"tool": a.Name(), "reason": res.Skipped})
		return res, ErrSkipped
	}
	res.Argv = append([]string{bin}, argv...)

	cctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, argv...)
	cmd.Env = []string{"PATH=" + safePath(), "HOME=/nonexistent"}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := time.Now()
	runErr := cmd.Run()
	res.Millis = time.Since(start).Milliseconds()
	res.Exit = cmd.ProcessState.ExitCode()

	id, _ := r.ledger.Append("tool_run", map[string]any{
		"tool":      a.Name(),
		"isolation": r.isolator.Name(),
		"argv":      res.Argv,
		"exit":      res.Exit,
		"millis":    res.Millis,
		"stdout":    capOutput(stdout.String()),
		"stderr":    capOutput(stderr.String()),
	})
	res.StdoutHash = id
	res.Candidates = a.Parse(host, origin, stdout.Bytes(), stderr.Bytes(), res.Exit)
	for i := range res.Candidates {
		res.Candidates[i].Evidence = append(res.Candidates[i].Evidence, id)
	}
	if runErr != nil && cctx.Err() == context.DeadlineExceeded {
		res.Skipped = "timed out"
	}
	return res, nil
}

const maxToolOutput = 256 << 10

func capOutput(s string) string {
	if len(s) > maxToolOutput {
		return s[:maxToolOutput] + "\n…[truncated]"
	}
	return s
}

func safePath() string {
	// A conservative PATH so adapters find the tools but inherit nothing odd.
	return "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
}

// Default returns the built-in adapters.
func Default() []Adapter {
	return []Adapter{Nmap{}, Httpx{}, Nuclei{}}
}

func trimLines(b []byte) []string {
	raw := strings.Split(string(b), "\n")
	out := raw[:0]
	for _, l := range raw {
		if s := strings.TrimSpace(l); s != "" {
			out = append(out, s)
		}
	}
	return out
}
