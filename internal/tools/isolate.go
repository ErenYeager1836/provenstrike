package tools

import "os/exec"

// Isolator decides how an external tool's command line is finally assembled.
// Direct runs it on the host; Container wraps it in a locked-down, ephemeral
// container the way ARTEX isolates its per-task workers — read-only root, all
// capabilities dropped, no new privileges, non-root, resource-limited, and no
// host mounts, so a compromised or misbehaving tool cannot touch the operator's
// machine.
type Isolator interface {
	// Name identifies the isolation mode for logs and the ledger.
	Name() string
	// Available reports whether this isolator can run at all right now.
	Available(lookup func(string) (string, error)) bool
	// Wrap turns a tool invocation into the actual (binary, argv) to exec.
	// toolBinary is the tool's own binary name (e.g. "nmap"); image is the
	// container image the adapter advertises for this tool, or "" if none.
	// ok=false means this tool cannot be isolated and must be skipped.
	Wrap(toolName, toolBinary, image string, args []string) (bin string, argv []string, ok bool)
}

// Direct runs tools straight on the host (the default).
type Direct struct{}

func (Direct) Name() string { return "direct" }

func (Direct) Available(func(string) (string, error)) bool { return true }

func (Direct) Wrap(_, toolBinary, _ string, args []string) (string, []string, bool) {
	return toolBinary, args, true
}

// Container runs each tool inside an ephemeral, hardened container.
type Container struct {
	// Runtime is "docker" or "podman"; empty means auto-detect.
	Runtime string
	// Network is the container network mode. Default "bridge" (external
	// targets reachable, host loopback not). Use "host" only for localhost
	// targets, at the cost of isolation from the host network namespace.
	Network string
	// MemoryMB, PidsLimit and CPUs cap the worker. Zero uses safe defaults.
	MemoryMB int
	Pids     int
	CPUs     string
	// Images overrides the per-tool image. Falls back to the adapter's default.
	Images map[string]string

	resolved string
}

func (c *Container) Name() string {
	if c.resolved != "" {
		return "container:" + c.resolved
	}
	if c.Runtime != "" {
		return "container:" + c.Runtime
	}
	return "container"
}

// Available finds a container runtime on PATH and remembers it.
func (c *Container) Available(lookup func(string) (string, error)) bool {
	if lookup == nil {
		lookup = exec.LookPath
	}
	candidates := []string{c.Runtime}
	if c.Runtime == "" {
		candidates = []string{"docker", "podman"}
	}
	for _, rt := range candidates {
		if rt == "" {
			continue
		}
		if _, err := lookup(rt); err == nil {
			c.resolved = rt
			return true
		}
	}
	return false
}

// Wrap builds a hardened `docker run` / `podman run` command. The tool image is
// expected to have the tool as its entrypoint (the common case for the
// published nmap/httpx/nuclei images), so only args are appended.
func (c *Container) Wrap(toolName, _, image string, args []string) (string, []string, bool) {
	if img := c.Images[toolName]; img != "" {
		image = img
	}
	if image == "" {
		return "", nil, false // no image to isolate this tool into
	}
	rt := c.resolved
	if rt == "" {
		rt = c.Runtime
	}
	if rt == "" {
		rt = "docker"
	}
	network := c.Network
	if network == "" {
		network = "bridge"
	}
	mem := c.MemoryMB
	if mem <= 0 {
		mem = 512
	}
	pids := c.Pids
	if pids <= 0 {
		pids = 256
	}
	cpus := c.CPUs
	if cpus == "" {
		cpus = "1"
	}
	run := []string{
		"run", "--rm", "--network", network,
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--user", "10001:10001",
		"--pids-limit", itoa(pids),
		"--memory", itoa(mem) + "m",
		"--cpus", cpus,
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
	}
	run = append(run, image)
	run = append(run, args...)
	return rt, run, true
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// defaultImages are the published images whose entrypoint is the tool.
var defaultImages = map[string]string{
	"nmap":   "instrumentisto/nmap:latest",
	"httpx":  "projectdiscovery/httpx:latest",
	"nuclei": "projectdiscovery/nuclei:latest",
}

// ImageFor returns the configured or default image for a tool.
func (c *Container) ImageFor(tool string) string {
	if img := c.Images[tool]; img != "" {
		return img
	}
	return defaultImages[tool]
}
