package tools

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ErenYeager1836/provenstrike/internal/ledger"
)

func TestContainerWrapHardening(t *testing.T) {
	c := &Container{Runtime: "docker"}
	bin, argv, ok := c.Wrap("nmap", "nmap", "instrumentisto/nmap:latest", []string{"-Pn", "host"})
	if !ok {
		t.Fatal("wrap declined a tool with an image")
	}
	if bin != "docker" {
		t.Fatalf("runtime = %q", bin)
	}
	joined := strings.Join(argv, " ")
	for _, must := range []string{"--rm", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges", "--user 10001:10001", "--pids-limit", "--memory 512m", "instrumentisto/nmap:latest"} {
		if !strings.Contains(joined, must) {
			t.Errorf("hardened run missing %q in: %s", must, joined)
		}
	}
	// Tool args must come AFTER the image, never before it.
	img := indexOf(argv, "instrumentisto/nmap:latest")
	host := indexOf(argv, "host")
	if img < 0 || host < 0 || host < img {
		t.Fatalf("tool args not placed after image: %v", argv)
	}
}

func TestContainerWrapNoImageDeclines(t *testing.T) {
	c := &Container{Runtime: "docker"}
	if _, _, ok := c.Wrap("weirdtool", "weirdtool", "", []string{"x"}); ok {
		t.Error("wrap accepted a tool with no image")
	}
}

func TestContainerNetworkDefaultAndOverride(t *testing.T) {
	def := &Container{Runtime: "docker"}
	_, argv, _ := def.Wrap("httpx", "httpx", "projectdiscovery/httpx:latest", nil)
	if !strings.Contains(strings.Join(argv, " "), "--network bridge") {
		t.Error("default network should be bridge")
	}
	host := &Container{Runtime: "docker", Network: "host"}
	_, argv2, _ := host.Wrap("httpx", "httpx", "projectdiscovery/httpx:latest", nil)
	if !strings.Contains(strings.Join(argv2, " "), "--network host") {
		t.Error("network override not honoured")
	}
}

func TestRunnerContainerAvailabilityNeedsRuntimeAndImage(t *testing.T) {
	p := testPolicy(t)
	l := ledger.New(discard{}, nil)
	c := &Container{Runtime: "docker"}
	r := NewRunnerWithIsolator(p, l, time.Second, c)
	// Pretend docker exists.
	r.lookup = func(name string) (string, error) {
		if name == "docker" {
			return "/usr/bin/docker", nil
		}
		return "", errNotFound
	}
	avail := r.Available(Default())
	// All three default tools have images → all available in container mode.
	if len(avail) != 3 {
		t.Fatalf("want 3 available tools in container mode, got %v", avail)
	}

	// With no runtime, nothing is available.
	r.lookup = func(string) (string, error) { return "", errNotFound }
	c.resolved = ""
	if got := r.Available(Default()); len(got) != 0 {
		t.Fatalf("tools available with no runtime: %v", got)
	}
}

func TestRunnerContainerRefusesOutOfScopeBeforeDocker(t *testing.T) {
	p := testPolicy(t)
	l := ledger.New(discard{}, nil)
	c := &Container{Runtime: "docker"}
	r := NewRunnerWithIsolator(p, l, time.Second, c)
	r.lookup = func(name string) (string, error) { return "/usr/bin/docker", nil }
	_, err := r.Run(context.Background(), Nmap{}, "evil.com", "")
	if err == nil {
		t.Fatal("out-of-scope host was not refused in container mode")
	}
}

func indexOf(ss []string, want string) int {
	for i, s := range ss {
		if s == want {
			return i
		}
	}
	return -1
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

var errNotFound = context.Canceled
