package engine_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"

	"github.com/ErenYeager1836/provenstrike/internal/detect"
	"github.com/ErenYeager1836/provenstrike/internal/engine"
	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/graph"
	"github.com/ErenYeager1836/provenstrike/internal/ledger"
	"github.com/ErenYeager1836/provenstrike/internal/probe"
	"github.com/ErenYeager1836/provenstrike/internal/scope"
)

// TestEndToEnd drives the whole engine against a vulnerable fixture and asserts
// the high-impact findings are confirmed and recorded in the ledger + graph.
func TestEndToEnd(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<a href="/search?q=1">s</a><a href="/item?id=1">i</a>`)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html>%s</html>", r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/item", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if bytes.ContainsRune([]byte(r.URL.Query().Get("id")), '\'') {
			w.WriteHeader(500)
			fmt.Fprint(w, "You have an error in your SQL syntax")
			return
		}
		fmt.Fprint(w, "ok")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	raw := fmt.Sprintf(`{
      "engagement":{"id":"E2E","authorized_by":"t","statement":"t","expires":"2999-01-01"},
      "targets":[%q],"allow_hosts":[%q],"allow_cidrs":["127.0.0.0/8"],
      "allow_ports":[%s],"rate_per_second":1000,"max_requests":500,"max_depth":2
    }`, srv.URL+"/", u.Hostname(), u.Port())
	p, err := scope.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	l := ledger.New(&buf, nil)
	c := probe.New(p, l, probe.Options{Resolver: func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}})
	g := graph.New()
	eng := engine.New(p, c, l, g, engine.Options{Detectors: detect.Default(), MaxRounds: 4})
	if err := eng.Run(context.Background(), "find web vulns"); err != nil {
		t.Fatal(err)
	}

	fs := eng.Findings()
	types := map[string]finding.Confidence{}
	for _, f := range fs.List() {
		types[f.Type] = f.Confidence
	}
	for _, want := range []string{"reflected-xss", "sqli-error"} {
		if conf, ok := types[want]; !ok {
			t.Errorf("engine missed %s", want)
		} else if conf != finding.Confirmed {
			t.Errorf("%s not confirmed (%s)", want, conf)
		}
	}

	// The ledger must verify and contain the run markers.
	res, err := ledger.Verify(bytes.NewReader(buf.Bytes()), nil)
	if err != nil {
		t.Fatalf("engine wrote an unverifiable ledger: %v", err)
	}
	if res.Kinds["run_start"] != 1 || res.Kinds["run_end"] != 1 {
		t.Errorf("missing run markers: %v", res.Kinds)
	}
	if res.Kinds["finding"] == 0 {
		t.Error("no findings recorded in ledger")
	}

	// The exploration graph must have recorded finding steps.
	snap := g.Snapshot()
	var findingSteps int
	for _, s := range snap.Steps {
		if s.Phase == graph.PhaseFinding {
			findingSteps++
		}
	}
	if findingSteps == 0 {
		t.Error("exploration graph has no finding steps")
	}
}

func TestSafeApproverBlocksTools(t *testing.T) {
	if (engine.ApproveSafe{}).Approve(planTool()) {
		t.Error("safe approver allowed an external tool")
	}
	if !(engine.ApproveSafe{}).Approve(planDetect("security-headers")) {
		t.Error("safe approver blocked a passive detector")
	}
	if (engine.ApproveSafe{}).Approve(planDetect("sqli-error")) {
		t.Error("safe approver allowed the high-impact SQLi detector")
	}
}

func planTool() paction           { return pa(engineActTool, "nmap", "h") }
func planDetect(k string) paction { return pa(engineActDetect, k, "https://x/") }
