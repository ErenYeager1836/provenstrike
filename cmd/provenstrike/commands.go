package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ErenYeager1836/provenstrike/internal/attest"
	"github.com/ErenYeager1836/provenstrike/internal/engine"
	"github.com/ErenYeager1836/provenstrike/internal/finding"
	"github.com/ErenYeager1836/provenstrike/internal/ledger"
	"github.com/ErenYeager1836/provenstrike/internal/proxy"
	"github.com/ErenYeager1836/provenstrike/internal/report"
	"github.com/ErenYeager1836/provenstrike/internal/run"
	"github.com/ErenYeager1836/provenstrike/internal/scope"
	"github.com/ErenYeager1836/provenstrike/internal/server"
	"github.com/ErenYeager1836/provenstrike/internal/store"
)

func ledgerKey() []byte {
	if k := os.Getenv("PROVENSTRIKE_LEDGER_KEY"); k != "" {
		return []byte(k)
	}
	return nil
}

func cmdScan(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	policy := fs.String("policy", "", "engagement policy file (required)")
	goal := fs.String("goal", "", "natural-language goal for the planner")
	format := fs.String("format", "text", "text|json|md|sarif|html")
	out := fs.String("out", "", "write the report to this file instead of stdout")
	ledgerFile := fs.String("ledger", "", "evidence ledger path (default: timestamped)")
	useTools := fs.Bool("tools", false, "run external tools (nmap/httpx/nuclei) if installed")
	isolate := fs.Bool("isolate", false, "run external tools in hardened containers (needs docker/podman)")
	runtime := fs.String("runtime", "", "container runtime for -isolate (docker|podman; default auto)")
	network := fs.String("network", "", "container network mode for -isolate (bridge|host; default bridge)")
	safe := fs.Bool("safe", false, "safe mode: skip external tools and higher-impact active checks")
	rounds := fs.Int("rounds", 4, "maximum planning rounds")
	insecure := fs.Bool("insecure", false, "skip TLS certificate verification (lab targets)")
	noOOB := fs.Bool("no-oob", false, "disable the out-of-band collaborator used to confirm SSRF")
	headless := fs.Bool("headless", false, "discover JS-rendered endpoints with a real headless browser (Chrome/Chromium over CDP); skipped if none is installed")
	chromePath := fs.String("chrome", "", "path to the Chrome/Chromium binary for -headless (default: search PATH)")
	templates := fs.String("templates", "", "load declarative detector templates (*.json) from this directory")
	storeDir := fs.String("store", ".provenstrike/history", "directory for run history (for diffing); empty to disable")
	failOn := fs.String("fail-on", "", "exit non-zero if a confirmed finding reaches this severity (low|medium|high|critical)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *policy == "" {
		return fmt.Errorf("-policy is required (see `provenstrike init`)")
	}

	quiet := *format != "text" && *out == ""
	onEvent := func(ev engine.Event) {
		if quiet {
			return
		}
		line := fmt.Sprintf("[%-7s] %s", ev.Kind, ev.Message)
		if ev.Detail != "" {
			line += " — " + ev.Detail
		}
		fmt.Fprintln(os.Stderr, line)
	}

	r, err := run.Prepare(run.Config{
		PolicyFile: *policy, Goal: *goal, LedgerFile: *ledgerFile, Version: version,
		SafeMode: *safe, UseTools: *useTools, Isolate: *isolate, Runtime: *runtime, Network: *network,
		MaxRounds: *rounds, InsecureTLS: *insecure, NoOOB: *noOOB,
		Headless: *headless, ChromePath: *chromePath, TemplateDir: *templates, OnEvent: onEvent,
	})
	if err != nil {
		return err
	}
	if !quiet {
		fmt.Fprintf(os.Stderr, "provenstrike %s — engagement %s, planner %s\n", version, r.Policy.Engagement.ID, r.PlannerName())
	}
	if err := r.Execute(ctx); err != nil {
		return err
	}
	rep := r.Report()

	w := os.Stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	switch *format {
	case "json":
		if err := rep.JSON(w); err != nil {
			return err
		}
	case "md", "markdown":
		if err := rep.Markdown(w); err != nil {
			return err
		}
	case "sarif":
		if err := rep.SARIF(w); err != nil {
			return err
		}
	case "html":
		if err := rep.HTML(w); err != nil {
			return err
		}
	default:
		printText(rep)
	}
	if *out != "" {
		fmt.Fprintf(os.Stderr, "report written to %s\n", *out)
	}
	fmt.Fprintf(os.Stderr, "evidence ledger: %s (head %s)\n", r.LedgerFile(), rep.LedgerHead)

	if *storeDir != "" {
		if err := persistAndDiff(*storeDir, rep); err != nil {
			fmt.Fprintf(os.Stderr, "run history: %v\n", err)
		}
	}

	if *failOn != "" {
		threshold, ok := finding.ParseSeverity(*failOn)
		if !ok {
			return fmt.Errorf("invalid -fail-on severity %q", *failOn)
		}
		if r.Engine.Findings().Highest() >= threshold {
			return fmt.Errorf("confirmed findings at or above %s severity", threshold)
		}
	}
	return nil
}

func printText(rep report.Report) {
	fmt.Printf("\nprovenstrike %s — engagement %s\n", rep.Version, rep.Engagement.ID)
	fmt.Printf("targets: %s\n", strings.Join(rep.Targets, ", "))
	fmt.Printf("evidence ledger head: %s\n\n", rep.LedgerHead)
	fmt.Printf("EXECUTIVE SUMMARY: %s\n\n", rep.Executive())
	order := []string{"critical", "high", "medium", "low", "info"}
	parts := make([]string, 0, len(order))
	for _, s := range order {
		parts = append(parts, fmt.Sprintf("%s=%d", s, rep.Counts[s]))
	}
	fmt.Printf("summary: %s\n", strings.Join(parts, " "))
	fmt.Printf("requests: %d sent, %d refused by scope\n\n", rep.Stats.RequestsSent, rep.Stats.RequestsRefused)
	if len(rep.Chains) > 0 {
		fmt.Printf("attack chains (%d): confirmed findings that compose into a larger attack\n", len(rep.Chains))
		for i, c := range rep.Chains {
			fmt.Printf("  C%d. [%s] %s  @ %s\n", i+1, strings.ToUpper(c.Severity.String()), c.Title, c.Asset)
			for _, s := range c.Steps {
				fmt.Printf("      -> %s (%s)\n", s.Title, s.Role)
			}
		}
		fmt.Println()
	}
	if len(rep.Findings) == 0 {
		fmt.Println("no findings.")
		return
	}
	for i, f := range rep.Findings {
		mark := f.Confidence.String()
		if f.Verify != nil {
			mark = "CONFIRMED by replay"
		}
		fmt.Printf("%d. [%s] %s  (%s)\n", i+1, strings.ToUpper(f.Severity.String()), f.Title, mark)
		loc := f.Location
		if f.Param != "" {
			loc += "  param=" + f.Param
		}
		fmt.Printf("   %s\n", loc)
		if f.CWE != "" {
			fmt.Printf("   %s", f.CWE)
			if f.OWASP != "" {
				fmt.Printf("  OWASP %s", f.OWASP)
			}
			fmt.Println()
		}
		fmt.Printf("   %s\n\n", f.Summary)
	}
}

func cmdServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	policy := fs.String("policy", "", "engagement policy file (required)")
	goal := fs.String("goal", "", "natural-language goal for the planner")
	addr := fs.String("addr", "127.0.0.1:8787", "listen address")
	useTools := fs.Bool("tools", false, "run external tools (nmap/httpx/nuclei) if installed")
	isolate := fs.Bool("isolate", false, "run external tools in hardened containers")
	runtime := fs.String("runtime", "", "container runtime for -isolate")
	network := fs.String("network", "", "container network mode for -isolate")
	safe := fs.Bool("safe", false, "safe mode")
	rounds := fs.Int("rounds", 4, "maximum planning rounds")
	insecure := fs.Bool("insecure", false, "skip TLS certificate verification (lab targets)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *policy == "" {
		return fmt.Errorf("-policy is required")
	}
	srv := server.New(run.Config{
		PolicyFile: *policy, Goal: *goal, Version: version,
		SafeMode: *safe, UseTools: *useTools, Isolate: *isolate, Runtime: *runtime, Network: *network,
		MaxRounds: *rounds, InsecureTLS: *insecure,
	})
	fmt.Fprintf(os.Stderr, "provenstrike console on http://%s — scan starts automatically\n", *addr)
	return srv.ListenAndServe(ctx, *addr)
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	ledgerFile := fs.String("ledger", "", "evidence ledger file (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *ledgerFile == "" {
		return fmt.Errorf("-ledger is required")
	}
	f, err := os.Open(*ledgerFile)
	if err != nil {
		return err
	}
	defer f.Close()
	var key []byte
	if k := os.Getenv("PROVENSTRIKE_LEDGER_KEY"); k != "" {
		key = []byte(k)
	}
	res, err := ledger.Verify(f, key)
	if err != nil {
		fmt.Printf("LEDGER INVALID after %d entries: %v\n", res.Entries, err)
		return fmt.Errorf("verification failed")
	}
	fmt.Printf("LEDGER OK — %d entries, head %s\n", res.Entries, res.Head)
	for kind, n := range res.Kinds {
		fmt.Printf("  %-18s %d\n", kind, n)
	}
	if len(key) == 0 {
		fmt.Println("note: no PROVENSTRIKE_LEDGER_KEY set; this is a plain SHA-256 chain (integrity, not authenticity).")
	}
	return nil
}

func cmdReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	ledgerFile := fs.String("ledger", "", "evidence ledger file (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *ledgerFile == "" {
		return fmt.Errorf("-ledger is required")
	}
	f, err := os.Open(*ledgerFile)
	if err != nil {
		return err
	}
	defer f.Close()
	var key []byte
	if k := os.Getenv("PROVENSTRIKE_LEDGER_KEY"); k != "" {
		key = []byte(k)
	}
	res, err := ledger.Verify(f, key)
	if err != nil {
		return fmt.Errorf("ledger did not verify (%d entries): %w", res.Entries, err)
	}
	fmt.Printf("Verified ledger %s\n  %d entries, head %s\n\n", *ledgerFile, res.Entries, res.Head)
	fmt.Println("Entry kinds:")
	for kind, n := range res.Kinds {
		fmt.Printf("  %-18s %d\n", kind, n)
	}
	fmt.Println("\nFindings and full report are emitted by `provenstrike scan`; this command confirms the evidence behind one.")
	return nil
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	out := fs.String("o", "policy.json", "output path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, err := os.Stat(*out); err == nil {
		return fmt.Errorf("%s already exists", *out)
	}
	if err := os.WriteFile(*out, []byte(samplePolicy), 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote %s — edit the engagement block and targets before scanning.\n", *out)
	return nil
}

func readLine() string {
	s := bufio.NewScanner(os.Stdin)
	if s.Scan() {
		return strings.TrimSpace(s.Text())
	}
	return ""
}

const samplePolicy = `{
  "engagement": {
    "id": "ENG-2026-001",
    "authorized_by": "Jane Client, CTO, Example Corp",
    "statement": "Written authorisation to test the staging environment for the period below.",
    "expires": "2026-12-31"
  },
  "targets": ["https://staging.example.com/"],
  "allow_hosts": ["staging.example.com", "*.staging.example.com"],
  "allow_cidrs": [],
  "deny_hosts": ["admin.example.com"],
  "deny_cidrs": ["10.0.0.0/8", "192.168.0.0/16"],
  "allow_ports": [80, 443],
  "deny_paths": ["/logout", "/admin/delete/*"],
  "safe_methods_only": false,
  "rate_per_second": 5,
  "max_requests": 1500,
  "max_duration": "15m",
  "max_depth": 3,
  "headers": {
    "X-Provenstrike": "authorised-test ENG-2026-001"
  }
}
`

func cmdProxy(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	policy := fs.String("policy", "", "engagement policy file (required)")
	addr := fs.String("addr", "127.0.0.1:8080", "proxy listen address")
	caDir := fs.String("ca-dir", "", "directory to persist the MITM CA (default: ephemeral, in-memory)")
	ledgerFile := fs.String("ledger", "", "evidence ledger path (default: timestamped)")
	insecure := fs.Bool("insecure", false, "do not verify upstream TLS certificates (lab targets)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *policy == "" {
		return fmt.Errorf("-policy is required")
	}
	p, err := scope.Load(*policy)
	if err != nil {
		return err
	}
	var key []byte
	if k := os.Getenv("PROVENSTRIKE_LEDGER_KEY"); k != "" {
		key = []byte(k)
	}
	lf := *ledgerFile
	if lf == "" {
		lf = "provenstrike-proxy-" + time.Now().Format("20060102-150405") + ".ledger.jsonl"
	}
	led, err := ledger.Create(lf, key)
	if err != nil {
		return err
	}
	defer led.Close()
	ca, err := proxy.LoadOrCreateCA(*caDir)
	if err != nil {
		return err
	}
	_, _ = led.Append("proxy_start", map[string]any{"engagement": p.Engagement, "addr": *addr})
	px := proxy.New(p, led, ca, proxy.Options{
		InsecureUpstreamTLS: *insecure,
		OnRecord: func(method, url string, status int, id string) {
			fmt.Fprintf(os.Stderr, "[rec] %-6s %d  %s  (%s)\n", method, status, url, id[:12])
		},
	})
	fmt.Fprintf(os.Stderr, "provenstrike proxy on %s — engagement %s\n", *addr, p.Engagement.ID)
	fmt.Fprintf(os.Stderr, "set it as your browser proxy; trust the CA from http://%s/provenstrike-ca.pem to intercept HTTPS\n", *addr)
	fmt.Fprintf(os.Stderr, "evidence ledger: %s\n", lf)
	err = px.ListenAndServe(ctx, *addr)
	fmt.Fprintf(os.Stderr, "\nrecorded %d exchanges; ledger head %s\n", px.Count(), led.Head())
	return err
}

// persistAndDiff saves the run to history and prints what changed since the
// previous scan of the same scope.
func persistAndDiff(dir string, rep report.Report) error {
	st, err := store.Open(dir)
	if err != nil {
		return err
	}
	rec := store.FromReport(rep)
	prev, err := st.Previous(rec.ScopeKey, rec.RunID)
	if err != nil {
		return err
	}
	if err := st.Save(rec); err != nil {
		return err
	}
	d := store.Compare(prev, &rec)
	fmt.Fprintf(os.Stderr, "run %s saved to %s — %s\n", rec.RunID, dir, d.Summary())
	printDiffLists(os.Stderr, d)
	return nil
}

func printDiffLists(w io.Writer, d store.Diff) {
	for _, f := range d.New {
		fmt.Fprintf(w, "  + NEW    %-20s %s %s\n", f.Type, f.Severity, f.Location)
	}
	for _, f := range d.Fixed {
		fmt.Fprintf(w, "  - FIXED  %-20s %s %s\n", f.Type, f.Severity, f.Location)
	}
}

func cmdHistory(args []string) error {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	dir := fs.String("store", ".provenstrike/history", "run history directory")
	scope := fs.String("scope", "", "limit to a scope key (see the run listing)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := store.Open(*dir)
	if err != nil {
		return err
	}
	runs, err := st.Runs(*scope)
	if err != nil {
		return err
	}
	if len(runs) == 0 {
		fmt.Println("no runs recorded in", *dir)
		return nil
	}
	fmt.Printf("%-34s %-14s %-16s %-8s %s\n", "RUN", "SCOPE", "ENGAGEMENT", "FINDINGS", "TARGETS")
	for _, r := range runs {
		fmt.Printf("%-34s %-14s %-16s %-8d %s\n", r.RunID, r.ScopeKey, trunc(r.Engagement, 16), len(r.Findings), strings.Join(r.Targets, ","))
	}
	return nil
}

func cmdDiff(args []string) error {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	dir := fs.String("store", ".provenstrike/history", "run history directory")
	scope := fs.String("scope", "", "scope key to diff (default: the most recent scope)")
	from := fs.String("from", "", "baseline run id (default: the second most recent)")
	to := fs.String("to", "", "comparison run id (default: the most recent)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := store.Open(*dir)
	if err != nil {
		return err
	}

	var toRec, fromRec *store.RunRecord
	if *to != "" {
		if toRec, err = st.Get(*to); err != nil {
			return err
		}
		*scope = toRec.ScopeKey
	}
	runs, err := st.Runs(*scope)
	if err != nil {
		return err
	}
	if len(runs) == 0 {
		return fmt.Errorf("no runs to diff in %s", *dir)
	}
	if toRec == nil {
		toRec = &runs[0]
		*scope = toRec.ScopeKey
		runs, _ = st.Runs(*scope)
	}
	if *from != "" {
		if fromRec, err = st.Get(*from); err != nil {
			return err
		}
	} else {
		for i := range runs {
			if runs[i].RunID != toRec.RunID {
				fromRec = &runs[i]
				break
			}
		}
	}

	d := store.Compare(fromRec, toRec)
	fmt.Printf("scope %s — %s\n", toRec.ScopeKey, strings.Join(toRec.Targets, ","))
	if fromRec == nil {
		fmt.Printf("baseline: (none)      current: %s\n", toRec.RunID)
	} else {
		fmt.Printf("baseline: %s   current: %s\n", fromRec.RunID, toRec.RunID)
	}
	fmt.Printf("%s\n\n", d.Summary())
	if len(d.New) == 0 && len(d.Fixed) == 0 {
		fmt.Println("no change in findings.")
	} else {
		printDiffLists(os.Stdout, d)
	}
	return nil
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	prefix := fs.String("o", "provenstrike", "output prefix: writes <prefix>.key and <prefix>.pub")
	force := fs.Bool("force", false, "overwrite existing key files")
	if err := fs.Parse(args); err != nil {
		return err
	}
	keyPath := *prefix + ".key"
	pubPath := *prefix + ".pub"
	if !*force {
		for _, p := range []string{keyPath, pubPath} {
			if _, err := os.Stat(p); err == nil {
				return fmt.Errorf("%s already exists (use -force to overwrite)", p)
			}
		}
	}
	pub, priv, err := attest.GenerateKey()
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, attest.MarshalPrivate(priv), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(pubPath, attest.MarshalPublic(pub), 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote %s (private, keep secret) and %s (public, share with verifiers)\n", keyPath, pubPath)
	fmt.Printf("key id: %s\n", attest.KeyID(pub))
	return nil
}

func cmdAttest(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: provenstrike attest sign|verify ...")
	}
	switch args[0] {
	case "sign":
		return attestSign(args[1:])
	case "verify":
		return attestVerify(args[1:])
	default:
		return fmt.Errorf("unknown attest subcommand %q (want sign|verify)", args[0])
	}
}

func attestSign(args []string) error {
	fs := flag.NewFlagSet("attest sign", flag.ContinueOnError)
	ledgerFile := fs.String("ledger", "", "evidence ledger to attest (required)")
	keyFile := fs.String("key", "", "private key file from `provenstrike keygen` (required)")
	reportFile := fs.String("report", "", "optional JSON report to embed a findings summary")
	out := fs.String("out", "", "output path (default: <ledger>.attestation.json)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *ledgerFile == "" || *keyFile == "" {
		return fmt.Errorf("-ledger and -key are required")
	}
	keyPEM, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	priv, err := attest.ParsePrivate(keyPEM)
	if err != nil {
		return err
	}
	ref, err := attest.DigestLedger(*ledgerFile, ledgerKey())
	if err != nil {
		return err
	}
	stmt := attest.Statement{
		Type: attest.StatementType, Tool: "provenstrike", Version: version,
		ProducedAt: time.Now().UTC().Format(time.RFC3339), Ledger: ref,
	}
	if *reportFile != "" {
		rep, err := readReport(*reportFile)
		if err != nil {
			return fmt.Errorf("read report: %w", err)
		}
		stmt.Engagement = rep.Engagement.ID
		stmt.Findings = summarise(rep)
	}
	b, err := attest.Sign(stmt, priv)
	if err != nil {
		return err
	}
	outPath := *out
	if outPath == "" {
		outPath = strings.TrimSuffix(*ledgerFile, ".jsonl") + ".attestation.json"
	}
	f, err := os.Create(outPath)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := attest.WriteBundle(f, b); err != nil {
		return err
	}
	fmt.Printf("signed attestation written to %s\n", outPath)
	fmt.Printf("  ledger %s — %d entries, head %s\n", ref.Name, ref.Entries, ref.Head)
	fmt.Printf("  signer key id %s\n", b.Signature.KeyID)
	fmt.Printf("verify offline with: provenstrike attest verify -bundle %s -ledger %s\n", outPath, *ledgerFile)
	return nil
}

func attestVerify(args []string) error {
	fs := flag.NewFlagSet("attest verify", flag.ContinueOnError)
	bundleFile := fs.String("bundle", "", "attestation file to verify (required)")
	ledgerFile := fs.String("ledger", "", "optional: re-check this ledger matches what was attested")
	pubFile := fs.String("pubkey", "", "optional: require the signer to be this public key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *bundleFile == "" {
		return fmt.Errorf("-bundle is required")
	}
	f, err := os.Open(*bundleFile)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := attest.ReadBundle(f)
	if err != nil {
		return err
	}
	var pin []byte
	if *pubFile != "" {
		pem, err := os.ReadFile(*pubFile)
		if err != nil {
			return err
		}
		p, err := attest.ParsePublic(pem)
		if err != nil {
			return err
		}
		pin = p
	}
	if err := b.Verify(pin); err != nil {
		fmt.Printf("ATTESTATION INVALID: %v\n", err)
		return fmt.Errorf("verification failed")
	}
	fmt.Printf("SIGNATURE OK — signed by key id %s\n", b.Signature.KeyID)
	if *pubFile != "" {
		fmt.Printf("  signer matches the pinned public key\n")
	}
	st := b.Statement
	fmt.Printf("  tool %s %s, produced %s\n", st.Tool, st.Version, st.ProducedAt)
	if st.Engagement != "" {
		fmt.Printf("  engagement %s\n", st.Engagement)
	}
	fmt.Printf("  attests ledger %s — %d entries, head %s\n", st.Ledger.Name, st.Ledger.Entries, st.Ledger.Head)
	if st.Findings != nil {
		fmt.Printf("  findings: %s; %d confirmed\n", countsLine(st.Findings.Counts), len(st.Findings.Confirmed))
	}
	if *ledgerFile != "" {
		if err := st.Ledger.CheckLedger(*ledgerFile, ledgerKey()); err != nil {
			fmt.Printf("LEDGER DOES NOT MATCH ATTESTATION: %v\n", err)
			return fmt.Errorf("ledger mismatch")
		}
		fmt.Printf("LEDGER OK — %s matches the attestation (sha256, head and entry count)\n", *ledgerFile)
	} else {
		fmt.Printf("note: pass -ledger to confirm the evidence file still matches what was signed.\n")
	}
	return nil
}

func readReport(path string) (report.Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return report.Report{}, err
	}
	defer f.Close()
	var rep report.Report
	if err := json.NewDecoder(f).Decode(&rep); err != nil {
		return report.Report{}, err
	}
	return rep, nil
}

func summarise(rep report.Report) *attest.FindSummary {
	s := &attest.FindSummary{Counts: rep.Counts}
	for _, f := range rep.Findings {
		if f.Verify == nil {
			continue // only replay-confirmed findings are attested as confirmed
		}
		s.Confirmed = append(s.Confirmed, attest.ConfirmedRef{
			Type: f.Type, Severity: f.Severity.String(), Location: f.Location,
			Param: f.Param, CWE: f.CWE, Evidence: f.Evidence,
		})
	}
	return s
}

func countsLine(counts map[string]int) string {
	order := []string{"critical", "high", "medium", "low", "info"}
	parts := make([]string, 0, len(order))
	for _, s := range order {
		parts = append(parts, fmt.Sprintf("%s=%d", s, counts[s]))
	}
	return strings.Join(parts, " ")
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
