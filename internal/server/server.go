// Package server exposes a scan over HTTP with a single embedded dashboard —
// the "one Go binary with the UI inside" shape. It starts a run from a policy
// file, streams engine events over Server-Sent Events, and serves the live
// findings, the dual graph and the final report. It binds to localhost by
// default; it is an operator console, not a public service.
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/ErenYeager1836/provenstrike/internal/engine"
	"github.com/ErenYeager1836/provenstrike/internal/run"
)

// Server drives one scan and serves its dashboard.
type Server struct {
	cfg run.Config

	mu       sync.Mutex
	events   []engine.Event
	subs     map[chan engine.Event]struct{}
	active   *run.Run
	finished bool
	started  bool
}

// New builds a server for a run configuration.
func New(cfg run.Config) *Server {
	return &Server{cfg: cfg, subs: map[chan engine.Event]struct{}{}}
}

// Handler returns the HTTP handler (routes under one mux).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/start", s.handleStart)
	mux.HandleFunc("/api/events", s.handleEvents)
	mux.HandleFunc("/api/state", s.handleState)
	mux.HandleFunc("/api/report", s.handleReport)
	return mux
}

// ListenAndServe starts the HTTP server and auto-starts the scan.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	srv := &http.Server{Addr: addr, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go s.startScan(ctx)
	go func() { <-ctx.Done(); _ = srv.Shutdown(context.Background()) }()
	return srv.ListenAndServe()
}

func (s *Server) startScan(ctx context.Context) {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	s.started = true
	s.mu.Unlock()

	cfg := s.cfg
	cfg.OnEvent = s.broadcast
	r, err := run.Prepare(cfg)
	if err != nil {
		s.broadcast(engine.Event{Time: time.Now().UTC().Format(time.RFC3339), Kind: "note", Message: "Failed to start: " + err.Error()})
		return
	}
	s.mu.Lock()
	s.active = r
	s.mu.Unlock()
	_ = r.Execute(ctx)
	s.mu.Lock()
	s.finished = true
	s.mu.Unlock()
}

func (s *Server) broadcast(ev engine.Event) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	subs := make([]chan engine.Event, 0, len(s.subs))
	for c := range s.subs {
		subs = append(subs, c)
	}
	s.mu.Unlock()
	for _, c := range subs {
		select {
		case c <- ev:
		default:
		}
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(dashboardHTML))
}

func (s *Server) handleStart(w http.ResponseWriter, r *http.Request) {
	go s.startScan(r.Context())
	writeJSON(w, map[string]string{"status": "started"})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := make(chan engine.Event, 64)
	s.mu.Lock()
	backlog := append([]engine.Event(nil), s.events...)
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.subs, ch)
		s.mu.Unlock()
	}()

	for _, ev := range backlog {
		writeSSE(w, ev)
	}
	fl.Flush()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev := <-ch:
			writeSSE(w, ev)
			fl.Flush()
		case <-time.After(15 * time.Second):
			fmt.Fprintf(w, ": keepalive\n\n")
			fl.Flush()
		}
	}
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	active, finished := s.active, s.finished
	s.mu.Unlock()
	resp := map[string]any{"finished": finished}
	if active != nil {
		resp["planner"] = active.PlannerName()
		resp["findings"] = active.Engine.Findings().List()
		resp["counts"] = active.Engine.Findings().Counts()
		resp["graph"] = active.Graph.Snapshot()
		resp["ledger"] = active.LedgerFile()
	}
	writeJSON(w, resp)
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	active := s.active
	s.mu.Unlock()
	if active == nil {
		http.Error(w, "no run", http.StatusNotFound)
		return
	}
	rep := active.Report()
	switch r.URL.Query().Get("format") {
	case "html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = rep.HTML(w)
	case "sarif":
		w.Header().Set("Content-Type", "application/json")
		_ = rep.SARIF(w)
	case "md":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_ = rep.Markdown(w)
	default:
		w.Header().Set("Content-Type", "application/json")
		_ = rep.JSON(w)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeSSE(w http.ResponseWriter, ev engine.Event) {
	b, _ := json.Marshal(ev)
	fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Kind, b)
}
