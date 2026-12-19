// Package store persists the result of each scan to a local, append-only
// history and compares runs so provenstrike can report what changed since the
// last scan — new findings, fixed findings, and ones still open. It is pure
// stdlib: one JSON file per run under a store directory, no database and no
// external dependency, keeping provenstrike a single self-contained binary.
package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ErenYeager1836/provenstrike/internal/report"
)

// RecordFinding is a compact snapshot of one finding, enough to diff runs.
type RecordFinding struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Title      string `json:"title"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	CWE        string `json:"cwe,omitempty"`
	Location   string `json:"location"`
	Param      string `json:"param,omitempty"`
}

// RunRecord is one persisted scan.
type RunRecord struct {
	RunID      string          `json:"run_id"`     // sortable, unique
	ScopeKey   string          `json:"scope_key"`  // engagement + targets identity
	Engagement string          `json:"engagement"` // engagement id
	Targets    []string        `json:"targets"`
	Goal       string          `json:"goal,omitempty"`
	At         string          `json:"at"` // RFC3339
	LedgerHead string          `json:"ledger_head,omitempty"`
	LedgerFile string          `json:"ledger_file,omitempty"`
	Counts     map[string]int  `json:"counts"`
	Findings   []RecordFinding `json:"findings"`
}

// FromReport builds a run record from a finished report.
func FromReport(rep report.Report) RunRecord {
	targets := append([]string(nil), rep.Targets...)
	sort.Strings(targets)
	rec := RunRecord{
		RunID:      newRunID(),
		ScopeKey:   ScopeKey(rep.Engagement.ID, targets),
		Engagement: rep.Engagement.ID,
		Targets:    targets,
		Goal:       rep.Goal,
		At:         time.Now().UTC().Format(time.RFC3339),
		LedgerHead: rep.LedgerHead,
		LedgerFile: rep.LedgerFile,
		Counts:     rep.Counts,
	}
	for _, f := range rep.Findings {
		rec.Findings = append(rec.Findings, RecordFinding{
			ID: f.ID, Type: f.Type, Title: f.Title,
			Severity: f.Severity.String(), Confidence: f.Confidence.String(),
			CWE: f.CWE, Location: f.Location, Param: f.Param,
		})
	}
	return rec
}

// ScopeKey identifies a comparable scope: same engagement and target set.
func ScopeKey(engagement string, targets []string) string {
	ts := append([]string(nil), targets...)
	sort.Strings(ts)
	sum := sha256.Sum256([]byte(engagement + "\x00" + strings.Join(ts, "\x00")))
	return hex.EncodeToString(sum[:6])
}

func newRunID() string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	// Nanosecond precision so runs within the same second still sort
	// chronologically by RunID; the random suffix only breaks exact ties.
	return time.Now().UTC().Format("20060102T150405.000000000") + "Z-" + hex.EncodeToString(b[:])
}

// Store is a directory of run records.
type Store struct{ dir string }

// Open prepares a store rooted at dir, creating it if needed.
func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("store: empty directory")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	return &Store{dir: dir}, nil
}

// Save writes a run record. The filename sorts by scope then time.
func (s *Store) Save(rec RunRecord) error {
	name := fmt.Sprintf("%s_%s.json", rec.ScopeKey, rec.RunID)
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(s.dir, "."+name+".tmp")
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.dir, name))
}

// Runs returns records for a scope (all scopes when scopeKey is empty), newest
// first.
func (s *Store) Runs(scopeKey string) ([]RunRecord, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []RunRecord
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if scopeKey != "" && !strings.HasPrefix(e.Name(), scopeKey+"_") {
			continue
		}
		var rec RunRecord
		data, err := os.ReadFile(filepath.Join(s.dir, e.Name()))
		if err != nil {
			continue
		}
		if json.Unmarshal(data, &rec) != nil {
			continue
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RunID > out[j].RunID })
	return out, nil
}

// Get returns a run by its id (across scopes).
func (s *Store) Get(runID string) (*RunRecord, error) {
	runs, err := s.Runs("")
	if err != nil {
		return nil, err
	}
	for i := range runs {
		if runs[i].RunID == runID {
			return &runs[i], nil
		}
	}
	return nil, fmt.Errorf("store: run %q not found", runID)
}

// Previous returns the most recent run for scopeKey that is not excludeID, or
// nil if there is none.
func (s *Store) Previous(scopeKey, excludeID string) (*RunRecord, error) {
	runs, err := s.Runs(scopeKey)
	if err != nil {
		return nil, err
	}
	for i := range runs {
		if runs[i].RunID != excludeID {
			return &runs[i], nil
		}
	}
	return nil, nil
}

// Diff is the change between two runs.
type Diff struct {
	From  *RunRecord
	To    *RunRecord
	New   []RecordFinding // in To, not in From
	Fixed []RecordFinding // in From, not in To
	Still []RecordFinding // in both
}

// Compare diffs two runs by finding identity (stable type+location+param hash).
func Compare(from, to *RunRecord) Diff {
	d := Diff{From: from, To: to}
	fromSet := map[string]RecordFinding{}
	if from != nil {
		for _, f := range from.Findings {
			fromSet[f.ID] = f
		}
	}
	toSet := map[string]RecordFinding{}
	if to != nil {
		for _, f := range to.Findings {
			toSet[f.ID] = f
		}
	}
	if to != nil {
		for _, f := range to.Findings {
			if _, ok := fromSet[f.ID]; ok {
				d.Still = append(d.Still, f)
			} else {
				d.New = append(d.New, f)
			}
		}
	}
	if from != nil {
		for _, f := range from.Findings {
			if _, ok := toSet[f.ID]; !ok {
				d.Fixed = append(d.Fixed, f)
			}
		}
	}
	sortFindings(d.New)
	sortFindings(d.Fixed)
	sortFindings(d.Still)
	return d
}

func sortFindings(fs []RecordFinding) {
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].Type != fs[j].Type {
			return fs[i].Type < fs[j].Type
		}
		return fs[i].Location < fs[j].Location
	})
}

// Summary is a one-line description of a diff.
func (d Diff) Summary() string {
	if d.From == nil {
		return fmt.Sprintf("first recorded scan for this scope (%d findings)", len(d.To.Findings))
	}
	return fmt.Sprintf("since last scan (%s): %d new, %d fixed, %d still open",
		d.From.At, len(d.New), len(d.Fixed), len(d.Still))
}
