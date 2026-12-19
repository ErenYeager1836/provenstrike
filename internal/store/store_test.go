package store

import (
	"testing"
)

func rf(id, typ, loc string) RecordFinding {
	return RecordFinding{ID: id, Type: typ, Severity: "high", Confidence: "confirmed", Location: loc}
}

func TestSaveRunsPreviousAndScope(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := RunRecord{RunID: "20260101T000000Z-aa", ScopeKey: "s1", Engagement: "E", Targets: []string{"http://x/"}, Findings: []RecordFinding{rf("1", "xss", "http://x/a")}}
	b := RunRecord{RunID: "20260102T000000Z-bb", ScopeKey: "s1", Engagement: "E", Targets: []string{"http://x/"}, Findings: []RecordFinding{rf("2", "sqli", "http://x/b")}}
	other := RunRecord{RunID: "20260103T000000Z-cc", ScopeKey: "s2", Engagement: "E2", Targets: []string{"http://y/"}}
	for _, r := range []RunRecord{a, b, other} {
		if err := st.Save(r); err != nil {
			t.Fatal(err)
		}
	}
	runs, err := st.Runs("s1")
	if err != nil || len(runs) != 2 {
		t.Fatalf("want 2 s1 runs, got %d err=%v", len(runs), err)
	}
	if runs[0].RunID != b.RunID {
		t.Fatalf("newest first expected %s, got %s", b.RunID, runs[0].RunID)
	}
	prev, err := st.Previous("s1", b.RunID)
	if err != nil || prev == nil || prev.RunID != a.RunID {
		t.Fatalf("previous of b should be a, got %+v", prev)
	}
	all, _ := st.Runs("")
	if len(all) != 3 {
		t.Fatalf("want 3 total runs, got %d", len(all))
	}
}

func TestCompareNewFixedStill(t *testing.T) {
	from := &RunRecord{Findings: []RecordFinding{rf("A", "xss", "/a"), rf("B", "sqli", "/b")}, At: "t0"}
	to := &RunRecord{Findings: []RecordFinding{rf("B", "sqli", "/b"), rf("C", "ssrf", "/c")}}
	d := Compare(from, to)
	if len(d.New) != 1 || d.New[0].ID != "C" {
		t.Fatalf("new should be [C], got %+v", d.New)
	}
	if len(d.Fixed) != 1 || d.Fixed[0].ID != "A" {
		t.Fatalf("fixed should be [A], got %+v", d.Fixed)
	}
	if len(d.Still) != 1 || d.Still[0].ID != "B" {
		t.Fatalf("still should be [B], got %+v", d.Still)
	}
}

func TestCompareFirstRun(t *testing.T) {
	to := &RunRecord{Findings: []RecordFinding{rf("A", "xss", "/a")}}
	d := Compare(nil, to)
	if len(d.New) != 1 || len(d.Fixed) != 0 {
		t.Fatalf("first run: all new, none fixed; got new=%d fixed=%d", len(d.New), len(d.Fixed))
	}
	if d.Summary() == "" || d.From != nil {
		t.Fatal("first-run summary/from wrong")
	}
}

func TestScopeKeyStableAndTargetOrderIndependent(t *testing.T) {
	a := ScopeKey("E", []string{"http://a/", "http://b/"})
	b := ScopeKey("E", []string{"http://b/", "http://a/"})
	if a != b {
		t.Fatal("scope key must not depend on target order")
	}
	if a == ScopeKey("E2", []string{"http://a/", "http://b/"}) {
		t.Fatal("different engagement must give a different scope key")
	}
}

func TestRunIDChronologicalWithinSameSecond(t *testing.T) {
	// Two runs created back-to-back must order by time, not by random suffix.
	for i := 0; i < 50; i++ {
		a := newRunID()
		b := newRunID()
		if !(a < b) {
			t.Fatalf("run ids not chronological: %q !< %q", a, b)
		}
	}
}
