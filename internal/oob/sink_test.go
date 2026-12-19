package oob

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestSinkRecordsAndMatchesToken(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New()
	if err := s.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}
	if !s.Ready() || s.BaseURL() == "" {
		t.Fatal("sink not ready after start")
	}
	token := "abc123marker"
	if s.Seen(token) {
		t.Fatal("token seen before any request")
	}
	resp, err := http.Get(s.URLFor(token))
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	resp.Body.Close()

	deadline := time.Now().Add(time.Second)
	for !s.Seen(token) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !s.Seen(token) {
		t.Fatal("token not recorded after request to sink")
	}
	if s.Seen("some-other-token") {
		t.Fatal("unrelated token reported as seen")
	}
	if n := len(s.Interactions(token)); n != 1 {
		t.Fatalf("want 1 interaction, got %d", n)
	}
}

func TestSinkStartIdempotent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New()
	if err := s.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}
	base := s.BaseURL()
	if err := s.Start(ctx); err != nil {
		t.Fatalf("second start: %v", err)
	}
	if s.BaseURL() != base {
		t.Fatal("second Start changed the base URL")
	}
}
