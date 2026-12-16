# Contributing

Thanks for your interest. provenstrike aims to be a tool whose findings you can
trust, so contributions are held to that standard.

## Ground rules

- **Every detector ships with a verification recipe and a test.** A detector
  that cannot reproduce its own signal with a fresh marker (and, where
  applicable, a passing negative control) does not belong here. See
  `internal/detect/*.go` and `internal/detect/detect_test.go` for the pattern.
- **No network in tests.** Use `httptest` fixtures so `go test ./...` is
  hermetic and runs in CI without egress.
- **Scope is sacred.** Nothing may send traffic except through the scoped
  `probe.Client`. Changes to `internal/scope` need tests covering the new path.

## Before opening a PR

```bash
gofmt -l .      # must be empty
go vet ./...
go test -race ./...
./ci/selfscan.sh
```

## Adding a detector

1. Implement `detect.Detector` in `internal/detect`.
2. Emit `finding.Candidate`s with a `finding.Recipe` (`Inject` + `Trigger`, and
   `Control` when a benign request should *not* trigger).
3. Register it in `detect.Default()`.
4. Add a positive test (confirmed) and a clean-server test (no finding).
