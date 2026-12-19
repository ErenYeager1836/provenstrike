## What this changes

<!-- One or two sentences. Link any issue it closes. -->

## Checklist

- [ ] `gofmt -l .` is empty, `go vet ./...` passes
- [ ] `go test -race ./...` passes
- [ ] No new third-party dependency (stdlib only; `go.mod` has no `require` block)
- [ ] Any new detector has a reproduction recipe **and** a positive + negative test
- [ ] Nothing sends traffic except through the scoped `probe.Client`
- [ ] Tests are hermetic (`httptest` fixtures, no network)

## Notes for reviewers
