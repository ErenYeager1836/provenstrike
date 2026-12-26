# Benchmark: OWASP Juice Shop

This is a real run of provenstrike against a known-vulnerable application. The
point is not to count findings — any scanner can emit a long list — but to show
the three properties that make the output trustworthy:

1. A finding is reported as **confirmed** only when a replay reproduces it and a
   benign control does not.
2. Candidates that cannot be reproduced are **dropped**, not reported. That is
   the false-positive suppression doing its job.
3. Every request and decision is written to a **hash-chained ledger** that
   `provenstrike verify` can re-check end to end.

## Target

| | |
|---|---|
| Application | [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) |
| Image | `bkimminich/juice-shop:latest` |
| Stack | Node + Express + Sequelize ORM over SQLite |
| Host | `127.0.0.1:3000` (local container `juice`) |

Juice Shop's product search (`GET /rest/products/search?q=`) is a classic
error-based SQL injection: a single quote breaks the query and the backend
returns `SQLITE_ERROR: near "'%'": syntax error`.

## Scope policy

`juice-full.json` — scope is enforced at the socket, not just in the planner:

```json
{
  "targets": [
    "http://127.0.0.1:3000/rest/products/search?q=apple",
    "http://127.0.0.1:3000/"
  ],
  "allow_hosts": ["127.0.0.1"],
  "allow_ports": [3000],
  "rate_per_second": 80,
  "max_requests": 2500,
  "max_depth": 1
}
```

## Result

```
Scan complete: 89 findings (crit=1, high=0, medium=44, low=44)
  CONFIRMED  critical  sqli-error (CWE-89)  param=q  @ /rest/products/search
  firm       medium    cors-misconfiguration   x44
  firm       low       missing-csp             x44
dropped: 88 candidates (did not survive verification)
requests: 621 sent, 0 refused by scope
LEDGER OK — 712 entries, head fdd7234229b59cbab5ebaa96e5570960bc55494d106a2103f0a86345a7f5ceb4
```

### The one confirmed finding

```
Error-based SQL injection via q — critical (confirmed)
  @ http://127.0.0.1:3000/rest/products/search
```

How it was confirmed, not just flagged:

- **Trigger:** inject `apple'` → response body contains a SQL error signature
  (`SQLITE_ERROR: near "'%'": syntax error`).
- **Negative control:** the balanced value `apple` returns normal JSON with no
  error. If the control had also errored, the finding would have been dropped as
  non-specific.

Only when the trigger reproduces *and* the control stays clean is the finding
marked **confirmed**. That contract is what separates it from the 88 dropped
candidates.

### The 88 dropped candidates = zero false positives

The planner surfaced 88 other candidate signals across the crawl. None of them
reproduced under a fresh-marker replay, so none were reported. A scanner that
printed them would be shipping 88 false positives; provenstrike drops them and
says so in the summary (`dropped: 88`). The reviewer's time goes to the one
finding that is real.

### CORS / CSP noise characteristic

The 44 `cors-misconfiguration` and 44 `missing-csp` findings are *firm* (the
header is objectively present/absent), not *confirmed* (nothing to replay — they
are origin-level properties). They repeat per endpoint because provenstrike
reports them where it observes them rather than deduplicating to the origin.
This is a known noise characteristic, not a correctness problem: the header
posture is accurate everywhere it is reported.

### Ledger integrity

```
$ provenstrike verify juice-full.ledger.jsonl
LEDGER OK — 712 entries
head fdd7234229b59cbab5ebaa96e5570960bc55494d106a2103f0a86345a7f5ceb4
```

Every request, probe, and verification decision — including the confirmed SQLi's
trigger and control requests — is a hash-chained entry. Tampering with any entry
breaks the chain and `verify` fails. Set `PROVENSTRIKE_LEDGER_KEY` to make the
chain HMAC-keyed instead of a plain SHA-256 hash.

## Isolated single-endpoint run

Pointing a scan directly at the search endpoint reproduces the finding in 28
requests:

```
Scan complete: 3 findings (crit=1, ...)
  CONFIRMED  critical  sqli-error (CWE-89)  param=q  @ /rest/products/search
```

## What this benchmark surfaced

Benchmarking against a real app earned its keep immediately: the first runs
*missed* the Juice Shop SQLi. The error-signature list only carried Ruby/.NET
tokens (`sqlite3::`, `sqlitexception`) and not the Node/SQLite form Juice Shop
emits. Adding `sqlite_error`, `sequelizedatabaseerror`, `sqlstate`, and
`unterminated quoted string` closed the gap — and the replay control guards
those new signatures against firing on incidental matches. That fix is exactly
the kind of improvement a benchmark against real software is supposed to drive.

## Reproducing

```bash
docker run --rm -d --name juice -p 127.0.0.1:3000:3000 bkimminich/juice-shop:latest
# wait for the app to come up, then:
provenstrike scan -policy juice-full.json -out juice-full.report.json -ledger juice-full.ledger.jsonl
provenstrike verify juice-full.ledger.jsonl
docker rm -f juice
```

The append-only ledger refuses to overwrite an existing file (a safety
property), so use a fresh `-ledger` path for each run.

---

# Benchmark: DVGA (GraphQL) + the full attestation chain

A second run against a different real app — [Damn Vulnerable GraphQL
Application](https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application)
(`dolevf/dvga`) — exercises the GraphQL detectors and then takes the evidence
through the whole sign/verify chain, including the independent verifier.

## Target

| | |
|---|---|
| Application | Damn Vulnerable GraphQL Application |
| Image | `dolevf/dvga:latest` |
| Host | `127.0.0.1:5013` (local container `dvga`) |
| Endpoint | `POST /graphql` |

## Result

Policy: targets `/graphql` and `/`, `allow_hosts` 127.0.0.1, `allow_ports`
[5013], rate 60, `max_requests` 800, `max_depth` 2.

```
Scan complete: 71 findings (crit=0 high=0 medium=1 low=47 info=23)
  CONFIRMED  medium  graphql-introspection (CWE-200)  @ /graphql
  firm       low/info  missing security headers (CSP, nosniff, framing) x70
requests: 281 sent, 0 refused by scope
LEDGER OK — 355 entries, head 57b10d53ac4695fba645a9fbdb23c08ededfbaf8e175d2ef657b16d5259d9133
```

- **GraphQL introspection — confirmed by replay.** The schema came back on a
  fresh replay and the plain `{__typename}` control did not, so it is reported
  as *confirmed* (CWE-200), with 6 ledger entries as evidence.
- **Field suggestions — correctly NOT reported.** This build of DVGA rejects an
  unknown field without a "Did you mean …" hint, so the field-suggestion
  detector stayed quiet. A scanner that flagged it anyway would be guessing;
  provenstrike's control-first contract makes the true negative automatic.
- The low/info findings are missing security headers across many static assets
  — the same per-endpoint noise characteristic noted for Juice Shop's CORS/CSP.

## The attestation chain on a live run

The same run was signed and then verified two ways — by provenstrike, and by
the independent, standard-library-only verifier that imports no provenstrike
code at all:

```bash
provenstrike keygen -o bench
provenstrike attest sign   -ledger dvga.ledger.jsonl -key bench.key -report dvga.report.json
provenstrike attest verify -bundle dvga.ledger.attestation.json -ledger dvga.ledger.jsonl -pubkey bench.pub
# SIGNATURE OK — signer matches the pinned public key; 1 confirmed; LEDGER OK

cd examples/verify-attestation   # stdlib only, zero provenstrike imports
go run . -bundle …/dvga.ledger.attestation.json -ledger …/dvga.ledger.jsonl -pubkey …/bench.pub
# SIGNATURE OK … ledger SHA-256 matches … hash chain recomputed OK — 355 entries … LEDGER OK
```

Both accept the genuine bundle; both reject a tampered ledger. See
[ATTESTATION.md](ATTESTATION.md) for the format.

## A note on authenticated scanning

DVGA has no login, so it does not exercise the authenticated-scan path. That
feature is validated by a deterministic engine test
(`internal/engine/authscan_test.go`): an XSS endpoint reachable only from an
authenticated page is found **with** the `auth` block and not **without** it,
proving the session — not unauthenticated crawling — got there. A live
multi-service benchmark (e.g. crAPI) is future work.

## Reproducing

```bash
docker run --rm -d --name dvga -e WEB_HOST=0.0.0.0 -e WEB_PORT=5013 -p 127.0.0.1:5013:5013 dolevf/dvga:latest
provenstrike scan -policy dvga.json -format json -out dvga.report.json -ledger dvga.ledger.jsonl
provenstrike verify -ledger dvga.ledger.jsonl
docker rm -f dvga
```
