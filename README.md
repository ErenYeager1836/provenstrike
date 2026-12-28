<div align="center">

# provenstrike

**Autonomous web penetration testing that proves every finding — and keeps a tamper-evident log of how.**

Single Go binary. Scope enforced at the socket. An LLM plans; a replay verifier decides.
Nothing is reported that provenstrike could not reproduce on demand.

[![Release](https://img.shields.io/github/v/release/ErenYeager1836/provenstrike?sort=semver&color=brightgreen)](https://github.com/ErenYeager1836/provenstrike/releases/latest)
[![CI](https://github.com/ErenYeager1836/provenstrike/actions/workflows/ci.yml/badge.svg)](https://github.com/ErenYeager1836/provenstrike/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/ErenYeager1836/provenstrike.svg)](https://pkg.go.dev/github.com/ErenYeager1836/provenstrike)
[![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)](go.mod)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/ErenYeager1836/provenstrike)](go.mod)

[Architecture deep-dive](ARCHITECTURE.md) · [Threat model](THREAT_MODEL.md) · [How it works](#how-it-works) · [Detectors](#detectors)

![provenstrike demo](docs/demo.gif)

</div>

---

Autonomous pentest tools have a trust problem: an LLM decides something is a
vulnerability, writes it up convincingly, and a human has to go re-check every
claim. provenstrike is built the other way round. **The language model never
decides a finding is real.** It only chooses what to probe next, from a fixed
menu of scope-checked actions. Whether a finding is real is decided by a
deterministic **replay verifier**, and the whole run is written to an
append-only, hash-chained **evidence ledger** that anyone can verify later.

- **Findings you can trust.** A candidate becomes a *confirmed* finding only if a
  request carrying a fresh random marker reproduces the effect **and** a benign
  control request does not. That single rule kills the two things that make
  automated pentest output untrustworthy — pages that echo everything, and
  one-off flukes.
- **Evidence that can't be quietly edited.** Every request, response, decision
  and finding is appended to a SHA-256 (optionally HMAC-sealed) hash chain.
  Change one byte of one captured response and `provenstrike verify` tells you
  exactly which entry broke. Reports carry the chain head, so a report is bound
  to its evidence.
- **Scope enforced where it actually matters.** The policy is checked at the
  URL, the method, *and the resolved IP at dial time* — so a redirect, a
  wildcard DNS record, or a hostname that resolves onto internal infrastructure
  (DNS rebinding) can never pull a scan out of the engagement. Cloud-metadata
  and link-local ranges are denied by default.
- **Model-agnostic and offline-capable.** Plug in Anthropic, any
  OpenAI-compatible endpoint, or a local Ollama — or run with no model at all
  and a deterministic planner takes over. The LLM is an optimiser, never a
  dependency.
- **Real tools, on a short leash.** Optional adapters drive `nmap`, `httpx` and
  `nuclei` as workers — each invoked with a fixed argv (no shell, no
  interpolation), scope-checked before launch, output folded into the ledger.
  With `-isolate` each tool runs in an **ephemeral, hardened container**
  (read-only root, all capabilities dropped, no-new-privileges, non-root,
  pid/memory/cpu-capped, no host mounts), the way ARTEX isolates its per-task
  workers.
- **Recording MITM proxy.** `provenstrike proxy` turns manual testing into
  evidence: point a browser at it, trust the locally generated CA, and every
  in-scope request — HTTP or HTTPS, intercepted with on-the-fly certificates —
  is scope-checked at dial time and written to the same tamper-evident ledger.
- **One binary, live console.** `provenstrike serve` embeds a zero-dependency
  web dashboard that streams the run (planner decisions, probes, confirmations)
  over SSE and renders findings and the dual graph live.

> **Authorised testing only.** provenstrike refuses to run a policy without a
> written authorisation statement and an expiry date, and it cannot act outside
> the hosts, ports and paths that policy declares. See [SECURITY.md](SECURITY.md)
> and the [threat model](THREAT_MODEL.md) for the full safety design.

## How it compares

|  | provenstrike | Typical autonomous / LLM scanner | Typical DAST scanner |
|---|---|---|---|
| **Who decides a finding is real** | A deterministic replay verifier (marker + control) | The LLM that reported it | Signature / heuristic match |
| **False-positive control** | Negative control required before anything is reported | Prompt-dependent | Tuning / manual triage |
| **Audit trail** | Append-only, hash-chained, HMAC-sealable; report bound to chain head | Chat log / none | Scan log |
| **Portable proof** | Ed25519-signed attestation, verifiable **offline** against the evidence | None | None |
| **Scope enforcement** | At the URL, method **and resolved IP at dial time** (DNS-rebind safe) | Usually URL-prefix | Usually URL-prefix |
| **LLM** | Optimiser only — re-ranks a fixed menu; runs fully without one | Core decision-maker | — |
| **Supply chain** | **Zero third-party deps, no `go.sum`**, one static binary | Large dependency tree | Large dependency tree |
| **Tool isolation** | External tools in ephemeral hardened containers (ARTEX-style) | Varies | N/A |
| **Headless / SPA** | Static JS discovery + optional real-browser CDP pass | Varies | Often none |
| **GraphQL** | Discovery + introspection/suggestion checks **and error-based SQLi through schema-discovered arguments**, replay-verified | Rarely | Rarely |
| **Custom detectors** | JSON templates, each held to the replay+control contract | Templates = one-shot matches | Vendor rules |
| **Authenticated surface** | Logs in, carries the session on every probe, re-auths on drop | Varies | Often cookie-only |
| **Object-level auth (IDOR/BOLA)** | Two identities; confirms user B reads user A's object, with an unauth control | Rarely / unsound | Rarely |
| **Attack-chain correlation** | Composes **confirmed** findings into proven attack paths with an escalated impact; every hop is independently replayed | Flat list, or LLM-narrated chains with unproven hops | Flat list |

The throughline: an LLM makes provenstrike *faster at choosing what to look at*,
but it is never allowed to make provenstrike *wrong about what it found*.

See [BENCHMARKS.md](BENCHMARKS.md) for a run against OWASP Juice Shop.

---

## Quick start

```bash
go install github.com/ErenYeager1836/provenstrike/cmd/provenstrike@v0.5.0

provenstrike init -o policy.json      # scaffold an engagement policy, then edit it
provenstrike scan -policy policy.json # headless scan → report on stdout
provenstrike serve -policy policy.json # same scan with a live web console at :8787
```

Or build from source:

```bash
git clone https://github.com/ErenYeager1836/provenstrike.git
cd provenstrike && go build ./cmd/provenstrike
```

## How it works

```mermaid
flowchart TB
    subgraph SCOPE["scope policy — enforced at the socket, at dial time"]
      direction TB
      C["Crawl<br/>endpoints, params, forms<br/>plus JavaScript / SPA endpoint discovery"]
      P["Planner<br/>LLM re-ranks a fixed menu of<br/>scope-checked actions, never invents any"]
      PR["Scoped probe<br/>detectors + external tools<br/>emit candidates"]
      V{"Replay verifier<br/>fresh marker triggers?<br/>benign control stays quiet?"}
      F["Confirmed finding"]
      D["Dropped, never reported"]
      OOB["OOB collaborator<br/>SSRF callback"]
      C --> P --> PR --> V
      V -- "reproduced, control clean" --> F
      V -- "no repro / control fired" --> D
      OOB -. out-of-band .-> V
      F -. feeds next round .-> P
    end
    PR --> L[("Evidence ledger<br/>append-only, SHA-256 hash-chained")]
    V --> L
    F --> L
    F --> AG["Asset graph<br/>what exists"]
    V --> EG["Exploration graph<br/>what was tried, and why"]
    F --> ST[("Run store<br/>history + diffing")]
```

1. **Crawl** the in-scope targets, discovering endpoints, parameters and forms —
   every fetch through the scoped client. The crawler is **SPA-aware**: it reads
   inline scripts and same-origin JS bundles and extracts the URLs and paths a
   single-page app's backend API is reached through, without executing any code.
   For pages that only reveal their endpoints *after* their JavaScript runs, an
   optional headless-browser pass (`-headless`, see below) renders the DOM.
2. **Plan**: the planner is handed the current state and a *fixed menu* of legal,
   scope-checked actions. An LLM re-ranks and prunes that menu; it can never add
   to it. Without an LLM, a deterministic policy orders it.
3. **Probe**: detectors and external tools execute the chosen actions and emit
   *candidates*, each with a reproduction recipe.
4. **Verify**: the recipe is replayed with a fresh marker and a negative control.
   Only survivors become findings.
5. **Write back** into the two graphs and the ledger, and repeat until the goal
   is met or a budget (requests, time, rounds) runs out.

### Why two graphs

The **asset graph** records *what exists* (hosts, endpoints, parameters, forms,
technologies). The **exploration graph** records *what was tried, what it
produced, and why*. They are linked by anchors, so every finding traces back
through the step that produced it to the asset it is bound to and the ledger
entries that prove it.

### Optional: headless-browser discovery

The default crawler reads JavaScript statically, which misses endpoints a page
only builds at runtime (a path assembled from fragments, a route injected into
the DOM after render). Pass `-headless` to add a discovery pass driven by a real
headless Chrome/Chromium over the **Chrome DevTools Protocol**:

```sh
provenstrike scan -policy engagement.json -headless          # auto-detect the browser
provenstrike scan -policy engagement.json -headless -chrome /usr/bin/chromium
```

It is strictly **additive and optional** — skipped silently when no browser is
installed, so the default build keeps its guarantee. The endpoints it finds are
re-crawled through the scoped client, so scope and evidence recording apply to
them exactly as to the static crawl, and the browser's own network is locked to
the engagement's hosts (`--host-resolver-rules`) so it cannot wander off-scope.

To honour the zero-dependency rule, the DevTools transport — a WebSocket — is
implemented from scratch on top of the standard library in
[`internal/headless`](internal/headless); there is no browser-automation
dependency. See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design.

## Detectors

| Detector | Severity | Verified by |
|---|---|---|
| Reflected XSS | high | fresh-marker unencoded reflection + benign control |
| Error-based SQL injection | critical | break (quote) raises DB error, balanced control does not |
| Server-side request forgery | high | target calls our out-of-band collaborator with a fresh marker; a benign value does not |
| Server-side template injection | critical | server evaluates `{{a*b}}` to the product; literal expression does not |
| Path traversal / LFI | high | traversal payload returns `/etc/passwd`; benign filename does not |
| CRLF / response header injection | medium | injected header appears via CR/LF; same value without CR/LF does not |
| Session fixation | high | pre-auth session id stays valid and becomes authenticated after login, twice; a random id does not |
| Logout invalidation | medium | pre-logout cookie still authenticates after logout, twice; an unauthenticated request does not |
| Session id in URL | medium | session identifier observed in the query string (CWE-598) |
| Open redirect | medium | `Location` replay to a random host + relative-path control |
| CORS misconfiguration | high/medium | random origin reflected into ACAO |
| Exposed files (`.env`, `.git`, …) | crit/high | content match + non-existent-sibling control |
| Secret material in responses (cloud keys, tokens, private keys) | high | shape-specific pattern reappears on replay; non-existent-sibling control does not |
| Unsigned JWT (`alg:none`) | high | reissued session token is unsigned again on replay — a forgeable token by construction |
| Security headers (CSP, HSTS, framing, nosniff) | low/info | single-response observation |
| Insecure cookie flags | low | `Set-Cookie` attribute analysis |
| Directory listing | low | index signature |
| GraphQL introspection enabled | medium | schema returned on replay; plain data query (control) does not |
| GraphQL field suggestions | low | "Did you mean …" on a misspelled field; a valid field (control) does not |
| SQL injection via GraphQL argument | critical | a quote-break in a schema-discovered String/ID argument raises a DB error; a balanced control does not |
| Broken object-level auth (IDOR/BOLA) | high | with two identities, user B receives user A's exact object twice; the same request unauthenticated does not (so it is access-controlled but not owner-scoped) |

### GraphQL

provenstrike discovers a GraphQL endpoint — at the target, or at the usual paths
(`/graphql`, `/api/graphql`, …) probed once from the site root — by confirming a
`{__typename}` query returns a GraphQL response. It then checks two
GraphQL-specific exposures that classic DAST and form-oriented scanners miss:
**introspection** left enabled (the whole schema is downloadable) and **field
suggestions** (the "Did you mean …" hints that leak schema names even with
introspection off). Both go through the same confirm-or-drop replay contract:
the signal must reproduce and a benign control query must stay quiet. provenstrike
does **not** send batched/aliased amplification queries — those are
denial-of-service probes, which it never performs.

When introspection is readable, provenstrike goes a step further than schema
disclosure: it reads the schema to find Query fields that take a `String`/`ID`
argument and tests **error-based SQL injection through that argument**. A
quote-break injected into the argument must raise a database error and a balanced
control must not — the same contract the HTTP SQLi detector uses, but reaching a
GraphQL resolver that query-string and form fuzzers never touch. It only injects
into fields whose other arguments are optional (so the query is valid and
actually executes), and it is bounded to a handful of fields.

### Out-of-band confirmation (SSRF)

Server-side request forgery can't be proven from the response the scanner
receives — the forged request leaves the target on a different channel. So
provenstrike runs a loopback **collaborator sink** for the duration of a scan,
injects a URL that points at it carrying a fresh marker, and confirms the
finding only when the target actually calls the sink with that marker (a benign,
non-URL control value must not). If the target can't route back to the scanner
host, SSRF simply goes unconfirmed — it is never falsely confirmed. Disable the
collaborator with `-no-oob`.

### Authenticated scanning & session testing (opt-in)

Most of an app's attack surface is behind a login. Add an optional `auth` block
to the policy and provenstrike will **log in before crawling and carry the
session on every probe**, so the crawl and every detector reach the
authenticated surface. It keeps the session alive across planning rounds and
re-authenticates automatically if the session drops mid-scan. A failed login is
never fatal — the scan continues unauthenticated.

The same `auth` block also drives the stateful **session checks** — session
fixation and logout invalidation. Those run on their own pristine cookies (the
global session is never injected into them), so their controls stay sound: a
finding is confirmed only when the flaw reproduces **and** a control holds — a
random session id must not look authenticated, and an unauthenticated request
must not satisfy the auth signal — so a session is never mistaken for a page
banner.

```json
"auth": {
  "login_url": "https://app.example.com/login",
  "login_page_url": "https://app.example.com/login",
  "fields": { "username": "tester", "password": "..." },
  "authed_url": "https://app.example.com/account",
  "authed_sig": "Sign out",
  "session_cookie": "sid",
  "logout_url": "https://app.example.com/logout"
}
```

`authed_sig` is any string the protected page shows only when logged in. All
`auth` URLs must be in scope. Omit the block (the default) to skip these checks.
See [examples/policy.auth.example.json](examples/policy.auth.example.json).

### Object-level authorization (IDOR / BOLA) with two identities

Broken object-level authorization is the #1 entry on the OWASP API Security Top
10, and it cannot be judged from a single session: you have to prove that *one
user can read another user's object*. Add a **second identity** as `auth2` and
provenstrike does exactly that. It crawls authenticated as identity A, collects
the object URLs A legitimately accessed (those carrying an id-like parameter),
then for each one runs a three-request proof:

1. **A fetches its own object** — it must be object-specific (the body echoes the
   id), not a shared dashboard.
2. **Control: unauthenticated** — the same request with no session. If it returns
   A's object, the resource is simply public, so nothing is reported.
3. **B fetches A's object** — a *different* authenticated user makes the same
   request. If B gets A's object back, byte for byte, and it reproduces, that is
   a confirmed IDOR/BOLA (CWE-639): the object is access-controlled but ownership
   is never enforced.

A properly scoped endpoint (where B gets a 403 or its own object instead) is a
true negative and stays silent — the control-first contract makes that automatic.

```json
"auth":  { "login_url": "…/login", "fields": { "user": "alice", "password": "…" },
           "authed_url": "…/me", "authed_sig": "logged-in", "session_cookie": "sid" },
"auth2": { "login_url": "…/login", "fields": { "user": "bob",   "password": "…" },
           "authed_url": "…/me", "authed_sig": "logged-in", "session_cookie": "sid" }
```

`auth2` requires `auth`, runs read-only `GET`s on object URLs the crawl already
found, and is bounded (at most 40 objects). Omit it to skip the cross-identity
check. See [examples/policy.bola.example.json](examples/policy.bola.example.json).

External tool adapters (optional, `-tools`): **nmap** (service scan), **httpx**
(fingerprint), **nuclei** (templates, medium+). A tool that isn't installed is
skipped, never fatal. Add `-isolate` to run each tool inside a hardened,
ephemeral container instead of on the host:

```bash
provenstrike scan -policy policy.json -tools -isolate            # docker, bridge net
provenstrike scan -policy policy.json -tools -isolate -network host   # localhost targets
```

Each container runs with `--read-only --cap-drop ALL --security-opt
no-new-privileges --user 10001 --pids-limit 256 --memory 512m --cpus 1` and no
host mounts. The host is scope-checked **before** any container is started.

### Extend with templates — new detectors, no Go, still verified

Add a detector by dropping a JSON file in a directory — no recompile:

```bash
provenstrike scan -policy policy.json -templates ./templates
```

```json
{
  "id": "sql-error",
  "severity": "critical",
  "cwe": "CWE-89",
  "inject": "{{base}}'",
  "match": { "body_contains_any": ["sqlite_error", "you have an error in your sql syntax"] },
  "control": "{{base}}"
}
```

The crucial difference from a Nuclei-style template: a provenstrike template is
**not a one-shot match**. The engine turns it into the same replay recipe every
built-in uses — the `inject` payload must reproduce the `match`, and the benign
`control` value must **not** — so a template finding is confirmed-or-dropped,
never a raw signature hit. `{{marker}}` (a fresh per-probe token) makes
reflection checks specific; a template without a `control` can only reach
`firm`. Templates run through the scoped client and the ledger like everything
else. Format and examples: [templates/README.md](templates/README.md).

## Use it in CI — the GitHub Action

Scan a staging URL on every push and send confirmed findings to GitHub code
scanning. Only findings provenstrike reproduces reach the Security tab.

```yaml
# .github/workflows/scan.yml
name: provenstrike
on: [workflow_dispatch]
permissions:
  contents: read
  security-events: write   # for the SARIF upload
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: ErenYeager1836/provenstrike@v0.5.0
        with:
          target: https://staging.example.com/
          authorized-by: Platform Security
          fail-on: high        # fail the job on a confirmed high/critical
          safe: 'true'         # skip external tools in CI
```

For full control, point `policy:` at a committed engagement file instead of
`target:`. Inputs: `target`, `policy`, `authorized-by`, `fail-on`, `safe`,
`max-requests`, `output`, `upload-sarif`. The Action builds provenstrike from
pinned source, so there is nothing external to trust.

## Container image

```bash
docker run --rm -v "$PWD/policy.json:/work/policy.json:ro" \
  ghcr.io/erenyeager1836/provenstrike:latest scan -policy /work/policy.json
```

## Manual testing as evidence — the recording proxy

```bash
provenstrike proxy -policy policy.json -addr 127.0.0.1:8080 -ca-dir ./ca
# point your browser's HTTP/HTTPS proxy at 127.0.0.1:8080
# trust the CA from http://127.0.0.1:8080/provenstrike-ca.pem
```

Every request the proxy forwards is scope-checked at dial time (out-of-scope
hosts are refused and logged) and appended to the evidence ledger as a
`proxy_exchange` — credentials and cookies redacted. HTTPS is intercepted with
leaf certificates minted on the fly and signed by the local CA. The ledger it
writes is verified by the same `provenstrike verify`.

## Attack chains

A list of findings undersells the risk: the real impact is often what several
of them do *together*. After verification, provenstrike correlates the
**confirmed** findings into attack chains — ordered paths where one weakness
enables the next until the whole reaches an impact no single finding carries
alone.

It works by **forward-chaining inference over capabilities**. Each confirmed
finding grants the attacker abstract capabilities (run script in the origin,
read arbitrary objects, execute SQL, make the server fetch a URL, …). A small,
curated set of textbook composition rules says which capabilities, taken
together, yield a new and usually greater one. The engine applies those rules to
a fixed point, and whenever it reaches a *terminal* capability that represents
real impact — account takeover, a cross-tenant data breach, credential-store
compromise, internal-network access — it reconstructs the chain of confirmed
findings that got there. Because it chains capabilities rather than hard-coded
pairs, it finds **multi-hop** paths (e.g. SQL injection → database read →
credential store → authenticate as anyone) and composes any findings that fit,
rather than only the combinations someone thought to enumerate.

The inference never weakens the core promise. A chain is only ever built from
findings that were already reproduced with a fresh marker and a passing negative
control, and only those at `confirmed` confidence are eligible — a chain is only
as sound as its weakest hop. Inference adds the interpretation ("these proven
facts compose into this attack"), not new evidence; the impact a chain names is
stated as a consequence, never a hop dressed up as proof. The pass is
deterministic, so the chains written to the tamper-evident ledger during the run
and the chains shown in the report are identical, and each chain points at the
union of its hops' ledger entries.

Composition rules shipped today, all textbook, all host-scoped:

- **Account takeover** — reflected XSS + a session cookie without `HttpOnly`:
  injected script reads `document.cookie`, steals the session, and acts as the victim.
- **Cross-tenant data breach** — broken object-level authorization + a
  session-handling weakness (fixation, missing logout invalidation, or a session
  id in the URL): the session gives a foothold, the IDOR turns it into bulk data
  exposure across accounts.
- **Credential-store compromise** — SQL injection (classic or through a GraphQL
  argument) on a host other confirmed findings show is an authenticated app: the
  injection reaches the credential store behind the login → authenticate as anyone.
- **Internal-network access** — SSRF + an open redirect: the redirect defeats the
  SSRF destination allowlist, reaching internal-only services and metadata endpoints.
- **Credential phishing** — an open redirect on a trusted authenticated domain:
  its own URL redirects users to attacker infrastructure for credential/token theft.
- **Credential leak** — an exposed secret (`.env`, `.git`, a path-traversal file
  read, or a cloud key leaked in a response body) on an authenticated app: the
  disclosed secrets likely include live credentials.
- **Server compromise** — server-side template injection escalated to code
  execution on a host other findings show is an authenticated app: SSTI → RCE →
  full control of the server and its data.
- **Cross-origin data theft** — a credentialed, origin-reflecting CORS policy on
  an authenticated app: a malicious site reads a logged-in victim's responses
  across origins.

Because the engine chains *capabilities* rather than fixed pairs, a single new
detector can light up several of these at once: the `alg:none` JWT detector grants
a session foothold (so it composes into cross-tenant breach just like a session
flaw), and the response-body secret scanner grants secret material (so it feeds
credential leak just like an exposed `.env`). New detectors feed the chains
automatically — a finding only has to declare which capabilities it grants.

> **Deliberately out of scope:** chains and detectors never include denial-of-service
> (e.g. GraphQL query batching/amplification) or write-based probes (e.g. mass-assignment
> that mutates state). provenstrike only makes idempotent, reproducible observations, so
> every finding can be safely replayed under the confirm-or-drop contract.

Chains appear in the terminal summary, an impact-first **executive summary** at the
top of the Markdown and HTML reports, the numbered hop path with the realized
impact, and the JSON/SARIF output.

### Try it — the bundled demo

A deliberately vulnerable demo app ships in `docs/demo/`. One command builds the
CLI, runs the app on loopback, scans it, and writes a self-contained HTML report:

```bash
bash docs/demo/run.sh      # → docs/demo/sample-report.html
```

The committed [`docs/demo/sample-report.html`](docs/demo/sample-report.html) is a
real run: ~a dozen confirmed findings that the engine correlates into several
named attack chains, each hop pointing back at verifiable ledger evidence.

## Reports

`-format text|json|md|sarif|html`. Every format carries the engagement and the
ledger head.

- **SARIF 2.1.0** drops straight into GitHub code scanning / CI.
- **HTML** is a self-contained report with the confirmed-by-replay markers.
- **JSON** includes the full dual-graph snapshot.

```bash
provenstrike scan -policy policy.json -format sarif -out findings.sarif
provenstrike scan -policy policy.json -fail-on high   # non-zero exit gates CI
```

## Verifying evidence

```bash
provenstrike verify -ledger run.ledger.jsonl
# LEDGER OK — 98 entries, head e309a077…

# Seal the chain so edits can't be recomputed without the key:
PROVENSTRIKE_LEDGER_KEY=... provenstrike scan   -policy policy.json
PROVENSTRIKE_LEDGER_KEY=... provenstrike verify -ledger run.ledger.jsonl
```

If the reported head matches, not a single captured byte was altered.

## Signed attestations — proof a third party can verify offline

The ledger proves **integrity** (nothing was altered). An attestation adds
**authenticity** (who produced it) in a small, portable file a client, auditor
or CI gate can verify with no network and no trust in provenstrike.

```bash
provenstrike keygen -o signer                     # Ed25519 keypair (signer.key / signer.pub)
provenstrike attest sign   -ledger run.ledger.jsonl -key signer.key -report run.json
provenstrike attest verify -bundle run.ledger.attestation.json \
                           -ledger run.ledger.jsonl -pubkey signer.pub
# SIGNATURE OK — signed by key id 2a01740b…
#   signer matches the pinned public key
#   attests ledger run.ledger.jsonl — 98 entries, head e309a077…
# LEDGER OK — run.ledger.jsonl matches the attestation (sha256, head and entry count)
```

The signed statement commits to the ledger's SHA-256, entry count and chain
head, plus the replay-confirmed findings. Verification re-checks the Ed25519
signature **and** that the evidence file on disk still matches what was signed —
so a tampered ledger or a swapped finding fails, and `-pubkey` pins the exact
signer you trust. Ed25519 + SHA-256 + PEM, all Go stdlib: nothing extra to trust
in the supply chain.

The format is specified in [ATTESTATION.md](ATTESTATION.md), and
[`examples/verify-attestation`](examples/verify-attestation/main.go) is a
**fully independent verifier — one Go file, standard library only, zero
provenstrike imports** — so a client or auditor can verify a bundle without
trusting or installing provenstrike at all:

```bash
cd examples/verify-attestation
go run . -bundle ../../run.ledger.attestation.json -ledger ../../run.ledger.jsonl -pubkey ../../signer.pub
```

## Run history and diffing

Every scan is saved to a local history (`.provenstrike/history` by default), so
you can track a target over time and see exactly what changed — which is what
turns a scanner into a regression gate. Findings are matched across runs by a
stable identity (detector + location + parameter), so the diff is new vs fixed
vs still-open, not a noisy text compare.

```bash
provenstrike scan -policy policy.json          # prints "since last scan: N new, M fixed"
provenstrike history                            # list past runs for every scope
provenstrike diff                               # new / fixed since the previous run
provenstrike diff -from <run-id> -to <run-id>   # compare any two runs
```

Runs are compared only within the same scope (engagement id + target set), and
the store is plain JSON files — no database. **This keeps provenstrike's
zero-dependency, no-`go.sum` property:** persistence adds no external library.
Disable it with `-store ""`.

## Configuration

The engagement **policy** (`provenstrike init`) is the only source of scope:

```jsonc
{
  "engagement": { "id": "ENG-2026-001", "authorized_by": "…",
                  "statement": "…", "expires": "2026-12-31" },
  "targets":     ["https://staging.example.com/"],
  "allow_hosts": ["staging.example.com", "*.staging.example.com"],
  "deny_cidrs":  ["10.0.0.0/8", "192.168.0.0/16"],
  "allow_ports": [80, 443],
  "deny_paths":  ["/logout", "/admin/*"],
  "rate_per_second": 5, "max_requests": 1500, "max_duration": "15m", "max_depth": 3
}
```

Optional environment:

| Variable | Purpose |
|---|---|
| `PROVENSTRIKE_LLM_PROVIDER` | `anthropic` \| `openai` \| `ollama` (empty = offline planner) |
| `PROVENSTRIKE_LLM_MODEL` / `_API_KEY` / `_BASE_URL` | model selection |
| `PROVENSTRIKE_LEDGER_KEY` | HMAC-seal the evidence ledger |

## Development

```bash
go test ./...          # hermetic: uses in-process httptest fixtures, no network
go test -race ./...
go vet ./...
```

The test suite includes an end-to-end run against a deliberately vulnerable
fixture and asserts that a *properly encoded* reflection and a *clean* server
produce **zero** findings — the false-positive guarantees, enforced in CI.

## License

Apache-2.0 — see [LICENSE](LICENSE).
