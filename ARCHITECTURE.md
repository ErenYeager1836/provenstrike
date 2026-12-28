# Architecture

provenstrike is an autonomous web penetration tester whose defining constraint
is **trust**: a human should be able to believe a finding without re-checking
it, and believe the record of how it was produced without trusting the tool.
Every design decision below follows from that.

It is ~6,400 lines of Go across 19 internal packages, with **zero external
dependencies** — no `go.sum`, only the standard library. That is a deliberate
security property (nothing in the supply chain to audit) and it shapes several
choices documented here.

---

## The three guarantees

1. **Scope is enforced at the socket.** The tool cannot send a byte to a host or
   port the engagement does not authorise — not because every call site
   remembers to check, but because the check lives at the one place every
   request must pass: the dialer.
2. **Nothing is reported that cannot be reproduced.** A detector only produces a
   *candidate*. A candidate becomes a *finding* only if a fresh-random-marker
   request reproduces the effect **and** a benign control request does not.
3. **The evidence is tamper-evident.** Every request, response, decision and
   finding is appended to a hash-chained ledger. Changing one recorded byte
   breaks the chain at that entry, and the final report carries the chain head.

---

## The loop

```
crawl → plan → probe → verify → write-back → (repeat until goal met or budget spent)
```

- **Crawl** (`internal/crawl`) walks the in-scope targets breadth-first,
  discovering endpoints, query parameters and HTML forms. It is **SPA-aware**:
  it reads inline scripts and same-origin JS bundles and extracts the URLs and
  paths a single-page app's backend is reached through — no code execution, so
  no browser is required for the default crawl. Every fetch goes through the
  scoped client.
- **Plan** (`internal/plan`) is handed the current state and a *fixed menu* of
  legal, already-scope-checked actions. An LLM (`internal/llm`,
  Anthropic / OpenAI-compatible / Ollama) **re-ranks and prunes** that menu — it
  can never add to it, so a hallucinated action is structurally impossible.
  Without an LLM a deterministic rule planner orders the menu. This is the whole
  point of the design: the model chooses *what to look at next*, never *what is
  true*.
- **Probe** (`internal/detect`, `internal/tools`) runs the chosen detectors and
  external tools, each emitting candidates with a reproduction recipe.
- **Verify** (`internal/verify`) replays each recipe (see below). Survivors
  become findings; the rest are dropped and recorded as dropped.
- **Write back** into the two graphs (`internal/graph`) and the ledger
  (`internal/ledger`), then re-plan with the new state.

The engine (`internal/engine`) owns this loop and its budgets (requests, time,
rounds).

---

## Scope at the socket (`internal/scope`, `internal/probe`)

The policy file is an engagement contract: it must name an `id`, an
`authorized_by`, a `statement`, and an `expires` date, or the tool refuses to
run. It declares allowed hosts, CIDRs, ports, denied paths, rate limit and
budgets.

Enforcement is not scattered through the code. `probe.ScopedDialer` wraps the
HTTP transport's `DialContext`, and it is the single chokepoint every request —
from the crawler, the detectors, the tools, and the recording proxy — passes
through. At dial time it:

1. resolves the host,
2. checks **every** candidate IP against the policy (not just the first),
3. dials only an approved IP, and
4. refuses a public host that resolves to a private IP unless an `allow_cidrs`
   entry names it — a **DNS-rebinding guard**.

Cloud-metadata (`169.254.169.254`) and link-local ranges are denied by default.
Because the check is at the socket, a redirect, an SSRF payload, or a tool that
builds its own request cannot route around it.

---

## The replay verifier (`internal/verify`)

The contract is one sentence:

> A candidate is confirmed only if a request carrying a fresh random marker
> triggers the signal, **and** a benign control request does not.

This kills the two failure modes that make automated / LLM pentest output
untrustworthy:

- **Pages that echo everything.** The negative control would also trigger, so
  the candidate is dropped.
- **One-off flukes.** The fresh marker reproduces the *exact* effect, not a
  cached artefact of the original probe.

A detector ships a `finding.Recipe`: an `Inject(marker)` that builds the
marker-carrying request, a `Trigger` that decides whether the response proves
the bug for *that* marker, and an optional `Control` that must stay quiet. A
candidate with no recipe can only ever reach `Firm` (reported, flagged as not
independently reproduced) — that is how passive, observational findings
(security headers, a session id in a URL) are represented honestly.

**Out-of-band confirmation.** SSRF can't be proven from the HTTP response,
because the forged request leaves the target on a different channel. The Recipe
therefore has an optional `Observe(marker)` hook, and the verifier treats a
marker as fired when `Trigger` fires *or* `Observe` reports an out-of-band
interaction (polled briefly). `internal/oob` runs a loopback collaborator sink;
the SSRF detector injects a URL pointing at it and confirms only when the target
calls the sink with the exact marker. No reachable sink ⇒ SSRF goes unconfirmed,
never falsely confirmed.

---

## The evidence ledger (`internal/ledger`)

An append-only JSONL log. Each entry stores a payload and a digest computed over
`(previous digest ‖ this entry)`. The digest is SHA-256, or HMAC-SHA-256 when
`PROVENSTRIKE_LEDGER_KEY` is set (integrity vs. authenticity). `Verify` walks
the file and recomputes the chain; it fails at the first entry whose stored
digest does not match, naming the entry. The report embeds the chain head, so a
reader can bind a report to an exact, unaltered evidence trail.

Request/response bodies are recorded, with secret request headers and
`Set-Cookie` values redacted in the stored copy (the caller still sees what it
actually sent).

---

## Signed attestations (`internal/attest`)

The ledger establishes **integrity** — nothing was altered. An attestation adds
**authenticity** — who produced it — in a portable file that verifies offline.
`attest sign` reads a finished ledger, re-verifies its chain, and signs a compact
JSON statement committing to the ledger's SHA-256, entry count, chain head and
replay-confirmed findings. The signature is Ed25519; the public key travels in
the bundle, and its key id is `hex(sha256(pub))`.

`attest verify` re-derives the signed bytes from the parsed statement (so
reformatting the file is harmless), checks the Ed25519 signature, optionally
pins an expected signer, and — given the ledger — re-checks that the file on
disk still matches the attested digest, head and count. A tampered ledger or a
swapped finding fails. Keys are PEM-wrapped raw Ed25519 (seed for the private
key); the whole package is `crypto/ed25519` + `crypto/sha256` + `encoding/pem`,
no external signing library.

The bundle format is specified in `ATTESTATION.md`, and
`examples/verify-attestation` is an independent verifier (one stdlib-only Go
file, no provenstrike imports) — the "verify offline, trust nobody" property is
only real if someone other than provenstrike can implement it, so we ship one
and test it against genuine bundles.

---

## The two graphs (`internal/graph`)

- The **asset graph** records *what exists*: hosts, endpoints, parameters,
  forms, technologies.
- The **exploration graph** records *what was tried, what it produced, and why*:
  plan steps, probes, verifications, outcomes.

They are linked by anchors, so every finding traces back through the step that
produced it to the asset it is bound to and the ledger entries that prove it.

---

## Attack-chain correlation (`internal/correlate`)

After the loop ends, the engine composes the confirmed findings into attack
chains: ordered paths in which one weakness enables another until the whole
reaches an impact no single finding carries alone.

It is a small **forward-chaining inference engine over capabilities**. Each
confirmed finding `provides` abstract capabilities (`script-execution-in-origin`,
`cross-user-object-read`, `sql-execution`, `server-side-request-egress`, …). A
curated set of composition rules maps sets of capabilities to a new one
(`sql-execution` → `database-read`; `database-read` + `authenticated-application`
→ `credential-store-compromise`; `server-template-evaluation` → `remote-code-execution`
→ `server-compromise`). `solve` seeds the capabilities the findings
grant and applies the rules to a fixed point; for every *terminal* capability
reached it walks the derivation back to the confirmed findings that produced it,
ordered entry→impact. Because it chains capabilities rather than finding-type
pairs, it discovers multi-hop paths and composes any findings that fit — and a
new detector joins the chains simply by declaring the capabilities it grants.

The design keeps the central guarantee intact. `Correlate` is a pure,
deterministic function of the finding set; only findings at `Confirmed`
confidence are eligible, because a chain is only as sound as its weakest hop and
every hop must already have survived replay-plus-control. A chain of fewer than
two distinct findings is discarded — it would just be a finding. Inference adds
interpretation, never a new unproven claim: the impact a chain names is a stated
consequence of its hops, not a hop presented as proof. Each chain unions the
ledger hashes of its hops, so it points at exactly the evidence that backs it.

Because the pass is deterministic, the engine logs each chain to the ledger
(`attack_chain` entries) and the exploration graph during the run, while the
report recomputes the identical set for rendering — ledger and report always
agree. The rule set is curated on purpose: an unsound chain is worse than none.

---

## Detectors (`internal/detect`, `internal/authsession`)

Each detector implements a small interface (`Key`, `Severity`, `NeedsParams`,
`Run`) and, for active checks, returns candidates carrying a Recipe. Built-ins
cover reflected XSS, error-based SQLi, SSTI, path traversal / LFI, CRLF, open
redirect, CORS, SSRF (out-of-band), exposed files, response-body secret material
(cloud keys, provider tokens, private-key blocks), unsigned (`alg:none`) JWTs,
directory listing, security headers, cookie flags and session-id-in-URL. The
secret-material, JWT and cookie-flag detectors confirm by *structural replay*:
the property (a key in the body, an `alg:none` header, a cookie still lacking a
flag) is re-observed on a fresh fetch, so these deterministic findings reach
`confirmed` and can act as chain hops. A **GraphQL** detector discovers an
endpoint (at the target or the usual paths from the site root) and checks
introspection and field-suggestion disclosure, each replay-verified with a
benign control; it performs no batching/aliasing amplification (DoS) probes.
When introspection is readable it also reads the schema (`injectableFields`) to
find Query fields taking a `String`/`ID` argument and tests error-based SQL
injection through that argument — a quote-break must raise a DB error and a
balanced control must not — reaching resolvers that query-string/form fuzzers
never touch, bounded to a few fields whose other arguments are optional.

**Templates** (`LoadTemplates`) let a detector be added as a JSON file with no
Go. A template describes a parameter injection, a response matcher and a benign
control; `ParseTemplate` validates it and adapts it to the `Detector` interface,
building the same replay recipe the built-ins use. A template with no control
can only reach `firm` — it is never promoted to `confirmed` without a passing
control. Templates are appended to the registry via `engine.Options.ExtraDetectors`.

**Authenticated scanning.** When the policy carries an `auth` block, the engine
logs in before the crawl (`authsession.Login`) and installs the session cookie
on the client via `SetSessionHeaders`, so the crawl and every detector reach the
authenticated surface. It re-checks the session at each round and re-logs-in if
it dropped. The session is carried on every probe *except* those whose purpose
is prefixed `authsession:` or `bola:` — the stateful checks below, which must
control their own cookies. Login failure is non-fatal: the scan proceeds
unauthenticated.

**Stateful session checks** (`internal/authsession`) don't fit the per-endpoint
model, so they live apart and run only when the policy carries an opt-in `auth`
block. They log in through the scoped client (which keeps no cookie jar and does
not auto-follow redirects, so cookie state is fully controlled) and test
**session fixation** (a pre-auth id not rotated at login) and **logout
invalidation** (a pre-logout cookie still authenticates). Each confirms only
when the flaw reproduces twice *and* a control holds — a random id must not
authenticate; an unauthenticated request must not satisfy the auth signal.

**Object-level authorization (IDOR/BOLA)** (`authsession.CheckBOLA`) runs when the
policy adds a second identity, `auth2`. The engine crawls authenticated as A,
collects the discovered object URLs that carry an id-like parameter
(`collectBOLATargets`), and for each asks whether identity B can read A's object.
The proof is three requests per object: A fetches its own object (must be
object-specific — its body echoes the id), an unauthenticated control (if it
returns the object, the resource is public, so nothing is reported), and B
fetching A's object. It confirms (CWE-639) only when B receives A's exact body,
twice, while the unauthenticated request does not. These requests use the `bola:`
purpose, so the global session is never injected and every cookie is explicit.
The check is bounded to 40 objects and issues read-only `GET`s.

### Adding a detector

1. Implement the interface in a new file under `internal/detect`.
2. Return candidates with a `finding.Recipe` (`Inject` + `Trigger`, and a
   `Control` unless the check is purely observational).
3. Register it in `detect.Default()`; add its key to the planner's
   `paramDetectors` set if it needs request parameters.
4. Add a positive test (confirmed on a vulnerable fixture) **and** a negative
   test (nothing on a clean server). The negative test is not optional — it is
   what keeps the false-positive rate at zero.

---

## External tools, isolated (`internal/tools`)

nmap, httpx and nuclei are optional adapters with **fixed argv** (no shell),
scope-checked before launch, and skipped (never fatal) when not installed. With
`-isolate` each runs inside a hardened, ephemeral container
(`--read-only --cap-drop ALL --security-opt no-new-privileges --user 10001`,
pids/memory/cpu limits, tmpfs) via an `Isolator` interface (`Direct` or
`Container`). The host is scope-checked *before* the container is launched.

---

## Run history and diffing (`internal/store`)

Each scan is saved as one JSON file under a store directory. Runs are grouped by
a stable scope key (engagement id + target set) and compared by **finding
identity** (`detector + location + parameter` hash), so a diff is *new / fixed /
still-open*, not a text compare. This turns the scanner into a regression gate.
It is plain files — no database — which is what keeps the zero-dependency
property while still delivering the feature.

---

## Reporting and the proxy

- `internal/report` renders JSON, Markdown, SARIF 2.1.0 (for GitHub code
  scanning) and a self-contained HTML report, with CWE/OWASP mapping.
- `internal/server` serves a live web console (SSE) during a scan.
- `internal/proxy` is a recording MITM proxy: it forwards HTTP, MITMs HTTPS via
  CONNECT with on-the-fly leaf certificates from a local CA, and records
  scope-checked exchanges into the same ledger — so manual testing becomes
  first-class evidence alongside the automated run.

---

## Package map

| Package | Responsibility |
|---|---|
| `scope` | Engagement policy: parse, validate, and the host/IP/port/path checks. |
| `probe` | Scoped, rate-limited, recording HTTP client; the `ScopedDialer` chokepoint. |
| `crawl` | Breadth-first, scope-bound crawl; SPA/JS endpoint discovery. |
| `detect` | The detectors and their reproduction recipes (incl. GraphQL). |
| `authsession` | Stateful session-fixation / logout-invalidation checks, and the two-identity IDOR/BOLA check. |
| `verify` | The replay verifier (marker + control). |
| `oob` | Out-of-band collaborator sink for SSRF confirmation. |
| `finding` | Finding / Candidate / Recipe / Severity / Confidence types. |
| `ledger` | Append-only, hash-chained (optionally HMAC) evidence log. |
| `attest` | Ed25519-signed, offline-verifiable attestations over a ledger. |
| `graph` | The asset graph and the exploration graph. |
| `correlate` | Composes confirmed findings into proven attack chains. |
| `plan` | Planner interface; deterministic rule planner. |
| `llm` | Provider-agnostic LLM client that re-ranks the fixed action menu. |
| `tools` | External-tool adapters and container isolation. |
| `engine` | The scan loop, budgets, and finding recording. |
| `report` | JSON / Markdown / SARIF / HTML output. |
| `server` | Live web console (SSE). |
| `proxy` | Recording MITM proxy with a local CA. |
| `store` | Run history and diffing. |
| `run` | Assembles a complete scan from a policy for the CLI and server. |

`cmd/provenstrike` is the CLI (`init`, `scan`, `serve`, `proxy`, `verify`,
`report`, `history`, `diff`, `keygen`, `attest`).

---

## Why zero dependencies

It is a security tool; its own supply chain is part of its threat model. No
third-party modules means nothing to audit beyond the Go standard library, no
`go.sum` to pin, and a single statically-linked binary that cross-compiles
cleanly. When a feature tempted a dependency — a database for run history, a
headless browser for SPA crawling — the capability was instead delivered with
the standard library (a file store; static JS analysis). Where DOM-executed
crawling is genuinely wanted, it is provided as an **optional** component that
speaks the Chrome DevTools Protocol over a from-scratch, stdlib-only WebSocket
client, and is simply skipped when no browser is present — so the default build
keeps its guarantee.
