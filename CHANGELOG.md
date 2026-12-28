# Changelog

All notable changes to provenstrike are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0] - 2026-12-28

### Added
- **Four new attack-chain compositions:** *server compromise* (SSTI → remote
  code execution on an authenticated app), *cross-origin data theft* (a
  credentialed, origin-reflecting CORS policy on an authenticated app), and
  richer *credential-leak* / *credential-store* paths fed by the new detectors.
  The engine now chains through a `remote-code-execution` capability, so an SSTI
  can also compose into file-read → secret → credential-leak paths.
- **Secret-material detector** (`secret-exposure`): scans response bodies for
  high-confidence secret shapes (AWS/Google keys, Slack/Stripe/GitHub tokens,
  private-key blocks) and confirms by structural replay against a
  non-existent-sibling control. Grants the correlation engine `secret-material`.
- **Unsigned-JWT detector** (`jwt-weakness`): flags an `alg:none` (unsigned) JWT
  issued by the app — forgeable by construction — confirmed by re-observing the
  unsigned token on replay. Grants a session foothold, so it composes like the
  session-handling findings (e.g. into a cross-tenant breach with an IDOR).
- **Cookie-flag findings are now replay-confirmed.** `insecure-cookie` carries a
  structural-replay recipe, so a script-readable (HttpOnly-less) cookie reaches
  `confirmed` and can serve as a chain hop — making the XSS → cookie → account-
  takeover chain fire on real runs, not just in theory.
- **Impact-first executive summary** at the top of the text, Markdown and HTML
  reports (`Report.Executive`): leads with the most severe correlated attack
  chain, or the most severe standalone finding when none chain.
- **Bundled demo** (`docs/demo/`): a deliberately vulnerable loopback app and
  `run.sh` that scans it and writes a self-contained showcase HTML report; a real
  committed `sample-report.html` demonstrates the correlated chains end to end.

### Notes
- Denial-of-service probes (e.g. GraphQL query batching/amplification) and
  write-based probes (e.g. state-mutating mass-assignment) remain deliberately
  out of scope: every detector makes only idempotent, reproducible observations.

## [0.4.0] - 2026-12-26

provenstrike stops at listing findings no longer: it now proves how they
compose. A capability-based inference engine turns the confirmed findings into
multi-hop attack chains — each hop an independently replayed finding — all the
way to the impact they reach together.

### Added
- **Attack-chain correlation** (`internal/correlate`): a forward-chaining
  inference engine that composes the *confirmed* findings into multi-hop attack
  paths. Each finding grants abstract capabilities; curated, textbook
  composition rules combine capabilities to a fixed point, and every terminal
  impact reached (account takeover, cross-tenant data breach, credential-store
  compromise, internal-network access via an SSRF allowlist bypass, credential
  phishing, credential leak) is reconstructed as an ordered chain of confirmed
  findings. Because it chains capabilities rather than finding-type pairs, it
  finds paths of arbitrary depth (e.g. SQL injection → database read →
  credential store → authenticate as anyone) and a new detector joins the chains
  just by declaring what it grants. Every hop is an independently replayed
  finding; inference adds interpretation, not new evidence, and a chain of fewer
  than two findings is discarded. The pass is deterministic, so each chain is
  logged to the tamper-evident ledger (`attack_chain`) and the exploration graph
  during the run and recomputed identically for the report. Chains surface in
  the terminal summary, Markdown, HTML, JSON, and SARIF
  (`properties.attackChains`).

## [0.3.0] - 2026-12-26

Two new high-impact detectors that reach where LLM/DAST scanners rarely do —
object-level authorization and GraphQL argument injection — plus project
hardening.

### Added
- `THREAT_MODEL.md`: an auditable threat model — assets, trust boundaries, ten
  threats mapped to code and tests, and the deliberate non-goals (no DoS, no
  destructive payloads, no exploitation beyond proof).
- CI now runs `govulncheck` (a toolchain tool, so the project stays zero-dep) to
  track known standard-library CVEs.
- **GraphQL argument injection (error-based SQLi).** When introspection is
  readable, the GraphQL detector now reads the schema to find Query fields that
  take a `String`/`ID` argument and tests error-based SQL injection through that
  argument (CWE-89): a quote-break must raise a database error and a balanced
  control must not. It reaches resolvers that query-string/form fuzzers never
  touch, injects only where other arguments are optional, and is bounded to a
  few fields. No batching/aliasing (DoS) probes.
- **Broken object-level authorization (IDOR/BOLA) detector.** A new optional
  second identity (`auth2`) enables a two-identity, cross-session access-control
  test: provenstrike crawls as user A, collects the object URLs A accessed, and
  confirms (CWE-639, OWASP API #1) only when user B receives A's exact object
  twice while an unauthenticated control does not. Properly scoped endpoints stay
  silent. Bounded to 40 objects, read-only GETs, cookies driven explicitly via
  the `bola:` probe purpose.

## [0.2.1] - 2026-12-26

Showcase and validation for the v0.2.0 features — no behaviour changes to the
scanner itself.

### Changed
- Refreshed the README demo GIF (`docs/demo.gif`) to show the v0.2.0 story end to
  end: scan DVGA → GraphQL introspection confirmed → verify the ledger → sign an
  attestation → verify it OFFLINE with the independent stdlib-only verifier.
  `docs/demo.sh` reproduces it.

### Added
- `BENCHMARKS.md`: a second real-app run against the Damn Vulnerable GraphQL
  Application — GraphQL introspection confirmed by replay (field suggestions
  correctly not reported on a build that omits them), and the full sign/verify
  chain exercised on the live run, verified by both provenstrike and the
  independent stdlib-only verifier.
- `ATTESTATION.md` specifies the signed-attestation format (bundle schema,
  canonical signing bytes, ledger hash chain), and `examples/verify-attestation`
  is an independent, standard-library-only verifier (zero provenstrike imports)
  tested against genuine bundles — so the "verify offline, trust nobody"
  property is demonstrably implementable by a third party.

## [0.2.0] - 2026-12-26

Four features that push provenstrike past typical autonomous / LLM scanners,
all preserving zero external dependencies and the replay-verified contract.

### Added
- Authenticated scanning. When the policy carries an `auth` block, the engine
  now logs in before crawling and carries the session cookie on every probe
  (crawl and all detectors), so the authenticated surface is actually scanned.
  It keeps the session alive across rounds and re-authenticates if it drops. The
  stateful session checks (fixation, logout) are exempt from the global session,
  so their unauthenticated controls stay sound. Login failure is non-fatal.
- Verified detector templates. `provenstrike scan -templates <dir>` loads
  declarative JSON detectors (parameter injection) with no Go and no recompile.
  Unlike a one-shot template, each is turned into the standard replay recipe:
  the `inject` payload must reproduce the `match` and the benign `control` must
  not, so a template finding is confirmed-or-dropped. `{{marker}}`/`{{base}}`
  placeholders; example templates in `templates/`.
- GraphQL support: endpoint discovery (at the target or the usual paths probed
  once from the site root) plus two GraphQL-specific detectors — introspection
  enabled and field-suggestion schema disclosure — each replay-verified with a
  benign control. No batching/aliasing amplification probes (those are DoS).
- Signed, offline-verifiable attestations. `provenstrike keygen` creates an
  Ed25519 keypair; `provenstrike attest sign` commits to a ledger's SHA-256,
  entry count, chain head and replay-confirmed findings and signs it;
  `provenstrike attest verify` checks the signature, optionally pins the signer
  (`-pubkey`), and re-checks that the ledger on disk still matches what was
  signed. The ledger proves integrity; the attestation adds authenticity, in a
  portable file a third party can verify with no network and no trust in
  provenstrike. Ed25519 + SHA-256 + PEM, all Go stdlib — no new dependency.

## [0.1.8] - 2026-12-26

### Changed
- CI: bumped `actions/checkout` to v7.0.1 and `actions/setup-go` to v7.1.0 (both
  now run on Node 24, clearing the Node 20 deprecation warning). Actions remain
  SHA-pinned with version comments.

### Added
- This changelog (`CHANGELOG.md`), covering every release back to v0.1.0.

## [0.1.7] - 2026-12-26

### Added
- `BENCHMARKS.md`: a full run against OWASP Juice Shop — 1 confirmed critical
  SQL injection (CWE-89) on `/rest/products/search`, 88 unreproducible
  candidates dropped (zero false positives), 621 requests, and a 712-entry
  hash-chained ledger that `verify` re-checks end to end.

### Fixed
- Error-based SQLi detection missed the Node/SQLite error form that Juice Shop
  emits (`SQLITE_ERROR: ... syntax error`). Added the `sqlite_error`,
  `sequelizedatabaseerror`, `sqlstate`, and `unterminated quoted string`
  signatures; the replay negative control guards them against firing on
  incidental matches.

## [0.1.6] - 2026-12-19

### Added
- Optional headless-Chrome endpoint discovery over CDP, for endpoints that only
  appear after JavaScript runs (`-headless`, `-chrome <path>`). Built on a
  from-scratch, stdlib-only WebSocket (RFC 6455) and CDP client — no external
  dependency. Scope-locked via Chrome `--host-resolver-rules`; discovered
  endpoints are re-crawled through the scoped client.
- `ARCHITECTURE.md`: a deep-dive on the three guarantees (scope at the socket,
  replay-verified findings, tamper-evident ledger), the scan loop, the verifier
  contract, and how to add a detector.

### Changed
- The real-browser headless test is gated behind `PROVENSTRIKE_HEADLESS_E2E=1`
  so CI (which ships a Chrome it cannot launch sandboxed) stays green.

## [0.1.5] - 2026-12-19

### Added
- SPA-aware static JavaScript endpoint discovery: inline and external JS is
  scanned for URLs/paths and folded into the crawl.
- A validated Mermaid architecture diagram in the README (replacing the ASCII
  sketch).

## [0.1.4] - 2026-12-19

### Added
- Run persistence and scan diffing — compare a scan against a prior run to see
  what changed. Pure stdlib, no database.

## [0.1.3] - 2026-12-19

### Added
- Auth/session detectors: session fixation, missing logout invalidation, and
  session identifiers carried in the URL.

## [0.1.2] - 2026-12-19

### Added
- SSRF detector with an out-of-band collaborator for blind confirmation.

## [0.1.1] - 2026-12-17

### Added
- Path-traversal / LFI, server-side template injection (SSTI), and
  CRLF-injection detectors.

## [0.1.0] - 2026-12-17

### Added
- Initial release: the crawl → plan → probe → replay-verify → write-back loop,
  scope enforced at dial time, the hash-chained evidence ledger with
  `provenstrike verify`, and the first detector set. Single Go binary, zero
  external dependencies, no `go.sum`.

[Unreleased]: https://github.com/ErenYeager1836/provenstrike/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/ErenYeager1836/provenstrike/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/ErenYeager1836/provenstrike/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/ErenYeager1836/provenstrike/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/ErenYeager1836/provenstrike/compare/v0.1.8...v0.2.0
[0.1.8]: https://github.com/ErenYeager1836/provenstrike/compare/v0.1.7...v0.1.8
[0.1.7]: https://github.com/ErenYeager1836/provenstrike/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/ErenYeager1836/provenstrike/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/ErenYeager1836/provenstrike/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/ErenYeager1836/provenstrike/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/ErenYeager1836/provenstrike/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/ErenYeager1836/provenstrike/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/ErenYeager1836/provenstrike/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/ErenYeager1836/provenstrike/releases/tag/v0.1.0
