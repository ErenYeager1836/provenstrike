# Security and responsible use

provenstrike is an **active** penetration-testing tool. It sends real attack
probes (injection payloads, redirect abuse, file-access attempts) to its
targets. Run it **only** against systems you are authorised to test.

## Built-in safeguards

- **Authorisation is mandatory.** A policy without an `engagement` block
  (`id`, `authorized_by`, `statement`, `expires`) is refused. An expired
  engagement is refused. There is no "just scan this URL" mode.
- **Scope is enforced at dial time.** Every connection's resolved IP is checked
  against the policy, so redirects, wildcard DNS and DNS-rebinding cannot move a
  scan onto hosts you did not authorise. Cloud-metadata (169.254.169.254) and
  link-local ranges are denied unless explicitly allowed.
- **External tools run with a fixed argv** — no shell, no string interpolation —
  and the target host is scope-checked before the tool launches.
- **Budgets** cap requests, duration, crawl depth and rate. A safe mode
  (`-safe`) skips external tools and the higher-impact active checks.
- **Evidence is tamper-evident.** The hash-chained ledger lets a third party
  confirm the report was not edited after the fact.

## What provenstrike will not do

It does not attempt exploitation beyond what is needed to *prove* a class of
vulnerability (e.g. it confirms error-based SQLi via an error signature; it does
not dump data). It does not brute-force credentials, run DoS, or persist access.

## Reporting a vulnerability in provenstrike itself

Open a private security advisory on the GitHub repository, or an issue marked
security if private reporting is unavailable. Please do not include live
credentials or third-party data in reports.
