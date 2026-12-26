# Detector templates

A template is a JSON file that defines a parameter-injection detector **without
writing Go**. Unlike a one-shot template in other scanners, a provenstrike
template is still held to the replay contract: the engine builds a reproduction
recipe from it, and a finding is **confirmed only when the injected payload
reproduces the match and the benign `control` value does not**. A template with
no `control` can only ever reach `firm` — it is never silently promoted to
`confirmed`.

Run a scan with templates:

```bash
provenstrike scan -policy policy.json -templates ./templates
```

Every `*.json` file in the directory is loaded. Each template becomes a detector
keyed `template:<id>`, injected into the same planner menu as the built-ins.

## Fields

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | Stable identifier; the detector key is `template:<id>`. |
| `name` | | Human title (defaults to `id`). |
| `severity` | yes | `info` \| `low` \| `medium` \| `high` \| `critical`. |
| `cwe`, `owasp` | | Classification, surfaced in the report and SARIF. |
| `summary`, `remediation`, `references` | | Report text. |
| `method` | | HTTP method, default `GET`. |
| `param` | | Inject only this parameter; omit to inject every parameter on the target. |
| `inject` | yes | The payload placed in the parameter. |
| `match` | yes | Response matcher (at least one condition). |
| `control` | | Benign parameter value; the match must **not** fire for it. Omit to forgo confirmation. |

### Placeholders

Expanded in `inject`, `control`, and every matcher string:

- `{{marker}}` — a fresh random token, unique per probe. Use it for reflection
  checks so the match is specific to this request, not to a page that echoes
  everything.
- `{{base}}` — the parameter's original observed value.

### `match`

All set conditions must hold (AND); `body_contains_any` is an OR over its own
entries.

| Condition | Meaning |
|---|---|
| `status` | Response status code must equal this. |
| `body_contains_any` | Body contains at least one of these substrings, case-insensitively (placeholders expanded). |
| `body_regex` | Body matches this regular expression (`{{marker}}`/`{{base}}` are regexp-quoted). |
| `header_equals` | Map of response header name → exact value (placeholders expanded). |

## Examples in this directory

- [`reflected-marker.json`](reflected-marker.json) — reflection XSS: the marker
  must come back unencoded; the control (`{{base}}`) must not.
- [`sql-error.json`](sql-error.json) — error-based SQLi: a quote raises a DB
  error; the balanced control does not.

## Safety

Templates inherit every provenstrike guarantee: requests go through the scoped,
rate-limited client (out-of-scope hosts are refused at dial time), each is
recorded in the evidence ledger, and findings are confirmed by replay with a
control. A template cannot reach a host the policy does not allow.
