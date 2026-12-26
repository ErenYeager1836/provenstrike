# provenstrike attestation format

An attestation is a small JSON file that commits to a scan's evidence ledger and
findings, signed with an Ed25519 key. It lets a third party verify **offline**
that a result is authentic and that the evidence has not changed — without
trusting, or even installing, provenstrike.

This document specifies the format precisely enough to write an independent
verifier. One such verifier ships in
[`examples/verify-attestation`](examples/verify-attestation/main.go): a single
Go file, standard library only, zero provenstrike imports.

- Statement type: `https://provenstrike.dev/attestation/v1`
- Signature: Ed25519 (RFC 8032)
- Hashes: SHA-256

## Bundle

A bundle is a JSON object with two members:

```json
{
  "statement": { ... },
  "signature": { "alg": "ed25519", "keyid": "<hex>", "public": "<base64>", "sig": "<base64>" }
}
```

### `statement`

The signed payload. Field order is significant for the canonical bytes (below).

| Field | Type | Notes |
|---|---|---|
| `_type` | string | `https://provenstrike.dev/attestation/v1` |
| `tool` | string | `provenstrike` |
| `version` | string | tool version that produced it |
| `produced_at` | string | RFC 3339 timestamp |
| `engagement` | string | engagement id (omitted if empty) |
| `ledger` | object | the evidence ledger committed to (below) |
| `findings` | object | optional findings summary (below) |

`ledger`:

| Field | Type | Notes |
|---|---|---|
| `name` | string | ledger file name |
| `sha256` | string | hex SHA-256 of the **entire ledger file** |
| `entries` | number | entry count |
| `head` | string | the ledger's chain head (hash of the last entry) |
| `hmac_keyed` | bool | true if the chain is HMAC-keyed rather than plain SHA-256 |
| `kinds` | object | map of entry kind → count (omitted if empty) |

`findings` (optional):

| Field | Type | Notes |
|---|---|---|
| `counts` | object | severity → count |
| `confirmed` | array | replay-confirmed findings: `{type, severity, location, param?, cwe?, evidence[]}` |

### `signature`

| Field | Type | Notes |
|---|---|---|
| `alg` | string | `ed25519` |
| `keyid` | string | `hex(sha256(public_key_bytes))` |
| `public` | string | base64 (std) of the 32-byte Ed25519 public key |
| `sig` | string | base64 (std) of the 64-byte signature over the canonical statement |

The public key travels in the bundle so it verifies offline. A verifier that
wants to trust a **specific** signer compares the embedded key (or `keyid`)
against a key it has pinned out of band.

## Canonical bytes

The bytes that are signed and verified are the **compact JSON encoding of the
`statement`**, produced so that any conforming implementation reproduces them
exactly:

1. Encode the statement as JSON with **no insignificant whitespace** (no
   indentation).
2. Do **not** escape HTML characters (`<`, `>`, `&` stay literal) — i.e. Go's
   `json.Encoder` with `SetEscapeHTML(false)`.
3. Strip any trailing newline.
4. Object member order is the field order in the table above; map members
   (`kinds`, `counts`) are ordered by their keys, as `encoding/json` emits them.
5. Omitted-when-empty fields (`engagement`, `findings`, `kinds`, …) are absent,
   not null.

The signature is `Ed25519.Sign(private_key, canonical_bytes)`.

## Verifying

1. Parse the bundle.
2. Decode the public key; check `keyid == hex(sha256(public))`.
3. Re-derive the canonical bytes from the parsed `statement` and check
   `Ed25519.Verify(public, canonical, sig)`.
4. (Optional) pin: require the embedded public key to equal a trusted key.
5. (Optional) evidence: given the ledger file, check its SHA-256 equals
   `ledger.sha256`. A byte-identical file is proof it is exactly what was
   signed. For a non-HMAC ledger you may also recompute the hash chain and
   confirm `entries`/`head` match.

### Ledger hash chain

Each ledger line is an object `{seq, time, kind, prev, hash, data}`. The first
entry's `prev` is 64 zeros. For each entry, `hash` is:

```
hash = hex( SHA-256(
  "provenstrike-ledger-v1\n" ||
  decimal(seq) || "\n" ||
  time || "\n" ||
  kind || "\n" ||
  prev || "\n" ||
  data                      // the raw JSON bytes of the "data" member
))
```

with `prev` of entry *n* equal to `hash` of entry *n−1*. When the policy set an
HMAC key (`PROVENSTRIKE_LEDGER_KEY`), the hash is `HMAC-SHA-256` with that key
instead; an offline verifier without the key relies on the file SHA-256 match.

## Example

```bash
# produce
provenstrike keygen -o signer
provenstrike attest sign -ledger run.ledger.jsonl -key signer.key -report run.json

# verify with provenstrike …
provenstrike attest verify -bundle run.ledger.attestation.json -ledger run.ledger.jsonl -pubkey signer.pub

# … or with the independent, stdlib-only verifier (no provenstrike needed)
cd examples/verify-attestation
go run . -bundle ../../run.ledger.attestation.json -ledger ../../run.ledger.jsonl -pubkey ../../signer.pub
```
