# Compare Static injection on loopback

[tests/kumo_compare.py](../tests/kumo_compare.py) starts a local KumoMTA,
checks its HTTP responses and SMTP deliveries, then stops it before starting
BloodMTA. Both receive the same four request bodies at `POST /api/inject/v1`.
The check exercises the native BloodMTA listener directly. It runs separately
from the regular test suite and collects no performance measurements.

## Run

Use an unprivileged account on a trusted Linux test host with external
networking disabled and IPv4 loopback available. The driver needs Python
3.11 or later with assertions enabled, the standard library, OpenSSL on
`PATH`, a writable `~/.cache`, and both local executables. Use a `kumod`
build with Static injection and support for the supplied
[Lua policy](../bench/mta/results/deferred/dkim-stack/http-bundle/synthetic.lua).
The KumoMTA fixture was checked with `2026.12.24-e632e0ea`.

From the checkout, set `KUMOD` to the path of the executable. With BloodMTA
built at `.blood/bloodmta`, run

```sh
python3 -B tests/kumo_compare.py --kumod "$KUMOD" --bloodmta .blood/bloodmta
```

To check the KumoMTA installation and policy alone, replace
`--bloodmta .blood/bloodmta` with `--kumo-only`. A full pass prints

```text
ok   KumoMTA  4 injections, 6 recipients
ok   BloodMTA  4 injections, 6 recipients, 4 native receipts
```

Each process gets a fresh private work directory, spool, ephemeral ports
and a separate [SMTP receiver](../tests/e2e.py). The policy trusts HTTP
clients on `127.0.0.1` and routes every domain to the receiver. Its signing
hook uses a disposable RSA key. BloodMTA uses the receiver as its sole smart
host, with inbound relay disabled, `[api]` settings `journal_receipts = true`
and `kumo_static = true`, a fresh bearer token and one `Idempotency-Key` per
request. All listeners bind to `127.0.0.1`. The driver removes its temporary
files on success or a handled failure.

## What must match

Every request uses `template_dialect: "Static"`, `deferred_spool: false`,
`sender@example.org` and a complete MIME string. Each recipient object has
only an `email` field. Both servers must answer HTTP 200 with zero failures
and empty `errors` and `failed_recipients` lists.

| Recipients | MIME content | `success_count` with `deferred_generation: false` | With `true` |
| --- | --- | --- | --- |
| 1 | UTF-8 text sent as 8-bit data | 1 | 0 |
| 2 | UTF-8 text and a binary attachment, both base64-encoded | 2 | 0 |

Even when the counter is zero, the sink must receive each envelope recipient
exactly once from the expected sender. The check matches the original From,
To, Subject, Message-ID, Date and MIME-Version headers and compares decoded
MIME parts, including literal `{{ name }}`, Unicode, dot-prefixed lines,
the case identifier and attachment name and bytes. Delivery order, SMTP
recipient grouping, MIME transfer encoding, added trace headers and DKIM
signatures can differ. The check makes no claim about signing or equivalent
queue internals.

For BloodMTA each authenticated `GET /v1/submissions/{key}` must return
`queued`, the SHA-256 digest of the exact JSON bytes sent to the injection
endpoint and one distinct positive 64-bit message ID per recipient. The
driver checks for reused IDs across all four receipts. SMTP delivery is
verified independently of the receipts.
