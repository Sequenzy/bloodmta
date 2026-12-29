# KumoMTA Static injection on the native listener

Use the native `POST /api/inject/v1` when a trusted local client already
produces complete MIME, can send a bearer token and can retain an immutable
request and idempotency key. This opt-in route writes to the same journal
as `/v1/submissions`. It does not need a Python process.

| Input | Listener | Digest to check after a lost response |
|---|---|---|
| Raw Static MIME, 1–100 recipients | Native API with `kumo_static` enabled | SHA-256 of the exact HTTP body bytes |
| Jinja/Static templates, structured MIME, per-recipient substitutions, 1–100 recipients, eager or deferred generation | Native API with `templates` enabled ([docs](templates.md)) | SHA-256 of the exact HTTP body bytes |
| Raw Static MIME for 1–100 recipients or [structured content](kumo-builder.md) for one | [Python adapter](kumo-static.md) | Adapter `--digest` of the saved request |
| [Simple placeholders](kumo-substitutions.md) in a single structured request | Adapter with `--simple-substitutions` | Adapter `--simple-substitutions --digest` |

Keep the same listener, spool, account, key and body for recovery.
The adapter translates to native submission JSON, so the two listeners
calculate different receipt digests for the same incoming Static request.

## Enable and test

Start with the [local test setup](../tools/README.md#set-up-a-local-test)
and a **fresh private spool**. Confirm that the only delivery target is
the loopback SMTP sink. Use one worker. Add both settings inside the
existing `[api]` section before the first start.

```toml
journal_receipts = true
kumo_static = true
```

Read the [journal layout rules](../API.md#inline-receipt-journal) before
reusing any spool. The route defaults to disabled. An authenticated
`GET /v1/capabilities` or `python3 tools/submit.py capabilities` advertises
`"kumo_static":true` when enabled. An absent field means the client should
stop. The API token also authorizes ordinary native submissions. Give it
only to clients trusted with that account.

Save this UTF-8 request as `notice.json` in a private directory.

```json
{
  "template_dialect": "Static",
  "envelope_sender": "sender@example.org",
  "recipients": [{"email":"reader@example.org","metadata":{"job":"notice-001","part":1}}],
  "content": "From: Sender <sender@example.org>\r\nTo: reader@example.org\r\nSubject: Notice\r\n\r\nHello\r\n"
}
```

Save a unique key alongside those exact bytes before sending. This example
uses the same key on every invocation so the second call replays the first.

```python
import http.client
import os
from pathlib import Path

client = http.client.HTTPConnection("127.0.0.1", 8000, timeout=30)
try:
    client.request("POST", "/api/inject/v1", Path("notice.json").read_bytes(), {
        "Authorization": "Bearer " + os.environ["BLOODMTA_TOKEN"],
        "Content-Type": "application/json",
        "Idempotency-Key": "static-notice-001",
    })
    with client.getresponse() as reply:
        print(reply.status, reply.read().decode())
finally:
    client.close()
```

## Acceptance and recovery

On a new submission HTTP 200 follows a successful journal sync. Independent
requests on different connections can share that sync, including requests to
`/v1/submissions`. Each request still needs its own key. Reads and duplicate
keys wait for earlier writes. For [metered accounts](../API.md#inline-receipt-journal),
the server can prepare requests together when it has enough credit for every
request at maximum fanout. It stages them and charges actual recipients in
request order. A failed sync returns HTTP 409 for the affected writes. An exact
replay returns the original counters without charging quota or sending
again. The sample response is

```json
{"success_count":1,"fail_count":0,"failed_recipients":[],"errors":[]}
```

`success_count` equals the recipient count unless `deferred_generation`
is true, which sets the counter to zero. This flag only changes the
response. There is no generator queue. The server always waits for durable
acceptance on this route, even with `Prefer: respond-async`. Delivery
and any configured signing on delivery can still fail.

On timeout, disconnect or an ambiguous write, stop automatic retries.
Look up the original key on the same account and spool.

```sh
sha256sum notice.json
python3 tools/submit.py status --key=static-notice-001
```

Check `state` is `queued`, compare `request_sha256` and verify one distinct
message ID per recipient in order. Even JSON whitespace and the counter
flag affect this digest. A missing record can race an in-flight commit.
HTTP 409 means a key conflict or uncertain outcome. Preserve the request
and investigate before acting. Never change keys or transport to resolve
uncertainty. Errors use the [native error schema](../openapi.yaml).

If you handle bounces and expirations through JSONL or webhooks, set
[`suppress_dsn = true`](configuration.md#http-failure-reporting) in `[api]`
to avoid mailing an additional DSN for new HTTP submissions. The default
is `false`. Retained event journals already provide event-only reporting.
SMTP submissions are unaffected.

## Recipient metadata

The optional [KumoMTA recipient object](https://docs.kumomta.com/reference/http/kumod/schemas/Recipient/)
field `metadata` accepts a flat JSON object. BloodMTA stores its entries directly
in each recipient's envelope `meta`. Strings stay strings. Numbers keep their JSON
spelling and booleans and null become `"true"`, `"false"` and `"null"`.
Each map may have up to 32 unique keys of 1–128 UTF-8 bytes without ASCII controls.
Values may occupy 1024 bytes each. The sum of key and value lengths plus four bytes
per pair must fit in 8192 bytes. Duplicate keys, nested objects, arrays and overflows
reject the whole submission with 422.

[Policy](policy-hooks.md) may add or replace keys before signing. The same bounds
apply after merging. Metadata survives retries, restart and compaction and appears
in events and configured webhooks. Keep secrets and sensitive content out of it.

## Supported input

Both `Authorization: Bearer …` and `Idempotency-Key` are required even on
trusted loopback. Missing authentication gives 401 and a missing key gives
400. A KumoMTA client must set these headers and request the Static dialect.
There is no IP-based exemption or automatically generated key.

- Send HTTP/1.1 with an explicit length, UTF-8 JSON, no content encoding
  and a key of 1–128 ASCII letters, digits, underscores or hyphens.
  Headers fit in 8 KiB. The body defaults to 1 MiB and can be raised to
  [40 MiB](configuration.md#large-http-submissions). The native message size,
  32 MiB multi-recipient fan-out, sender policy, signing, receipt capacity, suppression
  and account quota checks apply to the entire batch.
- Require the exact dialect `Static`. Expressions stay literal.
  Use an allowed envelope sender, distinct bare recipient addresses and
  one complete raw MIME string. Duplicate checks normalize domains and
  remove local-part quoting, preserving local-part case. The separate
  suppression check also folds ASCII case. Include one nonempty From header and
  a blank line before the body. Use LF or CRLF and at most 998 bytes per
  line. Bcc and Resent-Bcc are refused. Everyone sees the same message
  headers. BloodMTA normalizes line endings and can add its own headers.
- Typed clients may send empty `substitutions` maps at either level,
  optional [recipient metadata](#recipient-metadata) and `name: null`. Omit `trace_headers` or set
  both `received_header` and `supplemental_header` to false. In that object
  only `header_name: "X-KumoRef"` and `include_meta_names: []` are optional.
  Omit `deferred_spool` or set it to false. Unknown and duplicate fields
  fail the request.

The route does not run Lua, generate templates
or return partial recipient successes. Use the [two-server comparison](kumo-compare.md)
to check raw messages on loopback. Run `python3 -B tests/kumo_native.py .blood/bloodmta`
to check authentication, admission, signing, receipt replay and recovery.
