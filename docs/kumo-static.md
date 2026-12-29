# KumoMTA injection through the Python adapter

[The optional Python adapter](../tools/kumo_static.py) accepts a narrow
subset of KumoMTA's `POST /api/inject/v1`. Use it for trusted clients that
can save a stable key before sending. Use a raw MIME string or
[build a message with attachments](kumo-builder.md) for one recipient.
The adapter runs separately from BloodMTA and uses the public
[submission API](../API.md#submission-and-recovery). It has no database,
queue, automatic retries or fallback transport.

Journal accounts can also accept [raw Static MIME directly](kumo-native.md)
with `kumo_static = true`, or full [native Jinja/Static templates,
per-recipient substitutions, structured MIME, and deferred generation](templates.md)
with `templates = true` without running the Python adapter.
The adapter computes a different receipt digest because it translates
the input. Keep retries on the original listener.

## Try it locally

Use Python 3.11 or later with the standard library. Follow the
[local setup](../tools/README.md#set-up-a-local-test) to start the
loopback SMTP sink and BloodMTA with the demo HTTP account. Keep both
listeners private and verify that the smart host points at the test sink.
Use a dedicated native account and spool. Other senders on the same
account share its key namespace and receipt capacity.

Configure two independent secrets in the adapter's environment. Supply
`BLOODMTA_TOKEN` for the native account and a separate
`BLOODMTA_STATIC_TOKEN` for callers. Both use `bm1_` followed by 64
lowercase hex digits. Generate each using 32 random bytes. Give the
calling process only the second token. Keep secrets out of arguments,
shell history, logs and source control.

```sh
python3 tools/kumo_static.py --port 8001 --upstream 8000
```

For [simple Jinja substitutions](kumo-substitutions.md) on structured
messages, add `--simple-substitutions` to both the server command and
the offline digest command. Leave it off to reject Jinja requests.

Save this UTF-8 request as `notice.json` in a private directory.

```json
{
  "template_dialect": "Static",
  "envelope_sender": "sender@example.org",
  "recipients": [{"email":"reader@example.test"}],
  "content": "From: Sender <sender@example.org>\r\nTo: reader@example.test\r\nSubject: Notice\r\nMIME-Version: 1.0\r\n\r\nHello\r\n",
  "deferred_generation": false,
  "deferred_spool": false
}
```

Save the original request and key together before transmitting. This
example uses one fixed key so running it again on the same account
replays the same request. Use a new unique key for each new message.

```python
import http.client
import os
from pathlib import Path

client = http.client.HTTPConnection("127.0.0.1", 8001, timeout=30)
try:
    client.request("POST", "/api/inject/v1", Path("notice.json").read_bytes(), {
        "Content-Type": "application/json",
        "Authorization": "Bearer " + os.environ["BLOODMTA_STATIC_TOKEN"],
        "Idempotency-Key": "example-notice-001",
    })
    with client.getresponse() as reply:
        print(reply.status, reply.read().decode())
finally:
    client.close()
```

## Acceptance and recovery

Both response modes wait for a **durable native receipt**. The adapter
checks native 201 or replay 200, queued state, exact translated request
digest and one distinct positive 64-bit message ID per recipient.
This confirms queue acceptance. SMTP delivery can still fail.

| Input | HTTP 200 response for the example |
| --- | --- |
| `deferred_generation` absent or false | `{"success_count":1,"fail_count":0,"failed_recipients":[],"errors":[]}` |
| `deferred_generation: true` | `{"success_count":0,"fail_count":0,"failed_recipients":[],"errors":[]}` |

The normal success count equals the number of recipients. The deferred
flag reproduces KumoMTA's zero counter only. BloodMTA queues the supplied
message immediately. No generator queue or deferred spooling is used.
The adapter sends at most one native POST per incoming request. It never
requests provisional 202 and treats one as an uncertain result.

Local input or authentication failures return 4xx before submission.
A verified native [suppression](../API.md#http-recipient-suppression)
returns `403 {"error":"recipient_suppressed"}` for the whole batch.
A verified native key conflict returns 409. Stop and reconcile the
original key. Every other unconfirmed native result, including unexpected
responses, other native policy errors and rate limits, maps conservatively to
`503 {"error":"outcome_unknown"}`. Errors never report partial acceptance.
A disconnect can also leave the outcome unknown.

For a lost or uncertain response, stop automatic retries. Use the same
adapter version to calculate the native digest offline. Then have the
trusted native operator check the original account and spool.

```sh
python3 tools/kumo_static.py --digest < notice.json
python3 tools/submit.py --port 8000 status --key=example-notice-001
```

Compare the digest with `request_sha256`, verify queued state and check the
ID count. A missing key can race the initial commit. An unreadable or
conflicting receipt requires operator reconciliation. Never switch keys,
accounts or transports to resolve uncertainty. Plan for
[receipt capacity](receipt-capacity.md) and preserve all receipt history.

The digest covers compact UTF-8 JSON with sorted object keys for
`content`, `envelope_sender` and `recipients`, preserving recipient order.
Whitespace outside strings and the response counter flag do not affect
the digest. Keep the original flags too so a replay returns the same
counts.

## Supported inputs and limits

- Plain IPv4 loopback on `127.0.0.1` for both sockets. Only use on a
  trusted host. Keep proxies, forwarding and public listeners disabled.
  The adapter handles one request at a time and closes each connection.
  A slow client blocks others. This tool is intended for migration tests.
- Require HTTP/1.1, the exact path above, the numeric `Host` with port,
  one bearer token, explicit `Content-Length`, JSON content type with optional
  UTF-8 charset, and `Idempotency-Key` containing 1–128 ASCII letters,
  digits, underscores or hyphens. The only other accepted headers are
  `Accept`, `Accept-Encoding`, `Connection` and `User-Agent`. Headers
  including the request line fit in 8 KiB. No chunking, compressed bodies,
  repeated headers, browser origins, `Expect` or `Prefer`.
- Require explicit `template_dialect` of `Static` for raw MIME and the
  [Static builder](kumo-builder.md). The optional `Jinja` subset accepts
  simple placeholders in the subject and text or HTML bodies only.
  Custom tracing, queue labels and per-recipient metadata are unsupported.
  Both optional generation and spool flags must be booleans and
  `deferred_spool` must stay false. Extra fields and duplicate JSON keys
  fail the request.
- Use one bare sender and 1–100 distinct `{"email":"..."}` recipients
  for raw MIME. Builder requests take one recipient with an optional name.
  Use dotted DNS domains and ASCII local parts made of letters, digits,
  underscores, hyphens, plus signs and separating dots. Maximum lengths
  are 64 bytes for the local part and 254 bytes overall. Domain comparison
  ignores case. Native authorization and batch limits also apply.
- Input and translated JSON each have a 1 MiB ceiling. Message lines
  allow 998 bytes. Include exactly one nonempty From header and a blank
  line before the body. Bcc and Resent-Bcc are refused. All recipients
  see the same headers and body. Use separate messages for private
  personalization. The caller controls visible headers. BloodMTA applies
  its own normalization, header additions, signing and delivery policy.
  For raw input supply complete MIME including encodings. KumoMTA-specific rebuilding,
  Lua hooks, trace headers, partial recipient errors and management APIs
  are outside this adapter.

## Verify

Run the loopback fixtures, then the optional SMTP exercise with the
built executable, OpenSSL and a writable private cache directory.

```sh
python3 -B tests/test_kumo_static.py
python3 -B tests/kumo_static_live.py .blood/bloodmta
python3 -B tests/kumo_builder_live.py .blood/bloodmta
```

The exercises check suppression, counters, receipt lookup, exact replays,
changed-content conflicts, rendered MIME, SMTP delivery and DKIM signatures.
The optional [structured comparison](kumo-compare-builder.md) checks
decoded content against a local KumoMTA.
