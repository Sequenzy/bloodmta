# Local submission and the KumoMTA API review

Use the [local setup and client guide](tools/README.md) to submit to a test sink.
The [OpenAPI document](openapi.yaml) covers eight `/v1` endpoints and
the optional native `/api/inject/v1` route. This is
an experimental contract. Use synthetic mail and keep all listeners on loopback.

Optional [queue controls](docs/queue-admin.md) require a separate admin
credential. See [static DKIM profiles](docs/dkim-identities.md) and
[retained events](#retained-event-journal) for additional opt-in settings.

For KumoMTA clients, enable [native Static injection](docs/kumo-native.md)
to post raw MIME to `/api/inject/v1` with a journal account, or enable
[native templates](docs/templates.md) (`templates = true`) for MiniJinja
templates, structured MIME content, per-recipient substitutions, and
crash-safe deferred body generation directly on both `/api/inject/v1` and
`/v1/submissions`. The separate
[Python adapter](docs/kumo-static.md) also supports a single-recipient
[MIME builder](docs/kumo-builder.md) and opt-in
[simple substitutions](docs/kumo-substitutions.md). All paths require
a bearer token and a stable key, and confirm a durable receipt before
returning HTTP 200/201, even with a zero deferred-generation counter.
Keep the original path for recovery because the adapter hashes translated JSON.

## What we learned from KumoMTA

We evaluated the public contract and the local KumoMTA source at `e632e0ea`.
KumoMTA's [HTTP API](https://docs.kumomta.com/reference/http/kumod/) covers injection,
queue and message inspection, suspension, bouncing, rebinding, tracing and more. Its
[request schema](https://docs.kumomta.com/reference/http/kumod/schemas/InjectV1Request/)
supports raw or structured content, substitutions per recipient, attachments, metadata
and deferred generation. For bulk personalized messages it has a clear feature lead.

The main design question for an automated client is what it can safely do after a timeout.
The [documented injection response](https://docs.kumomta.com/reference/http/kumod/api_inject_v1_post/)
reports successes, failures, failed recipients and errors. The success count is zero for
deferred generation. We found no request-level idempotency key and receipt lookup in that
injection contract. Operators can add their own policy and tracking. A client with a lost
response cannot infer the original result from those counts alone.

| Task | BloodMTA decision | Remaining gap |
|---|---|---|
| Discover how to submit | Read limits and supported content through `GET /v1/capabilities` | One account per listener |
| Check a request first | `POST /v1/validate` checks parsing and policy and exercises the configured DKIM keys | No DNS, delivery, free-space or future capacity guarantee |
| Send to a group | One accepted batch, IDs in recipient order, no silent partial success in the reply; opt-in `api.templates` supports multi-recipient Jinja/Static personalization, structured MIME, and crash-safe deferred generation | Deferred generation requires eager mode if `on_message` must change routing labels |
| Resolve a lost response | Look up a durable key and compare `request_sha256` with the exact body | Interrupted writes can require operator reconciliation |
| Observe deliveries | Inspect a receipt's remaining entries, match IDs to JSON events and read Prometheus gauges. Optional retained journals (`v10`/`v11`, and legacy `v8`/`v9`) support [live admin reads](docs/live-events.md) and offline export | One reader per relay. A crash can lose stdout events. Older layouts cannot reconstruct every verdict |
| Manage queued mail | An optional admin token permits inspection, suspension, bounce and label changes | Temporary rules persist until removed or expired. Assigned work can still finish. No live trace or routing changes |
| Operate from an agent | The client validates by default, submits explicitly, returns JSON, and never resends automatically | No privilege separation between validation, read access and submission |

A [client-side attachment builder](tools/README.md#add-local-attachments) turns a
structured request and explicitly selected local files into raw MIME for this same
API. The server never accepts filesystem paths. Save the generated JSON before
submitting so a retry uses the same bytes.

By default two durable receipt writes surround each queue commit. New spools can
use the [inline receipt journal](#inline-receipt-journal) with a single commit. Independent submissions can share
one commit. The loop gives parsing, signing and receipt writes to available Blood tasks
and waits for the group before replying. Slow storage can still delay SMTP clients.
An optional [pending response](#pending-responses) lets a cooperating client
send the next request while the previous write awaits a shared sync.
The [native HTTP benchmark](bench/mta/results/deferred/dkim-stack/HTTP.md)
times submission through SMTP delivery and confirmation of pending receipts.

## Configure an existing local test instance

The API is off by default. To enable it, append this section and restart. Generate a fresh
token using the [setup guide](tools/README.md), then compute the digest in a private shell.

```sh
python3 -c 'import hashlib, os; print(hashlib.sha256(os.environ["BLOODMTA_TOKEN"].encode()).hexdigest())'
```

```toml
[api]
port = 8000
username = "demo"
sender_domains = ["example.org"]
token_sha256 = "<64 hexadecimal digits from the command above>"
max_receipts = 100000
```

Keep the spool private. The listener binds to `127.0.0.1` only and uses plain HTTP.
Use it on a trusted host. Do not expose it through a proxy or container port forwarding.
Send `Authorization: Bearer <token>` on every request. SMTP and HTTP credentials must differ.
The username identifies the queue tenant and scopes receipts. Keeping it unchanged across
token rotations preserves lookup access. Configure `relay_from = []` at the top level to
disable independent IP-based SMTP relay. Domain permissions govern the envelope sender.
By default raw message authors control headers including From and Bcc.
[Static DKIM profiles](docs/dkim-identities.md) impose additional restrictions.
Only give the account to a trusted sender. Prefer structured content when headers are untrusted.

## HTTP recipient suppression

Optionally add a list of bare envelope mailboxes inside `[api]` and
restart the relay. Keep the configuration private.

```toml
suppressed_recipients = ["blocked@example.test", "other@example.test"]
```

Omit the setting to disable it. Startup rejects an empty list, more than
10,000 entries, malformed mailboxes and duplicates after normalization.
Comparison converts internationalized domain names to ASCII, removes SMTP
local-part quoting and folds ASCII case on both sides of the @. This can
block multiple case-sensitive mailboxes. Non-ASCII local bytes, dots and
plus tags remain distinct. The submitted delivery address stays unchanged.

For a matching envelope recipient, validation and new submissions reject
the **whole batch** with HTTP 403 and
`{"code":"recipient_suppressed","field":"recipients","retryable":false}`.
There is no partial delivery, quota debit, provisional 202 or new receipt.
The response omits addresses, but an authorized client can test individual
addresses. Use a trusted account. The policy also applies to
[native Static injection](docs/kumo-native.md) and the [adapter](docs/kumo-static.md).

Existing receipts, conflicts and uncertain outcomes take precedence. An
exact replay after a policy change returns the original receipt. This
setting does not recall accepted mail or stop its retries. SMTP ingress,
internally generated bounces and visible headers are outside the check.
If you also accept SMTP, configure the separate
[SMTP list](docs/configuration.md#smtp-recipient-suppression) or disable SMTP relay.
There is no live reload or automatic complaint processing.

## Per-account limits

The optional setting `message_rate = "100/min"` inside `[api]` allows a burst of 100 recipients.
A token bucket refills continuously and resets to full on restart. A request spends one
credit per recipient when staged. A failed commit can have an ambiguous outcome and keeps
that debit. Receipt reads, validation and replays are free. Validation checks the static
batch size, irrespective of how much credit is available now.

`GET /v1/capabilities` reports the smaller of the configured burst and 100 as
`max_recipients`. An oversized batch gets 422 `recipient_batch_too_large` when it
exceeds the configured burst. Divide it into smaller requests with independent keys.
For HTTP 429 `rate_limited`, wait at least the `Retry-After` seconds before retrying
the identical bytes with the same key. The CLI exposes this as `retry_after_seconds`.

## Request contract

By default each HTTP/1.1 connection serves one request. Supply Host, Content-Length and
`Content-Type: application/json` for POST. Headers may occupy 8 KiB and the UTF-8 request
body 1 MiB by default. See [large HTTP submissions](docs/configuration.md#large-http-submissions)
for `api.max_request_bytes` (up to 40 MiB) and retryable 503 `inbound_busy`.
The server rejects duplicate framing headers, transfer encodings, Expect and
bytes following a complete request in the same buffer. It allows up to 16 connections and
sets a ten-second deadline starting at accept. Excess connections can close without a reply.

Set `keep_alive = true` in `[api]` to reuse an authenticated connection after a successful
request. The client must read the entire response before sending another request and
authenticate on every request. Errors and `Connection: close` end the connection. Each
successful request starts a new ten-second deadline. Idle connections occupy the same
16 slots, so leave room for other clients and monitoring.

Use a bare `envelope_sender`, a list of 1–100 distinct `{"email":"..."}` recipients and one
`content` value. Domain comparison ignores ASCII case. A raw string must have a header
section with exactly one nonempty From field and a blank line before the body. An object
with `subject` and `text` produces UTF-8 plain text addressed to undisclosed recipients.
Each line may occupy up to 998 bytes. LF becomes CRLF. Bare CR, NUL, malformed headers,
unknown properties and repeated JSON keys fail validation. A missing Date and Message-ID
are added before signing. Raw MIME headers must fit in 1 MiB. For two or more
recipients, normalized message bytes including Date multiplied by recipient count
must fit in 32 MiB. A single recipient uses the configured message limit. Queue records have separate space for trace, signatures
and envelope metadata.

With `templates = true` in `[api]`, `/v1/submissions`, `/v1/validate`, and
(when `journal_receipts = true`) `/api/inject/v1` also accept bounded
MiniJinja/Static templates, `global_substitutions` (and `substitutions` on
`/api/inject/v1`), per-recipient `name` and `substitutions`, structured MIME
`content` (`from`, `reply_to`, `subject`, `text_body`, `html_body`,
`amp_html_body`, `headers`, `attachments`), and `deferred_generation`. Plain
raw-body and `{"subject", "text"}` requests stay on the existing zero-overhead
fast path. See [templates and deferred generation](docs/templates.md).

With `queue_labels = true` in `[api]`, a trusted client may also specify
`queue_tenant` and `queue_campaign` as [queue labels](docs/queue-admin.md).
The optional `queue_metadata_sha256` binds a 64-digit hexadecimal digest
to the request. The client keeps the metadata. `queue_signing_domain`
asserts an exact customer signing domain. It cannot select another signer.
These four fields are rejected when labels are off. They all participate
in the receipt hash.

Only the native Static route accepts [`recipients[].metadata`](docs/kumo-native.md#recipient-metadata).
Its bearer token and idempotency key are mandatory on loopback. Each recipient's
durable `meta` accompanies delivery events and [HTTP queue deliveries](docs/configuration.md#http-queue-delivery).

For event-only bounce and expiry reporting without a retained journal, see
[`api.suppress_dsn`](docs/configuration.md#http-failure-reporting).

## Submission and recovery

1. Save a unique key and immutable request bytes before calling `POST /v1/submissions`.
   Use 1–128 ASCII letters, digits, underscores or hyphens for `Idempotency-Key`.
2. HTTP 201 means the spool and receipt were committed. HTTP 200 on an identical replay
   returns the same receipt. A receipt records queue acceptance. Delivery can still fail,
   and a crash after a downstream SMTP acceptance can lead to another delivery attempt.
   Only clients that opt into [pending responses](#pending-responses) can receive
   HTTP 202. Keep the saved request until a confirmed receipt is available.
3. After a lost response, use `GET /v1/submissions/{key}`. Check the digest, including all
   original whitespace. A 404 may race the original request. Keep the original key, account,
   spool and bytes together. Never use a fresh key to resolve an uncertain send.
4. A 409 with `idempotency_conflict` means the key belongs to other bytes. A 409 with
   `outcome_unknown` means a pending, unreadable or damaged receipt. Stop automation and
   reconcile against the queue and event logs. In particular a crash between spool commit
   and receipt completion can leave mail queued under a pending intent.
5. Errors have `code`, `field` and `retryable`. Correct malformed inputs and permission
   errors before submitting. Use bounded backoff only on retryable failures.

With file-based receipts each key consumes a directory entry in `receipts/` under the spool lock. It stores a digest, IDs or a
pending marker, and a checksum bound to the account and key. File-based receipts persist through
delivery and restart without automatic expiration; new keys are refused once `max_receipts`
(1–1,000,000) is reached with `retryable: false`. For indefinite operation with automatic receipt
expiry and a 10,000,000 concurrent receipt ceiling, use the [inline receipt journal](#inline-receipt-journal).
Removing receipts, changing usernames, or restoring the spool separately from its receipts can allow duplicates.

## Concurrent submissions

The default writer keeps individual v1 intents and v2 completed receipts. It can group a
contiguous run of authorized submissions with distinct keys, with up to 16 clients and
1 MiB of combined request bodies. The group stops at a repeated key, read, validation,
expired connection or receipt capacity boundary. With file receipts, a login with a recipient
quota uses the serial path. Large fan-outs can trigger separate commits within a group.

For a new deployment, setting `group_receipts = true` in `[api]` also allows immutable
v3 receipt files. A ready burst of at least two submissions can collect more requests
for up to 600 microseconds of polling. An isolated submission has no collection delay.
The loop still waits for durable intents, a successful queue commit, and durable
completed receipts in that order. Never retry a 409 automatically.

Each v3 file holds up to 16 checksummed, key-bound records and is capped at 4 KiB.
The server publishes one directory entry per key using hard links. Individual files
are used when a group is too large or linking is unavailable. Replacements use new
files and atomic rename. Editing a shared file in place can invalidate several keys.
A write failure can leave several outcomes unknown. Keep the whole directory with
the spool, including pending records, when backing up and restoring.

The option defaults to false. Disabling it stops new v3 writes and retains read support
for existing v3 files. **Downgrade caveat** — older binaries cannot replay v3 receipts
and return an unknown outcome for those keys. Keep a v3-capable binary for rollback.

## Inline receipt journal

Use a **new empty private spool** with these optional settings in the existing `[api]`
section. Both default to false.

```toml
journal_receipts = true
keep_alive = true
```

Set `workers = 1` or leave the worker setting out. Omit `group_receipts`.
New journal spools support crash-safe receipt expiry and use `LOCK/v12` by default,
`LOCK/v13` for [signing on delivery](#sign-on-delivery), `LOCK/v14` for the
[reserved journal](#reserved-journal), `LOCK/v15` for an append
[retained event journal](#retained-event-journal), and `LOCK/v16` for a reserved
retained event journal. Pre-existing `LOCK/v5`–`v11` spools keep their original
permanent-receipt format without silent conversion (and refuse explicit
`receipt_retention_seconds` or `max_receipts > 1,000,000`). Older binaries refuse
`LOCK/v12`–`v16` at lock validation without modifying files. No in-place upgrade or
downgrade is provided. Switching to an empty directory resets the idempotency history.
Keep the original spool and keys together for replay and drain any outstanding mail.
Never resubmit an old key to a new queue to resolve an uncertain outcome.

Each submission stores the account/key digest, request digest, first ID, recipient
count, and creation timestamp (`Record.due` in `v12`–`v16`) immediately before the
recipient records. HTTP 201 follows a successful sync of the whole batch. A replay
returns the same IDs even after delivery for as long as the receipt is retained.
Before deleting an old segment, `v12`–`v16` write a compact binary `BLODARC2`
`receipts-*.log` archive (78 bytes per receipt); legacy `v5`–`v7` and `v10`–`v11`
write the v1 hex archive while legacy `v8`–`v9` retain all original segments. Once
an archived segment has zero live recipients (including compacted copies), its
retained events (if any, including webhook consumers) have all been cleaned up, and
`api.receipt_retention_seconds` has elapsed (default **604,800 seconds / 7 days**,
allowed **3,600–31,536,000 seconds**, never less than `event_retention_seconds`),
the server durably advances `receipt-floor-v1`, unlinks the expired archive, and
evicts its keys from memory in bounded per-turn steps. **After expiry, a key is
unknown and will be accepted as a new submission if sent again**; clients must not
retry past the retention window. On expirable journal spools, `max_receipts` bounds
concurrently retained receipts (default 100,000, up to **10,000,000**; ~102–116
bytes/receipt in RAM, ~0.30s restart at 1M and ~3.5s at 10M), and hitting the limit
returns retryable HTTP 503 `receipt_limit` with `Retry-After`. Back up the entire
directory, including locks, segments, archives, `receipt-floor-v1`, and any recovery
markers, as a single consistent snapshot. The 64-entry first-attempt message cache
holds up to another 4 MiB of payloads.

A failed queue sync returns 409 and blocks new keys until restart. Recovery can still
find a whole submission whose sender never saw a reply. A surviving receipt marker
with missing recipients reserves that key as unknown in v5–v7. Retained layouts
(v8–v11) refuse recovery on incomplete submissions. Only complete groups can enter
delivery. A damaged marker with identifiable recipients, a broken archive chain or
detected permanent segment corruption can prevent startup. If an unreadable gap
could conceal an entire key, the server persists `receipts-uncertain`, reports itself
unready and returns 409 for unknown keys. Existing verified receipts remain readable.
Preserve the spool and reconcile it with independent records before resuming.
Removal of an entire tail without a trace is indistinguishable from an earlier
snapshot. This journal cannot replace backups.

For an HTTP-only sender with `relay_from = []` and no SMTP logins, available
Blood tasks can sign distinct submissions while the loop serves sockets.
Independent unmetered requests can finish out of order. Duplicate keys and reads
wait for earlier writes. A configured smart host can reuse outbound sessions
across gaps up to 50 ms.

When these workers sign before acceptance (v5), the server sizes each
commit according to the number of live HTTP connections. With eight
connections it can start a sync at three ready requests. With sixteen it
can start at six. It includes all eligible results already available and
never waits for more requests than it has dispatched. The loop can read
the next requests during a short sync when another connection is live.
New submissions still wait for durable storage before success.

On Linux systems where at least three fast physical cores make up a
majority of the available cores, HTTP workers that sign before acceptance
can share the faster set. The socket loop and disk writer keep their full
inherited CPU masks. Missing topology or a failed bind leaves ordinary
scheduling in place. See the [delivery measurements](bench/mta/results/delivery-cpu/README.md).

With `message_rate`, the server may prepare a group when the available allowance
covers 100 recipients per request, starting at two requests. It admits requests
in order and charges only the recipients actually staged. Replays, conflicts
and rejected requests consume no allowance. A failed sync leaves the outcome
uncertain and retains those charges until restart. The server falls back to
individual checks when credit runs low. This does not change the rate or require
a configuration change.

With signing on delivery, metered grouping also pauses while the queue holds
at least 16 messages. This limits how far a burst can get ahead of the signers.
Single submissions can still enter the queue. A metered submission requesting
an enabled provisional response always takes the individual path.

## Sign on delivery

For a sender submitting one message at a time, use a **new empty private spool**
with `relay_from = []`, no SMTP logins, and at least one configured DKIM key
for every permitted envelope sender domain. Set these options in the existing
`[api]` section.

```toml
journal_receipts = true
keep_alive = true
sign_on_delivery = true
```

`sign_on_delivery` defaults to false. It requires the journal. Connection reuse
is independent. These settings create a `LOCK/v6` queue unless reserved
storage or event retention is enabled. A v6 queue cannot be opened in v5 mode, even after
draining. Do not edit the marker. Preserve the entire old spool for replay.

HTTP 201 still waits for the receipt and message to reach the same durable commit.
For single-recipient messages with up to 8 KiB of normalized headers before any
generated Message-ID, the commit includes the signing requirement. The server
adds missing Date and Message-ID fields before storage. On each delivery attempt
it signs the original message with the acceptance timestamp, then sends the
envelope and content. Signing can overlap the next submission. Multiple recipients
and larger header blocks use the original signing path before commit.
`POST /v1/validate` always tests signing immediately.

**A successful submission can now precede a signing failure.** The server defers
that delivery without sending any content. Normal retry and expiry rules apply.
Monitor deferred events for `DKIM signing failed`. Before rotating keys, drain
all outstanding work that requires signing. The server checks the ordered DKIM
configuration, including the exact PEM file bytes, on restart. A mismatch blocks
startup with `BadOption`. Restore the original keys and configuration to drain
the queue. Back them up separately from the spool.

### Reserved journal

For a disposable **new empty private spool** only, add `reserved_journal = true`
under `[api]` alongside the signing settings above. The default is false.
It requires `journal_receipts = true`, `sign_on_delivery = true` and all their
prerequisites. Leave `group_receipts`, `async_submissions` and `async_pipeline`
off. Omit `async_group` and `async_delay_ms`. This mode never returns 202.

A new spool reserves its first segment before announcing readiness.
The server initializes and syncs each segment with checksummed padding.
Submissions overwrite unused space in whole 4 KiB blocks. Each commit
still waits for disk sync before returning 201. Budget for **8 MiB per
segment**, more for an oversized group, plus receipt archives in v7. Initialization
and padding increase bytes written and can delay segment rollover. The
receipt limit and recovery rules still apply. Physical power loss has not
been tested.

In v7, v9 and v11, `prefill_journal = true` optionally prepares the next
segment in the background once the active segment is three fifths full.
It defaults to false and requires `reserved_journal = true`. Budget for an
additional 8 MiB of temporary disk space. The helper uses a spare runtime
thread and writes only checksummed padding. The locked writer still finalizes
the header, syncs and publishes the segment. If no worker is available or
the new segment is not ready at rollover, the writer prepares it inline.
An I/O error can still prevent a commit.

Keep the `LOCK/v7`, `LOCK/v9` or `LOCK/v11` marker in the spool. Preserve the matching configuration
and signing keys separately. There is no in-place conversion or downgrade
to v6. Never delete the marker or switch spools to retry a submission whose
outcome is unknown.

### Retained event journal

Use a **new empty private spool** and the
[sign-on-delivery prerequisites](#sign-on-delivery). Add this threshold
under `[api]` before the first start. Omit it to keep event retention off.

```toml
journal_receipts = true
sign_on_delivery = true
event_journal_bytes = 268435456
# Optional minimum retention time after consumer acknowledgment (0..31536000):
event_retention_seconds = 3600
```

The threshold is an integer byte count. New append spools (`LOCK/v10`)
accept 1 MiB through 1 TiB inclusive. Adding `reserved_journal = true`
selects `LOCK/v11` and requires **more than 8 MiB**, up to 1 TiB (at least
24 MiB is recommended for continuous cleanup, or 32 MiB with
`prefill_journal = true`). Existing `LOCK/v8` and `LOCK/v9` spools continue
to work without conversion or automatic cleanup. Only `v9` and `v11` support
`prefill_journal = true` with retention. Use one worker. Omit
`group_receipts`, `async_submissions`, `async_pipeline`, `async_group` and
`async_delay_ms`. Both layouts wait for a successful sync before HTTP 201,
including when a client sends `Prefer: respond-async`.

**Failure handling changes for HTTP submissions.** Every recipient bound
to a committed HTTP receipt reports a permanent failure or expiry through
its retained event. The relay sends no separate SMTP DSN for that failure.
Plan to consume and reconcile the events. Delivery to a peer can remain
ambiguous after a lost final response.

The threshold controls admission. It includes segment allocations, pending
reservations and staged bytes. At or above it, health returns 503 and
fresh keys receive HTTP 503 `event_journal_full`. Exact replays, conflicts,
receipt reads and validation remain available. A crossing group and later
delivery decisions can consume more disk. Without a consumer acknowledgment
no segments are reclaimed. Once an authenticated consumer acknowledges its
position (and `event_retention_seconds` has elapsed), `v10` and `v11`
archive old submission receipts, move any remaining live messages forward,
and unlink finished oldest segments while the relay keeps running. Check
[receipt capacity](docs/receipt-capacity.md) and monitor free disk space
separately.

After an orderly close, `v9` and `v11` can resume at the next unused block
of a verified segment. A crash or missing hint can cost a new reservation.
Budget for full segments and preserve the whole directory.

With a separate administrator credential, one [live event reader](docs/live-events.md)
can page through committed decisions using `GET /api/admin/events/v1/<cursor>`
(starting at `0`, or at the `floor` returned in HTTP `410 Gone`
`events_reclaimed` after cleanup). Consumers record durable monotonic
positions via `POST /api/admin/events/v1/ack` (`{"stream","cursor","consumer"}`),
inspect positions via `GET /api/admin/events/v1/ack`, and remove retired
consumers via `DELETE /api/admin/events/v1/ack`. With multiple consumers,
the slowest acknowledged cursor determines what may be reclaimed.

Stop the relay before running `bloodmta export-events CONFIG` with the
original configuration. It takes the exclusive lock, runs full recovery
and streams all retained acceptance, deferral and terminal events as JSONL.
When earlier segments were intentionally cleaned up, `export-events` exits 0
and prints a single JSON boundary summary on stderr (`reclaimed_through_segment`,
`first_retained_segment`, `first_retained_cursor`, `reclaimed_events`,
`acknowledged_cursor`, `stream`). Missing or damaged files fail with exit 1.
Discard any partial output on error. Keep `serve` stdout separate. Preserve
the marker, all segments, receipt archives, `event-tip-v1`, `event-floor-v1`
and `event-ack-v1` together. See [recovery and limits](docs/event-atomicity.md)
before relying on this mode.

### Optional parallel DKIM signing

Set `parallel_dkim = true` under `[api]` to reduce the wait for two
RSA signatures on a lone delivery. The option defaults to false and
requires `sign_on_delivery = true`. It uses existing delivery workers
and leaves the receipt, spool, signing policy and DKIM field order
unchanged. You can turn it off on restart with mail still queued.

For exactly two matching RSA selectors, an idle worker can sign the
second digest while the first signs the first digest. Both must succeed.
Failure follows the usual signing retry path. Other key combinations,
one-worker configurations and busy queues use whole-message signing.
The loop allows only one split at a time. It checks for queued API work
before dispatch and the worker checks idle capacity again after hashing.
A burst delays splitting for at least two subsequent signing jobs. When
the helper finishes more than one primary signing interval after the
primary, the next cooldown starts at two jobs and doubles on consecutive
slow splits up to 32. A timely split resets that penalty.

When enabled, `GET /v1/metrics` includes `blodmta_parallel_dkim_pairs`
(completed splits, including failures) and `blodmta_parallel_dkim_backoffs`
(slow splits). Both start at zero on restart. Compare CPU use and tail
latency with the [paired delivery benchmark](bench/mta/signing_delivery.md).
A second busy CPU can increase power use and contention. This option
targets latency on lightly loaded relays and offers no extra signing
capacity when all cores are busy.

### Optional CPU placement on Linux

With `sign_on_delivery = true`, the server can place the socket and journal
loop and delivery signers on separate Linux CPUs. It considers only CPUs
inside the inherited mask and uses one allowed sibling per physical core
when Linux reports SMT topology. It needs at least four cores and room for
two signers in the runtime's CPU and carrier budgets. The startup log names
the chosen CPUs.

On mixed-speed machines the loop gets a fast core. Signers take slow cores
first, then fast cores in other clusters, leaving at least one core free.
With `parallel_dkim` and multiple selectors for a domain, automatic placement
puts two fast signers first when the selected CPUs allow it, preferring
a shared clock cluster. The loop CPU and spare cores stay the same.
On equal cores, the server normally leaves one core free when five or
more are available. Four equal cores can run the loop and three signers.
If Linux reports no `cpu_capacity` values, the server assumes equal speeds. Partial
speed data, `async_pipeline`, and non-Linux hosts leave affinity unchanged.
If Linux refuses a chosen CPU, that thread keeps its inherited mask.

Only one instance per host places itself. Later ones use ordinary scheduling
while it runs. Containers with separate network namespaces cannot see each
other, so give each its own CPU set or set `delivery_cpus = []`. On equal
cores, a CPU quota or `BLOOD_THREADS` below the core count also turns
automatic placement off.

On four or more equal cores, automatic placement can keep a spare core
awake during sustained durable HTTP submissions. This can shorten journal
syncs but **costs up to one additional CPU core under load**. The worker
sleeps until eight successive commits arrive less than 4 ms apart and goes
back to sleep after 4 ms without another commit. It prefers a neighbour of
the loop. On four cores this leaves two delivery signers.

This applies only to journal receipts with one signing key per domain,
`async_submissions` off and enough runtime capacity. It requires a Linux
cgroup v2 hierarchy with no visible CPU quota. Mixed-speed systems and
explicit CPU lists keep the existing signer plan without this worker.

**Set `delivery_cpus = []` in `[api]` for ordinary scheduling**, for example
when several busy services share the machine. Placed threads cannot move away
from a CPU that another process is using.

To choose the CPUs yourself, set for example `delivery_cpus = [5, 0, 1, 2, 3]`.
The first runs the loop. Each other CPU runs one signer, and the first idle
signer in the list gets the next message. The list limits signer count even if
more threads are available.

An explicit list needs 2 to 17 distinct CPU IDs from 0 to 1023 inside the process's allowed
Linux CPU set. Run `bloodmta check` with the same affinity and
`BLOOD_THREADS` as `serve`. The runtime needs at least as many threads as
listed CPUs and enough carriers after reserving any DNS workers. Startup
fails if a thread in an explicit list cannot bind. Linux can pass a narrowed mask to later
threads, including a background sync worker with `async_pipeline`.
Placement neither reserves CPUs exclusively nor changes the spool format,
signing policy or acknowledgement rules. A restart can change the list
with outstanding deliveries.

## Pending responses

**HTTP 202 is provisional. Power loss can erase a pending submission.** If the
sender cannot retain and reconcile every pending request, keep using HTTP 201.
This option defaults to false. It requires the [v6 configuration](#sign-on-delivery).
On an existing v6 spool it uses the same disk format. Enable it in `[api]` with
`async_submissions = true`. The bundled submission CLI continues to use durable replies.

A client must also send one `Prefer: respond-async` header on each eligible
`POST /v1/submissions`. Keep authenticating every request. This is especially
useful for a stream of unique keys over one persistent connection. A client
waiting for confirmation after each message gains little from this mode.

1. Save each exact JSON request, account, spool and key before sending it.
   A new submission can still return **201** with a durable receipt, including
   for fan-out, large headers, a group that fills up or concurrent submissions.
   A confirmed replay returns **200**.
2. **202** includes `Preference-Applied: respond-async` and a JSON object with
   `state` set to `pending` and the lowercase hexadecimal `request_sha256`.
   No queue IDs are assigned to the caller yet. The server has validated the
   request and written the journal records. It can still fail to sync them.
   Check the hash and keep the original bytes. You may send the next request.
3. After a burst, use [batch receipt lookup](#batch-receipt-lookup) or fetch
   `GET /v1/submissions/{key}` for **each** pending key. A lookup forces the
   current group to finish. Verify each returned digest
   before discarding the saved request. An identical POST also forces a decision
   for that key. After a 404, retry only the same key and bytes on the same spool.
   Stop on 409 and follow [the recovery rules](#submission-and-recovery).
   Never infer success for another key from a different receipt.

By default the loop starts a sync on the eighth key, at 1 MiB of staged
records or when the oldest pending write reaches its two-millisecond timer.
With `async_submissions = true`, the following settings under `[api]` tune
commit timing for senders that keep a durable copy of every request.

| Setting | Range | Default | Effect |
| --- | --- | --- | --- |
| `async_group` | 2–64 | 8 | The last key triggers a sync and gets a durable response on success. |
| `async_delay_ms` | 1–10 | 2 | Time from the first pending write. Later submissions never reset the timer. |
| `async_pipeline` | boolean | false | Allow a sync to start early and overlap independent provisional writes. Requires `async_submissions = true`. |

A larger group saves syncs during a burst. It can leave up to
`async_group - 1` provisional requests exposed to a power failure. A longer
timer can delay delivery under light traffic. The 1 MiB trigger stays in
effect. Reads, ordinary submissions, maintenance and shutdown can force earlier
commits. This timer limits intentional waiting. It cannot bound disk or
scheduling latency. Pending requests consume quota and receipt capacity.
Signing and delivery start only after commit. A failed write or sync blocks
unknown keys until restart and recovery. The journal may recover complete
records from an unconfirmed tail. Keep replay state through that restart.

With `async_pipeline = true`, the server may start a sync at half the key
limit when the group holds less than 512 KiB. It needs a group limit of at
least four and spare worker capacity. During that sync the server can append
other eligible requests and return 202. The key and byte triggers apply to
both groups together. Each group has its own timer and must complete its own
sync before signing, delivery or durable confirmation. A request that fills
the combined group waits for both syncs. A lookup, a repeated pending key
or a strict submission also waits for earlier writes. Keep the same replay
state and verify every receipt as above.

An overlapping write or sync failure can leave either group on disk.
The server stops processing that spool and requires recovery on restart.
Preserve the spool and all unresolved requests. Never switch spools to
retry an uncertain key.

## Batch receipt lookup

`POST /v1/receipts/lookup` reads up to 128 receipts for the authenticated
journal account in one round trip. It takes no quota or receipt slots.
`GET /v1/capabilities` reports `max_receipt_lookup_keys` as 128 for a journal
and 0 for file-based receipts. A zero or absent limit means clients should
use individual GETs. The batch endpoint returns 404 on file-based spools.
The [loopback client](tools/README.md#batch-receipt-lookup) supports this
request with `python3 tools/submit.py lookup`.

Authenticate as usual and send a JSON array of 1–128 distinct, case-sensitive
keys, for example `["invoice-31","invoice-32"]`. The usual key and HTTP body
limits apply. Omit the `Idempotency-Key` header. Supplying it returns 400.
Invalid JSON, invalid or duplicate keys and invalid array sizes return 422.

A read forces pending writes to finish. A 200 response has one entry for
every requested key in order. A non-null receipt has exactly the same fields
as the individual GET. For example, a lookup can return one queued receipt and
one key with no record yet.

```json
{
  "receipts": [
    {
      "key": "invoice-31",
      "receipt": {
        "state": "queued",
        "request_sha256": "035186b2e44e7c6f12b447b78c7b58851885d87492f886d703a20efabd3aa9aa",
        "message_ids": ["120"]
      }
    },
    {"key": "invoice-32", "receipt": null}
  ]
}
```

Check the count, key order and each receipt digest against the saved request.
A null receipt has the same meaning as a 404 on an individual GET. The
original request can still be in flight. Retain its exact bytes and key.
If any outcome is uncertain, the entire lookup returns 409
`outcome_unknown` with no partial results. Stop automatic submissions for
the affected batch. Individual GETs can identify confirmed keys. Follow the
[recovery rules](#submission-and-recovery) for the remainder.

## Inspect one submission

`GET /v1/submissions/{key}/queue` returns a read-only snapshot for an authenticated
account's completed receipt. It takes no message IDs or addresses. Compare
`request_sha256` to the stored request bytes. The `messages` array uses the original
recipient order, with zero-based `recipient_index` and decimal string `message_id`.

* `queued` indicates a live spool entry, including one currently in flight.
  `attempts` counts recorded deferrals and `due_unix` gives the stored due time in
  Unix seconds. Rate limits and connection delays can push the next attempt later.
* `no_longer_queued_or_unknown` has null attempts and due time. Delivery, bounce,
  expiry, damage or incomplete lookup can all produce this state. Consult the event
  log before taking action. Never resubmit solely because an entry is absent.

New v2 receipts add checksummed spool slot hints alongside IDs. A match requires
the full ID and the correct account in the stored envelope. Old v1 receipts and
misses after slot reuse or restart can require a fallback search. It inspects at
most 4,096 slots per request. `lookup_limited` is true when the search reached
this cap with unresolved IDs. Each lookup reads at most 100 matching envelopes
and no bodies. Older binaries that only understand v1 will reject v2 receipts.

An absent key returns 404. A damaged or pending receipt returns 409
`outcome_unknown`. Inconsistent IDs, corrupt matching envelopes and account
mismatches return 409 `queue_state_unknown`. A temporary spool read failure
returns 503 `queue_unavailable`. Only retry the read if `retryable` is true.

## Monitoring

`GET /v1/health` returns JSON with `live` and `ready`. Readiness is false on detected spool
damage at startup, the last failed commit or receipt write, exhausted receipt capacity,
a full retained journal or a detected failure writing the event log. It describes local state only.
`GET /v1/metrics` returns Prometheus text gauges for held messages, connections by
direction (including active HTTP deliveries), SMTP input bytes plus HTTP upload
reservations and their shared limit, and receipt count. Neither endpoint
includes message content or credentials. The metric prefix retains its original spelling.

| Gauge | Meaning |
|---|---|
| `blodmta_receipts`, `blodmta_receipt_limit` | Currently retained HTTP submission keys and their configured concurrent ceiling (`api.max_receipts`, up to 10,000,000 on `v12`–`v16` journals and 1,000,000 on legacy/file-based spools). |
| `blodmta_receipts_remaining` | Remaining receipt slots before `api.max_receipts` (`limit - retained`). |
| `blodmta_receipts_expired` | Cumulative count of expired and removed receipts (persisted in `receipt-floor-v1` across restarts; 0 on non-expiring spools). |
| `blodmta_receipt_oldest_seconds` | Unix timestamp (seconds) of the oldest currently retained receipt, or 0 when none are retained (or on legacy spools without receipt timestamps). |
| `blodmta_receipt_retention_seconds` | Effective receipt retention time in seconds (0 on legacy non-expiring or file-based spools). |
| `blodmta_outbound_connection_limit` | Global outbound socket cap for a single worker. A zero reading means the setting was omitted. |
| `blodmta_outbound_reserved_bytes`, `blodmta_outbound_buffer_limit_bytes` | Reserved outbound message buffers and their configured cap in bytes. A zero limit indicates no cap. These exclude TLS, signing scratch space and other resident memory. |
| `blodmta_event_log_failed` | Stays at 1 after a detected event write failure until restart. Health then returns HTTP 503. |
| `blodmta_event_journal_charged_bytes` | Retained layouts only. Bytes charged against admission, including preallocated segments, pending reservations and staged records. Charges may exceed the threshold or drop after commit or cleanup. See [receipt and journal capacity](docs/receipt-capacity.md). |
| `blodmta_event_journal_full` | Retained layouts only. A 1 indicates that the threshold currently prevents fresh admissions. |
| `blodmta_event_journal_limit_bytes` | Retained layouts only. Configured admission threshold in bytes. Check actual disk headroom separately. |
| `blodmta_event_journal_bytes` | Retained layouts only. Retained segment bytes on disk, excluding unpublished prefill reservations and staging buffers. |
| `blodmta_event_journal_reclaimable_bytes` | Retained layouts only. Net bytes in the oldest reclaimable prefix of sealed segments that are acknowledged and past `event_retention_seconds`. |
| `blodmta_event_journal_oldest_event_seconds` | Retained layouts only. Unix timestamp (seconds) of the oldest retained event, or 0 when none are retained. |
| `blodmta_event_journal_acked_cursor` | Retained layouts only. Effective durable acknowledged cursor across registered consumers (slowest wins; 0 when no consumer has acknowledged). |
| `blodmta_event_journal_floor_cursor` | Retained layouts only. Oldest retained cursor (0 before any segment has been reclaimed). |
| `blodmta_event_journal_head_cursor` | Retained layouts only. Current committed end cursor of the retained event journal. |

A detected write failure stops new submissions on the native loop
until restart. HTTP returns 503 `event_log_unavailable` for fresh keys.
Retry the same request and key only after recovery. Receipt lookups, exact
replays, conflict detection and validation remain available. SMTP can
return 451 after DATA or the final BDAT chunk. Already staged requests
can still commit and already accepted mail can still leave.
The spool and live log have separate writes. A restart clears the alarm
without replaying lost stdout lines. On retained journals (`v8`–`v11`), recover
committed decisions by offline export. Reconcile all affected IDs before resuming.
