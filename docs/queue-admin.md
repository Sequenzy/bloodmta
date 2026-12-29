# Queue administration

These loopback controls implement the queue administration, metrics and
live tracing endpoints used by clients of
[KumoMTA 2026.12.14](https://docs.kumomta.com/reference/http/kumod/).
Test with a disposable spool and a loopback sink. Administrative access
allows reading other tenants’ addresses, inspecting live SMTP commands
and permanently removing queued messages. Restrict it to trusted operators.

For counts and exact temporary holds, see the [queue CLI](queue-cli.md).
This credential also permits reading the [live event feed](live-events.md)
on retained journals.

## KumoMTA 2026.12.14 HTTP API comparison

Every `kumod` HTTP endpoint from KumoMTA 2026.12.14 compared with BloodMTA:

| KumoMTA endpoint | Status in BloodMTA | Compatibility notes |
|---|---|---|
| `GET /api/check-liveness/v1` | Implemented | Returns `200 OK` (`text/plain`) when ready, `503` when stopping, damaged, disk/receipt/event-log failed or at receipt capacity. Requires admin bearer token. |
| `GET /api/machine-info` | Implemented | Returns `MachineInfoV1` fields (`process_kind: "bloodmta"`, `version`, `online_since`, with host/hardware details withheld as `""` / `0` / `null`). See [kumo-monitor.md](kumo-monitor.md). |
| `GET /metrics` | Implemented | Prometheus 0.0.4 text format: native `blodmta_*` gauges plus `scheduled_count_total`, `scheduled_count`, `ready_count`, `connection_count`, `total_connection_count`, `queued_count_by_provider`, `connection_count_by_provider`, `total_messages_received`, `total_messages_delivered`, `total_messages_transfail`, `total_messages_fail` and `blodmta_metrics_label_limit`. Dynamic label values are bounded at 256 per family (overflow folded into `__other__`). See [kumo-monitor.md](kumo-monitor.md). |
| `GET /metrics.json` | Not implemented | Use `GET /metrics` (Prometheus exposition format). |
| `POST /api/admin/suspend/v1` | Implemented | Accepts `campaign`, `tenant`, `domain`, `queue_names` (1–64; all three unused fields may be `null` together when `queue_names` is set), `reason`, `duration` (humantime string or JSON seconds up to 24h, default `5m`), `expires` (RFC 3339). Rejects empty, partial-`null`, or broad all-queue selectors and unsupported fields (`routing_domain`, `suppress_logging`). Returns `{"id":"<uuid>"}`. |
| `GET /api/admin/suspend/v1` | Implemented | Returns array of active rules (`id`, `duration`, `expires`, `reason`, and selector fields). |
| `DELETE /api/admin/suspend/v1` | Implemented | Accepts `{"id":"<uuid>"}` (case-insensitive hex). Returns `200 {}` or `404`. |
| `POST /api/admin/suspend-ready-q/v1` | Implemented | Accepts `name` (`source->site@smtp_client`), `reason`, `duration`, `expires`. Returns `{"id":"<uuid>"}`. |
| `GET /api/admin/suspend-ready-q/v1` | Implemented | Returns array of active ready-queue suspensions (`id`, `name`, `reason`, `duration`, `expires`). |
| `DELETE /api/admin/suspend-ready-q/v1` | Implemented | Accepts `{"id":"<uuid>"}`. Returns `200 {}` or `404`. |
| `POST /api/admin/bounce/v1` | Implemented | Accepts `campaign`, `tenant`, `domain`, `routing_domain`, `recipient`, `recipients` (1–64 distinct mailboxes), `queue_names` (1–64; all three unused `campaign`/`tenant`/`domain` fields may be `null` together when `queue_names` is set), `reason`, `duration`, `expires`, `suppress_logging`. Recipient-scoped bounce rules spare other recipients in the same queue. Rejects empty, partial-`null`, or broad all-queue selectors. Returns `{"id":"<uuid>","bounced":{},"total_bounced":0}`. |
| `GET /api/admin/bounce/v1` | Implemented | Returns array of active bounce rules (`id`, `duration`, `expires`, `reason`, selector fields including `routing_domain` and `recipient`/`recipients`, `total_bounced`, `bounced`). |
| `DELETE /api/admin/bounce/v1` | Implemented | Accepts `{"id":"<uuid>"}`. Returns `200 {}` or `404`. |
| `POST /api/admin/cancel/v1` | Implemented | Immediately and durably cancels up to 1,024 already-queued messages matching `recipient` or `recipients` (1–64 distinct mailboxes), optionally scoped by `tenant`, `campaign`, `domain`, or `routing_domain` (or exact `queue_names`), with `reason` and `suppress_logging`. Syncs finish records before `200 OK` and leaves other recipients in the same queue untouched. Returns `{"cancelled":N,"ids":[...],"by_queue":{...},"truncated":false}`. |
| `POST /api/admin/rebind/v1` | Implemented | Accepts `campaign`, `tenant`, `domain`, `routing_domain`, `reason`, `always_flush`, `suppress_logging`, `trigger_rebind_event` (`false` only; `true` rejected with `400 unsupported_field`), and `data` keys `campaign`, `tenant`, `egress_pool`, `routing_domain`. Unknown `data` keys are rejected. Returns `{"rebound":<n>}`. |
| `GET /api/admin/inspect-message/v1` | Implemented | Accepts `id` (decimal BloodMTA spool ID) and `want_body=false` (`want_body=true` rejected with `400 unsupported_field`). Returns `id` and `message` (`sender`, `recipient`, `num_attempts`, `due`, `meta`). |
| `GET /api/admin/inspect-sched-q/v1` | Implemented | Accepts `queue_name`, `limit` (0–100, default 20), `want_body=false`. Returns `queue_name`, `now`, `last_changed`, `num_scheduled`, `delayed_metric`, `held`, `queue_config`, `messages`. |
| `GET /api/admin/inspect-ready-q/v1` | Implemented | Accepts `queue_name`, `include_scheduled_queues`, `limit` (0–100, default 20), `want_body=false`. Returns `queue_name`, `now`, `egress_pool`, `egress_source`, `protocol`, `state` (`ready_count`, `connection_count`, `suspended`, `connection_limited`, `connection_rate_throttled`, `watchdog_threshold`), `path_config`, `constraints`, `mx`, `dispatchers`, optional `scheduled_queue_names`, `num_scheduled`, `delayed_metric`, `held`, `queue_config`, `messages`. |
| `GET /api/admin/ready-q-states/v1` | Implemented | Accepts optional `queues` filter (comma-separated or repeated `queues=` params, up to 64 distinct names). Returns `{"states_by_ready_queue":{...}}` with `connection_limited` and `connection_rate_throttled`. |
| `GET /api/admin/trace-smtp-server/v1` | Implemented | RFC 6455 WebSocket live inbound SMTP trace. Filtered (`source_addr`, `only_new`, `only_one`, `max_events`), bounded (4 subscribers, 256 KiB buffer), credentials always redacted, bodies hidden by default (`include_body: true` opts into a 4 KiB preview). |
| `GET /api/admin/trace-smtp-client/v1` | Implemented | RFC 6455 WebSocket live outbound SMTP trace. Filtered (`source_addr`, `mx_addr`, `mx_host`, `ready_queue`, `egress_pool`, `egress_source`, `domain`, `routing_domain`, `campaign`, `tenant`, `mail_from`, `rcpt_to`, `only_new`, `only_one`, `max_events`), bounded, bodies hidden by default. |
| `POST /api/admin/abort-ready-q-conn/v1` | Not implemented | Active outbound connections are not terminated via the admin API. |
| `GET /api/admin/resolve-egress-path/v1` | Not implemented | Use `GET /api/admin/inspect-ready-q/v1` for live resolved routes. |
| `POST /api/admin/bump-config-epoch` | Not implemented | Configuration is static and loaded at startup. |
| `POST /api/admin/set_diagnostic_log_filter/v1` | Not implemented | Diagnostics are fixed at startup. |
| `POST /api/admin/spool-compact/v1` | Not implemented | Compaction runs automatically in the spool loop. |
| `GET /api/admin/memory/stats` | Implemented | Returns live global memory accounting snapshot (`state`, `rss_bytes`, `heap_bytes`, `tracked_bytes`, `inbound_bytes`, `outbound_bytes`, `tls_bytes`, `queue_index_bytes`, `recent_cache_bytes`, configured limits, `soft_evictions`, `hard_rejections`). See [tenant-budgets-memory.md](tenant-budgets-memory.md). |
| `GET /api/admin/task-dump` | Not implemented | Not applicable to BloodMTA’s event-loop runtime. |
| `POST /api/admin/xfer/v1` | Implemented | Initiates crash-safe queue transfer or node drain (`drain_all`, `stop_intake`, or filtered by `campaign`, `tenant`, `domain`, `routing_domain`, `queue_names`). `GET` lists transfer jobs with live progress. See [multi-node.md](multi-node.md). |
| `POST /api/admin/xfer/cancel/v1` | Implemented | Cancels an active transfer job by `{"id":"<uuid>"}` (also supported via `DELETE /api/admin/xfer/v1`). Unconfirmed messages stay durable on source. See [multi-node.md](multi-node.md). |
| `POST /api/xfer/inject/v1` | Implemented | Authenticated peer transfer endpoint (`cluster.xfer_token_sha256`, `BLODXFR1` binary or JSON with `body_base64`) on `cluster.xfer_listen` (HTTPS) or loopback `api.port`. Commits (`fsync`) before `200 OK` and deduplicates by `xfer_id`. See [multi-node.md](multi-node.md). |
| `POST /api/inject/v1` | Implemented (opt-in) | Raw Static MIME injection with journal receipt replay when `api.kumo_static = true` and `api.journal_receipts = true`; see [kumo-native.md](kumo-native.md) and [kumo-static.md](kumo-static.md). |

Unsupported or unknown fields on every implemented endpoint fail closed with
HTTP 400 and a structured error naming the rejected field (for example,
`{"code":"unsupported_field","field":"trigger_rebind_event","retryable":false}`
or `{"code":"unknown_field","field":"bogus","retryable":false}`).

## Enable the API

Use a single server (`workers = 1`) with an existing [submission API](../API.md).
Add `admin_token_sha256` under `[api]` with the SHA-256 digest of a **second**
random BloodMTA token. An admin credential cannot submit. Submission and
SMTP credentials cannot administer queues. Generate an ephemeral lab token
in a private shell and put only its printed digest in the private config.

```bash
export BLOODMTA_ADMIN_TOKEN="bm1_$(openssl rand -hex 32)"
printf '%s' "$BLOODMTA_ADMIN_TOKEN" | sha256sum
```

All requests use `Authorization: Bearer` on the local API port. GET requests
normally have an empty body. Kumo admin reads also accept a four-byte
JSON `null` as described below. POST and DELETE require JSON and a content length.
Never put tokens in URLs or request logs. Use a reason without customer
data or secrets. The native
listener binds to loopback. Keep the admin token out of submission clients.

Optional settings under `[api]` apply independently.

- `queue_labels = true` accepts `queue_tenant` and `queue_campaign` on
  trusted submissions. Names use ASCII letters, digits, dot, underscore,
  hyphen and vertical bar, up to 255 bytes. Receipt access stays bound
  to the original API login.
- `expire_campaign = "expire-fast"` reserves that campaign as a terminal
  administrative action. Choose a value outside normal campaign names.
  An empty value disables this action. Never use an existing live campaign
  label.

## Observe before changing a queue

| Request | Result |
|---|---|
| `GET /api/check-liveness/v1` | Returns `200 OK` (`text/plain`) when ready to accept traffic, or `503` when unavailable. |
| `GET /api/machine-info` | [Server identity and start time](kumo-monitor.md) with host details withheld (`MachineInfoV1`). |
| `GET /metrics` | Native `blodmta_*` gauges plus bounded [Kumo-style queue, provider, connection and traffic metrics](kumo-monitor.md). |
| `GET /api/admin/inspect-sched-q/v1?queue_name=pool%3Aroute%40target.test&limit=5` | Queue count, held count, delayed count, `last_changed`, `queue_config`, timestamp and sample. |
| `GET /api/admin/inspect-ready-q/v1?queue_name=unspecified-%3Esmart-host%40smtp_client` | Ready and connection counts, pool/source, direct ready suspension, dial limits, `path_config`, `constraints`, `mx`, active `dispatchers` and sample. Add `&include_scheduled_queues=true` to list the queues with ready mail here. |
| `GET /api/admin/ready-q-states/v1` | The `states_by_ready_queue` object shows resolved sites that need another dial and are at a site or provider limit. Supply `?queues=` (comma-separated or repeated) with up to 64 distinct names to narrow the result. |
| `GET /api/admin/inspect-message/v1?id=123` | One live decimal BloodMTA ID, envelope addresses, next due time, attempts and queue metadata (including `egress_pool` and `routing_domain` when overridden). |

Use the returned names verbatim. Omit the campaign and colon if there is
no campaign, and use only the domain if both labels are empty. When a
`routing_domain` override is active, the public scheduled queue name appends
`!<routing_domain>` (for example `pool:route@example.org!relay.example.net`).
Counts include paused work. Ready and scheduled metrics overlap. Never sum
them as independent populations. An unresolved queue has no ready site.
A message already assigned to an outbound connection may be inspectable
by ID while absent from scheduler counts. An absent ID cannot establish
a successful delivery. Reconcile with the event log and original receipt.

An MX site may contain commas. Use the entire ready name including
`@smtp_client` in the filter. If two provider groups share one public name,
the result includes every active limit with the earliest timestamp for
each reason. Reading this endpoint does not consume any dial permits.

Ready states include `connection_limited` for exhausted connection slots and
`connection_rate_throttled` for an exhausted connection rate allowance.
`since` is the time the limiting slot or token was spent. It can predate the
arrival of waiting mail. Message rate, global socket and memory budgets,
backoff and operator suspensions are separate. A missing state cannot prove
the route is healthy.

Queue samples default to 20 and accept limits from 0 to 100. Message bodies
are withheld. The server rejects `want_body=true` with `400 unsupported_field`.
The state endpoint walks resolved sites. Queue totals use ready and delayed
counters. Ready samples visit selected lists until the requested limit.
Scheduled samples can also scan the shared retry wheel when selected mail
is delayed. An exact ID lookup may scan every spool slot, without copying
the list of live IDs. Responses are limited to 1 MiB. Read errors give an
unknown outcome.

## Prometheus metrics

`GET /metrics` exports the existing `blodmta_*` gauges alongside the
KumoMTA-compatible series described in [kumo-monitor.md](kumo-monitor.md):

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `scheduled_count_total` | gauge | — | Total messages across all scheduled queues. |
| `scheduled_count` | gauge | `queue` | Messages in each non-empty scheduled queue (`campaign:tenant@domain[!routing_domain]`). |
| `ready_count` | gauge | `service` | Messages ready for delivery under `smtp_client` and each resolved site (`smtp_client:<source>-><site>@smtp_client`). |
| `connection_count` | gauge | `service` | Active SMTP connections for `esmtp_listener`, `smtp_client` and each active `smtp_client:<ready_name>`. |
| `total_connection_count` | counter | `service` | Total connections established for `esmtp_listener` and `smtp_client`. |
| `queued_count_by_provider` | gauge | `provider` | Bound scheduled messages grouped by matched provider or MX site. |
| `connection_count_by_provider` | gauge | `provider` | Active outbound connections grouped by matched provider or MX site. |
| `total_messages_received` | counter | `service` | Total committed messages received by `esmtp_listener` and `http_listener`. |
| `total_messages_delivered` | counter | `service` | Total messages delivered by `smtp_client`. |
| `total_messages_transfail` | counter | `service` | Total temporary delivery failures for `smtp_client`. |
| `total_messages_fail` | counter | `service` | Total permanent delivery refusals for `smtp_client`. |
| `blodmta_metrics_label_limit` | gauge | — | Dynamic label cap per metric family (`256`). |

To prevent unbounded memory or scrape growth under high domain or MX churn,
each dynamic label family (`scheduled_count`, `ready_count`,
`connection_count`, `queued_count_by_provider`,
`connection_count_by_provider`) tracks at most **256** distinct dynamic
labels; any additional labels are summed into `queue="__other__"`,
`service="smtp_client:__other__"` or `provider="__other__"`.

## Change a queue

Each of the following resources accepts POST to register a temporary rule,
GET to list active rules and DELETE with `{"id":"<returned uuid>"}` to
cancel a rule. A rule expires after five minutes by default. Give at most
one non-null deadline. Both `duration` and `expires` treat null as omitted.

- `duration` accepts a JSON number of seconds such as `90` or `90.125`,
  with up to three decimal places and no exponent. It also accepts
  positive whole counts of days, hours, minutes, seconds and milliseconds.
  Use each unit at most once in descending order, as in `"1m 30s"`,
  `"1s 500ms"` or `"90 seconds"`. The total must be between 1 ms and
  24 hours inclusive. Finer units and fractional string counts are rejected.
- `expires` accepts an RFC 3339 timestamp up to one day ahead. The server
  discards fractions smaller than one millisecond before checking the deadline.

Active rules keep their IDs, deadlines, suppression flags and order across
a restart. At most 2048 can be active. A rule that expires during downtime
does not resume on restart.

While the server runs, its rule clock keeps the latest wall time it has
seen. If the wall clock moves backwards, the countdown pauses until it
catches up. Queue inspection reports the rule clock as `now`. Lists and
ready queue inspection round remaining durations up to whole seconds.
New durations start at the rule clock. An explicit `expires` must be
later than that clock and at most one day ahead. Existing deadlines stay
fixed and expired rules stay removed.

Keep `admin-rules-v1` and `admin-rules-v1.required` with the spool. The
first is a checksummed snapshot. Its companion binds the expected revision.
Both must be private, single-link regular files. Startup refuses missing
required data, mismatched revisions, damaged state, an earlier clock
than the active snapshot's write second,
or disabled administration while a rule is active. The snapshot limit
is 4 MiB including cancellation intents. All rules share a 512 KiB
budget for per-queue cancellation counts. Before adding a rule the relay
checks that the corresponding list can fit in a 1 MiB reply, reserving
the whole counter budget for the bounce list. An oversized set of rules
returns HTTP 503 with `rule_limit` before the new rule takes effect.
If an older spool already exceeds the reply limit, the rules stay in
force and GET may return HTTP 413. Use the original POST records to
verify the resource and ID before sending a direct DELETE, or wait
for expiry. The queue CLI needs a readable list to resume a hold.
Never edit a snapshot to shorten a list.

| Resource | Example POST body |
|---|---|
| `/api/admin/suspend/v1` | `{"campaign":"pool","tenant":"route","domain":"example.org","reason":"review","duration":"5m"}` |
| `/api/admin/suspend-ready-q/v1` | `{"name":"unspecified->smart-host@smtp_client","reason":"review","duration":"1m 30s"}` |
| `/api/admin/bounce/v1` | `{"queue_names":["pool:route@example.org"],"reason":"operator cancellation","duration":"60s","suppress_logging":false}` |

A scheduled selector matches every field you supply. For field-based
selection, omit unused `campaign`, `tenant`, `domain` and (on bounce/rebind)
`routing_domain` fields. A null or empty `campaign`, `tenant` or `domain`
field returns HTTP 400. Alternatively, supply `queue_names` with 1–64
distinct exact names for suspension or bounce. Only that form also permits
all three unused `campaign`, `tenant` and `domain` fields together as null.
These two POST bodies are limited to 64 KiB including JSON escaping and
whitespace. Other rule requests
retain the 16 KiB limit. Empty lists, mixed selectors and
unknown fields also return HTTP 400. As with KumoMTA, suspension
prevents new assignments. Transactions already in progress may complete.
Deleting one hold leaves other matching holds in force.

**Bounce is destructive and queue-wide.** It also covers new arrivals until
the rule ends. Never use it to cancel a single message in a shared queue.
The POST returns a rule ID. Poll GET for the ID’s `total_bounced` and
`bounced` counts. A zero POST count says nothing about cancellation. A
successful removal syncs the local finish record before the server reports
it. By default it emits `admin_bounce` to stdout, distinct from a recipient
rejection, and does not send a DSN. Setting `"suppress_logging": true`
omits stdout `admin_bounce` lines for that rule (and persists across restarts)
while still updating rule counts and durable journal finish records on
retained v8/v9 spools so offline event exports remain consistent. Removing
a rule cannot restore mail.

Before a cancellation sweep, the relay saves the IDs it is about to
finish. On recovery it reconciles these with the durable spool. A failed
barrier can require reopening the spool. Unknown counts give HTTP 503.
Keep the queue isolated and reconcile the IDs before retrying an action.
A cancellation count cannot prove a recipient did not already receive mail.

## Rebind, routing changes and expire

`POST /api/admin/rebind/v1` moves **already scheduled** messages selected
by `campaign`, `tenant`, `domain` or `routing_domain` to new queue labels
or outbound routes. Setting `"trigger_rebind_event": true` is rejected with
`400 unsupported_field` because BloodMTA has no Lua hooks.

```json
{
  "campaign": "pool",
  "tenant": "route",
  "domain": "example.org",
  "data": {
    "campaign": "review",
    "egress_pool": "backup",
    "routing_domain": "relay.example.net"
  },
  "reason": "move scheduled work to backup pool",
  "always_flush": true,
  "suppress_logging": false
}
```

Supported `data` keys:

- `campaign`, `tenant`: move selected messages to the new queue labels.
- `egress_pool`: move selected messages to another configured named
  `[[pool]]` (see [configuration.md](configuration.md#routing-options)).
  BloodMTA deterministically picks a weighted source from that pool by
  message ID, moves the message onto a lane bound to that source IP, EHLO
  name and per-source limits, and persists the override across restarts.
  Unknown pool names fail with HTTP 400 `unknown_pool`. If a pool named by
  a persisted override is later removed from configuration, startup refuses
  to open the spool rather than silently sending from the wrong source.
- `routing_domain`: override the DNS domain used for MX resolution and
  provider matching without altering the SMTP `RCPT TO` recipient address
  or MIME headers. The scheduled queue name gains the `!<routing_domain>`
  suffix. When `smart_host` is configured, `routing_domain` still partitions
  the scheduled queue and applies provider matching, while delivery continues
  through the fixed smart host without DNS MX lookups.

Set a hold on the destination queue first if required. Any label, pool or
routing-domain change, or `always_flush=true`, makes retries immediately
eligible under the destination queue’s holds. The response includes a
`rebound` count. An `admin_rebind` event records the operation unless
`"suppress_logging": true` is set. The message ID, envelope addresses,
original submission receipt, message bytes and signing requirements remain
unchanged. A checksummed `admin-labels-v1` file under the spool lock
preserves overrides across restarts. Keep that file and
`admin-labels-v1.required` with the spool. The limit is 1,024 selected
messages per rebind and 10,000 live overrides or 4 MiB of stored overrides.
Output stays private to the spool.

With the reserved expiry setting enabled, setting `data.campaign` to
that exact label **immediately expires** the selected messages. This action
requires the full original `campaign`, `tenant` and `domain`, rejects
`suppress_logging: true` and routing overrides, records a durable finish
and emits `expired`. It never injects a new message or waits for a retry
deadline. An interrupted or failed mutation can have an ambiguous outcome.
Check the original IDs before acting again. Never resubmit on the basis of
missing logs alone.

## Live SMTP tracing

Two authenticated RFC 6455 WebSocket endpoints stream real-time SMTP
conversation events:

- `GET /api/admin/trace-smtp-server/v1` — inbound SMTP sessions.
- `GET /api/admin/trace-smtp-client/v1` — outbound SMTP delivery sessions.

Plain HTTP GET without `Upgrade: websocket` returns `426 Upgrade Required`.
After the `101 Switching Protocols` handshake, the client sends one masked
JSON text frame specifying optional filters (or `{}` for defaults). Unknown
or direction-mismatched filter fields return an error JSON frame and close
with status `1008`.

| Filter field | Endpoints | Meaning |
|---|---|---|
| `source_addr` | Inbound & outbound | Array of up to 64 IP addresses or IPv4 CIDRs (e.g. `["192.0.2.0/24"]`). Matches peer IP on inbound, local bind IP on outbound. |
| `only_new` | Inbound & outbound | If `true`, trace only sessions created after subscribing. |
| `only_one` | Inbound & outbound | If `true`, lock onto the first matching session and ignore others. |
| `max_events` | Inbound & outbound | Optional cap (1–100,000); closes cleanly once reached. |
| `include_body` | Inbound & outbound | Defaults to `false`. Message bodies are hidden by default (`MessageData` reports byte count and `redacted: true`). Setting `true` includes a bounded 4 KiB sanitized preview. |
| `terse` | Inbound & outbound | Accepted boolean for compatibility; bodies remain hidden unless `include_body: true`. |
| `mx_addr`, `mx_host` | Outbound only | Filter by remote MX IP/CIDR list or hostname. |
| `ready_queue`, `egress_pool`, `egress_source` | Outbound only | Filter by exact ready queue name, pool name or source name. |
| `domain`, `routing_domain`, `campaign`, `tenant`, `mail_from`, `rcpt_to` | Outbound only | Per-message filters applied while a message is active on the session. |

**Safety and bounds:**

- **Credentials are always hidden:** `AUTH` command arguments and SASL
  challenge/response lines are always replaced with `AUTH [redacted]` /
  `[AUTH response redacted]` (`redacted: true`), even when `include_body`
  is enabled.
- **Message bodies are hidden by default:** `DATA` and `BDAT` payloads emit
  `kind: "MessageData"` with `bytes` and `redacted: true` unless the caller
  explicitly sets `include_body: true` (still capped at 4 KiB per message).
- **Bounded resources:** at most **4** concurrent trace subscribers are
  allowed (additional upgrades receive `503 trace_limit`). Each subscriber
  has a **256 KiB** output buffer cap; if a slow reader falls behind, events
  are dropped without blocking SMTP delivery and a `{"kind":"Dropped","count":N}`
  frame reports the gap once buffer space frees up. Each traced command/reply
  line is capped at 2 KiB.
- **Zero idle cost:** when no trace subscriber is connected, SMTP sessions
  skip tracing with a single integer check (`trace_in == 0` / `trace_out == 0`)
  and parallel plaintext batch paths remain active.

## Why queue controls are single-worker only (`workers = 1`)

Multi-worker relay mode (`workers` from 2 to 8) does **not** enable `[api]`
or queue administration. Supporting KumoMTA-style queue controls across
multiple workers without degrading relay throughput or weakening crash
guarantees has four concrete architectural barriers:

1. **Per-worker local message IDs collide:** each worker owns an independent
   spool directory (`spool/worker-0` … `spool/worker-(N-1)`) whose sequence
   IDs start at 1. Different workers routinely hold live messages with the
   same decimal ID, so `GET /api/admin/inspect-message/v1?id=42` is ambiguous
   without changing the spool ID format or breaking existing worker spools.
2. **Crash-atomic rule and label snapshots assume one spool lock:**
   `admin-rules-v1`, `admin-labels-v1`, their `.required` witnesses and
   `BounceIntent` reconciliation rely on one exclusive spool lock and one
   spool commit stream. Replicating a `suspend`, `DELETE`, `bounce` or
   `rebind` across `N` independent worker spools without a distributed
   two-phase control journal can leave partial holds or divergent bounce
   counts after a crash.
3. **Share-nothing worker loops avoid cross-worker barriers:** each worker
   runs `Server.run_dispatch` with its own poller, scheduler, TLS contexts
   and dedicated disk-sync thread so socket I/O and signing overlap disk
   flushes. Synchronizing all workers for inspections, rebinds or rule
   mutations would either stall admin calls behind the slowest worker’s disk
   sync or introduce cross-thread locking into the relay hot path.
4. **Carrier thread budget:** multi-worker startup already reserves
   `2 * workers + 1` carriers (accept dispatcher plus one socket loop and
   one disk writer per worker) before assigning DKIM signing carriers.

Use `workers = 1` whenever you need HTTP submission, queue inspection,
holds, bounces, rebinds, Prometheus queue metrics or live SMTP tracing.

## Adapting a KumoMTA client

The [KumoMTA Rust client](https://github.com/KumoCorp/kumomta/blob/2026.12.14-73ab3827/crates/kumo-api-client/src/lib.rs)
serializes the unit value as a JSON `null` body on GET. The queue endpoints,
`/metrics` and `/api/machine-info` accept exactly those four bytes with
`Content-Type: application/json` and `Content-Length: 4`. Event feed and
native submission reads still require an empty body. Stock `kcli` needs
an authenticated transport that adds the BloodMTA admin Bearer credential
on the trusted loopback connection.

The [request types](https://github.com/KumoCorp/kumomta/blob/2026.12.14-73ab3827/crates/kumo-api-types/src/lib.rs)
serialize all three unused selector fields as null when you supply exact
queue names. For scheduled suspension and bounce only, BloodMTA accepts
the complete set of three nulls alongside a valid, nonempty `queue_names`.
The following suspension holds exactly one queue for 90 seconds.

```json
{
  "campaign": null,
  "tenant": null,
  "domain": null,
  "reason": "review",
  "duration": "1m 30s",
  "queue_names": ["pool:route@target.test"]
}
```

For partial field selectors, construct the request from the operator's
chosen fields and omit only options known to be absent. Never strip nulls
or empty lists from unvalidated JSON. Partial null sets, concrete fields
mixed with queue names and global actions fail. Bounce and rebind accept
`routing_domain` (string or `null`) and `suppress_logging` (`true` or
`false`). Rebind accepts `trigger_rebind_event: false` and either value of
`always_flush`; `trigger_rebind_event: true` returns `400 unsupported_field`.

Read the raw list JSON to retain `queue_names`. The Kumo Rust list types
omit that field, so decoding and reusing a list entry can lose the entire
selector. In particular, [`kcli bounce-list`](https://github.com/KumoCorp/kumomta/blob/2026.12.14-73ab3827/crates/kcli/src/bounce_list.rs)
can show an exact-name rule as `everything`. Inspection and machine
information use BloodMTA's own response subset and decimal message IDs.
Use a client that understands these fields.

## Restore controls with the spool

Each change to a rules or labels snapshot first saves a companion file
allowing the previous or new revision. BloodMTA then publishes the new
snapshot and narrows the companion to that revision before acknowledging.
Each publication includes file and directory syncs. On interrupted
publication, recovery verifies the visible snapshot against its companion.
A missing required file or an inconsistent pair stops startup. Never repair
a mismatch by deleting files. Keep the spool isolated until every held
and cancelled ID is reconciled.

**Spool compatibility:** this update does not change any spool or journal
segment layout. New fields in `admin-rules-v1` (`routing_domain`,
`suppress_logging`) and `admin-labels-v1` (`egress_pool`, `routing_domain`)
are omitted when unset, so existing spools open without migration. Once a
spool stores a rule or label override using one of those new fields, do not
downgrade to an older executable that does not recognize them. Never change
binaries or restore a spool with egress enabled.

## Verification and limits

Run `blood check`, `blood test`,
`python3 tests/queue_admin.py .blood/bloodmta`,
`python3 tests/admin_restart.py .blood/bloodmta`,
`python3 tests/queue_trace.py .blood/bloodmta` and
`python3 tests/queue_cli_live.py .blood/bloodmta` after building.
The live tests use fresh credentials, disposable spools and loopback
receivers. They verify KumoMTA request/response compatibility, clear field
rejections, `check-liveness`, `machine-info`, Prometheus metrics and label
caps, overlapping holds, compound durations, pool and routing-domain rebinds
across SIGKILL, `suppress_logging` across restart, live inbound/outbound
WebSocket tracing with credential and body redaction, corrupt metadata and
receipt replay.

The Blood unit and crash tests also cover queue withdrawal at every retry
wheel level, in-flight deliveries and simulated storage failures (`SimFs`
with `eio_at` / `meta_eio_at` / `drop_dirty_on_sync_eio`) around bounces,
label rebinds and pool/routing-domain rebinds.

Remaining differences from full KumoMTA: no Lua rebind hooks, no arbitrary
message metadata keys beyond `campaign`/`tenant`/`egress_pool`/`routing_domain`,
no active connection termination (`abort-ready-q-conn`), no `/metrics.json`
and no multi-worker queue controls. A crash can lose stdout events; use
[retained journals](event-atomicity.md) to recover committed delivery
decisions and keep a separate audit trail of admin actions.
