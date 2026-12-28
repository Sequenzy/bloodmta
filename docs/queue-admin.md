# Experimental queue administration

These loopback controls implement the scheduled queue operations used by
clients of [KumoMTA 2026.12.14](https://github.com/KumoCorp/kumomta/blob/2026.12.14-73ab3827/crates/kumo-api-types/src/lib.rs).
Test with a disposable spool and a loopback sink. Administrative access
allows reading other tenants’ addresses and permanently removing queued
messages. Restrict it to trusted operators.

For counts and exact temporary holds, see the [queue CLI](queue-cli.md).
This credential also permits reading the [live event feed](live-events.md)
on retained journals.

## Enable the API

Use a single server with an existing [submission API](../API.md). Add
`admin_token_sha256` under `[api]` with the SHA-256 digest of a **second**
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
| `GET /api/machine-info` | [Server identity and start time](kumo-monitor.md) with host details withheld. |
| `GET /metrics` | Native gauges plus [queue, connection, provider and traffic metrics](kumo-monitor.md). |
| `GET /api/admin/inspect-sched-q/v1?queue_name=pool%3Aroute%40target.test&limit=5` | Queue count, held count, delayed count, timestamp and sample. |
| `GET /api/admin/inspect-ready-q/v1?queue_name=unspecified-%3Esmart-host%40smtp_client` | Ready and connection counts, any direct ready suspension and a sample for a source and resolved site. Add `&include_scheduled_queues=true` to list the queues with ready mail here. |
| `GET /api/admin/ready-q-states/v1` | The `states_by_ready_queue` object shows resolved sites that need another dial and are at a site or provider limit. Supply `?queues=` with a URL-encoded comma-separated list of up to 64 distinct names to narrow the result. |
| `GET /api/admin/inspect-message/v1?id=123` | One live decimal BloodMTA ID, envelope addresses, next due time, attempts and queue labels. |

Use the returned names verbatim. Omit the campaign and colon if there is
no campaign, and use only the domain if both labels are empty. Counts
include paused work. Ready and scheduled metrics overlap. Never sum them
as independent populations. An unresolved queue has no ready site.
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
are withheld. The server rejects `want_body=true`. The state endpoint walks
resolved sites. Queue totals use ready and delayed counters. Ready samples
visit selected lists until the requested limit. Scheduled samples can also
scan the shared retry wheel when selected mail is delayed. An exact ID
lookup may scan every spool slot, without copying the list of live IDs.
Responses are limited to 1 MiB. Read errors give an unknown outcome.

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

Active rules keep their IDs, deadlines and order across a restart. At most
128 can be active. A rule that expires during downtime does not resume on restart.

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
| `/api/admin/suspend/v1` | `{"campaign":"pool","tenant":"route","domain":"target.test","reason":"review","duration":"5m"}` |
| `/api/admin/suspend-ready-q/v1` | `{"name":"unspecified->smart-host@smtp_client","reason":"review","duration":"90 seconds"}` |
| `/api/admin/bounce/v1` | `{"queue_names":["pool:route@target.test"],"reason":"operator cancellation","duration":"60s"}` |

A scheduled selector matches every field you supply. For field-based
selection, omit unused `campaign`, `tenant` and `domain` fields, including
on rebind. A null or empty field returns HTTP 400. Alternatively, supply
`queue_names` with 1–64 distinct exact names for suspension or bounce.
Only that form also permits all three unused fields together as null.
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
it. It emits `admin_bounce`, distinct from a recipient rejection, and
does not send a DSN. Removing a rule cannot restore mail.

Before a cancellation sweep, the relay saves the IDs it is about to
finish. On recovery it reconciles these with the durable spool. A failed
barrier can require reopening the spool. Unknown counts give HTTP 503.
Keep the queue isolated and reconcile the IDs before retrying an action.
A cancellation count cannot prove a recipient did not already receive mail.

## Rebind and expire

`POST /api/admin/rebind/v1` moves the **already scheduled** messages selected
by campaign, tenant or domain to new queue labels. The
[KumoMTA rebind schema](https://github.com/KumoCorp/kumomta/blob/2026.12.14-73ab3827/crates/kumo-api-types/src/rebind.rs)
also permits policy extensions that this implementation rejects.

```json
{
  "campaign": "pool",
  "tenant": "route",
  "domain": "target.test",
  "data": {"campaign": "review"},
  "reason": "move scheduled work to a separate campaign",
  "always_flush": true
}
```

Set a hold on the destination queue first if required. A changed label or
`always_flush=true` makes retries immediately eligible under the destination
queue’s holds. The response includes a `rebound` count. An `admin_rebind`
event records the operation. Only `campaign` and `tenant` may be changed.
The ID, envelope addresses, original submission receipt, message bytes,
signing requirements and outbound route remain unchanged. A checksummed
`admin-labels-v1` file under the spool lock preserves labels across restarts.
Keep that file and `admin-labels-v1.required` with the spool. The limit
is 1,024 selected messages per rebind and 10,000 live label overrides or
4 MiB of stored overrides. Output stays private to the spool.

With the reserved expiry setting enabled, setting `data.campaign` to
that exact label **immediately expires** the selected messages. This action
requires the full original campaign, tenant and domain. It records a
durable finish and emits `expired`. It never injects a new message or
waits for a retry deadline. An interrupted or failed mutation can have
an ambiguous outcome. Check the original IDs before acting again. Never
resubmit on the basis of missing logs alone.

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
`routing_domain: null` and `suppress_logging: false`. Rebind accepts
`trigger_rebind_event: false` and either value of `always_flush`.
A routing domain, suppressed logging or a policy hook returns HTTP 400.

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

Valid legacy snapshots from this development branch upgrade under the
writer lock. The new checksums exclude older readers that know the earlier
format. Still older executables may ignore controls altogether. A stale
legacy pair before migration, a coordinated rollback or removal of both
files together can escape detection. Never change binaries or restore a
spool with egress enabled.

## Verification and limits

Run `blood check`, `blood test` and
`python3 tests/queue_admin.py .blood/bloodmta` after building the checkout.
The live test uses fresh credentials, a disposable spool and a loopback
receiver. It checks credentials, selector validation, overlapping holds,
TTL, rule deletion, delayed mail, label recovery, corrupt metadata,
durable cancellation and original receipt replay. The separate
[restart drill](../tests/admin_restart.py) kills the relay five times,
checks overlapping holds, verifies exact cancellation counts and rejects
16 unsafe rules restores. The queue administration test rejects 12 unsafe
label restores.

The Blood tests also cover queue withdrawal at every retry wheel level,
in-flight deliveries and simulated storage failures with crash recovery.
They check that a confirmed cancellation never reappears, that a confirmed
rebind keeps its labels and that unrelated mail survives.

This is a subset of the admin API. It does not implement Lua rebind
hooks, arbitrary message metadata updates, routing-domain changes, node
transfers, automatic controls, active connection termination or the full
KumoMTA inspection schema. Suppressing administrative event logs is
unsupported. A crash can lose stdout events. [Retained journals](event-atomicity.md)
can recover committed delivery decisions. Keep a separate audit trail of admin actions.
