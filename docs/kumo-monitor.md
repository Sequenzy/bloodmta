# Monitoring BloodMTA with Kumo clients

Use `GET /metrics` and `GET /api/machine-info` on the loopback HTTP listener
with the [queue administrator credential](queue-admin.md#enable-the-api).
The [Kumo Rust client](https://github.com/KumoCorp/kumomta/blob/e632e0ea9c926e2a1991cbf8b04f5f32023b44d9/crates/kumo-api-client/src/lib.rs)
needs an authenticated connection that adds the BloodMTA admin Bearer header.
Both endpoints accept an empty GET or the client's four-byte JSON `null`.
Keep the credential on a trusted host. It can also change queues. Never put
it in an endpoint URL. Queue names can contain login, tenant, campaign and
destination data. Restrict access to stored scrapes.

The submission token still gives access to [native gauges](../API.md)
through `GET /v1/metrics`. That endpoint excludes admin series and queue names.

## Read the queue gauges

`GET /metrics` includes the native gauges and the following Prometheus text
series. The examples describe four waiting recipients across queues that
share a smart host.

```text
# TYPE scheduled_count_total gauge
scheduled_count_total 4
# TYPE scheduled_count gauge
scheduled_count{queue="pool:route@target.test"} 3
scheduled_count{queue="pool:other@target.test"} 1
# TYPE ready_count gauge
ready_count{service="smtp_client"} 4
ready_count{service="smtp_client:unspecified->smart-host@smtp_client"} 4
# TYPE queued_count_by_provider gauge
queued_count_by_provider{provider="smart-host"} 4
```

- `scheduled_count_total` sums the scheduled queue rows. BloodMTA includes
  delayed, unresolved, ready and paused work there. A message leaves these
  counts when assigned to an outbound connection.
- `ready_count` includes only the ready portion with a bound site, including
  paused mail. The `smtp_client` row sums the site rows. Adding it to those
  rows or to the scheduled total counts work twice.
- `queued_count_by_provider` counts each bound recipient once. The provider
  label comes from the route's provider match and falls back to its MX site.
  Unresolved queues have no provider row.
- `connection_count` reports live SMTP slots under `service="esmtp_listener"`
  and `service="smtp_client"`. Detailed `smtp_client:<ready-name>` rows and
  `connection_count_by_provider` count occupied outgoing slots including
  dials. A connection shared by several queues counts once. Multiple provider
  groups can have the same public ready name.
- `total_connection_count` counts total accepted inbound SMTP connections
  under `service="esmtp_listener"` and total established outbound SMTP
  sessions under `service="smtp_client"` since process start.

Only nonempty scheduled queues and occupied connections contribute detail
rows. A site with delayed work can have a ready count of zero. To bound
scrape size and memory under high domain or MX churn, each dynamic label
family (`scheduled_count`, `ready_count`, `connection_count`,
`queued_count_by_provider`, `connection_count_by_provider`) tracks at most
256 distinct dynamic labels (`blodmta_metrics_label_limit`) and folds
additional labels into `__other__` (`smtp_client:__other__` for ready sites).
Collection walks queues and sites. It does not read envelopes or issue DNS
requests. An oversized scrape returns HTTP 413 at the 1 MiB response limit.
Discard failed scrapes and keep the previous successful observation.

## Read the traffic counters

Counters start at zero on each server start. Use successive samples over
time for rates. Check the start timestamp before comparing samples.

| Counter | Service | Increment |
|---|---|---|
| `total_messages_received` | `http_listener` or `esmtp_listener` | Each recipient committed through that listener. Receipt replays, unconfirmed writes, spool recovery and internally generated bounces are excluded. |
| `total_messages_delivered` | `smtp_client` | A successful outbound SMTP transaction, including delivery of a generated bounce. |
| `total_messages_transfail` | `smtp_client` | A temporary refusal or interruption during an outbound message attempt. |
| `total_messages_fail` | `smtp_client` | A permanent refusal during an outbound message attempt. |

Retries can increment several counters for one message. DNS, dial and signing
failures before a message attempt, expiration and operator cancellation do
not increment the refusal counters. The attempt counters can change before
the corresponding spool update becomes durable. Use the
[event journal](event-atomicity.md) for reconciliation.

## Interpret client output

The [queue summary](https://github.com/KumoCorp/kumomta/blob/e632e0ea9c926e2a1991cbf8b04f5f32023b44d9/crates/kcli/src/queue_summary.rs)
and [provider summary](https://github.com/KumoCorp/kumomta/blob/e632e0ea9c926e2a1991cbf8b04f5f32023b44d9/crates/kcli/src/provider_summary.rs)
can use the queue and connection columns. Delivery counters are process-wide.
Treat zeroes in per-site and per-provider outcome columns as unavailable.
There are no pool breakdowns. Domain filtering or domain display can cause
the client to perform its own DNS lookups.

The [top display](https://github.com/KumoCorp/kumomta/blob/e632e0ea9c926e2a1991cbf8b04f5f32023b44d9/crates/kcli/src/top/mod.rs)
can use connection counts, queue depths and traffic rates. Host memory,
resident message objects, listener rejections, thread pools and histograms
are unavailable. Clients can render missing series as zero.

`GET /api/machine-info` uses the
[MachineInfoV1 JSON shape](https://github.com/KumoCorp/kumomta/blob/e632e0ea9c926e2a1991cbf8b04f5f32023b44d9/crates/kumo-api-types/src/lib.rs).
It reports `process_kind` as `bloodmta`, `version` as `BloodMTA experimental`
and `online_since` as the server start time in UTC. Host identifiers and
hardware details are withheld. Empty strings, null optional fields and
zero capacities carry no machine identity or capacity information.

Run `python3 tests/kumo_monitor.py .blood/bloodmta` after building the server.
This checks the wire format and live counts with loopback SMTP and HTTP.
It does not launch a Kumo binary.
