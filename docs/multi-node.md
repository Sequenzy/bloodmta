# Multi-Node Coordination

BloodMTA supports multi-node cluster coordination across single-worker (`workers = 1`)
nodes with two independent, composable capabilities under `[cluster]`:

1. **Redis-backed shared throttles (`[cluster.redis]` and `[[cluster.throttle]]`)**
   enforce cluster-wide message and connection rates across nodes without stalling
   the hot delivery loop on a Redis round-trip per send.
2. **Crash-safe queue transfer and node drain (`POST /api/admin/xfer/v1`,
   `POST /api/xfer/inject/v1`)** move queued mail between BloodMTA nodes for
   rebalancing or planned maintenance while upholding BloodMTA's core durability
   promise: destination commits (`fsync`) before source retires a message.

When `[cluster]` is omitted, BloodMTA spawns no cluster workers, opens no extra
sockets, and executes the local single-node fast path with zero extra allocations.

## Shared throttles (Redis)

### How lease batching works

Instead of blocking the event loop on a network round-trip for every delivery:

- A dedicated background Redis worker manages a bounded pool of `pool_size` (1–8,
  default 2) persistent TCP or verified TLS (`rediss://`) connections with automatic
  reconnect and periodic `PING` health checks.
- Each throttle key caches a small local token batch in a bounded `std.SecureMap`
  (capped at 4,096 keys with oldest-used eviction).
- On a local hit, the mail loop spends one token in memory (zero network RTT).
  When remaining tokens drop to the low-water mark (25% of `lease_batch`), the
  mail loop enqueues a non-blocking refill request to the Redis worker.
- Redis executes an atomic Lua token-bucket script (`SCRIPT LOAD` + `EVALSHA`
  with automatic `NOSCRIPT` fallback) using Redis server `TIME` so clock skew
  across nodes cannot distort rates.
- Local leases expire after `lease_ttl_ms` (capped to the rate period, default
  `5000 ms`) so unused tokens from a crashed node do not hoard cluster capacity.

### Degraded-mode policy

When all pooled Redis connections are unreachable or timing out, BloodMTA enters
degraded mode (surfaced in `/v1/health`, `/api/check-liveness/v1`,
`/api/admin/cluster/v1`, and Prometheus metrics) and applies `degraded_mode`:

- **`"fail_local"` (default):** falls back to a per-node local GCRA token bucket
  at the configured rate so mail continues flowing with local protection.
  `/v1/health` returns HTTP `200` with `"redis":{"connected":false,"degraded":true,"mode":"fail_local"}`.
- **`"strict_hold"`:** holds throttled deliveries until Redis recovers so global
  cluster limits are never exceeded during a Redis outage. `/v1/health` and
  `/api/check-liveness/v1` return HTTP `503` while Redis is unreachable, and
  recover automatically to `200` once Redis reconnects.

### Composing with `pkg/policy` and `pkg/shaping`

- When `shared_site_limits = true` (default), effective `SiteConfig.limits.message_rate`
  and `SiteConfig.limits.connect_rate` — including dynamic slowdowns applied by
  [automatic traffic shaping](traffic-shaping.md) (`pkg/shaping`) or
  [compiled policy hooks](policy-hooks.md) (`pkg/policy`) — are automatically
  shared in Redis across nodes.
- Compiled `policy.Policy` hooks can also opt individual sites into sharing via
  `SiteConfig.shared_limits = true` or attach custom per-queue shared throttles
  via `QueueConfig.shared_throttle = .Some(policy.SharedThrottle { key, message_rate })`.
- Explicit `[[cluster.throttle]]` sections add cluster-wide rules scoped by
  `global`, `source`, `site`, `provider`, `domain`, `tenant`, `campaign`,
  `source_site`, or `tenant_domain`, with optional match filters.

### Redis configuration example

Keep Redis passwords out of `bloodmta.toml`; pass them via `password_env` or
`password_file`. Embedded credentials in `cluster.redis.url` are rejected.

```toml
[cluster]
node_id = "node-a"

[cluster.redis]
url = "rediss://redis.example.org:6379/0"
username = "bloodmta"
password_file = "/etc/bloodmta/redis.pass"
ca_file = "/etc/bloodmta/redis-ca.pem"
pool_size = 2
timeout_ms = 2000
key_prefix = "bloodmta:throttle:"
degraded_mode = "fail_local"      # or "strict_hold"
shared_site_limits = true
lease_batch = 0                   # 0 = adaptive clamp(count/10, 1, 64)
lease_ttl_ms = 5000

[[cluster.throttle]]
name = "domain-example"
scope = "domain"
domain = "example.net"
message_rate = "200/min"
connect_rate = "20/min"
lease_batch = 8
```

## Queue transfer and node drain

### Durability contract

Every transferred message follows a strict confirm-before-retire handoff:

1. Source withdraws a bounded batch from its in-memory scheduler (preventing
   concurrent local delivery) while leaving every message **live on disk** in
   its spool. If a message uses `sign_on_delivery` (v6), source DKIM-signs it
   before sending so any destination node can deliver it without matching
   `signing_policy`.
2. A background transfer worker sends each message over authenticated HTTPS
   (`POST /api/xfer/inject/v1`, compact binary `BLODXFR1` framing; JSON with
   `body_base64` is also accepted on the endpoint). Plain `http://` targets are
   strictly restricted to loopback addresses.
3. Destination validates authentication (`cluster.xfer_token_sha256`, distinct
   from submission, admin, and SMTP AUTH tokens), checks its bounded `xfer_id`
   deduplication ring, stages the message preserving durable `mail.Envelope.meta`,
   `pool`, `received`, `expires_at`, `attempts`, `due`, `routing_domain`, and
   `suppress_dsn`, and **commits (`fsync`) to disk BEFORE returning `200 OK`**.
4. Only after receiving `200 OK` does source durably finish the message and emit
   a `transferred` JSON-lines event. On timeout, connection reset, HTTP error,
   cancellation, or crash, unconfirmed messages remain durable on source and are
   restored to the source scheduler.

A crash (`SIGKILL`) on either source or destination at any point never silently
loses an acknowledged message. If a crash occurs after destination `fsync` and
before source commits its finish record, the message may be attempted again
(deduplicated by `xfer_id` while the destination remains running; `XferDedup` is
a bounded 16,384-entry in-memory ring that resets across destination restarts,
so a post-restart replay can produce at-least-once delivery rather than loss).

### Peer transfer configuration example

```toml
[tls]
cert_file = "/etc/bloodmta/node.crt"
key_file = "/etc/bloodmta/node.key"

[cluster]
node_id = "node-a"
xfer_listen = "192.0.2.10:8443"           # dedicated HTTPS peer transfer listener
xfer_token_sha256 = "<64-hex-sha256>"     # separate from api/admin/auth tokens
xfer_token_file = "/etc/bloodmta/xfer.tok"
xfer_ca_file = "/etc/bloodmta/cluster-ca.pem"
allowed_peers = [
    "https://node-b.example.org:8443",
    "https://node-c.example.org:8443",
]
xfer_timeout_ms = 10000
xfer_concurrency = 4
```

`POST /api/xfer/inject/v1` is accepted on `cluster.xfer_listen` (HTTPS using
`[tls]`, accepting only `/api/xfer/inject/v1`) and on the loopback `api.port`
when `cluster.xfer_token_sha256` is configured. Set `allowed_peers` in
production to restrict which `https://` targets may receive `cluster.xfer_token`
(when `allowed_peers` is omitted or empty, any valid `https://` or loopback
`http://` target supplied to `/api/admin/xfer/v1` is permitted). Note that when
`mx_rollup = true` rolls multiple distinct recipient domains onto one shared MX
site, connection-level `domain`-scoped `connect_rate` throttles only apply to
single-domain sites (use `site` or `provider` scope for rolled-up MX pools).

### Admin API for queue transfer and node drain

All `/api/admin/*` endpoints require `Authorization: Bearer <admin_token>`.

| Endpoint | Purpose |
|---|---|
| `POST /api/admin/xfer/v1` | Start a filtered queue transfer or full node drain. |
| `GET /api/admin/xfer/v1` | List active and recent transfer jobs with live progress (`transferred`, `failed`, `in_flight`, `remaining`, `status`, `error`). |
| `POST /api/admin/xfer/cancel/v1` | Cancel an active transfer job (`{"id":"<uuid>"}`) and release `stop_intake` drain mode. |
| `DELETE /api/admin/xfer/v1` | Alias for cancelling a transfer job (`{"id":"<uuid>"}`). |
| `GET /api/admin/cluster/v1` | Inspect node ID, drain state, transfer totals, Redis connection pool health, degraded state, and active throttle keys. |

#### Filtered transfer example

```json
POST /api/admin/xfer/v1
{
  "target": "https://node-b.example.org:8443",
  "domain": "example.net",
  "tenant": "acme",
  "campaign": "newsletter",
  "routing_domain": "relay.example.net",
  "reason": "rebalance domain to node-b"
}
```

Exact queue names (`"queue_names": ["newsletter:acme@example.net"]`, 1–64 entries)
are also supported. Empty or ambiguous selectors are rejected with HTTP `400`.

#### Planned maintenance node drain example

```json
POST /api/admin/xfer/v1
{
  "target": "https://node-b.example.org:8443",
  "drain_all": true,
  "stop_intake": true,
  "reason": "planned host maintenance"
}
```

When `stop_intake: true` is set:

- `/v1/health` and `/api/check-liveness/v1` immediately return HTTP `503` so load
  balancers stop routing fresh traffic to the draining node.
- New SMTP connections/transactions receive `421 4.3.2 Node is draining` and new
  HTTP submissions receive HTTP `503` (`node_draining`).
- Drain mode stays active even if the transfer job finishes (`completed`) or
  stops on peer errors (`failed`), preventing intake from reopening unexpectedly
  during maintenance. Cancelling the drain job via
  `POST /api/admin/xfer/cancel/v1` clears drain mode and restores intake
  readiness.

## Observability and metrics

When `[cluster]` is configured, `GET /metrics` and `GET /v1/metrics` export:

- **Cluster & transfer:** `bloodmta_cluster_draining`, `bloodmta_xfer_active_jobs`,
  `bloodmta_xfer_in_flight`, `bloodmta_xfer_messages_sent_total`,
  `bloodmta_xfer_messages_received_total`, `bloodmta_xfer_duplicates_total`,
  `bloodmta_xfer_failures_total`, `bloodmta_xfer_jobs_total{outcome=...}`.
- **Redis & shared throttles (when `[cluster.redis]` is configured):**
  `bloodmta_redis_connected`, `bloodmta_redis_degraded`,
  `bloodmta_redis_pool_size`, `bloodmta_redis_pool_active`,
  `bloodmta_redis_requests_total`, `bloodmta_redis_errors_total`,
  `bloodmta_redis_reconnects_total`, `bloodmta_redis_latency_ms_sum`,
  `bloodmta_redis_latency_ms_count`, `bloodmta_redis_latency_ms_max`,
  `bloodmta_throttle_active_keys`, `bloodmta_throttle_pending_refills`,
  `bloodmta_throttle_leases_total`, `bloodmta_throttle_tokens_leased_total`,
  `bloodmta_throttle_local_hits_total`, `bloodmta_throttle_throttled_total`,
  `bloodmta_throttle_fallback_total`, `bloodmta_throttle_strict_holds_total`,
  `bloodmta_throttle_evictions_total`.

`/api/machine-info` populates `node_id` when `cluster.node_id` is configured.

## Verification

Run `blood test pkg/cluster pkg/mta` and `python3 tests/multi_node.py .blood/bloodmta`
to exercise Redis shared throttles across two nodes, `rediss://` TLS + `AUTH`,
`fail_local` and `strict_hold` outage/recovery, traffic shaping composition,
HTTPS queue transfer, deduplication, node drain, and real-disk `SIGKILL` crash
recovery on both source and destination nodes.
