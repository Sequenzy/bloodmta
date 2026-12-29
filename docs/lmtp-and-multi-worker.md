# LMTP Delivery (RFC 2033) and Multi-Worker Parity

BloodMTA supports outbound **RFC 2033 LMTP (Local Mail Transfer Protocol)** delivery over TCP, STARTTLS, implicit TLS (`lmtps://`), and Unix domain sockets (`lmtp+unix://`), alongside full **multi-worker feature parity (`workers = 2..8`)** with zero overhead on the default single-worker SMTP path.

---

## 1. Outbound LMTP Delivery (RFC 2033)

LMTP is designed for local mail delivery agents such as Dovecot, Cyrus IMAP, or custom mailbox stores where each recipient in a multi-recipient transaction can independently succeed, defer, or bounce after the message body is transmitted.

### Protocol Semantics

- **Greeting:** Sends `LHLO <hostname>` (never falls back to `HELO`). After a successful `STARTTLS` upgrade, re-issues `LHLO` and resets negotiated extensions.
- **Transports:**
  - `lmtp://host:port` (default port `24`): TCP with optional or required `STARTTLS`.
  - `lmtps://host:port` (default port `24`): implicit TLS immediately after TCP connect, followed by server `220` greeting and `LHLO`.
  - `lmtp+unix:///absolute/path/to/socket`: non-blocking `AF_UNIX` stream socket (TLS defaults to `off`; optional `STARTTLS` if configured).
  - `lmtps+unix:///absolute/path/to/socket`: implicit TLS over `AF_UNIX`.
- **Multi-recipient batching & RFC 2033 per-recipient final replies:**
  - Messages sharing the same LMTP destination, envelope sender, and body (within `max_recipients`, default `100`) are batched onto one LMTP transaction (`MAIL FROM`, multiple `RCPT TO`, single `DATA` or `BDAT LAST`).
  - After `DATA` / `BDAT LAST`, BloodMTA reads **one final reply per accepted `RCPT TO` in exact order**.
  - Mixed verdicts on the same transaction are retired independently:
    - `250`: marks that recipient delivered (never retried).
    - `4xx`: defers only that recipient according to `[retry]` / shaping policy.
    - `5xx`: permanently bounces only that recipient (with bounce classification and DSN generation unless `suppress_dsn` is set).
  - If the peer drops the connection or sends `421` mid-replies after confirming the first *k* recipients, BloodMTA retires the confirmed recipients and requeues only the unconfirmed remainder without duplicating confirmed deliveries or losing unconfirmed recipients.
- **Zero overhead on standard SMTP:** Standard SMTP outbound connections keep the single-recipient pipelined state machine untouched and never allocate LMTP flight tables or emit LMTP metrics unless LMTP is configured.

### Configuration

#### Per-domain `[[lmtp_delivery]]` routes

Route specific local domains to LMTP while all other domains continue using standard SMTP or MX delivery:

```toml
hostname = "mx.example.org"
listen = ["127.0.0.1:2525"]
relay_from = ["127.0.0.1"]
spool = "/var/spool/bloodmta"

[[lmtp_delivery]]
domains = ["mailboxes.example.org", "archive.example.org"]
target = "lmtp+unix:///var/run/dovecot/lmtp"
max_recipients = 100
connections = 16

[[lmtp_delivery]]
domain = "remote-store.example.org"
target = "lmtps://192.0.2.20:2443"
tls = "verified"
tls_name = "lmtp.example.org"
max_recipients = 50
connections = 8
messages_per_connection = 100
message_rate = "500/s"
connect_rate = "20/s"
```

| Field | Default | Description |
|---|---|---|
| `domain` / `domains` | required | One or more distinct lowercase routing domains handled by this LMTP target (cannot overlap `[[http_delivery]]`). |
| `target` | required | `lmtp://`, `lmtps://`, `lmtp+unix://`, or `lmtps+unix://` URI. |
| `tls` | `off` for `lmtp+unix://`, `verified` for `lmtps://`, else `outbound_tls` | `off`, `opportunistic`, `required`, or `verified`. |
| `tls_name` | host or socket path | Optional TLS SNI / certificate verification hostname. |
| `max_recipients` | `100` | Maximum accepted recipients batched per LMTP `DATA` / `BDAT LAST` transaction (`1..=1000`). |
| `connections` | `[limits].connections` | Maximum concurrent LMTP connections to this target (`1..=1000`). |
| `messages_per_connection` | `100` | Maximum transactions per reused LMTP connection. |
| `message_rate` / `connect_rate` | unlimited | Optional per-route outbound rate limits (also partitioned across workers when `workers > 1`). |

#### Global LMTP smart-host mode

Set `smart_host` to an LMTP URI (which automatically selects `protocol = "lmtp"`), or pair `protocol = "lmtp"` with an IPv4 `smart_host`:

```toml
protocol = "lmtp"
smart_host = "192.0.2.10"
remote_port = 24
lmtp_max_recipients = 100
```

Or using URI syntax directly:

```toml
smart_host = "lmtp+unix:///var/run/dovecot/lmtp"
```

### Policy, Shaping, and Metrics Integration

- Compiled `pkg/policy` hooks can inspect or select `SiteConfig.protocol` (`DeliveryProtocol.Smtp` vs `.Lmtp`).
- Automatic traffic shaping (`shaping_files`) strips the `@lmtp_client` site suffix cleanly so domain/site shaping rules and bounce classifiers apply identically to LMTP destinations.
- Prometheus `/metrics` and `/v1/metrics` expose LMTP series **only when LMTP is configured**:
  - `blodmta_lmtp_connections` (gauge)
  - `blodmta_lmtp_connections_total` (counter)
  - `blodmta_lmtp_deliveries_total{outcome="delivered|deferred|bounced"}` (counter)
  - Kumo-compatible `service="lmtp_client"` labels on `total_messages_delivered`, `total_messages_transfail`, `total_messages_fail`, `connection_count`, and `total_connection_count`.

---

## 2. Full Multi-Worker Feature Parity (`workers = 2..8`)

Setting `workers = 2..8` runs `N` independent mail event loops inside one process, each owning its own epoll/kqueue poller, TLS contexts, scheduler, and isolated spool shard (`<spool>/worker-0`..`worker-(N-1)`), coordinated by a single dispatcher and optional HTTP API coordinator.

### Architecture

- **SMTP dispatcher:** Accepts connections across all configured `listen` endpoints and hands off `(fd, listener_index)` pairs (`AdoptedClient`) round-robin to workers with capacity, preserving exact listener identity for `[[proxy_protocol]]`, `[[inbound_auth]]`, `[[report_receiver]]`, and `[[arc]]`.
- **Coordinator HTTP & Admin API (`[api]`):** Binds `127.0.0.1:<port>` once on a dedicated coordinator loop:
  - **Deterministic `Idempotency-Key` sharding:** Submissions (`POST /v1/submissions`, `POST /api/inject/v1`) and receipt lookups (`GET /v1/submissions/<key>`, `/queue`) hash `(username, idempotency_key)` with SHA-256 modulo `workers`, guaranteeing replays, `409 Conflict` checks, and receipt queries always hit the owning worker shard without cross-worker locks.
  - **Aggregated observability:** `/metrics`, `/v1/metrics`, `/v1/health`, `/api/check-liveness/v1`, and `/api/admin/memory/stats` collect snapshots across every worker and combine totals, bounded label gauges, and shared service telemetry.
  - **Control-plane fan-out:** Queue administration (`/api/admin/suspend/v1`, `/api/admin/suspend-ready-q/v1`, `/api/admin/bounce/v1`, `/api/admin/rebind/v1`, `/api/admin/cancel/v1`, `/api/admin/inspect-*`, `/api/admin/ready-q-states/v1`) fans out to all workers in parallel and merges/deduplicates responses.
- **Shared root-level subsystems:** When enabled, a single shared handle owns process-wide state so nothing double-fires or splits across workers:
  - `[[webhook]]` (`<spool>/webhooks/`) and `[[log_sink]]` (`<spool>/log-sinks/`): single root WAL bus + one worker per endpoint/sink -> exact single delivery per event across all mail workers.
  - `shaping_files`: shared `shaping.Handle` with live reload across all workers.
  - `[suppression]` (`<spool>/suppression/`): shared crash-safe suppression store enforced on SMTP intake, HTTP intake, and outbound delivery on every worker.
  - `[[report_receiver]]` (`<spool>/reports/`) and `[dmarc_reporting]` (`<spool>/dmarc-reports/`): shared root stores flushed cleanly on shutdown.
  - `[[inbound_auth]]`, direct MX DNS (`smart_host` omitted, including MTA-STS/DANE/TLS-RPT), `[[http_delivery]]`, and `[cluster.redis]`: shared background worker pools routing results back to the originating mail worker's waker.
  - `[memory]`: shared `SharedMemoryPool` aggregating tracked memory across all workers plus process RSS.
- **Live configuration reload (`POST /api/admin/reload/v1` and `SIGHUP`):** Uses a two-phase coordinator barrier across all workers to stage keys, shaping files, pool migrations, and policy notifications before atomically committing keys, shared quotas, API credentials, and partitioned per-worker limits together.
- **Safe rate partitioning:** Finite `[limits]`, `[[provider]]`, `[[lmtp_delivery]]`, and `[[tenant]]` rates are partitioned across workers without ever collapsing a low non-zero rate (`count < workers`) into `0` (unlimited): rates below `workers` scale the interval (`count = 1`, `per_ms = ceil(per_ms * workers / count)`).
- **Clean root invariant:** When no optional root-level shared features (`suppression`, `webhooks`, `log_sink`, `report_receiver`, `dmarc_reporting`) are enabled, `<spool>` contains only `LOCK` and `worker-0..worker-(N-1)`.

### Feature Parity Matrix & Explicit Architectural Boundaries

| Feature | `workers = 1` | `workers = 2..8` | Notes |
|---|---|---|---|
| SMTP intake, STARTTLS, AUTH, DKIM, source pools | Supported | Supported | Shared login quota; private TLS contexts per worker |
| Direct MX delivery (+ MTA-STS, DANE, TLS-RPT) | Supported | Supported | Shared background DNS/policy lookup pool |
| Outbound LMTP (`lmtp://`, `lmtps://`, `lmtp+unix://`) | Supported | Supported | Per-worker connection shares |
| Outbound `[limits]`, `[[provider]]`, `max_outbound*` | Supported | Supported | Partitioned per worker; finite rates never collapse to 0 |
| `[api]` (`/v1/submissions`, `/v1/validate`, `/api/inject/v1`, templates, `journal_receipts`) | Supported | Supported | Coordinator API with deterministic `Idempotency-Key` sharding |
| Queue admin (`/api/admin/*`), `/metrics`, `/v1/health`, live reload (`POST /api/admin/reload/v1` & `SIGHUP`) | Supported | Supported | Parallel fan-out, aggregated metrics, 2-phase reload barrier |
| `shaping_files`, `[[inbound_auth]]`, `[[proxy_protocol]]`, `[[arc]]`, `[dmarc_reporting]`, `[suppression]`, `[[report_receiver]]` | Supported | Supported | Shared root handles/pools; exact listener identity preserved |
| `[[webhook]]`, `[[log_sink]]`, `[[http_delivery]]`, `[cluster.redis]` | Supported | Supported | Single root WAL / shared pool; zero double-firing |
| `[tenant_headers]`, `[tenant_defaults]`, `[[tenant]]`, `[memory]` | Supported | Supported | Partitioned tenant budgets + shared process memory pool |
| Retained `api.event_journal_bytes` (`v8`–`v11`/`v15`–`v16`) | Supported | Single-worker only | Rejected at config check; use `[[webhook]]` or `[[log_sink]]` for multi-worker event streaming |
| Single-loop HTTP journal optimizations (`reserved_journal`, `group_receipts`, `async_submissions`, `delivery_cpus`) | Supported | Single-worker only | Rejected at config check; designed specifically for single-loop NVMe pipelining |
| Lua 5.4 policy scripting (`[lua]` / `policy_script`) | Supported | Single-worker only | Rejected at config check; single-VM policy scripting runs in `workers = 1` mode |
| Cluster queue transfer (`cluster.xfer_listen`, `allowed_peers`, `xfer_token*`) | Supported | Single-worker only | Rejected at config check (`[cluster.redis]` shared throttles are supported in multi-worker mode) |

---

## 3. Benchmarks

Measured inside a 2-vCPU (`--cpus=2 --memory=1536m`) Linux arm64 container against BloodMTA's built-in loopback `sink` (`blood build bloodmta.main --release`):

1. **Zero-overhead A/B check (`workers = 1` unsigned SMTP relay, 3 alternating rounds × 1,600 pipelined 1 KiB messages across 8 clients):**
   - `origin/main` median: **12,387.7 msg/s** (rounds: 12,809.2 / 12,098.9 / 12,387.7)
   - `HEAD` median: **12,375.3 msg/s** (rounds: 12,797.1 / 12,008.2 / 12,375.3)
   - Delta: **-0.10%** (within run-to-run noise; zero added overhead on standard SMTP).
2. **Multi-worker scaling (`workers = 1` vs `workers = 2` with RSA-2048 DKIM signing, 3 rounds × 2,400 pipelined 2 KiB messages across 12 clients):**
   - `workers = 1` median: **2,767.6 msg/s** (rounds: 2,761.8 / 2,767.6 / 2,850.6)
   - `workers = 2` median: **4,972.4 msg/s** (rounds: 5,027.9 / 4,908.5 / 4,972.4)
   - Scaling: **1.80x** throughput on 2 vCPUs.
