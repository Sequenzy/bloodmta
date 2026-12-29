# Per-Tenant Budgets, Global Memory Accounting, and Cancel-by-Recipient

BloodMTA supports opt-in multi-tenant isolation, global memory pressure controls,
and durable recipient-targeted cancellation in single-worker mode (`workers = 1`).
When unconfigured, all four features stay off with zero runtime overhead on the
default relay path.

## 1. Header-selected tenants and campaigns (`[tenant_headers]`)

Select queue `tenant` and `campaign` labels from trusted message headers on SMTP
and HTTP submissions (`/v1/submissions`, `/v1/validate`, and `/api/inject/v1`):

```toml
[tenant_headers]
enabled = true
tenant_header = "X-Tenant"       # empty string disables tenant extraction
campaign_header = "X-Campaign"   # empty string disables campaign extraction
strip_headers = true             # remove configured routing headers before DKIM signing
allowlist = ["acme", "beta"]     # optional; empty allows any valid label
default_tenant = "acme"          # optional fallback when header is absent
strict = true                    # true: reject invalid/unlisted headers; false: ignore
```

### Rules and precedence

- **Sanitization:** Extracted values must match BloodMTA queue label syntax
  (`1–255` ASCII letters, digits, `.`, `_`, `-`, or `|`). Header scanning reads
  only up to the blank line without copying the message body and handles RFC 5322
  folded continuation lines case-insensitively.
- **Precedence:**
  - On HTTP, explicit `queue_tenant` / `queue_campaign` JSON fields (when
    `api.queue_labels = true`) take precedence over headers.
  - Compiled `pkg/policy` Hook 2 (`on_message`) observes the header-selected
    tenant and campaign and may still override them.
  - For authenticated logins, extracted tenants remain scoped under the login
    username internally (`account/tenant`) so submission receipts and body
    deduplication stay isolated while admin queues, budgets, and metrics use the
    visible tenant name.
- **Header stripping:** When `strip_headers = true`, configured routing headers
  are stripped before DKIM signing so outbound signatures verify against the
  exact wire message.
- **Reserved expiry protection:** `campaign_header` can never select
  `api.expire_campaign`; attempting to do so is always rejected (`550 5.7.1` on
  SMTP, `422 reserved_campaign` on HTTP).

## 2. Per-tenant queue, rate, and connection budgets

Configure `[tenant_defaults]` and per-tenant `[[tenant]]` overrides to prevent a
single noisy tenant from exhausting spool space or starving peers on shared MX
sites:

```toml
[tenant_defaults]
max_queued = 10000               # live + staged queued messages in spool (0 = unlimited)
max_queued_bytes = 104857600     # live + staged spool bytes (0 = unlimited)
max_ready = 1000                 # max messages in active ready lists (excess held in FIFO overflow)
max_connections = 5              # max concurrent outbound deliveries across all sites
message_rate = "100/s"           # outbound delivery rate
intake_rate = "200/s"            # inbound SMTP/HTTP submission rate
weight = 1                       # fair scheduling weight on shared sites (1..100)

[[tenant]]
name = "acme"
max_queued = 50000
max_ready = 5000
max_connections = 10
message_rate = "500/s"
weight = 4
```

Unspecified keys on a `[[tenant]]` inherit from `[tenant_defaults]`.

### Isolation and backpressure behavior

- **Intake caps (`max_queued`, `max_queued_bytes`, `intake_rate`):** Checked
  atomically before staging (multi-recipient batches are all-or-nothing) and
  rebuilt accurately from the spool on restart. Exceeding a cap returns:
  - SMTP: `452 4.7.1 Tenant queue limit exceeded`, `452 4.7.1 Tenant byte budget exceeded`,
    or `452 4.7.0 Tenant intake rate limited, retry after <N> seconds`.
  - HTTP: `429` with `Retry-After` and error code `tenant_queue_limit`,
    `tenant_byte_limit`, or `tenant_rate_limited`.
- **Ready caps (`max_ready`):** Messages beyond `max_ready` remain durable on
  disk and wait in a per-queue FIFO overflow list inside the scheduler, promoting
  in FIFO order as ready slots are consumed.
- **Outbound concurrency & rate isolation (`max_connections`, `message_rate`):**
  When multiple tenants share an MX site, a tenant at its `max_connections` or
  `message_rate` cap is skipped so other tenants continue dialing and delivering
  immediately without starvation.
- **Weighted fair scheduling (`weight`):** Ready queues on a shared site are
  scheduled by tenant weight so a tenant cannot multiply its share by splitting
  traffic across many campaigns or recipient domains.

## 3. Global memory accounting and soft/hard limits (`[memory]`)

Configure `[memory]` for KumoMTA-style soft and hard memory pressure limits
(`set_memory_soft_limit`, `set_memory_hard_limit`, `set_memory_low_thresh`):

```toml
[memory]
soft_limit = 536870912           # 512 MiB: evict body cache, shed ready prefetch, malloc_trim
hard_limit = 805306368           # 768 MiB: refuse new SMTP/HTTP intake (421/452/503)
low_thresh = 402653184           # 384 MiB: hysteresis recovery threshold (default 75% of soft_limit)
use_rss = true                   # effective = max(tracked_bytes, Linux VmRSS)
check_interval_ms = 100          # OS RSS sampling interval (10..5000 ms)
soft_ready_cap = 4               # per-queue ready list cap while under soft pressure
```

### Tracked subsystems and pressure states

BloodMTA tracks:
1. Inbound SMTP buffers and HTTP upload reservations (`inbound_bytes`).
2. Outbound delivery reservations and active flight/pipelined buffers (`outbound_bytes`).
3. Active TLS session state and encrypted wire buffers (`tls_bytes`).
4. Spool index entries, scheduler structures, and admin tables (`queue_index_bytes`).
5. First-delivery in-memory body cache (`recent_cache_bytes`).
6. On Linux, process resident set size (`VmRSS` from `/proc/self/status`) and
   glibc allocated heap (`mallinfo2().uordblks`).

Pressure transitions use hysteresis (`low_thresh`):
- **Normal (`0`):** Full caching and intake enabled.
- **Soft (`1`, `>= soft_limit`):** Evicts the in-memory first-delivery body cache
  (messages remain durable on disk and are read from spool on delivery), drops
  reusable scratch buffers, pauses journal prefill and speculative pipelined
  prefetch, caps active ready lists per queue to `soft_ready_cap`, and triggers
  glibc `malloc_trim(0)` (rate-limited to once per second).
- **Hard (`2`, `>= hard_limit`):** Applies all soft actions plus intake
  backpressure:
  - SMTP `MAIL FROM` receives `421 4.3.2 Memory limit exceeded, try again later`;
    in-progress `DATA`/`BDAT` staging receives `452 4.3.1 Memory limit exceeded`.
  - HTTP submissions receive `503 memory_limit_exceeded` with `Retry-After: 5`.
  - `/v1/health` and `/api/check-liveness/v1` return `503` (admin endpoints and
    outbound delivery draining stay active so memory can recover).

Inspect live memory accounting with `GET /api/admin/memory/stats`, `/v1/health`,
`/v1/metrics`, or `/metrics`.

## 4. Cancel queued mail by recipient

### Immediate targeted cancellation (`POST /api/admin/cancel/v1`)

Immediately withdraws and durably finishes up to 1,024 already-queued messages
matching one recipient (`recipient`) or up to 64 distinct recipients
(`recipients`), optionally scoped by `tenant`, `campaign`, `domain`, or
`routing_domain` (or exact `queue_names`):

```json
{
  "recipient": "alice@example.org",
  "tenant": "acme",
  "reason": "recipient unsubscribed",
  "suppress_logging": false
}
```

Response (`200 OK` only after durable `fsync`):

```json
{
  "cancelled": 2,
  "ids": ["42", "43"],
  "by_queue": {"promo:acme@example.org": 2},
  "truncated": false
}
```

- Matching uses the same mailbox normalization as static suppression (ASCII
  case-folding and local-part unquoting) and scans only queues for the target
  recipient domain(s).
- Other recipients sharing the same scheduled queue stay untouched in their exact
  ready or delayed positions.
- Each cancelled message records a durable spool finish (and retained journal
  verdict when enabled) and emits an `admin_bounce` JSONL and webhook event
  unless `suppress_logging` is `true`.
- Does not create a lingering rule for future submissions. If `truncated` is
  `true`, repeat the call to cancel remaining matching messages.

CLI equivalent:

```sh
python3 -B tools/queue_cli.py --port 8000 cancel alice@example.org "recipient unsubscribed" --tenant acme
```

### Time-bounded recipient bounce rules (`POST /api/admin/bounce/v1`)

`POST /api/admin/bounce/v1` also accepts `recipient` or `recipients` (1–64
distinct mailboxes), optionally scoped by `tenant`, `campaign`, `domain`, or
`routing_domain`. Unlike queue-wide bounce rules, a recipient-scoped bounce rule
does **not** pause other recipients in the same queue: matching queued mail is
swept selectively and matching new arrivals are intercepted before delivery until
the rule expires or is deleted.

## Prometheus metrics

- When `[memory]` is enabled:
  - `blodmta_memory_pressure_state` (`0` normal, `1` soft, `2` hard)
  - `blodmta_memory_rss_bytes`, `blodmta_memory_heap_bytes`,
    `blodmta_memory_tracked_bytes`, `blodmta_memory_inbound_bytes`,
    `blodmta_memory_outbound_bytes`, `blodmta_memory_tls_bytes`,
    `blodmta_memory_queue_index_bytes`, `blodmta_memory_recent_cache_bytes`
  - `blodmta_memory_soft_limit_bytes`, `blodmta_memory_hard_limit_bytes`,
    `blodmta_memory_low_thresh_bytes`
  - `blodmta_memory_soft_evictions_total`, `blodmta_memory_hard_rejections_total`
- When per-tenant budgets are enabled (bounded at 256 tenant labels; unlabelled
  mail is reported with `tenant=""`, distinct from a literal tenant named
  `"default"`):
  `blodmta_tenant_queued_messages`, `blodmta_tenant_queued_bytes`,
  `blodmta_tenant_ready_messages`, `blodmta_tenant_active_connections`,
  `blodmta_tenant_rejected_total{tenant,reason}`

## Live reload behavior

`[tenant_headers]`, `[tenant_defaults]`, `[[tenant]]`, and `[memory]` are
single-worker (`workers = 1`), restart-only sections. Modifying any of these
sections during `POST /api/admin/reload/v1` or `SIGHUP` fails closed with
`restart_required` while leaving the active configuration untouched.
