# Changelog

## Unreleased

First experimental preview. Use only with local test mail.

- Add [outbound LMTP delivery (RFC 2033) and full multi-worker feature parity](docs/lmtp-and-multi-worker.md):
  - **Outbound LMTP (RFC 2033):** `[[lmtp_delivery]]` per-domain routes and global
    `protocol = "lmtp"` / URI `smart_host` (`lmtp://`, `lmtps://`, `lmtp+unix://`,
    `lmtps+unix://`) with strict `LHLO` greeting (no `HELO` fallback), TCP/STARTTLS,
    implicit TLS, and non-blocking `AF_UNIX` sockets; multi-recipient batching on
    `DATA`/`BDAT LAST` with exact RFC 2033 per-recipient final reply handling
    (mixed `250`/`4xx`/`5xx`, partial reads, pipelining, and mid-reply disconnect
    recovery without losing or duplicating recipients); `pkg/policy` and
    `pkg/shaping` integration; bounce classification, durable spooling, and
    opt-in `blodmta_lmtp_*` / `service="lmtp_client"` Prometheus metrics with
    zero overhead on standard SMTP.
  - **Full multi-worker parity (`workers = 2..8`):** Lift single-worker
    restrictions across direct MX delivery (+ MTA-STS/DANE/TLS-RPT), outbound
    rate/connection/buffer limits and `[[provider]]` overrides (with non-zero
    rate partitioning that never collapses finite rates to zero), coordinator
    HTTP & admin API (`[api]` with deterministic `Idempotency-Key` shard routing,
    Kumo Static, templates, `journal_receipts`, aggregated `/metrics` &
    `/v1/health`, and parallel admin suspend/resume/bounce/rebind/cancel/inspect
    fan-out), `shaping_files`, `[[inbound_auth]]`, `[[proxy_protocol]]`, `[[arc]]`,
    `[dmarc_reporting]`, `[suppression]`, `[[report_receiver]]`, `[[http_delivery]]`,
    `[[lmtp_delivery]]`, `[[webhook]]` and `[[log_sink]]` (single root WAL bus
    with zero double-firing), `[cluster.redis]`, `[tenant_headers]` / `[[tenant]]`,
    `[memory]`, and two-phase live reload via both `POST /api/admin/reload/v1`
    and `SIGHUP`, while failing closed on documented single-coordinator boundaries
    (`api.event_journal_bytes`, single-loop journal optimizations, `[lua]`/`policy_script`,
    and cluster `xfer`).
- Add opt-in [sandboxed Lua 5.4 policy scripting](docs/lua-scripting.md)
  (`pkg/lua`, vendoring standard MIT-licensed Lua 5.4.7 with zero external
  system dependencies) as a composable `pkg/policy` layer enabled via `[lua]`
  or `policy_script` with zero overhead when disabled (`policy.Default` fast
  path). Exposes KumoMTA-compatible `kumo.on(...)` hooks
  (`smtp_server_get_dynamic_parameters`, `smtp_server_rcpt_to`,
  `smtp_server_message_received`, `http_message_generated`, `get_queue_config`,
  `get_egress_source`, `get_egress_path_config` including runtime `ehlo_domain`,
  `dkim_sign`, `should_enqueue_log_record` with log enrichment and suppression,
  and `on_reload`), helpers (`kumo.reject`, `kumo.log_*`, `kumo.json_encode` /
  `json_decode`, `kumo.time`, `kumo.make_*`), per-call instruction/timeout
  limits and custom bounded allocator, safe default stdlib, `async_inbound`
  worker offloading, and 2-phase atomic reload (`POST /api/admin/reload/v1` and
  `SIGHUP`) with strict rollback on syntax, runtime, or policy errors.
- Add native [external log sinks](docs/external-log-sinks.md) (`[[log_sink]]`
  in `pkg/logsink` and `pkg/server`) for **Kafka**, **AMQP 0-9-1**, and
  **NATS / JetStream** with zero overhead when unconfigured: pure-Blood Kafka
  binary producer (`ApiVersions` v0–v3, `Metadata` v1, `Produce` v3/v7
  RecordBatch v2 with CRC32C, Murmur2 partition keying, SASL PLAIN and
  SCRAM-SHA-256), AMQP 0-9-1 framing with `Confirm.Select` publisher confirms
  and persistent `delivery_mode = 2` messages, and NATS Core + JetStream acked
  `HPUB` (`Nats-Msg-Id` dedup) with TLS upgrade and token/user-pass auth;
  non-blocking per-sink background workers, durable atomic cursor checkpoints
  registering `sink.<name>` in `event-ack-v1` on retained journals (plus
  dedicated checksummed WAL on non-retained spools), Vault/env/file secret
  loading with zeroization and redaction, Prometheus metrics
  (`blodmta_log_sink_*`), `/v1/health` sink status, and
  `GET /api/admin/log-sinks/v1`.
- Add opt-in [header-selected tenants, per-tenant queue/rate/connection budgets,
  global memory accounting, and cancel-by-recipient](docs/tenant-budgets-memory.md):
  - `[tenant_headers]` extracts and validates queue `tenant`/`campaign` labels
    from configurable headers (`X-Tenant`/`X-Campaign`), with optional
    pre-DKIM header stripping, allowlist, `default_tenant`, and `strict` mode.
  - `[tenant_defaults]` and `[[tenant]]` enforce per-tenant `max_queued`,
    `max_queued_bytes`, `max_ready` (FIFO overflow promotion), `max_connections`,
    outbound `message_rate`, `intake_rate`, and weighted fair scheduling on
    shared MX sites with explicit SMTP `452` / HTTP `429` backpressure and
    bounded Prometheus `blodmta_tenant_*` metrics.
  - `[memory]` tracks inbound, outbound, TLS session/wire, spool/scheduler
    index, first-delivery body cache, Linux `/proc/self/status` RSS, and glibc
    `mallinfo2()` heap under soft/hard limits with hysteresis (`low_thresh`),
    cache eviction + ready-prefetch shedding + `malloc_trim(0)` above
    `soft_limit`, SMTP `421`/`452` & HTTP `503` backpressure above `hard_limit`,
    `GET /api/admin/memory/stats`, `/v1/health` reporting, and `blodmta_memory_*`
    metrics.
  - `POST /api/admin/cancel/v1`, recipient-scoped `POST /api/admin/bounce/v1`
    (`recipient`/`recipients`), and `tools/queue_cli.py cancel` provide
    crash-safe targeted cancellation of queued messages by recipient address
    with `admin_bounce` JSONL and webhook parity while sparing neighboring
    recipients in the same queue.
- Add opt-in [HashiCorp Vault secrets integration](docs/vault-secrets.md)
  (`pkg/vault` pure protocol/cache + OpenSSL 3 HTTPS client): supports KV v1
  and KV v2 secret reads, optional `X-Vault-Namespace`, token (`token_env` /
  `token_file` with strict `0600`/`0640` checks) and lease-aware AppRole
  authentication (`POST /v1/auth/<mount>/login` + `token/renew-self` + automatic
  re-login), strict HTTPS with `ca_file` / SNI / SAN verification (loopback-only
  `allow_insecure_http` opt-in), redirect refusal, bounded responses, volatile
  zeroization and secret redaction across logs and `bloodmta check --json`,
  TTL-bounded in-memory caching invalidated on live reload, and Vault secret
  loading for DKIM keys (`[[dkim]]` / `dkim_files` with atomic live rotation
  and Vault-outage rollback), TLS keys, webhook HMAC secrets and optional auth
  headers, HTTP delivery bearer/HMAC secrets, SOCKS5 passwords, and cluster
  Redis/transfer credentials, with zero overhead when unconfigured.
- Add [RFC 8617 ARC verification and sealing, DMARC `rua`/`ruf` reporting, and
  automated complaint/hard-bounce suppression](docs/arc-and-complaints.md) (off
  by default with zero overhead when disabled): inbound ARC chain validation
  (`i=1..50`, RSA-SHA256 & Ed25519) with `arc=pass|fail|none` in
  `Authentication-Results`, events, and `policy.MessageContext.auth`; opt-in
  `[[arc]]` outbound sealing (RSA & Ed25519) preserving existing DKIM
  signatures; opt-in `arc_trusted_sealers` DMARC local-policy override; bounded
  `[dmarc_reporting]` aggregate XML accumulation/export + `tools/dmarc_rpt.py`
  with RFC 7489 section 7.1 external-domain `_report._dmarc.<target>` DNS
  authorization and opt-in rate-limited header-redacted `ruf` AFRF reports;
  durable crash-safe `[suppression]` store (`SIGKILL`-safe) with automated
  verified-FBL and hard-bounce population, TTL expiry, O(1) intake and delivery
  enforcement (`reject` or `drop` with explicit `suppressed` JSONL/webhook
  events), Prometheus counters, and `/api/admin/suppression/v1` +
  `/api/admin/dmarc-reports/v1` admin endpoints synced to `openapi.yaml`.
- Add opt-in [inbound HAProxy PROXY protocol (v1/v2) and outbound SOCKS5
  egress (RFC 1928/1929)](docs/proxy-protocol-socks5.md): per-listener
  `[[proxy_protocol]]` and `[api.proxy_protocol]` with fail-closed IPv4/IPv6
  `trusted_proxies` CIDRs, bounded header timeouts/sizes, TLV handling,
  STARTTLS compatibility, and client/proxy metadata propagation into
  `relay_from`, SPF, `Received:`, policy hooks, live traces, and events; plus
  per-source `socks5_proxy_server` (`socks5://`/`socks5h://`), optional
  `socks5_proxy_source_address`, RFC 1929 auth from env/file with secret
  wiping, remote DNS (`ATYP=0x03`), verified STARTTLS/MTA-STS/DANE over
  pooled tunnels, and Prometheus metrics.
- Add bounded [email templates, per-recipient substitutions, and deferred body
  generation](docs/templates.md) (`pkg/template`, `caps: []`, opt-in
  `api.templates = true`). Supports a safe MiniJinja core subset (variables,
  dotted/bracket access, defaults, conditionals, loops, safe filters, HTML
  auto-escaping, strict step/loop/depth/AST/output limits, and strict CRLF
  header-injection rejection), structured MIME building with attachments,
  atomic multi-recipient personalization on `/v1/submissions`, `/v1/validate`,
  and `/api/inject/v1` while keeping raw-body submissions on their existing
  zero-overhead fast path, and crash-safe `BLODTPL1` deferred generation with
  shared-suffix spool deduplication and delivery-time `on_message`, tracking
  header, and DKIM signing.
- Accept bounded recipient metadata on native Static injection. Expose metadata,
  opt-in MIME bytes and verified inbound authentication to compiled policies.
- Allow HTTP submission bodies up to 40 MiB with shared inbound reservations.
- Deliver selected domains over HTTP(S) through the durable queue with
  optional bearer and HMAC-SHA256 authentication. Policy
  routing overrides and opt-in `api.suppress_dsn` use new optional envelope
  flags. Drain those messages before downgrading. Existing envelopes remain readable.

- Accept SMTP and authenticated loopback HTTP submissions. Validate requests
  and look up durable receipts by idempotency key.
- Recover a disk-backed queue after restart, retry temporary failures and
  generate bounces. Deliver through MX records or a smart host.
- Support STARTTLS, SMTP AUTH, DKIM, source pools and provider limits.
- Add opt-in [MTA-STS and DANE](docs/transport-security.md) for direct MX
  delivery, with a persistent policy cache, trusted loopback DNSSEC
  validation, TLS session events and daily TLS-RPT export.
- Add parallel SMTP relay workers and optional HTTP journal receipts with
  signing on delivery. [Pending HTTP responses](API.md#pending-responses)
  require explicit opt-in and client reconciliation.
- Add opt-in [parallel signing](API.md#optional-parallel-dkim-signing)
  for two RSA selectors and a [paired delivery benchmark](bench/mta/signing_delivery.md).
- Prepare concurrent journal submissions for rate-limited accounts when
  enough credit is available. Preserve ordered quota checks and durable
  acknowledgments. Add sustained delivery and restart checks to the benchmark.
- Reduce redundant worker wakeups and overlap small v5 journal commits
  with socket work. Size batches by connection count and prefer fast
  cores on supported hybrid systems. See [CPU per delivery](bench/mta/results/delivery-cpu/README.md).
- Add optional queue inspection, holds, cancellation and label changes with
  a dedicated admin token. Preserve holds and labels across restart.
- Support static customer and platform DKIM profiles. Verified TLS to a
  fixed relay now requires `smart_host_name`. Direct MX routing filters
  local destinations unless explicitly enabled for an isolated test.
- Limit single-worker outbound sockets and buffers. Refuse fresh mail
  after a detected event log write failure.
- Add opt-in reserved segments and retained event journals for new spools.
  Use `export-events` on a stopped retained journal. These layouts keep
  all history and suppress SMTP DSNs for receipt-bound mail.
- Reuse verified free v9 blocks after a clean stop. Add a restart budget
  regression and a configurable loopback endurance test.
- Forward committed v8 and v9 events while the relay runs. Verify the
  signed local inbox against a stopped export in the crash drill.
- Add a queue CLI for temporary holds and a collector-authenticated
  feedback importer for manual review.
- Add an optional SMTP suppression list. Reject individual recipients at
  `RCPT TO` and keep the HTTP list independent.
- Read up to 128 journal receipts with `tools/submit.py lookup`.
- Add automatic, crash-safe cleanup and live-message compaction for new
  retained event journals (`LOCK/v10` append and `LOCK/v11` reserved), gated
  by durable multi-consumer acknowledgments (`GET`/`POST`/`DELETE
  /api/admin/events/v1/ack`, slowest consumer decides) and optional
  `api.event_retention_seconds`. Preserve submission receipts in archived
  chains, distinguish intentional cleanup (`410 Gone` on live feed,
  `event-floor-v1`, stderr boundary summary on `export-events`) from missing
  or damaged files, expose journal cleanup Prometheus gauges, add `--ack` to
  `tools/live_events.py`, and keep existing `LOCK/v8` and `LOCK/v9` spools
  untouched without conversion.
- Add crash-safe receipt expiry (`LOCK/v12`–`v16`, binary `BLODARC2`
  archives, durable `receipt-floor-v1`, bounded per-turn eviction) so
  `api.max_receipts` bounds concurrently retained receipts rather than a
  lifetime total. Raise the journal ceiling from 1,000,000 to 10,000,000
  (~102 bytes/receipt at 10M, ~3.5s restart), default
  `api.receipt_retention_seconds` to 604,800 (7 days, minimum 3,600s,
  never shorter than `event_retention_seconds`), never expire receipts with
  queued recipients or uncleaned retained events, return retryable HTTP 503
  `receipt_limit` with `Retry-After` when full, expose
  `blodmta_receipts_remaining`, `blodmta_receipts_expired`,
  `blodmta_receipt_oldest_seconds`, and `blodmta_receipt_retention_seconds`,
  update `tools/receipt_capacity.py`, and keep pre-existing `v5`–`v11` and
  file-based spools in legacy permanent-receipt mode without silent
  conversion.
- Accept [exact queue names and compound durations](docs/queue-admin.md)
  from Kumo clients. Reject empty lists and ambiguous selectors.
- Expose [queue and provider gauges, traffic counters and redacted server
  information](docs/kumo-monitor.md) with the admin token.
- Add opt-in [native Static injection](docs/kumo-native.md) with durable
  journal receipts. Extend the [Python adapter](docs/kumo-static.md)
  with single-recipient MIME building, attachments and optional simple
  substitutions. Add raw and structured loopback comparisons with KumoMTA.
- Add native [remote webhook delivery](docs/webhooks.md) (`[[webhook]]`) in
  Blood with verified HTTPS (plain HTTP restricted to loopback), HMAC-SHA256
  signing over timestamp and exact body, count/size/time batching, durable
  per-endpoint consumer positions, `Retry-After` and jittered backoff,
  dead-letter quarantine or halt on permanent errors, and Prometheus metrics.
- Add optional per-listener [inbound SPF, DKIM and DMARC checks](docs/inbound-auth.md)
  with RFC 8601 `Authentication-Results` headers, forged-header stripping,
  OpenSSL RSA-SHA256 and Ed25519 verification, configurable Public Suffix List
  loading, `inbound_auth` JSON events and optional DMARC enforcement.
- Expand [KumoMTA 2026.12.14 admin API compatibility](docs/queue-admin.md):
  add `/api/check-liveness/v1`, `last_changed` and `queue_config` on
  `inspect-sched-q`, pool/constraints/MX/dispatcher details on
  `inspect-ready-q`, repeated `queues=` filters, case-insensitive UUID
  cancellation, and explicit field-level errors for unsupported fields.
- Bound dynamic Prometheus label cardinality on `/metrics` (256 distinct
  values per family, folding overflow into `__other__`) and export
  `total_connection_count` and `blodmta_metrics_label_limit`.
- Support routing changes for already queued mail via
  `POST /api/admin/rebind/v1` (`data.egress_pool` with named/standby
  `[[pool]]` sections and `data.routing_domain`) and `routing_domain`
  selection on bounces and rebinds.
- Support `suppress_logging` on `POST /api/admin/bounce/v1` and
  `POST /api/admin/rebind/v1`.
- Add bounded, filtered WebSocket live SMTP tracing on
  `/api/admin/trace-smtp-server/v1` and `/api/admin/trace-smtp-client/v1`
  with credentials always redacted and message bodies hidden by default.
- Add optional [bounce classification, VERP, outbound tracking headers, and
  inbound DSN/ARF report processing](docs/bounces-feedback.md): operator-editable
  TOML rule files with a built-in IANA rule set (`rules/iana-bounces.toml`),
  HMAC-authenticated and client-chosen VERP, AES-256-GCM tracking headers added
  before DKIM signing, durable fsynced `oob_bounce`, `feedback` and
  `report_unparseable` events with inbound SPF/DKIM/DMARC outcomes, and bounded
  quarantine for unparseable mail.
- Add [compiled policy hooks](docs/policy-hooks.md) (`pkg/policy`) covering
  SMTP recipient checks, SMTP and HTTP (including Static `/api/inject/v1`)
  message inspection/header edits/durable metadata/labels/pools/rejections,
  queue retry and pool overrides, source selection, runtime-updatable per-site
  limits and TLS mode, per-message DKIM selection, and a log record observer.
  Add optional background policy workers for slow inbound lookups, optional
  `pool.name` in TOML, and an
  [outside-consumer example](examples/custom-policy/README.md).
- Add KumoMTA-compatible [automatic traffic shaping](docs/traffic-shaping.md)
  (`pkg/shaping`) layered on top of `pkg/policy`. Supports multi-file TOML
  shaping rules (`shaping_files`), bounded linear-time Thompson NFA regex
  matching, `Immediate` and `Threshold` triggers, `SetConfig` slowdowns and
  scoped `Suspend` / `SuspendTenant` / `SuspendCampaign` holds with automatic
  TTL recovery, live reload via `POST /api/admin/shaping/reload/v1` and
  `SIGHUP`, active state inspection via `GET /api/admin/shaping/v1`, structured
  shaping journal events, and Prometheus shaping metrics.
- Add [multi-node coordination](docs/multi-node.md) (`pkg/cluster`):
  non-blocking pooled Redis shared rate limits (`[cluster.redis]`,
  `[[cluster.throttle]]`) with `rediss://` TLS + `AUTH`, atomic Lua lease
  batching, bounded `std.SecureMap` local caches, configurable `fail_local` and
  `strict_hold` degraded modes surfaced in health checks and Prometheus metrics,
  and automatic composition with `pkg/policy` and `pkg/shaping`; plus crash-safe
  authenticated queue transfer and node drain (`POST`/`GET`/`DELETE
  /api/admin/xfer/v1`, `POST /api/admin/xfer/cancel/v1`,
  `POST /api/xfer/inject/v1`, `GET /api/admin/cluster/v1`) over optional HTTPS
  `cluster.xfer_listen` with durable destination `fsync` before source removal
  and preservation of durable metadata, `pool`, `attempts`, `due`, `received`,
  `expires_at`, `routing_domain`, and `suppress_dsn`.
- Add [deterministic network-failure simulation and parser fuzzing suites](docs/testing-proof.md):
  - Loopback network-fault suite (`tests/network_faults.py`) plus deterministic
    Blood simulations (`pkg/mta/net_fault_tests.blood`, `pkg/ossl/tls_tests.blood`,
    `pkg/dns/resolver_tests.blood`) covering abrupt TCP resets mid-command /
    mid-DATA / mid-BDAT / mid-HTTP / post-dot, slow byte-by-byte peers and
    half-open stalls, partial TLS records and abrupt TLS close without
    `close_notify`, DNS UDP timeouts / `TC=1` truncation / TCP fallback
    failures / malformed wire replies, and temporary partitions with recovery,
    verifying byte-exact delivery of every `250`/`201`/`200` message, zero
    leaked partial spool records, and FD/RSS return to baseline.
  - Curated seed corpora (`fuzz/corpus/`), Clang ASan/UBSan + libFuzzer C/FFI
    harnesses (`fuzz/c/` for TLS, DKIM verification/PEM, and differential
    SIMD-vs-scalar Base64 packing & CRC32C), Blood randomized mutation and
    complexity-bound fuzz suites across every network-byte parser (`pkg/smtp`,
    `pkg/mail`, `pkg/dns`, `pkg/server`, `pkg/webhook`, `pkg/reports`,
    `pkg/mailauth`, `pkg/shaping`, `pkg/spool`), and a CI-runnable smoke runner
    (`fuzz/run_smoke.py`).
  - Fix three parser bugs found during fuzzing and auditing: guard
    `parse_spf_record` against UTF-8 character-boundary traps on non-ASCII
    inputs, reject `bm1.` VERP tokens containing stripped whitespace/control/UTF-8
    bytes instead of verifying them, and bound consecutive HTTP `1xx` interim
    responses in `webhook.ResponseParser`.
- Add zero-downtime live configuration reload via
  `POST /api/admin/reload/v1` and `SIGHUP`. Atomically validates and swaps
  inline `[[dkim]]` and external `dkim_files` signing identities and RSA
  keys (with permission checks and lock-free signing via refcounted key
  handles), egress `[[source]]`/`[[pool]]` tables, `[limits]`, `[[provider]]`,
  `[retry]`, `outbound_tls`, static recipient suppression lists,
  `relay_from`, `[[auth]]`, `[api]` login/rate/token tables, per-listener
  `[[inbound_auth]]` and `[[report_receiver]]`, `[bounce_classifier]`,
  `[verp]`, `[tracking_header]`, `shaping_files`, and notifies compiled
  `policy.Policy` layers via `on_reload`. Rolls back completely with HTTP
  `422` on any parse, validation, permission, policy rejection, or
  restart-only field change, emitting `config_reloaded` /
  `config_reload_failed` JSONL events and Prometheus reload counters and
  epoch gauges.

A [signed outbox and inbox](docs/notifications.md)
can exchange retained events over loopback after offline export.

Check [storage compatibility](docs/configuration.md#spool-compatibility)
before reusing a test queue. The new RSA signer has had no independent review.
