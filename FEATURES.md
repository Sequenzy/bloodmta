# Features

Every feature BloodMTA needs, in build order. `[x]` means implemented, tested and
reviewed on `main`. Nothing else counts as done.

## M1: core MTA (delivers to a local test server)

### Protocol
- [x] SMTP command and reply parser (RFC 5321), strict line endings (no SMTP smuggling)
- [x] Server session state machine: EHLO/HELO, MAIL, RCPT, DATA, RSET, NOOP, QUIT, VRFY
- [x] PIPELINING, 8BITMIME, SIZE, ENHANCEDSTATUSCODES
- [x] Limits: line length, message size, recipients, messages and errors per connection
- [x] Client session state machine: multi-line replies, pipelining, one recipient per message
- [x] SMTPUTF8, CHUNKING (BDAT)

### Messages
- [x] Address and path parsing, header scanning without copying the body
- [x] `Received` trace headers
- [x] `Message-ID` for messages that lack one
- [x] Loop detection

### Spool
- [x] One process with multiple SMTP listeners, workers, private queues, and [full multi-worker feature parity](docs/lmtp-and-multi-worker.md) (`workers = 2..8`)
- [x] Reversible storage of canonical Base64 bodies and multipart attachments in worker queues
- [x] Append-only segment log, checksummed records
- [x] Group commit: one fsync covers many messages, `250 OK` only after it
- [x] Crash recovery: torn tails truncated, corruption reported and never delivered
- [x] Segment reclaim for ordinary layouts and consumer-acknowledged cleanup/compaction for retained `v10`/`v11`/`v15`/`v16` layouts. Legacy `v8`/`v9` spools keep every segment.
- [x] Compact in-memory index (target: 32 bytes per queued message)
- [x] Disk-full handling: refuse new mail with 452, keep delivering

### DNS
- [x] Wire codec: A, AAAA, MX, TXT, CNAME, with compression-pointer safety
- [x] UDP with TCP fallback, retries, several servers, `resolv.conf`
- [x] TTL and negative cache with bounded size
- [x] MX selection: preference order, shuffling, implicit MX, null MX (RFC 7505)

### Queue and delivery
- [x] Scheduled queues by campaign, tenant and domain
- [x] Ready queues by MX site (by source comes with IP pools)
- [x] Exponential retry with jitter, expiry
- [x] Connection reuse, timeouts for each phase, MX failover
- [x] Bounce messages (RFC 3464 DSNs), never a bounce for a bounce
- [x] Concurrency and rate limits per site

### Signing and TLS
- [x] DKIM relaxed/relaxed canonicalization, multiple signatures
- [x] Ed25519 (RFC 8463)
- [x] RSA-SHA256 with OpenSSL, including optimized RSA-2048 signing on Arm64 and x86-64 ([internal engineering review](docs/security/rsa-signing-review.md); no independent external cryptographic firm audit yet).
- [x] STARTTLS in and out, TLS 1.2 and 1.3, opportunistic or required

### Operations
- [x] TOML config with validation errors that name the setting
- [x] JSON-lines event log: reception, delivery, deferral, bounce, expiry
- [x] Graceful shutdown, restart without losing or needlessly repeating mail

## M2: usable by a real sender

- [x] Weighted source IP pools, EHLO name for each source
- [x] Shaping: connections, connection rate and message rate by provider and source
- [x] Login selects a queue tenant with a per-account recipient rate shared across SMTP workers
- [x] [Header-selected tenants, separate queue, rate and connection budgets](docs/tenant-budgets-memory.md)
- [x] Provider defaults (Gmail, Microsoft, Yahoo, Apple)
- [x] TLS-only SMTP AUTH (PLAIN, LOGIN), IPv4 CIDR relay rules and IPv6 host matches
- [x] Local submission API for raw UTF-8 mail, subject and text, batch recipients, validation and receipts
- [x] Loopback setup, JSON config diagnostics and a client with receipt and queue lookup
- [x] Client-side MIME attachment builder
- [x] [Single-recipient structured MIME](docs/kumo-builder.md) and [simple placeholders](docs/kumo-substitutions.md) through the adapter
- [x] [Full templates, multi-recipient personalization and deferred generation](docs/templates.md)
- [x] [Bounce classification, VERP and bounce email parsing](docs/bounces-feedback.md)
- [x] [Offline parser](docs/mail-reports.md) for a subset of synthetic DSN and ARF reports
- [x] [Collector-authenticated feedback import](docs/feedback.md) and reviewed suppression proposals
- [x] [Built-in ARF feedback collection and tracking headers](docs/bounces-feedback.md)
- [x] [Automated complaint and hard-bounce suppression](docs/arc-and-complaints.md) (durable crash-safe store, TTL, O(1) intake & delivery enforcement, `/api/admin/suppression/v1`, explicit `suppressed` events)
- [x] [Native Static injection](docs/kumo-native.md) with durable per-recipient metadata, a journal receipt and required idempotency key
- [x] [Large HTTP submissions](docs/configuration.md#large-http-submissions) with shared upload backpressure
- [x] [HTTP queue delivery](docs/configuration.md#http-queue-delivery) with per-domain workers, retry, bounce and expiry
- [x] [Separate Static adapter](docs/kumo-static.md) for migration tests
- [x] [Signed loopback notifications](docs/notifications.md) with durable retries for offline exports
- [x] [Live signed loopback feed](docs/live-events.md) with ordered replay and offline export comparison
- [x] [Remote webhook delivery](docs/webhooks.md) with HTTPS verification, HMAC signing, batching, durable per-endpoint positions and retries
- [ ] Downstream reconciliation and automatic event retention
- [x] [Queue API](docs/queue-admin.md) for inspection, suspend, resume, bounce, label changes, log suppression and KumoMTA compatibility
- [x] [Queue CLI](docs/queue-cli.md) for counts, holds and exact removal
- [x] [Routing changes and live trace](docs/queue-admin.md#rebind-routing-changes-and-expire)
- [x] Basic Prometheus gauges, liveness and readiness through the local API
- [x] [Kumo-style admin monitoring](docs/kumo-monitor.md) for queues, providers, connections and traffic with bounded label cardinality
- [x] Aggregate SMTP input and body buffer limit with backpressure
- [x] Outbound connection and message buffer limits (single- and multi-worker), bounded MX lookups and [idle route cleanup](docs/route-retention.md)
- [x] [Receipt expiry and capacity checks](docs/receipt-capacity.md) for indefinite journal operation (`v12`–`v16`, up to 10,000,000 concurrent receipts) and offline event recovery
- [x] [Static DKIM identities](docs/dkim-identities.md) and certificate verification for a fixed relay
- [x] [Global memory accounting](docs/tenant-budgets-memory.md#3-global-memory-accounting-and-softhard-limits-memory) including inbound, outbound mail, TLS, queues, body cache, and Linux RSS with soft/hard backpressure
- [x] [Static recipient suppression](API.md#http-recipient-suppression) for new HTTP submissions
- [x] [Static SMTP recipient suppression](docs/configuration.md#smtp-recipient-suppression) at RCPT time
- [x] [Durable cancellation of already queued mail by recipient](docs/tenant-budgets-memory.md#4-cancel-queued-mail-by-recipient) (`POST /api/admin/cancel/v1`, recipient-scoped `/api/admin/bounce/v1`, and `tools/queue_cli.py cancel`)
- [x] [Zero-downtime live configuration reload](docs/configuration.md#live-configuration-reload) (`POST /api/admin/reload/v1` and `SIGHUP`) for DKIM domains/keys (`[[dkim]]` and `dkim_files`), egress sources/pools, suppression/relay/auth tables, traffic shaping, and compiled `policy.Policy.on_reload` notifications with strict rollback

## M3: KumoMTA parity

- [x] [Compiled policy hooks](docs/policy-hooks.md) in Blood (external consumer build, durable metadata, async slow hooks, runtime per-site settings)
- [x] [Optional Lua policy scripting](docs/lua-scripting.md) (vendored Lua 5.4.7 `pkg/lua` layer over `pkg/policy`, KumoMTA-compatible `kumo.on(...)` hooks & helpers, per-call instruction/timeout/memory sandbox, live reload with rollback, and zero overhead when disabled)
- [x] [Automatic shaping from provider responses](docs/traffic-shaping.md) (KumoMTA-compatible TOML rules, linear-time regex triggers, automatic slowdown/suspension and TTL recovery, live reload, admin inspection and metrics)
- [x] [Shared throttles (Redis), moving queues between nodes](docs/multi-node.md) (pooled non-blocking Redis client with local lease batching, `fail_local`/`strict_hold` degraded modes, `pkg/policy`/`pkg/shaping` composition, and crash-safe HTTPS queue transfer & node drain)
- [ ] [MTA-STS, TLS-RPT daily export and DANE with a validating resolver](docs/transport-security.md) (implemented on the feature branch, pending main review)
- [x] [SPF, DKIM and DMARC checks on inbound mail](docs/inbound-auth.md)
- [x] [ARC (RFC 8617) verification & sealing and DMARC `rua`/`ruf` reporting](docs/arc-and-complaints.md)
- [x] [HAProxy PROXY protocol and SOCKS5 egress](docs/proxy-protocol-socks5.md) (per-listener inbound PROXY v1/v2 with fail-closed `trusted_proxies` CIDRs and per-source non-blocking outbound RFC 1928/1929 SOCKS5 with auth, remote DNS, and STARTTLS)
- [x] [External log sinks: Kafka, AMQP 0-9-1, and NATS](docs/external-log-sinks.md) (native pure-Blood Kafka binary producer with RecordBatch v2/CRC32C/SASL PLAIN & SCRAM-SHA-256, AMQP 0-9-1 with publisher confirms, NATS Core + JetStream acked publish, TLS/Vault secret loading, durable `sink.<name>` retained-journal cursors, Prometheus metrics, and zero overhead when disabled)
- [x] [Secrets from Vault](docs/vault-secrets.md) (HashiCorp Vault KV v1/v2 over verified HTTPS, token and lease-aware AppRole auth, redirect refusal, TTL cache with live-reload invalidation, atomic DKIM key rotation with outage rollback, and secret-source integration for DKIM, TLS, webhooks, HTTP delivery, SOCKS5, and Redis)
- [x] [LMTP delivery](docs/lmtp-and-multi-worker.md) (RFC 2033 `LHLO`, TCP/STARTTLS, `lmtps://` implicit TLS, `lmtp+unix://` Unix domain sockets, multi-recipient per-recipient post-DATA/BDAT reply state machine, policy/shaping/bounce integration, and Prometheus metrics)

## Proof

- [x] Crash simulations check acknowledged messages against modeled failures. Physical power loss remains untested.
- [x] [Network simulation](docs/testing-proof.md): resets, partitions and slow peers never lose or corrupt mail
- [x] [Fuzzing](docs/testing-proof.md) for every parser that reads network bytes
- [x] Real-disk SIGKILL tests for the spool and live SMTP server
- [x] [Endurance driver](docs/endurance.md) and restart capacity regression on a retained journal
- [x] Reproducible benchmark against KumoMTA: DKIM on, durable mode, same hardware
