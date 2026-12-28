# Changelog

## Unreleased

First experimental preview. Use only with local test mail.

- Accept SMTP and authenticated loopback HTTP submissions. Validate requests
  and look up durable receipts by idempotency key.
- Recover a disk-backed queue after restart, retry temporary failures and
  generate bounces. Deliver through MX records or a smart host.
- Support STARTTLS, SMTP AUTH, DKIM, source pools and provider limits.
- Add parallel SMTP relay workers and optional HTTP journal receipts with
  signing on delivery. [Pending HTTP responses](API.md#pending-responses)
  require explicit opt-in and client reconciliation.
- Add opt-in [parallel signing](API.md#optional-parallel-dkim-signing)
  for two RSA selectors and a [paired delivery benchmark](bench/mta/signing_delivery.md).
- Prepare concurrent journal submissions for rate-limited accounts when
  enough credit is available. Preserve ordered quota checks and durable
  acknowledgments. Add sustained delivery and restart checks to the benchmark.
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
- Add [compiled policy hooks](docs/policy-hooks.md) (`pkg/policy`) covering
  SMTP recipient checks, SMTP and HTTP (including Static `/api/inject/v1`)
  message inspection/header edits/durable metadata/labels/pools/rejections,
  queue retry and pool overrides, source selection, runtime-updatable per-site
  limits and TLS mode, per-message DKIM selection, and a log record observer.
  Add optional background policy workers for slow inbound lookups, optional
  `pool.name` in TOML, and an
  [outside-consumer example](examples/custom-policy/README.md).

A [signed outbox and inbox](docs/notifications.md)
can exchange retained events over loopback after offline export.

Check [storage compatibility](docs/configuration.md#spool-compatibility)
before reusing a test queue. The new RSA signer has had no independent review.
