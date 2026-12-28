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

A [signed outbox and inbox](docs/notifications.md)
can exchange retained events over loopback after offline export.

Check [storage compatibility](docs/configuration.md#spool-compatibility)
before reusing a test queue. The new RSA signer has had no independent review.
