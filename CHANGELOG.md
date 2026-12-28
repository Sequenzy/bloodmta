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

A [signed outbox and inbox](docs/notifications.md)
can exchange retained events over loopback after offline export.

Check [storage compatibility](docs/configuration.md#spool-compatibility)
before reusing a test queue. The new RSA signer has had no independent review.
