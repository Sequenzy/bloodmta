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

The optional [Static adapter](docs/kumo-static.md) supports a small
subset of KumoMTA injection. A [signed outbox and inbox](docs/notifications.md)
can exchange retained events over loopback after offline export.

Check [storage compatibility](docs/configuration.md#spool-compatibility)
before reusing a test queue. The new RSA signer has had no independent review.
