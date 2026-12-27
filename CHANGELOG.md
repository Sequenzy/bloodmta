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

Check [storage compatibility](docs/configuration.md#spool-compatibility)
before reusing a test queue. The new RSA signer has had no independent review.
