# Remote webhook delivery

BloodMTA can deliver committed mail events directly from the relay process to
one or more remote HTTPS endpoints over HTTP/1.1. Each endpoint runs in its own
background worker so a slow, unreachable or failing webhook receiver never
blocks mail acceptance or SMTP delivery.

Events cover every reception (`accepted`), delivery (`delivered`), deferral
(`deferred`), permanent failure (`bounced`), expiry (`expired`), undeliverable
bounce (`dropped`), and administrative action (`admin_bounce`, `admin_rebind`).

## Configuration

Add one or more `[[webhook]]` sections to `config.toml` (up to 16 endpoints,
single-worker mode). Secrets are supplied through an environment variable or a
private file and are never written to logs or config diagnostics.

```toml
[[webhook]]
name = "primary"
url = "https://hooks.example.org/v1/bloodmta"
secret_env = "BLOODMTA_WEBHOOK_SECRET"
# secret_file = "/etc/bloodmta/webhook.key"
# ca_file = "/etc/bloodmta/ca.pem"
# events = ["accepted", "delivered", "deferred", "bounced", "expired", "admin_bounce", "admin_rebind", "dropped"]
batch_size = 100
batch_bytes = 262144
batch_timeout_ms = 1000
timeout_ms = 15000
retry_first_ms = 1000
retry_max_ms = 300000
permanent_error_action = "quarantine"
```

| Setting | Default | Bounds / rules |
|---|---|---|
| `name` | required | 1–55 ASCII `[A-Za-z0-9_-]`, unique across `[[webhook]]` sections (maps to journal consumer ID `webhook.<name>`). |
| `url` | required | `https://` to any valid host (verified TLS 1.2+ with certificate and hostname/IP SAN verification). `http://` is rejected unless the host is strictly loopback (`127.0.0.1`, `[::1]`, or `localhost`). No credentials or fragments. |
| `secret_env` / `secret_file` / `secret_vault` | one required | Exactly one must be set (`secret_vault` uses a [`vault:` reference](vault-secrets.md)). Secret must be at least 32 bytes (e.g. `openssl rand -hex 32`). `secret_file` trims a single trailing LF or CRLF. |
| `auth_header_name` / `auth_header_env` / `auth_header_file` / `auth_header_vault` | optional | Optional authentication header sent on every webhook POST (`auth_header_name` defaults to `"Authorization"`; framing and `X-BloodMTA-*` header names are rejected). At most one value source may be set. |
| `ca_file` | system store | Optional PEM CA bundle for this endpoint. When omitted, OpenSSL uses the system trust store (honoring `SSL_CERT_FILE` / `SSL_CERT_DIR`). |
| `events` | all types | Optional allow-list of event types to send to this endpoint. |
| `batch_size` | `100` | `1`–`1000` events per HTTP request. |
| `batch_bytes` | `262144` | `4096`–`1048576` bytes per HTTP request (a single larger event is still delivered alone). |
| `batch_timeout_ms` | `1000` | `10`–`60000` ms maximum wait after buffering the first event of a batch. |
| `timeout_ms` | `15000` | `1000`–`120000` ms per HTTP attempt (connect, TLS handshake, write and response). |
| `retry_first_ms` | `1000` | `100`–`300000` ms initial exponential backoff delay. |
| `retry_max_ms` | `300000` | `retry_first_ms`–`3600000` ms exponential backoff ceiling. |
| `permanent_error_action` | `"quarantine"` | `"quarantine"` writes permanently rejected batches durably to `<spool>/webhooks/dead-letter/<name>.jsonl` before advancing; `"halt"` stops advancing and preserves the durable position at the failed batch. |

Generate a secret outside the configuration file:

```sh
openssl rand -hex 32
```

## Request headers and signing

Each batch is sent with `POST` and `Content-Type: application/json`:

| Header | Description |
|---|---|
| `Idempotency-Key` | Lowercase hexadecimal SHA-256 of the exact raw UTF-8 request body. Identical across retries of the same batch. |
| `X-BloodMTA-Timestamp` | Decimal Unix timestamp in seconds at the time of the attempt. |
| `X-BloodMTA-Signature` | `sha256=` followed by the lowercase hexadecimal HMAC-SHA256 of `"{timestamp}.{raw_body}"` using the configured secret bytes. |
| `X-BloodMTA-Endpoint` | Configured endpoint `name`. |
| `X-BloodMTA-Event-Count` | Decimal number of events in `events`. |

Retries of a failed batch keep the exact same JSON body, `Idempotency-Key` and
`event_id` values while signing with a fresh `X-BloodMTA-Timestamp` and
`X-BloodMTA-Signature`. Redirects (`3xx`) are never followed automatically.

## Payload format (`bloodmta.webhook.v1`)

```json
{
  "schema": "bloodmta.webhook.v1",
  "stream": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "endpoint": "primary",
  "events": [
    {
      "event_id": "evt_7f4a9c2e1b8d03a5c6e4f2a190b8c7d6",
      "seq": 1,
      "type": "delivered",
      "timestamp_ms": 1735390005000,
      "created_ms": 1735390000000,
      "message_id": "42",
      "sender": "sender@example.org",
      "recipient": "user@recipient.example",
      "queue": {
        "name": "welcome:acme@recipient.example",
        "tenant": "acme",
        "campaign": "welcome",
        "domain": "recipient.example"
      },
      "source": {
        "name": "pool-a",
        "address": "192.0.2.10"
      },
      "destination": {
        "site": "mx.recipient.example",
        "server": "mx1.recipient.example",
        "address": "198.51.100.25:25"
      },
      "response": {
        "code": 250,
        "enhanced_code": "2.0.0",
        "text": "OK queued"
      },
      "attempt": 1,
      "next_attempt_ms": null,
      "reason": "250 2.0.0 OK queued",
      "meta": {}
    }
  ]
}
```

### Event fields

| Field | Type | Notes |
|---|---|---|
| `event_id` | string | Stable unique ID (`evt_` + 32 hex chars) derived deterministically from the stream and immutable record position. Deduplicate on `event_id`. |
| `seq` | integer | Monotonic per-stream event ordinal (in retained-journal mode, `admin_rebind` events use the `admin-events.wlog` sidecar sequence; always deduplicate on `event_id`). |
| `type` | string | One of `accepted`, `delivered`, `deferred`, `bounced`, `expired`, `admin_bounce`, `admin_rebind`, `dropped`. |
| `timestamp_ms` | integer | Decision or acceptance time in Unix milliseconds. |
| `created_ms` | integer or `null` | Original message acceptance time in Unix milliseconds. |
| `message_id` | string | Decimal spool message ID (string to avoid 64-bit JSON precision loss). |
| `sender` | string | Envelope `MAIL FROM` address (`""` for internally generated bounces). |
| `recipient` | string | Envelope `RCPT TO` address. |
| `queue` | object | `{ name, tenant, campaign, domain }` scheduled queue labels. |
| `source` | object | `{ name, address }` configured source pool name and IP address (`""` when unspecified). |
| `destination` | object | `{ site, server, address }` MX site, remote server hostname and `ip:port` (`""` when not applicable; in retained-journal mode without `smart_host`, `server` on `delivered` and `address` may be `""` because retained spool segments do not store remote peer IPs). |
| `response` | object or `null` | `{ code, enhanced_code, text }` parsed SMTP reply or delivery status; `null` when no delivery response applies (such as `accepted`). |
| `attempt` | integer | `0` for `accepted`, `1..N` for delivery/deferral/bounce attempts. |
| `next_attempt_ms` | integer or `null` | Next scheduled retry time in Unix milliseconds for `deferred`; `null` otherwise. |
| `reason` | string | Human-readable reply summary or administrative reason. |
| `meta` | object | Reserved key/value map for custom per-message metadata (`{}` when none is attached). |

## Signature verification example

Verify the timestamp window and HMAC over the exact raw request bytes **before**
parsing JSON, and deduplicate every event by `event_id` (delivery is
at-least-once):

```python
import hashlib
import hmac
import json
import time

MAX_SKEW_SECONDS = 300


def verify_webhook(headers: dict[str, str], raw_body: bytes, secret: bytes) -> dict:
    ts_str = headers["X-BloodMTA-Timestamp"]
    sig = headers["X-BloodMTA-Signature"]
    idem = headers["Idempotency-Key"]

    if not ts_str.isdigit() or abs(int(time.time()) - int(ts_str)) > MAX_SKEW_SECONDS:
        raise ValueError("timestamp outside replay window")

    expected_idem = hashlib.sha256(raw_body).hexdigest()
    if not hmac.compare_digest(idem, expected_idem):
        raise ValueError("body digest mismatch")

    mac = hmac.new(secret, ts_str.encode("ascii") + b"." + raw_body, "sha256").hexdigest()
    expected_sig = f"sha256={mac}"
    if not hmac.compare_digest(sig, expected_sig):
        raise ValueError("invalid signature")

    payload = json.loads(raw_body.decode("utf-8"))
    if payload.get("schema") != "bloodmta.webhook.v1":
        raise ValueError("unexpected schema")
    return payload
```

## Durability, retries and permanent errors

### Event source and spool compatibility

Enabling `[[webhook]]` does **not** change any mail spool segment layout, so
existing spools remain compatible and `bloodmta export-events` continues to work
unchanged:

- **Retained event journals (`v10`/`v11`, and legacy `v8`/`v9`, `api.event_journal_bytes > 0`)**:
  Webhook workers read committed records directly from the spool's segment files
  (`seg-*.log`) using read-only watermarks published after each durable commit.
  A `SIGKILL` or outage cannot lose committed events. Rare `admin_rebind` events
  are persisted in `<spool>/webhooks/admin-events.wlog`. On `v10`/`v11` spools,
  each configured endpoint automatically registers as consumer
  `webhook.<name>` in `event-ack-v1` and advances its monotonic cursor as
  batches are durably acknowledged (or dead-lettered), so automatic journal
  cleanup never reclaims events still needed by any webhook endpoint or admin
  consumer (slowest consumer decides). Compaction `Relocated` records refresh
  metadata without emitting duplicate `accepted` events.
- **Ordinary spools (SMTP / HTTP without `event_journal_bytes`)**:
  Committed events are appended in one batched write per commit to a checksummed
  append-only WAL under `<spool>/webhooks/wal/wlog-XXXXXXXX.seg`. On crash
  recovery, any torn tail is isolated and sealed segments strictly older than
  every endpoint's acknowledged segment are reclaimed automatically.

### Durable per-endpoint consumer position

Every endpoint persists its acknowledged position atomically (write temp file,
`fsync`, atomic rename, directory sync) at:

```text
<spool>/webhooks/consumers/<endpoint>.json
```

```json
{
  "version": 1,
  "endpoint": "primary",
  "consumer": "webhook.primary",
  "source": "event_journal",
  "stream": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "acknowledged_segment": 2,
  "acknowledged_offset": 409600,
  "acknowledged_cursor": 1532,
  "acknowledged_event_seq": 750,
  "acknowledged_admin_offset": 0,
  "updated_ms": 1735390005123
}
```

`acknowledged_cursor` counts raw committed journal records and matches
`HistoryCursor.position()` (the `next` cursor returned by
`GET /api/admin/events/v1/<cursor>`). Each endpoint's `consumer` identifier
(`webhook.<endpoint>`, 1–63 ASCII `[A-Za-z0-9._-]`) is compatible with
per-consumer journal acknowledgment (`Store.record_ack` / `Store.ack_position`):

- On startup, `Server.webhook_consumers()` returns every configured endpoint's
  `(stream, consumer, cursor, updated_ms)` so the engine can register each
  endpoint as a journal consumer before any cleanup pass runs.
- During operation, `Server.drain_webhook_acks()` drains monotonic
  `ConsumerAckEvent` updates from the background webhook workers so the engine
  can forward them to `Engine.record_event_ack(...)`.
- Offline tools can also inspect `<spool>/webhooks/consumers/*.json` or call
  `webhook.read_consumer_positions`, `webhook.journal_ack_floor` or
  `webhook.journal_ack_cursor_floor`.

### Retries and permanent errors

- **Success (`2xx`)**: the endpoint's durable position advances atomically.
- **Temporary failure** (network/DNS/TLS error, timeout, `408`, `425`, `429`,
  `5xx`, or truncated response): retries the exact same batch with exponential
  backoff and equal jitter between `retry_first_ms` and `retry_max_ms`. When a
  valid `Retry-After` header (delta-seconds or RFC 9110 IMF-fixdate) is
  returned, BloodMTA honors it (clamped to `max(retry_max_ms, 3600000)` ms).
- **Permanent failure** (`3xx` and `4xx` other than `408`, `425`, `429`):
  - `permanent_error_action = "quarantine"` (default): durably appends and
    `fsync`s the rejected batch, HTTP status, reason and cursor to
    `<spool>/webhooks/dead-letter/<endpoint>.jsonl` **before** advancing the
    consumer position. No event is silently dropped.
  - `permanent_error_action = "halt"`: leaves the consumer position unadvanced,
    logs a warning, sets `blodmta_webhook_halted{endpoint="..."} 1`, and stops
    sending to that endpoint until the operator fixes the issue and restarts.

## Prometheus metrics

When at least one `[[webhook]]` is configured, `/v1/metrics` and `/metrics`
expose per-endpoint webhook metrics:

| Metric | Type | Description |
|---|---|---|
| `blodmta_webhook_backlog_events{endpoint}` | gauge | Committed events not yet acknowledged by this endpoint. |
| `blodmta_webhook_backlog_bytes{endpoint}` | gauge | Unacknowledged journal or WAL bytes remaining for this endpoint. |
| `blodmta_webhook_oldest_unsent_age_seconds{endpoint}` | gauge | Age in seconds of the oldest unsent event (`0` when caught up). |
| `blodmta_webhook_deliveries_total{endpoint,outcome}` | counter | Batch delivery attempts by outcome: `success`, `temporary_failure`, `permanent_failure`. |
| `blodmta_webhook_events_delivered_total{endpoint}` | counter | Individual events acknowledged with `2xx`. |
| `blodmta_webhook_events_dead_letter_total{endpoint}` | counter | Individual events durably quarantined to dead-letter after permanent errors. |
| `blodmta_webhook_halted{endpoint}` | gauge | `1` when halted in `permanent_error_action = "halt"` mode, else `0`. |
| `blodmta_webhook_acknowledged_segment{endpoint}` | gauge | Latest durably acknowledged segment ID. |
| `blodmta_webhook_wal_errors_total` | counter | WAL append failures on non-retained spools (events are retained in memory and retried). |
