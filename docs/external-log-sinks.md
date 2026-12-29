# External Log Sinks (Kafka, AMQP 0-9-1, and NATS)

BloodMTA can stream structured mail events (`accepted`, `delivered`, `deferred`,
`bounced`, `expired`, `admin_bounce`, `admin_rebind`, `dropped`, `suppressed`)
directly to **Apache Kafka**, **AMQP 0-9-1** (RabbitMQ, LavinMQ), and
**NATS / JetStream** using native pure-Blood protocol clients (`pkg/logsink`)
with zero external C broker dependencies.

When no `[[log_sink]]` section is configured, BloodMTA spawns zero background
workers, allocates zero event detail buffers, and keeps the SMTP/HTTP hot path
unchanged.

## Delivery Semantics & Durability

- **Off the hot path:** Each `[[log_sink]]` runs in its own background worker
  task. Slow, unreachable, or rejecting brokers never block SMTP intake, HTTP
  submissions, or outbound mail delivery.
- **Durable cursors & retained-journal pinning:**
  - When a retained event journal (`api.event_journal_bytes != 0`) is enabled,
    each sink reads committed journal segments directly through
    `JournalProjector` (plus the admin sidecar) and registers consumer
    `sink.<name>` in `event-ack-v1`. Automatic journal cleanup and compaction
    will never reclaim segments still needed by an unacknowledged sink.
  - On non-retained spools, committed events are appended to a dedicated
    CRC32C-checksummed WAL under `<spool>/log-sinks/wal/` and reclaimed once
    every configured sink has acknowledged past a sealed segment.
  - Each sink persists its acknowledged cursor atomically (`fsync`) to
    `<spool>/log-sinks/consumers/<name>.json` **only after** broker
    confirmation:
    - **Kafka:** `Produce` response returns `error_code == 0` for every
      partition in the batch (`acks = "all"` or `"1"`).
    - **AMQP 0-9-1:** `Confirm.Select` is enabled by default (`confirm = true`);
      every published delivery tag receives `Basic.Ack` (`Basic.Nack` triggers
      retry without advancing the cursor).
    - **NATS Core:** batch `PUB` commands are followed by a `PING`/`PONG` flush
      with no `-ERR` reply.
    - **NATS JetStream (`jetstream = true`):** every message is published via
      `HPUB` (with `Nats-Msg-Id: <event_id>` for server-side deduplication) and
      a per-message reply inbox; cursors advance only after a valid JSON
      `PubAck` (`{"stream": "...", "seq": N}`) arrives for every event.
- **At-least-once delivery across crashes:** After `SIGKILL` or broker
  disconnects, workers resume from their last durable checkpoint. Every event
  carries a deterministic `event_id` so downstream consumers can deduplicate
  replayed events cleanly.

## Event Payload Format

Each message published to Kafka, AMQP, or NATS contains one compact UTF-8 JSON
object matching BloodMTA's `bloodmta.webhook.v1` event schema (`event_id`,
`seq`, `type`, `timestamp_ms`, `created_ms`, `message_id`, `sender`,
`recipient`, `queue`, `source`, `destination`, `response`, `attempt`,
`next_attempt_ms`, `reason`, `meta`, and optional `client_ip`/`proxy_ip`).

## Configuration

Up to 16 `[[log_sink]]` sections are supported (single-worker mode only;
changing `[[log_sink]]` requires a restart). Secrets are never accepted inline
in URLs; load passwords and tokens via `*_env`, `*_file`, or `*_vault`
(using `[vault]`). All credentials are redacted from diagnostics and volatile-
zeroed after use.

### Common Settings

| Key | Default | Description |
| --- | --- | --- |
| `name` | *(required)* | Unique sink name (1–55 ASCII `[A-Za-z0-9_-]`; registers `sink.<name>`). |
| `kind` | *(required)* | `"kafka"`, `"amqp"`, or `"nats"`. |
| `events` | `[]` (all) | Optional allowlist of event types (`accepted`, `delivered`, `deferred`, `bounced`, `expired`, `admin_bounce`, `admin_rebind`, `dropped`, `suppressed`). |
| `batch_size` | `100` | Maximum events per batch (`1..1000`). |
| `batch_bytes` | `262144` | Soft byte cap per batch (`4096..1048576`). |
| `flush_ms` | `1000` | Maximum wait before flushing a partial batch (`10..60000`). |
| `timeout_ms` | `15000` | Per-attempt connect/publish timeout (`1000..120000`). |
| `retry_first_ms` | `1000` | Initial retry backoff (`100..300000`). |
| `retry_max_ms` | `300000` | Maximum retry backoff (`1000..3600000`, `>= retry_first_ms`). |
| `tls` | `false` | Enable TLS 1.2/1.3 with strict certificate and hostname/IP verification (implied by `amqps://` and `tls://`). |
| `ca_file` | *(none)* | Custom PEM CA bundle for TLS verification (validated by `bloodmta check`). |
| `tls_server_name` | *(broker host)* | Optional SNI and certificate hostname override when `tls = true`. |

### Kafka (`kind = "kafka"`)

Implements native Kafka binary framing (`ApiVersions` v0–v3 with v3→v0
fallback, `Metadata` v1, `SaslHandshake` v1 + `SaslAuthenticate` v0–v1 for
`PLAIN` and `SCRAM-SHA-256`, and `Produce` v3/v7 with RecordBatch v2 and
Castagnoli CRC32C).

```toml
[[log_sink]]
name = "kafka-events"
kind = "kafka"
brokers = ["192.0.2.10:9092", "192.0.2.11:9092"]
topic = "bloodmta.events"
acks = "all"                       # "all" (-1) or "1"
partition_key = "domain"           # none | message_id | recipient | domain | tenant | campaign | sender
client_id = "bloodmta"
tls = true
ca_file = "/etc/bloodmta/kafka-ca.pem"
sasl_mechanism = "scram-sha-256"   # none | plain | scram-sha-256
username = "bloodmta-producer"
password_env = "KAFKA_PASSWORD"    # or password_file / password_vault
events = ["delivered", "bounced", "deferred"]
batch_size = 100
flush_ms = 500
```

Partition selection uses Kafka's standard 32-bit Murmur2 hash (`toPositive(murmur2(key)) % num_partitions`) when `partition_key != "none"`.

### AMQP 0-9-1 (`kind = "amqp"`)

Implements native AMQP 0-9-1 framing with `PLAIN` auth (defaulting to
`guest`/`guest` when `username` is omitted for local development),
`Confirm.Select` publisher confirms (`confirm = true`), persistent
`delivery_mode = 2` messages, content-type `application/json`,
`message_id = event_id`, and idle heartbeats.

```toml
[[log_sink]]
name = "amqp-events"
kind = "amqp"
url = "amqps://broker.example.org:5671/%2f"
ca_file = "/etc/bloodmta/amqp-ca.pem"
exchange = "bloodmta"
routing_key = "mail.{type}"        # supports {type} placeholder
confirm = true
heartbeat_seconds = 30
username = "bloodmta"
password_vault = "vault:mta/amqp#password"   # or password_env / password_file
```

### NATS & JetStream (`kind = "nats"`)

Implements native NATS client protocol with TLS upgrade after `INFO` (or
`tls_handshake_first = true` for `tls_first` servers), token or
username/password auth, Core `PUB` (flushed with `PING`/`PONG`), and JetStream
acked `HPUB` with `Nats-Msg-Id` deduplication.

```toml
[[log_sink]]
name = "nats-jetstream"
kind = "nats"
url = "tls://nats.example.org:4222"
ca_file = "/etc/bloodmta/nats-ca.pem"
subject = "bloodmta.{type}"        # supports {type} placeholder
jetstream = true
token_env = "NATS_TOKEN"           # or token_file / token_vault (or username + password_*)
```

## Observability & Health

When at least one `[[log_sink]]` is configured:

- **Prometheus metrics** (`/v1/metrics` and `/metrics`):
  - `blodmta_log_sink_events_sent_total{sink,kind}`
  - `blodmta_log_sink_batches_failed_total{sink,kind}`
  - `blodmta_log_sink_retries_total{sink,kind}`
  - `blodmta_log_sink_lag_events{sink,kind}`
  - `blodmta_log_sink_lag_bytes{sink,kind}`
  - `blodmta_log_sink_connected{sink,kind}`
  - `blodmta_log_sink_acknowledged_segment{sink,kind}`
- **Health endpoint** (`GET /v1/health`): includes a `"log_sinks"` array with
  per-sink `name`, `kind`, `connected`, `lag_events`, `sent`, `failed`, and
  `retried`. A disconnected broker does not mark `"ready": false` on its own.
- **Admin inspection endpoint** (`GET /api/admin/log-sinks/v1`): returns full
  per-sink status including `consumer` (`sink.<name>`), `lag_bytes`,
  `acknowledged_segment`, and `acknowledged_cursor`.
