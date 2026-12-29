# Configuration and storage

Start with the [local test](../README.md#try-it-on-loopback). Keep the smart host pointed at the sink.

## Routing options

    # Without `smart_host`, mail goes to the servers in each domain's MX records, on port 25.
    # `outbound_tls` is "opportunistic" (the default), "required", "verified" or "off".
    # For TLS with clients, add a [tls] section with `cert_file` and `key_file`.
    # To send from several addresses, name them and say who uses which, in what shares:
    #   [[source]]
    #   name = "a"
    #   ipv4 = "192.0.2.10"         # and `ipv6`
    #   ehlo = "a.out.example.org"  # `hostname` if left out
    #   [[pool]]
    #   name = "primary"             # optional name for inspection and rebind (`egress_pool`)
    #   sources = { a = 1, b = 3 }
    #   sender_domains = ["news.example.org"]  # without it, the pool is for everybody else
    #   [[pool]]
    #   name = "backup"
    #   sources = { b = 1 }
    #   default = false              # named standby pool, used only when mail is rebound to it
    # Google, Microsoft, Yahoo and Apple have careful limits of their own, for each source. Change
    # them, or add other providers. [limits] is for each set of mail servers outside of these.
    #   [limits]
    #   connections = 10
    #   connect_rate = "100/min"    # or "/s", "/h", "/day"
    #   [[provider]]
    #   name = "google"             # also "outlook", "microsoft365", "yahoo", "apple"
    #   connections = 20
    #   message_rate = "50/s"
    #   messages_per_connection = 50
    #   [[provider]]
    #   name = "example"
    #   mx = ["mx.example.net"]     # the domain of its mail servers, or `domains` of recipients

## Live configuration reload

Trigger an atomic, zero-downtime configuration reload with `SIGHUP` or
`POST /api/admin/reload/v1` (authenticated with `api.admin_token_sha256` and an
empty `{}` JSON body). BloodMTA reads, parses, and validates every updated file
before swapping any active state:

- **Strict rollback guarantee:** if any configuration file, external `dkim_files`
  entry, DKIM private key PEM/permission check, `shaping_files` entry, restart-only
  check, or compiled `policy.Policy.on_reload` hook fails, BloodMTA returns HTTP
  `422` with structured diagnostics, emits a `config_reload_failed` JSON-lines
  event, increments `bloodmta_config_reload_errors_total`, and leaves the previous
  valid snapshot untouched while active mail continues flowing.
- **Zero dropped connections:** in-flight SMTP and HTTP sessions drain cleanly;
  new submissions and outbound connections immediately observe reloaded keys,
  pools, sources, limits, and access tables. Open outbound connections whose
  source IP or EHLO changed finish their current delivery and close cleanly so
  the next delivery dials with the new source identity.
- **Observability:** successful reloads emit `config_reloaded` (with `trigger`,
  `epoch`, counts, `shaping_reloaded`, and `policy_notified`) and update
  `bloodmta_config_reload_epoch`, `bloodmta_config_reloads_total`,
  `bloodmta_config_reload_errors_total`, and
  `bloodmta_config_last_reload_timestamp_seconds` on `/metrics` and `/v1/metrics`.
- **Multi-worker mode (`workers = 2..8`):** Both `SIGHUP` and
  `POST /api/admin/reload/v1` run a two-phase coordinator barrier across all
  workers: staging keys, `shaping_files`, and read-only pool migrations before
  atomically committing the shared key ring, shaping rules, login quotas, live
  API credentials, and partitioned per-worker limits together.

### Hot-reloadable vs restart-only settings

| Category | Hot-reloadable (`POST /api/admin/reload/v1` / `SIGHUP`) | Restart-only (rejected with HTTP `422` `restart_required`) |
|---|---|---|
| **DKIM & keys** | Inline `[[dkim]]`, external `dkim_files`, PEM rotation on disk (`0600`/`0640`), Vault-backed DKIM keys (`vault_path`/`vault_field`, invalidating Vault secret cache on reload with strict rollback on Vault outage) | — |
| **Egress & routing** | `[[source]]` (`ipv4`, `ipv6`, `ehlo`, `socks5_proxy_*` including `socks5_proxy_password_vault`), `[[pool]]` (names, weights, `sender_domains`, `default`), `[limits]`, `[[provider]]`, `default_providers`, `[retry]`, `outbound_tls` | `smart_host`, `smart_host_name`, `remote_port`, `[dns]` |
| **Access & suppression** | `relay_from`, `[[auth]]` (when `[tls]` was enabled at startup), `smtp_suppressed_recipients`, `api.sender_domains`, `api.token_sha256`, `api.message_rate`, `api.suppressed_recipients`, rotating `api.admin_token_sha256` (when enabled at startup) | `api.port`, `api.username`, enabling/disabling `[api]` or `api.admin_token_sha256`, `[tls]`, `[suppression]` |
| **Inbound auth & reports** | `[[inbound_auth]]` per-listener `mode`/`authserv_id`/limits (when enabled at startup), `[[report_receiver]]` domains/addresses/settings (when enabled at startup), `[bounce_classifier]`, `[verp]`, `[tracking_header]` | Enabling `inbound_auth` from off, changing `public_suffix_list`/`psl_icann_only`, enabling/disabling `report_receiver`, `[[arc]]` (including key files), `[dmarc_reporting]` |
| **Shaping & policy** | `shaping_files` content and file list (when enabled at startup), `[lua]` script content/path/limits/`message_body`/`on_error` (when enabled at startup), compiled `policy.Policy.on_reload` hook | Enabling/disabling `shaping_files`, enabling/disabling `[lua]`/`policy_script`, `lua.async_inbound`, `lua.allow_unsafe_stdlib` |
| **Server topology & spool** | — | `hostname`, `listen`, `spool`, `workers`, `protocol`, `lmtp_max_recipients`, `[[lmtp_delivery]]`, `max_message`, `max_inbound`, `max_inbound_bytes`, `max_outbound`, `max_outbound_bytes`, `[[webhook]]`, `[[log_sink]]`, `[api]` spool/journal/receipt/async flags |

## External secrets (HashiCorp Vault)

Configure an optional `[vault]` section to fetch DKIM private keys
(`[[dkim]].vault_path`), TLS private keys (`[tls].key_vault`), webhook HMAC
secrets and authentication headers (`secret_vault`, `auth_header_vault`), HTTP
delivery bearer/HMAC secrets (`bearer_token_vault`, `secret_vault`), SOCKS5
proxy passwords (`socks5_proxy_password_vault`), external log sink credentials
(`[[log_sink]]` `password_vault` / `token_vault`), and cluster Redis/transfer
credentials (`password_vault`, `xfer_token_vault`) from HashiCorp Vault KV v1
or KV v2 over verified HTTPS using token or lease-aware AppRole authentication.
Omitting `[vault]` incurs zero runtime overhead. See
[HashiCorp Vault secrets integration](vault-secrets.md).

## Automatic traffic shaping

Set `shaping_files` at the top level to load one or more
KumoMTA-compatible TOML shaping files in merge order:

```toml
shaping_files = ["/etc/bloodmta/shaping-base.toml", "/etc/bloodmta/shaping-local.toml"]
```

`bloodmta check` validates every file, regex pattern, rate, duration, and action
before startup. Omit `shaping_files` (or set `[]`) to stay on the zero-overhead
`policy.Default` fast path. Reload files at runtime with `SIGHUP` or
`POST /api/admin/shaping/reload/v1` and inspect active slowdowns or suspensions
with `GET /api/admin/shaping/v1`. See [Automatic Traffic Shaping](traffic-shaping.md).

## Optional Lua policy scripting

Enable KumoMTA-compatible Lua 5.4 policy hooks in single-worker mode with
`policy_script` or a `[lua]` section:

```toml
[lua]
script = "/etc/bloodmta/policy.lua"
max_instructions = 1000000
max_memory_bytes = 16777216
timeout_ms = 250
pool_size = 4
async_inbound = true
```

Omit `[lua]` and `policy_script` to stay on the zero-overhead `policy.Default`
fast path (no Lua VMs created). Live reload (`POST /api/admin/reload/v1` or
`SIGHUP`) compiles and validates the updated script in a fresh candidate VM and
rolls back cleanly on any syntax, runtime, sandbox, or `on_reload` error. See
[Optional Lua Policy Scripting](lua-scripting.md).

## Multi-node coordination (Redis throttles and queue transfer)

Configure `[cluster]`, `[cluster.redis]`, and `[[cluster.throttle]]`
to share message and connection rate limits across nodes via Redis with local
lease batching (supported in both single-worker and multi-worker modes), and
in single-worker mode (`workers = 1`) configure `xfer_listen`/`allowed_peers`
to move or drain queued mail between nodes with durable confirm-before-retire handoff.

```toml
[cluster]
node_id = "node-a"
xfer_listen = "192.0.2.10:8443"
xfer_token_sha256 = "<64-hex-sha256>"
xfer_token_file = "/etc/bloodmta/xfer.tok"
xfer_ca_file = "/etc/bloodmta/cluster-ca.pem"
allowed_peers = ["https://node-b.example.org:8443"]

[cluster.redis]
url = "rediss://redis.example.org:6379/0"
password_file = "/etc/bloodmta/redis.pass"
ca_file = "/etc/bloodmta/redis-ca.pem"
degraded_mode = "fail_local"
```

Omit `[cluster]` to disable all multi-node workers with zero runtime overhead.
See [Multi-Node Coordination](multi-node.md) for all settings, degraded-mode
behavior, transfer endpoints, and Prometheus metrics.

## Direct MX isolation

By default, the [delivery resolver](../pkg/dns/mx.blood) filters private
IPv4 networks, shared address space, local IPv6 addresses and reserved
ranges. It checks address literals and embedded IPv4 destinations too.
It filters before taking up to four addresses per family. With no usable
answer, a temporary DNS error still results in a retry. The setting
`[dns].allow_local_delivery = true` explicitly bypasses this protection.
Use it only with isolated test zones. An explicit `smart_host` is trusted
separately. Restrict network egress even with the filter enabled. Prefixes
cannot identify local services on public IPs or custom translation routes.

The resolver keeps up to 128 outstanding requests including completed
answers waiting for collection. More destinations wait in the scheduler.
Up to 16 resolver workers divide a total cache budget of 20,000 answers.
This limit counts entries, not bytes. The fixed relay bypasses this pool.
The [loopback drill](../tests/mx_budget.py) exercises 512 stalled domains,
the filter, restart and delivery through an explicit local override.

## Direct MX transport security

All options default to disabled. A fixed smart host and disabled outbound
TLS are incompatible with enabled transport policies. Both DANE modes
require explicit loopback DNSSEC validators.

```toml
[dns]
servers = ["127.0.0.1"]

[transport_security]
mta_sts = true
dane = "validating"  # off, validating, strict
tls_rpt = true
```

See [transport security](transport-security.md) for AD trust, strict mode,
cache limits, test-only HTTPS settings and daily report export.

## Verify a fixed SMTP relay

For an isolated test with a TLS-capable loopback receiver, use the
certificate's DNS name and the fixed IPv4 address separately.

```toml
smart_host = "127.0.0.1"
remote_port = 2626
smart_host_name = "edge.relay.test"
outbound_tls = "verified"
```

The configured IP stays fixed. BloodMTA sends the lowercased DNS name in
SNI and checks the certificate chain and peer name using OpenSSL. The queue
site remains `smart-host`. The built-in discard sink does not offer STARTTLS.
The [loopback test](../tests/e2e.py) uses a separate test certificate and
trust store. A missing STARTTLS offer, untrusted chain or name mismatch
defers mail without a plaintext retry.

**Configuration change.** A fixed relay in verified mode now requires
`smart_host_name`. A dotted DNS name is mandatory. IP literals and wildcards
are rejected. Omit the setting for other TLS modes and for direct MX delivery.
The `required` mode requires encryption but does not check the peer identity.

## SMTP recipient suppression

Set this optional list at the top level, before any tables. Omit the setting to
disable the check. Changes take effect without restart on `POST /api/admin/reload/v1`
or `SIGHUP`.

```toml
smtp_suppressed_recipients = ["blocked@example.test", "other@example.test"]
```

Every SMTP worker checks the envelope after relay authorization, including
for authenticated clients. A blocked `RCPT TO` receives
`550 5.7.1 Recipient suppressed`. Other recipients in the same envelope
can proceed to DATA or BDAT. With no accepted recipients the server
refuses the message. Only admitted recipients count against the login's
message quota. A refused recipient generates no queue entry or DSN.

The list accepts 1–10,000 distinct bare mailboxes. Startup rejects invalid
entries and duplicates after the same [normalization as HTTP](../API.md#http-recipient-suppression).
The comparison folds ASCII case, removes local-part quoting and converts
internationalized domains to ASCII. Dots, plus tags and non-ASCII local
bytes stay distinct. Keep the list private. Authorized clients can test
individual addresses.

The SMTP and HTTP lists are independent. Set both to enforce the same
policy on both paths. Neither changes message headers, recalls queued
mail, filters internally generated bounces or updates from feedback.

## Inbound authentication (SPF, DKIM, DMARC and ARC)

Inbound SPF, DKIM, DMARC, and ARC (RFC 8617) checks are off by default and
configured per listener with `[[inbound_auth]]` sections (`mode = "off"`,
`"check"`, or `"reject"`). Outbound/relay ARC sealing (`[[arc]]`), DMARC
aggregate/forensic reporting (`[dmarc_reporting]`), and automated
complaint/hard-bounce suppression (`[suppression]`) are also off by default.
See [inbound authentication](inbound-auth.md) and
[ARC, DMARC reporting, and automated suppression](arc-and-complaints.md) for
full settings, Public Suffix List notes, admin API controls, and event schemas.

## Inbound PROXY protocol and outbound SOCKS5 egress

Per-listener HAProxy PROXY protocol v1/v2 (`[[proxy_protocol]]` for SMTP
listeners and `[api.proxy_protocol]` for the local HTTP API) and per-source
outbound SOCKS5 egress (`socks5_proxy_server` and related keys on `[[source]]`)
are off by default with zero runtime overhead when unconfigured. See
[PROXY protocol and SOCKS5 egress](proxy-protocol-socks5.md) for trust-boundary
rules, authentication options, STARTTLS compatibility, and Prometheus metrics.

## Header-selected tenants, per-tenant budgets, and global memory limits

BloodMTA supports opt-in header-selected tenant and
campaign routing (`[tenant_headers]`), per-tenant spool/ready/connection/rate
budgets (`[tenant_defaults]` and `[[tenant]]`), and global memory soft/hard
pressure limits (`[memory]`). All three are off by default with zero runtime
overhead when omitted. See
[Per-Tenant Budgets, Global Memory Accounting, and Cancel-by-Recipient](tenant-budgets-memory.md)
for all configuration keys, backpressure codes, `POST /api/admin/cancel/v1`,
`GET /api/admin/memory/stats`, and Prometheus metrics.

## Bounce classification, VERP, and report processing

Bounce classification (`[bounce_classifier]`), VERP return-path rewriting and
decoding (`[verp]`), authenticated outbound tracking headers
(`[tracking_header]`), and inbound DSN/ARF report intake (`[[report_receiver]]`)
are all off by default. See [bounce classification and report processing](bounces-feedback.md)
for rule file syntax, forgery protection, unparseable mail handling, event
schemas, and spool compatibility.

## Inbound memory limits

Set `max_inbound_bytes` at the top level to limit SMTP buffer capacity and HTTP upload reservations
across connections. The default is 268,435,456 bytes (256 MiB). Size it above `max_message` to
leave room for socket reads and concurrent senders. The limit includes unused buffer capacity.
TLS state, envelope addresses, replies, queued messages and fixed HTTP read buffers use separate memory.

When a body no longer fits, the server discards it through the DATA terminator or the end of
the current BDAT chunk and replies `452`. If even the incoming read cannot fit, it replies
`421` and closes the connection. In both cases the client can retry later.

### Large HTTP submissions

The top-level `max_message` (alias `max_message_size`) limits normalized MIME,
default 50 MiB. Specify only one spelling. In `[api]`, `max_request_bytes`
limits the complete JSON body for validation, submission and Static injection
(default 1 MiB, range 1024–41943040 bytes). Other routes retain their 1 MiB
limit. Size the request for Base64 wrapping, escaped line breaks and JSON
fields. A 25 MiB binary attachment fits in a 35 MiB message with room for
ordinary headers. For example, add the first two settings before any tables
and the third inside the existing API section.

```toml
max_message_size = 36700160
max_inbound_bytes = 268435456

[api]
max_request_bytes = 41943040
```

The listener reserves six times Content-Length from `max_inbound_bytes` for
request bytes and preparation work through completion or disconnect. A worker
keeps its reservation until it returns. A 40 MiB upload reserves 240 MiB.
A request over its individual limit gets 413. Insufficient shared space gives
retryable 503 `inbound_busy`. The 16 initial 64 KiB reads are separately bounded.
Leave additional RAM for the spool, signing, transport workers and the runtime.
The existing 32 MiB packing ceiling is unchanged. Larger MIME stays byte-exact
in ordinary records. Multi-recipient submissions still share a 32 MiB total.

### Aggregate outbound limits

For a single worker, set both values at the top level, before any tables.
These example limits allow four concurrent SMTP connections across all sites
and 16 MiB for outbound message buffers.

```toml
max_message = 1048576
max_outbound = 4
max_outbound_bytes = 16777216
```

`max_outbound` counts connections from dial through close, including idle
and rate-limited sessions. Site and provider limits still apply. The byte
budget reserves `2 * (max_message + 131072)` bytes before a dial or a new
delivery. One buffer holds a spool record and the other can hold an
unpacked or signed message. During SMTP transmission the charge falls
to the capacity of the retained message buffer. A signing job that outlives
its socket stays charged until it returns. If the next message cannot fit,
the server leaves it on the queue without spending a rate token.

The minimum byte budget is one reservation, 2,359,296 bytes in the example.
Omit a limit to disable it. Explicit zero is rejected; in multi-worker mode (`workers > 1`), outbound limits are divided across workers (`max_outbound >= workers` and at least one delivery buffer per worker).
If a recovered message no longer fits after lowering `max_message`, restore
the previous configuration to drain the queue. The process also uses memory
for TLS, network buffers, the message cache, DKIM scratch space, bounces,
HTTP, queue metadata and spool maintenance. Keep headroom outside this budget.

Authenticated `/v1/metrics` reports `blodmta_outbound_connection_limit`,
`blodmta_outbound_buffer_limit_bytes` and `blodmta_outbound_reserved_bytes`.
A zero limit means the cap is disabled. Compare `blodmta_receipts` with
`blodmta_receipt_limit` to monitor remaining submission capacity.
The [loopback test](../tests/outbound_budget.py) withholds SMTP replies,
restarts after a forced stop, checks the original receipts and verifies
both signatures on each delivered message.

## Authenticated SMTP submission

To require login for all clients, set `relay_from = []` at the top level. Otherwise the listed
addresses and networks can still relay without logging in. Add the certificate and one
`[[auth]]` section per account.

```toml
[tls]
cert_file = "/path/to/chain.pem"
key_file = "/path/to/key.pem"

[[auth]]
username = "news"
token_sha256 = "<replace with the 64 hexadecimal digits generated below>"
sender_domains = ["news.example.org"]
```

Generate each token in a private terminal. Keep the first line in the sending client's secret
store as its SMTP password. Copy only the second line into `token_sha256`.

```sh
python3 - <<'PYTHON'
import hashlib, secrets
token = "bm1_" + secrets.token_hex(32)
print(token)
print(hashlib.sha256(token.encode()).hexdigest())
PYTHON
```

Clients must verify the server certificate, use STARTTLS and send EHLO again before AUTH PLAIN
or LOGIN. Usernames are case-sensitive. The token must contain the prefix and 64 random lowercase
hexadecimal digits. The digest covers the entire token without a newline. Human passwords are
unsuitable for this scheme. Change or remove the account and restart to revoke a token. Three
failed logins close that connection. Login failures have no cross-connection throttle.

After login the account's exact domains govern `MAIL FROM`, even for clients on trusted networks.
List subdomains separately. Null senders are refused. This rule does not check the message's
`From` header. The verified username becomes the queue tenant.

## KumoMTA clients

The optional [native Static route](kumo-native.md) accepts raw MIME on
the existing loopback HTTP port. Set `kumo_static = true` and
`journal_receipts = true` under `[api]` with one worker. Start with a
fresh private spool when enabling the [journal](../API.md#inline-receipt-journal).
Leave `kumo_static` unset to keep the route disabled. The same account
shares quotas, suppression, keys and receipt storage across both POST routes.
[Queue controls](queue-admin.md) and [monitoring](kumo-monitor.md) use a
separate admin credential and work independently of this setting.

### HTTP failure reporting

Set `suppress_dsn = true` in `[api]` when you monitor terminal failures through
JSONL or [webhooks](webhooks.md). The default is `false`. The setting applies
to new `/v1/submissions` and `/api/inject/v1` recipients. It leaves SMTP mail
unchanged. A bounced or expired recipient still produces the normal event
and accounting, without queuing a separate delivery status notification to
the envelope sender. With webhooks enabled and no retained journal, the
webhook WAL provides durable retries. Monitor its backlog.

This boolean works with either receipt mode and does not require DKIM.
Retained event journals already suppress HTTP DSNs regardless of this
setting. Otherwise the choice is stored per envelope and survives retries
and restarts, including later configuration changes.

## HTTP queue delivery

Use a single worker. Each `[[http_delivery]]` selects an exact recipient
domain, or the effective routing domain when a [policy](policy-hooks.md) or
admin override sets one. Matching queues bypass SMTP and MX lookup. The
URL always comes from configuration. Unmatched domains use ordinary SMTP
routing. Keep the route configured until the queue drains, including across
restarts. Removing it changes the transport for outstanding mail.

```toml
[[http_delivery]]
domain = "scan.example.org"
url = "https://receive.example.org/mail"
bearer_token_env = "FORWARD_TOKEN"
secret_env = "FORWARD_SIGNING_SECRET"
concurrency = 2
timeout_ms = 10000
```

The default concurrency is one per configured domain (1–16, at most 32
workers total). Attempts count against `max_outbound` and `max_outbound_bytes`
when set. The timeout covers DNS, connection, TLS, upload and response
(default 10000 ms, range 100–120000). HTTPS checks the system CA chain and
hostname. Local and special-use addresses are blocked after resolution.
For a synthetic test with `http://127.0.0.1:8080/mail`, set
`allow_loopback = true` explicitly. Only a loopback literal or `localhost`
can use that exemption. Redirects are never followed.

Both authentication options are optional and can be combined. Each can be
supplied via an environment variable (`bearer_token_env`, `secret_env`), a
local file (`bearer_token_file`, `secret_file`), or a HashiCorp Vault secret
reference (`bearer_token_vault`, `secret_vault`). Missing, empty or multiline
values fail startup. Neither value can exceed 4096 bytes.

- `bearer_token_env` names an RFC 6750 bearer token. The worker sends it
  in `Authorization` on every attempt.
- `secret_env` names an HMAC key of at least 32 bytes. Use an independent
  random secret per receiver. As with [webhooks](webhooks.md), verify
  `X-BloodMTA-Signature` as `sha256=` followed by the lowercase hexadecimal
  HMAC-SHA256 of the ASCII `X-BloodMTA-Timestamp`, a literal period and
  the exact request body bytes. The timestamp is Unix seconds. Check its
  freshness, compare in constant time and reject invalid requests before
  using any supplied data. New attempts can have new signatures.

Each POST carries JSON with string fields `id`, `sender`, `recipient`,
`routing_domain` and `mime_base64`, plus the string map `meta`. Decode
standard Base64 to get the complete signed MIME, including the locally added
`Authentication-Results` when inbound verification ran. The worker streams
Base64 in chunks. It signs pending messages before posting. The receiver
must durably accept the message before replying 2xx. Deduplicate using the
`Idempotency-Key` (the same decimal `id`) scoped to the originating spool.

A 2xx response delivers, 4xx except 429 bounces, and other outcomes including
429, 5xx, redirects, malformed responses, timeouts and network errors defer.
The scheduler uses the usual jittered retry and expiry policy. Logs include
the HTTP status in the reply or reason. Recovery can repeat a POST if a
receiver accepted it before the local finish record synced. This transport
delivers messages independently of [event webhooks](webhooks.md).

## Submission rates

Set `message_rate = "100/min"` inside an individual `[[auth]]` or `[api]` section to
limit recipients submitted by that account. The default is unlimited. Each bucket starts
full, refills continuously with monotonic time and resets on process restart. A message
with three recipients costs three credits when staged. A subsequent disk error can leave
acceptance uncertain, so those credits stay spent. Validation, receipt reads and identical
replays are free. IP-based relay without a login has no account bucket.

A temporary shortage gets SMTP 452 with a delay, or HTTP 429 with `Retry-After`.
A submission larger than the full bucket needs smaller batches. SMTP returns 452 4.5.3
and HTTP returns 422. Use a distinct key per new HTTP batch.

## Outbound LMTP delivery (RFC 2033)

Route specific domains to an RFC 2033 LMTP server (such as Dovecot or Cyrus
IMAP) with `[[lmtp_delivery]]`, or set `protocol = "lmtp"` / an LMTP URI
(`lmtp://`, `lmtps://`, `lmtp+unix://`, `lmtps+unix://`) on `smart_host`:

```toml
[[lmtp_delivery]]
domains = ["mailboxes.example.org"]
target = "lmtp+unix:///var/run/dovecot/lmtp"
max_recipients = 100
connections = 16
```

BloodMTA speaks `LHLO`, batches accepted recipients sharing the same body and
envelope sender (up to `max_recipients`), and retires each recipient
independently according to its post-DATA / post-BDAT status reply (`250`
delivered, `4xx` deferred, `5xx` bounced). Standard SMTP routes incur zero
overhead. See [LMTP delivery and multi-worker parity](lmtp-and-multi-worker.md).

## One process with several workers (`workers = 2..8`)

Set `workers = 2..8` at the top level of a **new** configuration to scale
across multiple independent event loops and spool shards (`worker-0`..`worker-(N-1)`).
The default is `1`.

```toml
hostname = "mx.example.org"
listen = ["127.0.0.1:2525"]
relay_from = ["127.0.0.1"]
smart_host = "127.0.0.1"
remote_port = 2626
spool = "./relay-spool"
workers = 4

[limits]
connections = 50
```

With 2–8 workers, one dispatcher accepts connections across all SMTP listeners
and preserves listener identity for `[[proxy_protocol]]`, `[[inbound_auth]]`,
`[[report_receiver]]`, and `[[arc]]`. Each worker owns its sessions, scheduler,
spool shard, and TLS contexts, while dividing inbound/outbound connection and
buffer limits, provider/tenant budgets, and rate limits cleanly (finite rates
never collapse to zero).

Multi-worker mode supports direct MX routing (with MTA-STS/DANE/TLS-RPT),
outbound LMTP and HTTP delivery, the coordinator HTTP & admin API (`[api]` with
deterministic `Idempotency-Key` sharding, Kumo Static, templates,
`journal_receipts`, aggregated `/metrics` & `/v1/health`, and admin control
fan-out), `shaping_files`, `[[webhook]]`, `[[log_sink]]`, `[suppression]`,
`[dmarc_reporting]`, `[[report_receiver]]`, `[cluster.redis]`, `[tenant_headers]`,
`[[tenant]]`, `[memory]`, and live reload via both `POST /api/admin/reload/v1`
and `SIGHUP`. Retained `api.event_journal_bytes`, single-loop HTTP journal
optimizations (`reserved_journal`, `group_receipts`, `async_submissions`,
`delivery_cpus`), `[lua]`/`policy_script`, and cluster `xfer` endpoints remain
single-worker (`workers = 1`) and fail closed at config validation. See
[LMTP delivery and multi-worker parity](lmtp-and-multi-worker.md).

Start with an empty spool. Keep the same worker count and back up the entire root,
including `LOCK` and every `worker-N` directory. A missing queue or a different count
prevents startup. To change layouts, drain the old queue first and select a fresh
directory. There is no automatic conversion. Fresh worker queues use `LOCK/v4`
and can store canonical Base64 attachments inside multipart mail in binary form.
Existing `LOCK/v3` queues keep their original format. Older executables that only
understand v3 cannot open new v4 queues.

## Spool compatibility

Keep a new spool for each [journal format](../API.md#inline-receipt-journal).
New journal spools (`LOCK/v12`–`v16`) enable crash-safe receipt expiry
(`BLODARC2` archives and `receipt-floor-v1`, default 7-day retention).
Pre-existing `LOCK/v5`–`v11` spools keep permanent receipts when
`api.receipt_retention_seconds` is omitted and refuse explicit retention
or `max_receipts > 1,000,000` without converting the spool. Older binaries
refuse `LOCK/v12`–`v16` at lock validation.
The [retained event formats](event-atomicity.md) require a full spool backup.
Keep [administrative snapshots and companions](queue-admin.md#restore-controls-with-the-spool)
with the spool. Older executables may ignore holds and cancellations.
[Remote webhooks](webhooks.md) store consumer positions and optional WAL/dead-letter
files under `<spool>/webhooks/` without altering existing spool segment layouts.
[External log sinks](external-log-sinks.md) (`[[log_sink]]` for Kafka, AMQP 0-9-1,
and NATS/JetStream) store durable consumer positions and optional WAL segments under
`<spool>/log-sinks/` and register `sink.<name>` cursors in `event-ack-v1` on retained
journals.

Existing spools remain readable with [compiled policy hooks](policy-hooks.md).
The optional envelope fields `pool`, `meta`, `routing_domain`, `suppress_dsn`,
and `expires_at` use flag bits 8, 16, 32, 64, and 128 respectively. Unset fields
leave the encoding unchanged. Drain messages using a new flag before downgrading
to a binary that rejects it as `BadEnvelope`.

An optional `name` key on `[[pool]]` names a pool so compiled policy hooks can
select it explicitly without matching `sender_domains`.

New server spools can share repeated payloads within one commit. Keep the entire private
spool directory together, including its `LOCK` directory and receipts. Old executables cannot
open this layout. A spool created with an older `LOCK` file stays on the original format
and writes each body separately. Do not remove or replace the lock to switch formats.
See [storage and recovery](../ARCHITECTURE.md#storage-and-recovery).
