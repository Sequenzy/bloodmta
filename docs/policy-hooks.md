# Compiled Policy Hooks

BloodMTA exposes a small, compiled policy interface in `pkg/policy`
(`namespace policy`). Operators write their own rules in Blood inside a
separate private repository, depend on BloodMTA's packages by Git URL and
pinned ref, and compile everything into a single binary.

The built-in `policy.Default` layer preserves stock BloodMTA behavior and adds
no measurable runtime cost: each hook point is guarded by a boolean flag in
`policy.Active`, so unused hooks skip building their context structs and stay
on the stock fast path.

## The `policy.Policy` service

```blood
pub shareable service Policy default Default {
    fn active() -> Active;
    fn on_rcpt(ctx: RcptContext) -> RcptDecision;
    fn on_message(ctx: MessageContext) -> MessageDecision;
    fn queue_config(ctx: QueueContext, base: QueueConfig) -> QueueConfig;
    fn select_source(ctx: SourceContext, default_source: str) -> str;
    fn site_config(ctx: SiteContext, base: SiteConfig) -> SiteConfig;
    fn dkim_sign(ctx: DkimContext, available: [dkim.Setup], default_setups: Vec<dkim.Setup>) -> Vec<dkim.Setup>;
    fn observe_log(record: LogRecord);
    fn on_reload(ctx: ReloadContext) -> ReloadDecision;
}
```

Because `Policy` is a `shareable` Blood service, one layer runs across the
socket loop, background policy workers, DKIM signing workers, and multi-worker
SMTP loops. Keep mutable runtime state inside `std.sync.Shared<std.sync.Mutex<T>>`
or `std.sync.Shared<std.sync.Atomic<T>>`.

Layers compose with Blood's wrapping layers:

```blood
pub layer AutoSlowdown(state: ...): policy.Policy needs { policy.Policy } {
    fn active() -> policy.Active {
        policy.Active.merge(policy.Policy.active(), policy.Active { site: true, log: true })
    }
    ...
}

provide { policy.Default, OperatorPolicy(...), AutoSlowdown(...) } { ... }
```

## Hook points

### 1. SMTP recipient (`on_rcpt`)

Runs on SMTP `RCPT TO` after relay authorization, non-empty domain checks, and
static `smtp_suppressed_recipients`.

- **Input:** `RcptContext { recipient, sender, helo, client_ip, protocol, authenticated, auth_user, tls, recipient_count }`
- **Output:** `RcptDecision.Accept` or `RcptDecision.Reject { code, enhanced, text }`
- Reply codes are clamped to `400..=599`, enhanced codes match the `4.x.y` or
  `5.x.y` class, and control characters are stripped so a rule cannot inject
  extra SMTP lines.

### 2. Message received (`on_message`)

Runs on both SMTP (`DATA` / `BDAT`) and HTTP (`POST /v1/submissions`,
`POST /v1/validate`, and Static `POST /api/inject/v1`), before DKIM signing and
durable spooling.

- **Input:** `MessageContext { channel (.Smtp | .Http), sender, recipients, helo, client_ip, protocol, authenticated, auth_user, tenant, campaign, headers, size, eight_bit, utf8 }`
  plus `meta`, `recipient_meta`, `auth` and `raw`, with helpers `ctx.header(name)` and `ctx.headers_named(name)` (case-insensitive).
- **Output:** `MessageDecision.Accept { mutation }` or `MessageDecision.Reject { code, enhanced, text }`.
- **Mutations (`MessageMutation`):**
  - `headers`: `HeaderOp.Add`, `HeaderOp.Replace`, `HeaderOp.Remove` (applied
    before DKIM signing; body bytes after the header blank line stay untouched;
    invalid header names or CR/LF/NUL values are rejected safely).
  - `meta`: durable key/value pairs (`Vec<mail.Meta>`). Policy values override matching input keys.
  - `routing_domain`: optional DNS name selecting the delivery route without changing the envelope recipient.
  - `tenant`, `campaign`: optional scheduled queue label overrides.
  - `pool`: optional named egress pool (stored durably with the message).
- On HTTP, a 4yz policy rejection maps to HTTP `503` (`retryable: true`) and a
  5yz rejection maps to HTTP `422` (`retryable: false`) with `"code": "policy_rejected"`.

### 3. Queue settings (`queue_config`)

Runs when scheduling a message (pool lookup), when computing its next retry
or expiry time (`next_try`), and when refreshing policy holds.

- **Input:** `QueueContext { domain, tenant, campaign, sender, pool, meta }` and
  `base: QueueConfig { retry: queue.RetryPolicy, pool: str, suspended: bool }`.
- **Output:** `QueueConfig` overriding `retry.first`, `retry.longest`,
  `retry.max_age`, `pool`, `routing_domain` (including matching configured
  `[[http_delivery]]` routes), `shared_throttle`, and/or `suspended` (holds the
  scheduled queue until cleared). Scheduling and retry see envelope metadata.
  Periodic queue-wide hold refresh has no individual message and receives empty
  metadata.

### 4. Source selection (`select_source`)

Runs when choosing a configured sending source within the selected egress pool.

- **Input:** `SourceContext { pool, members, message_id, sender, recipient, domain, tenant, campaign }`
  and `default_source: str`.
- **Output:** Source name (matching a configured `[[source]]`) or `""` for system-picked.

### 5. Per-site settings (`site_config`) — runtime updatable

Controls delivery behavior per `(source, destination site)` pair:

- **Input:** `SiteContext { source, site, provider, ready_name, domain, mx_hosts }` and
  `base: SiteConfig { limits: queue.Limits, per_connection: u32, tls: policy.TlsMode, idle_timeout_ms: u32, mx_rollup: bool, suspended: bool }`.
- **Output:** `SiteConfig` setting `limits.max_connections`, `limits.connect_rate`,
  `limits.message_rate`, `per_connection`, `tls` (`Off`, `Opportunistic`,
  `Required`, `Verified`), `idle_timeout_ms`, `mx_rollup` (`false` isolates a
  domain into its own site instead of sharing an MX rollup), `suspended`
  (holds all queues bound to that site), `shared_limits`, and optional
  `ehlo_domain` (`policy.EhloOverride` hostname overriding the wire EHLO).
- **Runtime changes without restart:** Whenever `active().site` or
  `active().queue` is `true`, BloodMTA re-evaluates `site_config` and
  `queue_config` holds immediately after `observe_log` emits events and every
  second thereafter (or explicitly via `Server.refresh_site_policies`). Updated
  connection limits, rates, and holds take effect in the scheduler immediately,
  active outbound connections pick up the new `per_connection` and
  `idle_timeout_ms` caps, and new connections use the new `tls` mode.

### 6. DKIM signing choice (`dkim_sign`)

Runs before signing each message (both eager SMTP/HTTP signing and v6
sign-on-delivery).

- **Input:** `DkimContext { sender, sender_domain, recipients, tenant, campaign, meta, recipient_meta, headers }`,
  `available: [dkim.Setup]`, and `default_setups: Vec<dkim.Setup>`.
- **Output:** Ordered `Vec<dkim.Setup>` to sign with; return `[]` to skip signing.

### 7. Log record observer (`observe_log`)

Invoked for every emitted event: `Accepted`, `Delivered`, `Deferred`, `Bounced`,
`Expired`, `Dropped`, `AdminBounce`, `AdminRebind`, `Damaged`, and `DiskTrouble`.

- **Input:** `LogRecord { ms, kind, id, sender, recipient, text, reply_code, attempts, until, source, site, worker, meta, tenant, campaign, domain, provider, mx_hosts }`.
- `reply_code` parses any leading 3-digit SMTP reply code (such as `421`, `451`,
  `550`, `250`) so shaping layers built on hooks 3, 5, and 7 (including the
  built-in TOML [traffic shaping](traffic-shaping.md) layer `shaping.Layer`) can
  react directly to provider responses.

### 8. Live reload notification (`on_reload`)

Invoked on `POST /api/admin/reload/v1` and `SIGHUP` when `active().reload` is
`true`, after BloodMTA has validated its own configuration, DKIM keys, and
traffic shaping files and before committing them.

- **Input:** `ReloadContext { epoch, trigger (.AdminApi | .Sighup), ms, config_path, dkim_setups, sources, pools }`.
- **Output:** `ReloadDecision.Accept` or `ReloadDecision.Reject { why }`.
- Returning `Reject { why }` aborts the entire reload cleanly with HTTP `422`
  (`code: "policy_rejected"`), emits `config_reload_failed`, and leaves both
  BloodMTA's previous configuration and any staged DKIM keys/shaping files
  rolled back.

## Slow work without stalling other connections

Set `async_inbound: true` in `Active` if `on_rcpt` or `on_message` performs
blocking work such as a DNS lookup or a local HTTP call. When enabled,
`Server.run` / `Server.run_ready` / `Server.run_dispatch` run a bounded pool of
background policy workers with a poller waker:

- The socket loop offloads `on_rcpt` and SMTP/HTTP `on_message` jobs to those
  workers and keeps serving all other connections while they run.
- SMTP body buffers stay charged against `max_inbound_bytes` while in flight and
  are released cleanly if a client disconnects before the hook finishes.
- When `async_inbound` is `false` (the default), no policy worker threads or
  channels are created.

### Scan before routing

Set `message_body: true` together with `message: true` to receive the MIME
in `ctx.raw`. By default it is an empty `std.bytes.Bytes` with no body copy.
For SMTP, `ctx.auth` contains the trusted `mailauth.MessageAuth` after
configured inbound checks. Forged headers for the local authserv-id have
already been stripped. The generated Authentication-Results field is added
at storage time. HTTP and unchecked SMTP have `auth: .None`.

On [Static injection](kumo-native.md#recipient-metadata), `ctx.meta` holds
the incoming single-recipient map. For a shared message, `ctx.recipient_meta`
contains one map per recipient in address order when any metadata is supplied.
With no input maps this vector is empty. There is one message decision and
one shared signature selection per submission. Hook 6 sees the merged maps.
At deferred signing it sees the stored recipient's `meta` and the same
nonempty map in `recipient_meta[0]`.

The [external example](../examples/custom-policy/main.blood) uses
`async_inbound` and `message_body`, posts the bytes to a loopback scanner and
sets `routing_domain: .Some("scan.example.org")` on acceptance. Configure a
matching [HTTP destination](configuration.md#http-queue-delivery) for durable
forwarding. Bound scanner time and reject temporarily on outages. Only
accepted mail enters the spool. A retry of queued delivery skips scanning.

## Durable metadata and spool compatibility

Metadata set in `on_message` is normalized (sorted by unique key, at most 32
entries, key ≤ 128 bytes, value ≤ 1024 bytes, total encoded ≤ 8192 bytes) and
stored inside the spool `Envelope` alongside optional `pool`:

- It survives restarts, retries, and segment compaction (including `v10`/`v11` and `v15`/`v16`
  retained-journal compaction).
- It appears as `"meta": { ... }` in the live JSON-lines event log, retained
  `v8`–`v11` and `v15`/`v16` event records, remote webhook payloads, live
  `/api/admin/events/v1/<cursor>` pages, offline `export-events`, and
  `observe_log`.
- Existing spools remain readable. The optional envelope fields `pool`, `meta`,
  `routing_domain` and [`suppress_dsn`](configuration.md#http-failure-reporting)
  use flag bits 8, 16, 32 and 64. Static metadata reuses the same encoding as
  policy metadata. Unset fields leave the encoding unchanged. Drain messages
  using newer flags before downgrading to a binary that cannot decode them.
- **Core promise:** Mail answered with `250` or `201` is still staged and synced
  before acknowledgement; policy mutations and rejections happen strictly before
  acceptance.

## Building from a separate repository

See [examples/custom-policy](../examples/custom-policy/README.md) for a minimal
standalone package that depends on BloodMTA's packages by Git URL and commit
SHA and compiles its own binary. Run `python3 tests/external_policy.py` to
verify the full external-consumer build and all seven hooks on loopback.

Operators who prefer runtime scripting over compiled Blood policy packages can
enable the optional embedded Lua 5.4 layer (`[lua]` / `policy_script`) built
directly on `pkg/policy`; see [Optional Lua Policy Scripting](lua-scripting.md).
