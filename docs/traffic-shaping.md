# Automatic Traffic Shaping

BloodMTA supports KumoMTA-compatible TOML traffic shaping rules that configure
per-provider/per-domain delivery defaults and automatically slow down or
temporarily suspend outbound delivery in response to remote SMTP replies
(`421`, `451`, `452`, `550`, etc.), then recover automatically when the rule's
duration expires.

Traffic shaping is implemented in `pkg/shaping` as a composable `policy.Policy`
wrapping layer (`shaping.Layer`) on top of [compiled policy hooks](policy-hooks.md).
When `shaping_files` is omitted or empty, BloodMTA stays on `policy.Default`
with zero hot-path allocations or runtime overhead.

## Enabling traffic shaping

Add `shaping_files` at the top level of your BloodMTA configuration (single-worker
mode). Files are loaded and merged in order: earlier files supply baseline defaults
and later files override or extend them.

```toml
hostname = "mx.example.org"
listen = ["127.0.0.1:2525"]
spool = "./spool"
shaping_files = [
    "/etc/bloodmta/shaping-base.toml",
    "/etc/bloodmta/shaping-local.toml",
]
```

Run `bloodmta check config.toml` to validate all shaping files, regex patterns,
rates, durations, and actions before starting the server.

## Shaping TOML format

### Sections and merge precedence

Each shaping TOML file may define:

- `["default"]` — baseline settings and fallback automation rules for all sites.
- `[provider."<name>"]` — provider-level settings and automation rules, matched
  either by BloodMTA provider name (`google`, `outlook`, `microsoft365`, `yahoo`,
  `apple`, or a custom `[[provider]]`) or by explicit `match` / `mx` / `domains`
  predicates (`{ MXSuffix = ".example.net" }`, `{ MXDomain = "mx.example.net" }`,
  `{ DomainSuffix = ".example.org" }`, `{ Domain = "example.org" }`).
- `["<domain>"]` — settings and automation rules for a recipient domain (or
  `"smart-host"` when delivering through a fixed relay).
- `[<section>.sources."<source-name>"]` — per-source static overrides scoped to
  one configured `[[source]]` talking to that section's destination.

When multiple files define the same section:

- Static settings set in a later file override only the keys they specify.
- Per-source tables merge by source name.
- `[[<section>.automation]]` rules append in file order.
- Set `replace_base = true` inside a section to discard earlier files' static
  settings, per-source overrides, matchers, and automation rules for that section
  before applying the current file's entries.

At runtime, static settings layer in order from least specific to most specific:
`bloodmta.toml` defaults → `["default"]` → `[provider."..."]` → `["<site>"]` →
`["<domain>"]` (applying matching `.sources."<source>"` at each level), followed
by active dynamic `SetConfig` overrides.

### Supported static settings

| Setting | Type / format | Maps to |
|---|---|---|
| `mx_rollup` | `bool` (default `true`) | When `true`, domains sharing MX records roll up into one site; when `false`, the domain gets its own isolated site and dynamic overrides/suspensions stay scoped to that domain. |
| `replace_base` | `bool` (default `false`) | Replaces earlier merged settings/rules for this section when loading multiple files. |
| `connection_limit` | integer `1..=10000` | `queue.Limits.max_connections` |
| `max_connection_rate` | rate string (`"100/min"`, `"10/s"`, `"5/10s"`) | `queue.Limits.connect_rate` |
| `max_message_rate` | rate string (`"50/s"`, `"1000/h"`, `"5000/day"`) | `queue.Limits.message_rate` |
| `max_deliveries_per_connection` | integer `1..=1000000` | `SiteConfig.per_connection` |
| `enable_tls` | `"Disabled"`, `"Opportunistic"`, `"OpportunisticInsecure"`, `"Required"`, `"RequiredInsecure"`, `"Verified"` | `policy.TlsMode` (`Off`, `Opportunistic`, `Required`, `Verified`) |
| `idle_timeout` | duration (`"100ms"`..`"600s"`) | Caps outbound rate-limit connection holds at `min(10s, idle_timeout)` (`SiteConfig.idle_timeout_ms`). |
| `backoff_seconds` | integer `1..=86400` | `queue.Limits.backoff_ms` |

Unsupported or misspelled settings are rejected at startup and on reload with an
error naming the file, section, and key.

### Automation rules (`[[<section>.automation]]`)

```toml
["example.net"]
connection_limit = 10
max_deliveries_per_connection = 50

  [["example.net".automation]]
  name = "rate-limit-slowdown"
  regex = ['421 4\.7\.0 \[TS04\]', '(?i)rate[ -]?limit']
  trigger = { Threshold = [3, "5m"] }
  action = [
    { SetConfig = { name = "connection_limit", value = 1 } },
    { SetConfig = { name = "max_message_rate", value = "5/s" } },
    { SetConfig = { name = "max_deliveries_per_connection", value = 5 } },
  ]
  duration = "15m"

  [["example.net".automation]]
  name = "hard-block-suspend"
  regex = '421 4\.7\.0 temporarily deferred'
  trigger = "Immediate"
  action = "Suspend"
  duration = "30m"

  [["example.net".automation]]
  name = "spam-tenant-isolate"
  regex = '550 5\.7\.1 blocked due to reputation'
  action = "SuspendTenant"
  duration = "2 hours"
```

#### Fields

- **`regex`** *(required)* — a string or non-empty list of up to 32 patterns
  matched against the remote SMTP reply summary (reply code, enhanced status code,
  and response text). Evaluated by a bounded, linear-time Thompson NFA engine:
  - Supports literals, `.`, character classes `[...]`, `[^...]`, shorthands
    `\d/\D/\w/\W/\s/\S`, anchors `^/$`, `\A/\z/\b/\B`, groups `(...)`/`(?:...)`,
    alternation `|`, quantifiers `*`, `+`, `?`, `{m}`, `{m,}`, `{m,n}` (including
    non-greedy forms), and inline flags `(?i)`, `(?s)`, `(?m)`.
  - Guarantees linear `O(min(len, 4096) * states)` matching with zero
    catastrophic backtracking.
  - Rejects backreferences (`\1`..`\9`), lookaround assertions, patterns over
    4096 bytes, nesting over 32 levels, repeats over 200, or compiled automata
    exceeding 2048 states.
- **`trigger`** *(optional, default `"Immediate"`)*:
  - `"Immediate"` — fires on every matching reply.
  - `{ Threshold = [count, "duration"] }` or `{ Threshold = "count/period" }` —
    tracks hits in a 16-bucket sliding window per scope and fires once `count`
    matches occur within `duration`.
- **`action`** *(required)* — one action or a list of up to 8 actions:
  - `"Suspend"` — temporarily suspends delivery for `(source, site)` (or
    `(source, domain)` when `mx_rollup = false` or `was_rollup = false`), without
    affecting other sending sources or unrelated sites.
  - `"SuspendTenant"` — temporarily suspends scheduled queues matching
    `(tenant, domain)` of the triggering message. No-op when the message has no
    tenant.
  - `"SuspendCampaign"` — temporarily suspends scheduled queues matching
    `(tenant, campaign, domain)`. Falls back to `SuspendTenant` when `campaign`
    is empty; no-op when `tenant` is empty.
  - `{ SetConfig = { name = "...", value = ... } }` — temporarily overrides
    `connection_limit`, `max_connection_rate`, `max_message_rate`,
    `max_deliveries_per_connection`, `enable_tls`, or `idle_timeout` for the
    triggering `(source, site)` (or `(source, domain)`).
  - Destructive KumoMTA actions (`Bounce`, `BounceTenant`, `BounceCampaign`) are
    rejected at validation time so shaping rules never silently cancel queued
    mail.
- **`duration`** *(required)* — humantime duration between `100ms` and `24h`
  (e.g. `"30s"`, `"15m"`, `"2 hours"`, `"1h 30m"`). Once expired, overrides and
  suspensions lift automatically without restart.
- **`was_rollup`** *(optional)* — overrides whether this rule targets the
  MX-rolled-up site (`true`) or only the recipient domain (`false`). Defaults to
  the final merged `mx_rollup` of the domain/section. Domain-scoped `Suspend`
  (`was_rollup = false`) holds only that domain's queues even on a shared MX or
  `smart-host` site; domain-scoped `SetConfig` slowdowns require `mx_rollup = false`
  when multiple domains share an MX or `smart-host`.
- **`match_internal`** *(optional, default `false`)* — when `false`, only remote
  SMTP replies (`reply_code >= 200`) match; when `true`, internal transport
  errors (`reply_code == 0`) can also match.
- **`source`** *(optional)* — restricts the rule to one egress source name.
- **`name`** / **`reason`** *(optional)* — human-readable label included in
  admin inspection and structured journal events.
- **`extra_checks`** *(optional table)* — additional filters:
  - `reply_code` / `reply_codes`: SMTP reply code(s) in `200..=599`.
  - `events`: event kind(s) from `"Deferred"`, `"Bounced"`, `"Delivered"`
    (defaults to `["Deferred", "Bounced"]`; normal `250 OK` deliveries skip
    regex evaluation entirely unless a rule explicitly opts into `"Delivered"`).
  - `source` / `sources`, `tenant` / `tenants`, `campaign` / `campaigns`:
    restrict matching to specific labels.

### Overlapping rule precedence and recovery

When multiple dynamic `SetConfig` overrides are active simultaneously on the same
scope and parameter, the **more restrictive** setting wins — and dynamic
slowdowns clamp against stricter static limits so a broader rule (such as
`["default"]`) cannot relax a tighter static per-domain or per-source limit:

- Lowest `connection_limit`, `max_deliveries_per_connection`, and `idle_timeout`.
- Slowest `max_connection_rate` and `max_message_rate`.
- Most recently activated `enable_tls`.

When a shorter, stricter override expires, any longer-lived override stays in
effect until its own TTL elapses, after which baseline static limits resume.
Overlapping suspensions extend the deadline (`max(existing, new)`) and never
shorten an active hold.

## Bounded state and resource protection

To prevent hostile peers or high domain cardinality from exhausting memory or
stalling the event loop, the runtime engine enforces hard caps:

- At most 4,096 tracked threshold trigger windows (keyed in `std.SecureMap` with
  LRU eviction when full).
- At most 2,048 active dynamic overrides and 2,048 active dynamic suspensions
  (purging expired entries first, then evicting earliest-expiring entries).
- At most 128 automation rules evaluated per observed reply, and at most 4,096
  bytes scanned per SMTP reply string.
- At most 256 buffered shaping audit events per turn.

## Live reload, Admin API, logs, and metrics

### Live reload

Reload shaping files without restarting BloodMTA via either:

- `POST /api/admin/shaping/reload/v1` (with the admin Bearer token), or
- sending `SIGHUP` to the `bloodmta` process.

Files are read, parsed, and validated completely before swapping. If any file
fails validation, the reload returns HTTP `422` (`shaping_reload_failed`),
increments `bloodmta_shaping_reload_errors_total`, emits a
`shaping_reload_failed` event, and keeps the previous valid rules active.

### Inspection endpoint

`GET /api/admin/shaping/v1` (admin Bearer token) returns whether shaping is
enabled, loaded files, rule counts, reload/hit/eviction totals, and all active
dynamic overrides and suspensions with timestamps, remaining durations, scopes,
and reasons.

### Structured journal events

Shaping emits JSON-lines records on the live stdout event stream:

- `shaping_activated` — rule scope, action, target, setting/value (for
  `set_config`), `duration_ms`, `expires_ms`, and `reason`.
- `shaping_expired` — emitted when an override or suspension expires and normal
  limits resume.
- `shaping_reloaded` / `shaping_reload_failed` — emitted on HTTP or `SIGHUP`
  reloads.

### Prometheus metrics

When traffic shaping is enabled, `GET /metrics` and `GET /v1/metrics` include:

- `bloodmta_shaping_loaded_rules` (gauge)
- `bloodmta_shaping_rule_hits_total` (counter)
- `bloodmta_shaping_active_overrides` (gauge)
- `bloodmta_shaping_active_suspensions` (gauge)
- `bloodmta_shaping_trigger_entries` (gauge)
- `bloodmta_shaping_reloads_total` (counter)
- `bloodmta_shaping_reload_errors_total` (counter)
- `bloodmta_shaping_evictions_total` (counter)

## Composing with compiled `policy.Policy` layers

External binaries built with [compiled policy hooks](policy-hooks.md) can stack
TOML shaping cleanly on top of (or underneath) custom compiled operator rules:

```blood
let sh = shaping.Handle.from_files(["/etc/bloodmta/shaping.toml"])?
defer sh.release()

provide { OperatorPolicy(...), shaping.Layer(sh) } {
    let (s, _) = server.Server.start(move config, spool_dir, move engine)?
    s.use_shaping(sh.share())
    ...
}
```

See [examples/custom-policy](../examples/custom-policy/main.blood) and
[tests/traffic_shaping.py](../tests/traffic_shaping.py) for a complete runnable
example.
