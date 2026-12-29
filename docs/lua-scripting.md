# Optional Lua Policy Scripting

BloodMTA embeds a self-contained, sandboxed Lua 5.4 runtime (`pkg/lua`,
vendoring standard MIT-licensed Lua 5.4.7 with zero external system libraries)
as an opt-in layer over [`pkg/policy`](policy-hooks.md).

- **Zero overhead when disabled:** when neither `[lua]` nor `policy_script` is
  configured, BloodMTA keeps `policy.Default` (or `shaping.Layer` alone if
  `shaping_files` is configured). No Lua VMs are created, no hook context
  structs are built, and no extra allocations happen on the hot path.
- **Selective hook activation:** when Lua is enabled, BloodMTA inspects the
  exact events registered via `kumo.on(...)` and only sets those bits in
  `policy.Active`. Unregistered hook points stay on the stock fast path.
- **Bounded sandboxed execution:** every Lua VM uses a custom bounded allocator
  (`max_memory_bytes`), per-call bytecode instruction limits (`max_instructions`),
  wall-clock execution deadlines (`timeout_ms`), text-only chunk loading (no raw
  bytecode), and a safe default stdlib (`os.execute`, `os.exit`, `os.getenv`,
  `os.remove`, `os.rename`, `io`, `debug`, `package`, `dofile`, `loadfile`, and
  `load` disabled unless explicitly opted in).
- **Composable with traffic shaping:** `[lua]` composes cleanly with
  `shaping_files` (`policy.Default` -> `lua.Layer` -> `shaping.Layer`).

## Configuration

Enable Lua policy scripting in single-worker mode using either the shorthand
`policy_script` key or a `[lua]` section:

```toml
# Shorthand (uses all sandbox defaults):
policy_script = "/etc/bloodmta/policy.lua"
```

```toml
# Full configuration:
[lua]
script = "/etc/bloodmta/policy.lua"
max_instructions = 1000000     # per-call instruction cap (1,000..100,000,000)
max_memory_bytes = 16777216    # per-VM heap cap in bytes (256 KiB..512 MiB)
timeout_ms = 250               # per-call wall-clock timeout in ms (1..30,000)
pool_size = 4                  # pooled VMs for concurrent async hooks (1..32)
async_inbound = true           # offload on_rcpt/on_message to policy workers
message_body = false           # expose raw MIME bytes via msg:get_data()
allow_unsafe_stdlib = false    # opt-in to io, debug, package, full os, load
on_error = "tempfail"          # "tempfail" (451/503, default) or "accept"
```

`bloodmta check CONFIG` loads and executes the Lua script in a temporary
sandboxed VM to catch syntax errors, top-level runtime errors, or limit
violations before startup.

## KumoMTA-Compatible Event Hooks

Scripts can use the global `kumo` table or `local kumo = require 'kumo'`.

| KumoMTA Event | BloodMTA Hook | Behavior |
|---|---|---|
| `smtp_server_get_dynamic_parameters`, `smtp_server_rcpt_to` | `on_rcpt` | Allow, reject via `kumo.reject(code, msg)` or `return false`, or attach metadata / `pool` / `routing_domain` via `conn_meta:set_meta(k, v)` (carried into `on_message`). |
| `smtp_server_message_received`, `http_message_generated` | `on_message` | Inspect/edit headers (`prepend_header`, `set_header`, `remove_header`), durable metadata (`get_meta`/`set_meta`), `set_scheduling_header`, `sender()`, `recipient()`, `recipient_list()`, `routing_domain`, `pool`, `tenant`, `campaign`, `get_data()` (when `message_body = true`), or reject via `kumo.reject(code, msg)`. |
| `get_queue_config` | `queue_config` | Return `kumo.make_queue_config { egress_pool, routing_domain, protocol = { http_delivery = { routing_domain = "..." } }, retry_interval, max_retry_interval, max_age, suspended, shared_throttle }`. |
| `get_egress_source` | `select_source` | Return a configured source name string, `kumo.make_egress_source { name = "..." }`, or `nil` for weighted pool default. |
| `get_egress_path_config` | `site_config` | Return `kumo.make_egress_path { connection_limit, max_message_rate, max_connection_rate, max_deliveries_per_connection, enable_tls, ehlo_domain, idle_timeout, mx_rollup, suspended, shared_limits }`. Re-evaluated at runtime without restart. |
| `dkim_sign` | `dkim_sign` | Return `nil` for default setups, `false`/`{}` to skip signing, or `{ domain, selector, headers, oversign }` (or an array of setups) matching configured `[[dkim]]` keys. |
| `should_enqueue_log_record` | `observe_log` | Inspect `msg:log_record()` (`type`, `response.code`, `source`, `site`, `tenant`, `campaign`, `domain`, `provider`), enrich emitted JSONL `meta` via `msg:set_meta(k, v)`, or suppress the log record via `return false` or `kumo.reject(...)` (`Damaged` and `DiskTrouble` faults are never suppressed). |
| `on_reload` | `on_reload` | Validate candidate reload context (`epoch`, `trigger`, `ms`, `config_path`, `sources`, `pools`, `dkim_setups`). Returning `false` or calling `kumo.reject(...)` rolls back the entire reload cleanly. |

## Built-in Helpers

- `kumo.on(event_name, callback)` — register one or more handlers for an event.
- `kumo.reject(code, message)` — abort the active hook with an SMTP status code
  (clamped to `400..=599`) and optional leading enhanced status code
  (e.g. `kumo.reject(550, "5.7.25 Blocked")`). On HTTP submissions, `4xx` maps to
  HTTP `503` (`retryable: true`) and `5xx` maps to HTTP `422` (`retryable: false`).
- `kumo.log_info(...)`, `kumo.log_warn(...)`, `kumo.log_error(...)` — emit
  bounded diagnostics to stderr (standard `print(...)` is also redirected to
  `kumo.log_info` so scripts never corrupt BloodMTA's JSON-lines event log on
  stdout).
- `kumo.json_encode(value)` / `kumo.json_decode(str)` — strict RFC 8259 JSON
  encoding and decoding with cycle and nesting depth protection (max depth 64).
- `kumo.time()` / `kumo.time.now()` / `kumo.time.now_ms()` / `kumo.time.utc_now()` —
  wall-clock Unix timestamps and ISO-8601 UTC strings.
- `kumo.make_queue_config(tbl)`, `kumo.make_egress_path(tbl)`,
  `kumo.make_egress_source(tbl)` — KumoMTA-compatible config table constructors.

## Example Script

```lua
local kumo = require 'kumo'

kumo.on('smtp_server_rcpt_to', function(rcpt, conn_meta)
  if rcpt == 'blocked@example.net' then
    kumo.reject(550, '5.7.25 Recipient blocked by policy')
  end
  if conn_meta:get_meta('client_ip') == '192.0.2.10' then
    conn_meta:set_meta('pool', 'vip')
  end
end)

kumo.on('smtp_server_message_received', function(msg)
  msg:prepend_header('X-Policy-Engine', 'bloodmta-lua')
  msg:set_meta('sender_domain', msg:sender().domain)
  msg:set_scheduling_header('X-Scheduling')
end)

kumo.on('get_queue_config', function(domain, tenant, campaign)
  if campaign == 'transactional' then
    return kumo.make_queue_config {
      egress_pool = 'vip',
      retry_interval = '30s',
      max_retry_interval = '5m',
      max_age = '4h',
    }
  end
end)

kumo.on('get_egress_path_config', function(domain, source, site)
  return kumo.make_egress_path {
    connection_limit = 8,
    max_message_rate = '100/min',
    max_deliveries_per_connection = 50,
    enable_tls = 'Opportunistic',
    ehlo_domain = 'mail.example.org',
  }
end)
```

## Sandboxing, Isolation, and Live Reload

- **Runaway script isolation:** `pcall`, `xpcall`, `coroutine.create`,
  `coroutine.resume`, `coroutine.wrap`, and `coroutine.close` are wrapped so
  user scripts cannot bypass instruction/timeout budgets or catch/swallow
  instruction-limit, wall-clock timeout, or OOM aborts. `__gc` table finalizers
  are disallowed in sandbox mode and bounded during GC and VM teardown.
  `kumo.json_encode` and hook result serialization enforce both instruction and
  wall-clock budgets even on large or sparse table graphs. Note that Lua 5.4's
  standard C pattern-matching functions (`string.find`, `string.match`,
  `string.gsub`) execute inside C without bytecode hook checkpoints, so scripts
  should avoid catastrophic backtracking patterns on untrusted input. A runaway
  script fails closed with `451` (SMTP) or `503` (HTTP) by default (or
  accepts if `on_error = "accept"`). Any VM that hits `max_memory_bytes` is
  marked poisoned, discarded, and replaced with a fresh VM on the next call.
  With `async_inbound = true` (the default), inbound hooks run on background
  policy workers so a slow or runaway hook never stalls concurrent connections.
  (Note: background policy workers are spawned at startup when `async_inbound`
  is enabled and `on_rcpt` or `on_message` is registered; if a script initially
  registers neither and adds one via hot reload, those hooks run inline until
  restart.)
- **VM pool state isolation:** when `pool_size > 1` (default `4`), pooled VMs
  are independent Lua states and do not share Lua globals or upvalues across
  concurrent workers. Scripts that keep mutable Lua globals shared across hooks
  should set `pool_size = 1`, or use TOML [`shaping_files`](traffic-shaping.md)
  for shared cross-hook traffic shaping.
- **Zero-downtime live reload with rollback:** triggering
  `POST /api/admin/reload/v1` or `SIGHUP` reads and evaluates the updated Lua
  file in a fresh candidate VM before swapping anything. If the file cannot be
  read, has a syntax error, fails at top level, hits sandbox limits, or rejects
  in `on_reload`, BloodMTA destroys the candidate VM, returns HTTP `422`
  (`lua_reload_failed` or `policy_rejected`), and keeps serving traffic with the
  previous VM pool untouched. Enabling/disabling `[lua]`, changing
  `async_inbound`, or changing `allow_unsafe_stdlib` requires a restart. Custom
  compiled binaries stacking outer `policy.Policy` layers above `lua.Layer`
  should drive 2-phase reload via `Handle.stage_reload`, `commit_staged_reload`,
  and `abort_staged_reload` for coordinated multi-layer rollback.
