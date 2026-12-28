# Optional Lua Policy Scripting (Planned)

Status: **Not started** (planning stub for KumoMTA feature parity).

## Goal

Provide an optional embedded Lua runtime layered on `pkg/policy` so existing KumoMTA operators can run Lua policy scripts with familiar event/helper ergonomics, while preserving **zero measurable overhead** when Lua is disabled (compiled Blood `policy.Policy` layers remain the fastest path).

## Scope & Checklist

- [ ] Embed Lua runtime behind an opt-in config/layer (`policy_lua`) with zero hot-path cost when unconfigured.
- [ ] Map BloodMTA's `pkg/policy` hooks (`on_rcpt`, `on_message`, `queue_config`, `select_source`, `site_config`, `dkim_sign`, `observe_log`, `on_reload`) onto KumoMTA-compatible Lua event handlers.
- [ ] Run blocking Lua hooks on bounded worker pools with strict instruction/memory/timeout limits so hostile or slow scripts cannot stall or OOM the MTA.
- [ ] Support hot-reload of Lua policy files with validation and rollback.
- [ ] Add unit tests, sandbox/timeout tests, loopback integration tests, and alternating benchmarks (Lua off = zero regression; Lua on vs KumoMTA).
