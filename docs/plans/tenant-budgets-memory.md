# Per-Tenant Budgets, Global Memory Accounting & Cancel-by-Recipient (Planned)

Status: **Not started** (planning stub for KumoMTA feature parity).

## Goal

Close the remaining multi-tenant fairness, memory-safety, and targeted queue control items in `FEATURES.md`:

1. **Header-selected tenants & separate queue/connection budgets**: select tenant from trusted headers (with configurable header name/allowlist), enforcing independent per-tenant queue caps, message rates, and outbound connection budgets.
2. **Global memory accounting**: track outbound mail buffers, TLS session buffers, and in-memory queue/index structures under a strict global memory ceiling with clean backpressure (`452`/`429`) before OOM.
3. **Cancel already-queued mail by recipient**: extend queue admin controls to cancel/bounce queued messages matching a specific recipient address cleanly and durably.

## Scope & Checklist

- [ ] Header-selected tenant extraction + per-tenant queue and connection budgets.
- [ ] Global memory budget accounting across inbound, outbound, TLS, and queue structures with deterministic backpressure.
- [ ] Admin API + CLI support for cancelling queued messages by exact recipient address (durable event + webhook parity).
- [ ] Unit, stress/OOM-bound, and loopback integration tests + alternating benchmarks vs `main`.
