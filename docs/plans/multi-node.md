# Multi-Node Coordination (Planned)

Status: **Not started** (planning stub for coordination and parallel pickup).

## Goal

Enable multiple BloodMTA nodes to operate as a coordinated cluster with KumoMTA-equivalent multi-node primitives:

1. **Shared rate limits (Redis-backed throttles)** across nodes for per-source, per-site, per-tenant, and per-campaign message/connection rates without stalling the hot delivery loop.
2. **Moving and rebalancing queued mail between nodes** (node drain, planned maintenance, failover, and queue transfer) while preserving the core durability promise (no acknowledged message silently lost; no unnecessary duplicates).

## Scope & Design Checklist

- [ ] **Shared throttles (Redis)**:
  - [ ] Non-blocking Redis client / worker integration (`pkg/throttle` or `pkg/cluster`) with bounded memory, connection pooling, and TLS/auth support.
  - [ ] Local token-bucket / lease batching so per-message checks do not pay a network round-trip on every send.
  - [ ] Explicit degraded-mode policy when Redis is unreachable (configurable fail-local fallback vs strict hold, surfaced via metrics and health checks).
  - [ ] Compatible configuration surface with KumoMTA's shared throttle concepts and PR #5's compiled `pkg/policy` hooks.
- [ ] **Moving queues between nodes**:
  - [ ] Safe handoff protocol (authenticated TLS transfer or peer SMTP/HTTP injection with durable confirmation on destination before removing from source spool).
  - [ ] Node drain / transfer admin API (`POST /api/admin/...`) with queue filters (domain, tenant, campaign, routing domain) and progress/cancellation status.
  - [ ] Preserve durable message metadata (`mail.Envelope.meta`, `pool`, retry count, expiry deadline, idempotency/receipt semantics) across transfers.
- [ ] **Observability, tests & benchmarks**:
  - [ ] Prometheus metrics for shared throttle leases, Redis latency/errors, fallback events, and transferred/in-flight messages.
  - [ ] Crash and SIGKILL tests proving no message loss during mid-transfer restarts on either source or destination node.
  - [ ] Multi-node loopback integration tests (including Redis outage/recovery and node drain).
  - [ ] Benchmark comparison against `main` (feature disabled = zero measurable regression; feature enabled with local Redis).
  - [ ] Update `FEATURES.md`, `ARCHITECTURE.md`, `docs/configuration.md`, `openapi.yaml`, and `CHANGELOG.md`.

## Dependencies

- Coordinates cleanly with PR #3 (`feat/queue-controls`), PR #5 (`feat/policy-hooks`), and `feat/traffic-shaping` once merged.
