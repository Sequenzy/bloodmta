# LMTP Delivery & Multi-Worker Parity (Planned)

Status: **Not started** (planning stub for KumoMTA feature parity).

## Goal

1. **LMTP delivery (RFC 2033)**: support outbound LMTP over TCP and Unix domain sockets (`LHLO`, per-recipient post-DATA status responses so partial recipient success/deferral/bounce is handled accurately per recipient).
2. **Full multi-worker parity (`workers > 1`)**: lift remaining single-worker restrictions so traffic shaping (`shaping_files`), inbound auth (`[[inbound_auth]]`), provider overrides, outbound rate limits, and live reload all work cleanly across multiple workers with shared atomic/coordinated state and linear throughput scaling.

## Scope & Checklist

- [ ] Outbound RFC 2033 LMTP client over TCP and Unix sockets with accurate per-recipient post-DATA result handling.
- [ ] Lift `workers > 1` restrictions across `pkg/shaping`, `pkg/mailauth`, outbound rate limits, and live reload with lock-free/sharded coordination.
- [ ] Unit tests, loopback LMTP integration tests (mixed 250/452/550 per-recipient replies), multi-worker scaling benchmarks, and docs.
