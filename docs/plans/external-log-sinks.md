# External Log Sinks: Kafka, AMQP & NATS (Planned)

Status: **Not started** (planning stub for KumoMTA feature parity).

## Goal

Extend BloodMTA's durable event delivery pipeline (built in `pkg/webhook`) with native streaming log sinks matching KumoMTA:

1. **Kafka** producer sink (batched, compressed, TLS/SASL auth, partition keying by message/tenant/domain, durable watermark progression).
2. **AMQP 0-9-1** publisher sink (exchange/routing key, publisher confirms, TLS/auth, durable watermark progression).
3. **NATS / JetStream** publisher sink (subject routing, acks, TLS/auth/NKey, durable watermark progression).

## Scope & Checklist

- [ ] Factor shared durable event cursor/batching sink abstraction alongside `[[webhook]]` with zero hot-path overhead when unconfigured.
- [ ] Implement non-blocking Kafka, AMQP, and NATS clients with bounded queues, backoff retries, and Prometheus metrics.
- [ ] Integration tests against loopback protocol stubs/containers (including outage/recovery without losing committed events) and benchmarks.
