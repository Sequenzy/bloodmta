# HashiCorp Vault Secrets Integration (Planned)

Status: **Not started** (planning stub for KumoMTA feature parity).

## Goal

Allow BloodMTA operators to load sensitive credentials (DKIM private keys, SMTP AUTH secrets, API tokens, webhook/HTTP-delivery secrets, TLS private keys) from HashiCorp Vault (KV v1/v2) instead of static local files, with safe in-memory caching, lease renewal, live reload integration, and zero plaintext secret logging.

## Scope & Checklist

- [ ] Vault HTTP/TLS client supporting AppRole / token / Kubernetes auth, KV v1/v2 reads, strict timeouts, and CA verification.
- [ ] Unified secret-source config (`file`, `env`, `vault`) usable for DKIM keys, TLS keys, webhook secrets, and tokens.
- [ ] Safe lease refresh + rollback on Vault outage (retain valid cached keys while alerting via metrics/events) and explicit memory zeroization.
- [ ] Unit tests + loopback mock-Vault integration tests (including key rotation and Vault outage resilience).
