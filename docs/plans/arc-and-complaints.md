# ARC (RFC 8617), DMARC Reporting & Automated Complaint Suppression (Planned)

Status: **Not started** (planning stub for KumoMTA feature parity).

## Goal

Complete inbound/outbound authentication chain and feedback automation parity:

1. **ARC (RFC 8617)**: verify incoming ARC sets (`ARC-Authentication-Results`, `ARC-Message-Signature`, `ARC-Seal`) and seal forwarded/relayed messages with valid ARC chains.
2. **DMARC aggregate/forensic reporting (`rua`/`ruf`)**: aggregate inbound DMARC evaluation outcomes and export/deliver standards-compliant reports.
3. **Automated complaint handling & suppression**: optional policy-controlled automatic suppression when authenticated ARF spam complaints arrive (with TTL, audit log, and admin inspection/removal).

## Scope & Checklist

- [ ] Pure `pkg/mailauth` ARC chain verifier and signer (RFC 8617) reusing OpenSSL 3 RSA-SHA256 / Ed25519.
- [ ] Inbound DMARC `rua`/`ruf` aggregation and report export/generation.
- [ ] Configurable automated suppression on verified ARF complaints with admin API inspection/undo and durable persistence.
- [ ] Unit, adversarial header, and loopback integration tests + benchmarks (zero overhead when off).
