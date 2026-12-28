# Outbound Transport Security: MTA-STS, TLS-RPT, and DANE (Planned)

Status: **Not started** (planning stub for coordination and parallel pickup).

## Goal

Add standards-compliant outbound TLS policy enforcement and reporting matching KumoMTA's transport security capabilities:

1. **MTA-STS (RFC 8461)**: discover `_mta-sts.<domain>` TXT records, fetch and cache `https://mta-sts.<domain>/.well-known/mta-sts.txt`, enforce MX hostname matching and valid TLS certificates in `enforce` mode, and record failures in `testing` mode.
2. **DANE for SMTP (RFC 7672 / RFC 6698)**: DNSSEC-validated MX/TLSA lookup and certificate/SPKI matching (`DANE-EE`, `DANE-TA`, selectors `0`/`1`, matching types `0`/`1`/`2`), taking precedence over MTA-STS when valid TLSA records exist.
3. **TLS-RPT (RFC 8460)**: structured per-domain/policy TLS success and failure aggregation and periodic report generation/export.

## Scope & Design Checklist

- [ ] **MTA-STS (`pkg/mtasts` or `pkg/tls_policy`)**:
  - [ ] DNS TXT lookup (`_mta-sts.<domain>`) with policy `id` change detection via `pkg/dns`.
  - [ ] Bounded HTTPS policy fetcher (`https://mta-sts.<domain>/.well-known/mta-sts.txt`, no insecure redirects, strict size and timeout limits, SSRF/loopback guardrails).
  - [ ] Strict policy parser (`version`, `mode`, `mx` patterns, `max_age`) and bounded disk/memory policy cache honoring `max_age` and refresh intervals.
  - [ ] Outbound enforcement in `pkg/mta`/`pkg/server` (`enforce`, `testing`, `none`; defer with clear reason when strict TLS/MX match fails).
- [ ] **DANE + DNSSEC (`pkg/dns`, `pkg/ossl`, `pkg/mta`)**:
  - [ ] DNSSEC AD-flag / validated resolver support (and clear config for trusting a local validating resolver vs strict validation) plus `TLSA` RR wire decoding in `pkg/dns`.
  - [ ] `TLSA` verification against peer certificate chain / SPKI via `pkg/ossl` (`DANE-EE` / `DANE-TA`, full cert & SPKI, exact / SHA-256 / SHA-512).
  - [ ] Correct RFC 7672 fallback and precedence rules (DANE over MTA-STS; DNSSEC bogus -> defer).
- [ ] **TLS-RPT (RFC 8460)**:
  - [ ] Collect per-policy success and categorized failure counts (certificate expired/untrusted, STS policy fetch/invalid, TLSA invalid, STARTTLS unsupported).
  - [ ] Emit structured TLS-RPT events and support periodic report generation/delivery (`_smtp._tls.<domain>`).
- [ ] **Tests, docs & benchmarks**:
  - [ ] Pure parser/matcher unit tests (including hostile policy files, wildcard MX patterns, malformed TLSA records, and cache expiry).
  - [ ] Loopback integration tests with synthetic DNS, HTTPS MTA-STS endpoint, and TLS SMTP sinks (valid, mismatched cert, downgraded STARTTLS, DANE match/mismatch).
  - [ ] Alternating benchmark vs `main` (off = zero measurable overhead; on with warm policy cache).
  - [ ] Update `FEATURES.md`, `ARCHITECTURE.md`, `docs/configuration.md`, and `CHANGELOG.md`.

## Dependencies

- Independent of other feature branches (targets `main`). Should coordinate with `pkg/dns` changes from PR #2 (`feat/inbound-auth`) and outbound config/policy hooks from PR #5 (`feat/policy-hooks`) once merged.
