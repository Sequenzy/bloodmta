# Email Templates, Substitutions & Deferred Generation (Planned)

Status: **Not started** (planning stub for coordination and parallel pickup).

## Goal

Add KumoMTA-compatible HTTP injection templating, per-recipient variable substitutions, and optional deferred message generation:

1. **Template rendering & per-recipient substitutions**: accept a shared template (headers, subject, text/HTML parts, attachments) plus per-recipient substitution maps in a single HTTP injection call, rendering personalized MIME messages cleanly without copying shared payload unnecessarily.
2. **Deferred generation (optional)**: allow storing compact template + per-recipient substitution inputs when beneficial, or streaming generation cleanly under bounded memory and backpressure.

## Scope & Design Checklist

- [ ] **Template engine (`pkg/template`, `caps: []`)**:
  - [ ] Safe, bounded template syntax (matching KumoMTA / MiniJinja core subset needed for transactional & bulk substitution: variables, defaults, conditionals, loops, HTML/header escaping) with strict execution step/depth/output-size limits so hostile templates cannot hang or OOM the server.
  - [ ] Header-injection protection (reject/sanitize CRLF in substituted header values).
- [ ] **HTTP injection integration (`pkg/server`, `openapi.yaml`)**:
  - [ ] Extend HTTP submission / KumoMTA-compatible `/api/inject/v1` endpoint to accept `content` templates, `global_substitutions`, and per-recipient `substitutions` (while keeping existing raw-body submissions fast and unchanged).
  - [ ] Ensure generated messages flow through the standard signing (`dkim_sign`), policy (`on_message`), and durable spooling pipeline without weakening durability (`200`/`201` only after group commit).
  - [ ] Evaluate and document eager vs deferred body generation tradeoffs (memory, spool size, restart compatibility, DKIM signing).
- [ ] **Tests, docs & benchmarks**:
  - [ ] Pure unit tests for template syntax, escaping, malformed templates, recursion/output limits, and header injection attempts.
  - [ ] Live HTTP integration tests covering multi-recipient batch injection, per-recipient substitutions, DKIM signatures on rendered output, and restart durability.
  - [ ] Alternating benchmark vs `main` (raw submission path = zero regression; templated multi-recipient injection throughput, CPU/msg, peak RSS).
  - [ ] Update `FEATURES.md`, `API.md`, `docs/kumo-static.md`, `openapi.yaml`, and `CHANGELOG.md`.

## Dependencies

- Targets `main`. Coordinate with PR #5 (`feat/policy-hooks`) so `on_message` policy hooks see rendered headers/metadata cleanly.
