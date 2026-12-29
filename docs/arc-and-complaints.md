# ARC (RFC 8617), DMARC Reporting (`rua`/`ruf`), and Automated Suppression

BloodMTA supports RFC 8617 Authenticated Received Chain (ARC) verification and
sealing, RFC 7489 DMARC aggregate (`rua`) and forensic (`ruf`, RFC 6591 AFRF)
report generation, and a durable automated complaint/hard-bounce suppression
store. All three features are **off by default** and incur zero measurable
overhead when disabled.

## ARC (RFC 8617)

### Inbound ARC chain verification

When `[[inbound_auth]]` is enabled on a listener, BloodMTA automatically
verifies incoming ARC sets (`ARC-Authentication-Results`,
`ARC-Message-Signature`, and `ARC-Seal`) alongside SPF, DKIM, and DMARC:

- Enforces strict `i=1..N` instance numbering with no duplicates, gaps, or
  chains longer than 50 sets (`MAX_ARC_CHAIN = 50`).
- Validates `cv=none` at `i=1` and `cv=pass` at `i=2..N`.
- Rejects forbidden `h=` tags on `ARC-Seal` and rejects `ARC-Message-Signature`
  headers that sign `ARC-Seal`.
- Verifies the most recent `ARC-Message-Signature` (relaxed or simple
  canonicalization, body hash, `l=`, `x=`) and every `ARC-Seal` from `i=N`
  down to `i=1` (relaxed canonicalization) using OpenSSL 3 RSA-SHA256 and
  Ed25519 keys fetched via DNS TXT (`<selector>._domainkey.<domain>`).
- Emits `arc=pass|fail|none` in `Authentication-Results`, in `inbound_auth`
  JSONL events (`arc`, `arc_instance`, `arc_sealers`), and in
  `policy.MessageContext.auth` (`auth.arc`) so compiled policy layers can
  inspect the chain and honor trusted sealers.

#### Optional DMARC override for trusted ARC sealers

You can optionally configure `arc_trusted_sealers` inside `[[inbound_auth]]`:

```toml
[[inbound_auth]]
listen = "127.0.0.1:2525"
mode = "reject"
arc_trusted_sealers = ["relay.example.org"]
```

When `arc=pass`, DMARC failed with an enforcing disposition (`quarantine` or
`reject`), a sealer `k` in `arc_trusted_sealers` recorded an unambiguous
`dmarc=pass` in its `ARC-Authentication-Results` (matching `header.from` when
present), and every subsequent sealer `k..=N` is also in `arc_trusted_sealers`,
local policy overrides the DMARC disposition to `none`, records
`local_policy=arc` in `Authentication-Results`, and emits
`"dmarc_override":"arc"` on the `inbound_auth` event. Trusted sealers whose
`ARC-Authentication-Results` recorded `dmarc=fail` never override `p=reject`.

### Outbound / relay ARC sealing (`[[arc]]`)

Add one or more `[[arc]]` sections to seal forwarded or relayed SMTP messages
with RFC 8617 `ARC-Authentication-Results`, `ARC-Message-Signature`, and
`ARC-Seal` headers using RSA-SHA256 or Ed25519 private keys:

```toml
[[arc]]
listen = "127.0.0.1:2525"       # optional; omit to seal mail from all listeners
domain = "relay.example.org"
selector = "arc1"
key_file = "/etc/bloodmta/arc-ed25519.pem"
authserv_id = "mx.example.org"  # optional; defaults to hostname
seal_on_fail = true             # optional; default true
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `domain` | required | Signing domain (`d=`) for `ARC-Message-Signature` and `ARC-Seal`. |
| `selector` | required | DNS selector (`s=`) for `<selector>._domainkey.<domain>`. |
| `key_file` | required | Path to an unencrypted RSA or Ed25519 private key PEM file. |
| `listen` | all listeners | Optional listener address from top-level `listen`. |
| `authserv_id` | `hostname` | Identifier written to `ARC-Authentication-Results`. |
| `headers` | standard set | Optional header list for `ARC-Message-Signature` `h=` (`arc-seal` is forbidden). |
| `seal_on_fail` | `true` | Whether to append a `cv=fail` set when an existing complete ARC chain failed validation. |

ARC headers are prepended cleanly ahead of existing headers without altering
existing `DKIM-Signature` fields or copying/mutating the message body. Chains
already at `i=50`, chains containing an existing `cv=fail` seal (RFC 8617
section 5.1 step 2), chains containing syntactically malformed sets, or
existing chains received without `[[inbound_auth]]` enabled are left unsealed.

## DMARC `rua` / `ruf` Reporting

Enable `[dmarc_reporting]` alongside at least one enabled `[[inbound_auth]]`
listener to accumulate bounded aggregate counters and optionally write redacted
forensic AFRF reports:

```toml
[dmarc_reporting]
enabled = true
org_name = "Example Mail"
email = "dmarc-reports@example.org"
extra_contact_info = "https://example.org/dmarc"
window_seconds = 86400
max_aggregates = 10000
ruf_enabled = false
ruf_rate_limit = "10/h"
ruf_redact_headers = true
ruf_max_reports = 1000
```

- **External-domain authorization (RFC 7489 section 7.1):** `mailto:` URIs in
  the same organizational domain as the policy domain are authorized directly;
  external domains are authorized **only** when
  `<policy_domain>._report._dmarc.<target>` publishes a `v=DMARC1` TXT record.
  Unauthorized external addresses are never added to reports or amplified.
- **Aggregate (`rua`) accumulation & export:**
  - Bounded in-memory counters keyed by `(policy_domain, source_ip, disposition,
    dkim_aligned, spf_aligned, header_from, ...)` are flushed as RFC 7489 XML to
    `<spool>/dmarc-reports/aggregate/` (or `report_dir`) on window rollover,
    graceful shutdown, or `POST /api/admin/dmarc-reports/flush/v1`.
  - Every evaluated message with authorized `rua` URIs also emits a
    `dmarc_aggregate_record` JSONL event for offline daily export with
    `tools/dmarc_rpt.py` (pass `--psl` with a Mozilla Public Suffix List file
    for org-domain matching; without `--psl`, only exact domain equality skips
    `_report._dmarc` DNS verification):
    ```sh
    python3 tools/dmarc_rpt.py \
      --date 2026-12-28 \
      --organization "Example Mail" \
      --contact dmarc-reports@example.org \
      --psl /etc/bloodmta/public_suffix_list.dat \
      --output-dir /var/lib/bloodmta/dmarc-gz < events.jsonl
    ```
- **Forensic (`ruf`, AFRF `message/feedback-report`):**
  - Strictly opt-in (`ruf_enabled = true`).
  - Honors RFC 7489 `fo=` options (`0`, `1`, `d`, `s`).
  - Per-domain rate limiting (`ruf_rate_limit`, default `10/h`) and bounded disk
    file count (`ruf_max_reports`).
  - Safe mode (`ruf_redact_headers = true`, default) omits the message body and
    strips privacy-sensitive headers (`Subject`, `To`, `Cc`, `Reply-To`, custom
    `X-*` headers), retaining only authentication-relevant headers.

## Automated Complaint & Hard-Bounce Suppression

Enable `[suppression]` to maintain a crash-safe, on-disk recipient suppression
list under `<spool>/suppression/log.jsonl`:

```toml
[suppression]
enabled = true
action = "reject"                                  # "reject" or "drop"
default_ttl_seconds = 2592000                      # 30 days (0 = permanent)
max_entries = 100000
auto_suppress_complaints = true
complaint_feedback_types = ["abuse", "fraud", "opt-out"]
require_verified_complaint = true
trusted_complaint_domains = []                     # optional DMARC-passing FBL reporter allowlist
auto_suppress_bounces = true
bounce_categories = ["InvalidRecipient", "BadDomain"]
check_on_delivery = true
```

### How entries are populated

- **Verified FBL complaints:** When `[[report_receiver]]` records an ARF
  `feedback` report matching `complaint_feedback_types`, BloodMTA automatically
  suppresses the affected recipient. With `require_verified_complaint = true`
  (the default), auto-suppression requires either:
  1. a cryptographically verified AEAD `[tracking_header]` (suppressing **only**
     the exact `recipient` bound inside the authenticated tracking payload), or
  2. a DMARC-passing report from a domain listed in `trusted_complaint_domains`,
     restricted strictly to recipients whose domain aligns with the reporter's
     organizational domain.
  Arbitrary third-party DKIM/DMARC-passing domains and unbound VERP tokens
  cannot suppress unrelated recipients.
- **Hard bounces:** When `auto_suppress_bounces = true`, in-band SMTP 5xx
  bounces (and verified out-of-band DSNs) whose `[bounce_classifier]` category
  matches `bounce_categories` automatically suppress the recipient.
- **Admin API:** Operators can inspect, add, and remove entries live via
  `/api/admin/suppression/v1`. Every mutation is fsynced before acknowledging,
  surviving `SIGKILL` crashes and truncating any torn tail on restart.

### Enforcement (never silent drop)

- `action = "reject"` (default): refuses suppressed recipients with
  `550 5.7.1 Recipient suppressed` at SMTP `RCPT TO` and HTTP `403
  recipient_suppressed` at submission intake.
- `action = "drop"`: accepts intake and drops suppressed recipients without
  enqueueing or delivering them.
- `check_on_delivery = true`: also checks the suppression store right before
  outbound SMTP/HTTP delivery so already-queued mail for a newly suppressed
  recipient is retired without sending.
- Every enforcement action emits an explicit `"event": "suppressed"` JSONL
  record, forwards a `"suppressed"` event to configured webhooks, and
  increments `blodmta_suppressed_total`.

### Admin HTTP API

All endpoints require the admin bearer token (`api.admin_token_sha256`):

- `GET /api/admin/suppression/v1[?limit=100]` — list active entries.
- `GET /api/admin/suppression/v1?recipient=user@example.org` — O(1) check.
- `POST /api/admin/suppression/v1` — add/update `{"recipient":"...","reason":"...","ttl_seconds":86400}`.
- `DELETE /api/admin/suppression/v1?recipient=user@example.org` (or JSON body) — remove entry.
- `GET /api/admin/dmarc-reports/v1` — inspect DMARC reporting counters.
- `POST /api/admin/dmarc-reports/flush/v1` — flush pending DMARC aggregate XML reports.

### Prometheus metrics

When enabled, `/v1/metrics` and `/metrics` expose:

- `blodmta_arc_verified_total{status="pass|fail|none"}`
- `blodmta_dmarc_arc_overrides_total`
- `blodmta_arc_sealed_total{cv="none|pass|fail"}`
- `blodmta_dmarc_aggregate_buckets`
- `blodmta_dmarc_reports_total{kind="aggregate|forensic"}`
- `blodmta_dmarc_forensic_rate_limited_total`
- `blodmta_suppression_entries`
- `blodmta_suppressed_total{stage="smtp_intake|http_intake|delivery"}`
- `blodmta_suppression_added_total{source="fbl_complaint|hard_bounce|admin_api"}`
