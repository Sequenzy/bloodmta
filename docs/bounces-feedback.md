# Bounce classification, VERP, and report processing

BloodMTA can classify SMTP delivery failures into structured categories, rewrite
or decode VERP return paths, insert an authenticated tracking header before DKIM
signing, and receive out-of-band bounce emails (RFC 3464 DSNs) and spam
complaint reports (RFC 5965 ARFs) directly over SMTP.

All four capabilities are **off by default** and incur no per-message cost when
not configured.

## 1. Bounce classification

Configure `[bounce_classifier]` to classify permanent refusals, temporary
deferrals, delivery expiry, internal DNS/connection failures, and incoming
out-of-band DSN diagnostics from their SMTP reply code, enhanced status code
(RFC 3463), and diagnostic text.

```toml
[bounce_classifier]
enabled = true
files = ["/etc/bloodmta/custom-bounces.toml"]
builtin_iana = true
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` (when section is present) | Turns classification on or off. |
| `files` | `[]` | Ordered list of up to 16 TOML rule files, evaluated before `builtin_iana`. First match wins. |
| `builtin_iana` | `true` | Appends BloodMTA's built-in original rule set derived from IANA SMTP enhanced status codes (see [rules/iana-bounces.toml](../rules/iana-bounces.toml)). |

### Rule file format

Each TOML rule file accepts KumoMTA-style `[rules]` regex lists and/or
structured `[[rule]]` entries. Within one file, `[[rule]]` entries run before
`[rules]`; across `files`, earlier files take precedence over later ones.

```toml
# Structured match on SMTP code, enhanced code and/or text.
[[rule]]
category = "RelayingIssues"
enhanced = "x.7.1"
contains = "relay"

# KumoMTA-compatible regex map matched case-insensitively against
# normalized "<code> <enhanced> <text>".
[rules]
InvalidRecipient = [
    '(?:^|\s)[45]\.1\.1(?:\s|$)',
]
CustomThrottle = [
    '^421.*slow down',
]
```

Standard categories in the built-in IANA rule set are `InvalidRecipient`,
`DNSFailure`, `BadConfiguration`, `Expired`, `NoAnswerFromHost`,
`PolicyRelated`, `ProtocolErrors`, `QuotaIssues`, `RelayingIssues`,
`RoutingErrors`, `SpamRelated`, `VirusRelated`, `AuthenticationFailed`,
`TooManyRecipients`, and fallback `Uncategorized`. Operators may define
arbitrary custom category names (1–64 ASCII letters, digits, `_`, or `-`).

### Bounded matching on hostile text

All regex rules compile into a bounded linear-time Thompson NFA (maximum 512
bytes per pattern, 256 NFA states per rule, 65,536 total states, quantifier
repeat limit 32, nesting depth 16). Matching uses stack-allocated bitsets with
zero backtracking, truncates hostile reply text to 2,048 bytes, and runs in
strictly linear time regardless of input.

When enabled, `bounce_classification` is added to `bounced`, `deferred`,
`expired`, `dropped`, and `oob_bounce` events. When disabled, the field is
omitted.

## 2. VERP (Variable Envelope Return Path)

Configure `[verp]` to carry a per-message identifier in the outbound envelope
sender (`MAIL FROM`) and decode it from incoming bounce recipient addresses
(`RCPT TO`).

```toml
[verp]
enabled = true
domain = "bounce.example.org"
prefix = "bounces"
separator = "+"
secret_file = "/etc/bloodmta/verp.key"
# previous_secret_file = "/etc/bloodmta/verp-old.key"
rewrite = true
preserve_client_verp = true
sender_domains = ["example.org"]
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` (when section is present) | Turns VERP rewriting/decoding on or off. |
| `domain` | required | DNS domain for VERP return paths. |
| `prefix` | `"bounces"` | Local-part prefix before `separator`. May be `""` to use the entire local-part. |
| `separator` | `"+"` | Separator between `prefix` and identifier (`"+"`, `"-"`, `"="`, or `"_"`). |
| `secret_file` | optional | Path to a secret of at least 32 bytes (trailing CR/LF trimmed). Required when `rewrite = true`. |
| `previous_secret_file` | optional | Previous secret accepted during verification for zero-downtime key rotation. |
| `rewrite` | `true` if `secret_file` is set | Rewrites outbound `MAIL FROM` to a BloodMTA-signed VERP address. Set `false` for parse-only client VERP. |
| `preserve_client_verp` | `true` | Keeps the submitting client's `MAIL FROM` unchanged when it already matches `domain` and `prefix`/`separator`. |
| `sender_domains` | `[]` (all) | Optional list of sender domains eligible for VERP rewriting. |

### Forgery protection and case-folding

- **BloodMTA-generated tokens** have the form
  `<prefix><separator>bm1.<48 lowercase base32 chars>@<domain>`, fitting within
  RFC 5321's 64-byte local-part limit. The 30-byte token carries version,
  worker ID, 64-bit spool message ID, 32-bit creation timestamp, and a 128-bit
  HMAC-SHA256 tag (verified in constant time). Because base32 is case-folded on
  decode, remote MTAs that lowercase bounce addresses do not corrupt the token.
- **Tampered or forged `bm1.` tokens** fail HMAC verification and report
  `verp_status = "invalid"`, `verp_verified = false`, without populating
  `original_id`.
- **Client-chosen VERP identifiers** (such as
  `bounces+order-42@bounce.example.org`) are preserved when
  `preserve_client_verp = true` and decoded as `verp_status = "client"`,
  `verp_verified = false`, `verp_id = "order-42"`.
- **Null senders (`<>`)** are never rewritten, so internally generated bounces
  never produce bounce loops.

## 3. Outbound tracking header (before DKIM signing)

Configure `[tracking_header]` to inject an authenticated, opaque tracking
header into outgoing mail **before DKIM signing** and decode it from returned
ARF complaints and DSN bounces.

```toml
[tracking_header]
enabled = true
header_name = "X-BloodMTA-Ref"
secret_file = "/etc/bloodmta/tracking.key"
# previous_secret_file = "/etc/bloodmta/tracking-old.key"
include_recipient = true
include_tenant = true
include_campaign = true
dkim_sign = true
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` (when section is present) | Turns tracking header injection and decoding on or off. |
| `header_name` | `"X-BloodMTA-Ref"` | RFC 5322 header name (2–64 ASCII letters, digits or `-`; reserved RFC 5322, MIME, and authentication headers are rejected). |
| `secret_file` | required | Path to a secret of at least 32 bytes. |
| `previous_secret_file` | optional | Previous secret accepted when decoding returned reports. |
| `include_recipient` | `true` | Embeds recipient mailbox for single-recipient messages. |
| `include_tenant` | `true` | Embeds queue tenant label. |
| `include_campaign` | `true` | Embeds queue campaign label. |
| `dkim_sign` | `true` | Adds `header_name` to DKIM `h=` (and oversigns it) so tampering breaks DKIM. |

- Any pre-existing client-supplied header matching `header_name` is stripped
  before BloodMTA inserts its own header and signs with DKIM.
- Values use AES-256-GCM (`v1.<base64url>`) with a synthetic IV derived via
  HMAC-SHA256 and associated data bound to `header_name`. Embedded metadata is
  both unforgeable and confidential to external relays. Per NIST SP 800-38D for
  96-bit PRF nonces, rotate `secret_file` (using `previous_secret_file`) well
  before $2^{32}$ unique messages per key.
- On SMTP and eager HTTP submissions, the generated identifier is also emitted
  as `tracking_id` on the `accepted` event. On v6 sign-on-delivery queues, the
  tracking header is injected before delivery-time DKIM signing and carries the
  exact spool message ID.

## 4. Receiving DSN bounces and ARF complaints

Configure one or more `[[report_receiver]]` sections to accept bounce emails
(RFC 3464 / RFC 6533) and feedback loop reports (RFC 5965) on dedicated
addresses or domains.

```toml
[[report_receiver]]
listen = "127.0.0.1:2525"
domains = ["bounce.example.org", "fbl.example.org"]
addresses = ["fbl@example.org"]
types = ["dsn", "arf"]
on_unparseable = "quarantine"
max_report_bytes = 2097152
max_quarantine_bytes = 67108864
max_quarantine_files = 10000
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `listen` | all listeners | Optional listener address from top-level `listen`. |
| `domains` | `[]` | DNS domains where any address is accepted as a report recipient. |
| `addresses` | `[]` | Exact email addresses accepted as report recipients. At least one of `domains` or `addresses` is required. |
| `types` | `["dsn", "arf"]` | Allowed report types (`"dsn"`, `"arf"`, or both). |
| `on_unparseable` | `"quarantine"` | Policy for unparseable mail on report addresses: `"quarantine"`, `"reject"`, or `"log_only"`. |
| `max_report_bytes` | `2097152` (2 MiB) | Maximum MIME message bytes inspected (`16384..16777216`). |
| `max_quarantine_bytes` | `67108864` (64 MiB) | Maximum total bytes retained in `<spool>/reports/quarantine/` (`65536..1073741824`). |
| `max_quarantine_files` | `10000` | Maximum quarantined `.eml` files (`1..100000`). |

### Delivery, durability, and unparseable mail

- Report recipients are accepted over SMTP without `relay_from` or SMTP AUTH
  so external mailbox providers can deliver bounces and FBL reports. Mixing
  report recipients with normal relay recipients or with recipients belonging to
  a different `[[report_receiver]]` in one SMTP transaction is refused with
  `451 4.5.3`. At most 16 report recipients are accepted per SMTP transaction
  (excess recipients are refused with `452 4.5.3`), and duplicate recipients
  are deduplicated case-insensitively.
- Parsed report events are appended to `<spool>/reports/events.log` and
  `fsync`ed **before** BloodMTA answers `250 OK`, then emitted to the live
  JSON-lines event stream and finished. Processed reports are **never relayed**
  and **never generate a bounce**.
- If writing or syncing `<spool>/reports/events.log` fails, BloodMTA rolls back
  the partial append and replies `452 4.3.1` so the sender retries. On startup,
  any torn trailing line from an earlier crash before `250 OK` is truncated
  cleanly.
- **Unparseable mail policy (`on_unparseable`):**
  - `"quarantine"` (**default**): writes the raw message atomically (`fsync` +
    rename + directory `fsync`) to `<spool>/reports/quarantine/<ms>-<seq>.eml`,
    durably logs a `report_unparseable` event, and replies `250 OK`. If
    quarantine reaches its byte/file cap or disk fails, replies `452 4.3.1`
    instead of silently dropping mail. Never relays and never sends a bounce.
  - `"reject"`: logs `report_unparseable` with `"action": "reject"` and refuses
    at SMTP `DATA` with `550 5.6.0 Unparseable report`. Because `250 OK` is
    never sent, nothing accepted is lost, and BloodMTA never sends a bounce.
  - `"log_only"`: durably logs `report_unparseable` metadata (reason, SHA-256,
    size, VERP/auth fields) without retaining the raw body, then answers
    `250 OK`.

### Untrusted report security model

- Every `oob_bounce`, `feedback`, and `report_unparseable` event carries
  `"trusted": false`. BloodMTA never automatically suppresses recipients,
  cancels queued mail, or modifies routing policy from a report.
- When `[[inbound_auth]]` is enabled on the receiving listener, SPF, DKIM, and
  DMARC run before report processing and their structured result is recorded
  under `"auth"` on the report event (`mode = "check"` records all results;
  `mode = "reject"` rejects DMARC `p=reject` failures with `550 5.7.1`).
- MIME parsing enforces strict bounds: maximum MIME nesting depth 4, 16 parts
  per multipart container, 64 KiB header blocks, 256 header fields, 4 KiB
  unfolded field values, 64 KiB decoded machine part, 64 KiB returned header
  scan, 100 recipients per report, and 32,768 scanned lines.

## Event schemas

New JSON-lines event types emitted to stdout and `<spool>/reports/events.log`:

- **`oob_bounce`** (one per DSN recipient block): `ms`, `event`, `trusted`
  (`false`), `to`, `from`, `client_ip`, `recipient`, optional
  `original_recipient`, `action`, `status`, optional `bounce_classification`,
  `diagnostic_code`, `reporting_mta`, `remote_mta`, `original_envelope_id`,
  `original_message_id`, `arrival_date`, `last_attempt_date`, `final_log_id`,
  optional VERP fields (`verp_status`, `verp_verified`, `verp_id`,
  `original_id`, `original_worker`), optional tracking fields
  (`tracking_status`, `tracking_verified`, `tracking`), optional `auth`, and
  `sha256`.
- **`feedback`** (one per ARF report): `ms`, `event`, `trusted` (`false`),
  `to`, `from`, `client_ip`, `feedback_type`, `user_agent`, `version`,
  `incidents`, optional `original_mail_from`, `original_rcpt_to` (array),
  `original_envelope_id`, `original_message_id`, `original_from`,
  `original_to`, `reporting_mta`, `source_ip`, `arrival_date`,
  `reported_auth_results`, optional `reported_domains` / `reported_uris`,
  optional VERP fields, optional tracking fields, optional `auth`, and
  `sha256`.
- **`report_unparseable`**: `ms`, `event`, `trusted` (`false`), `to`, `from`,
  `client_ip`, `reason`, `action` (`"quarantine"`, `"reject"`, or
  `"log_only"`), `size`, `sha256`, optional `quarantine_file`, optional VERP
  fields, and optional `auth`.

Existing events updated only when the corresponding feature is enabled:

- `bounced`, `deferred`, `expired`, `dropped`: add `"bounce_classification"`.
- `accepted`: adds `"tracking_id"` when `[tracking_header]` generates an eager
  tracking ID.

## Spool compatibility and limitations

- **Existing spools:** no changes to the spool or journal binary segment layout
  (`v1`–`v9`). Existing spools open without migration. Report intake stores its
  durable log and quarantine under `<spool>/reports/` only when
  `[[report_receiver]]` is configured. Retained `v8`/`v9` journals accept and
  export optional `bounce_classification` inside existing decision JSON records.
- **Limitations:** `[[report_receiver]]` requires single-worker mode
  (`workers = 1`), matching `[[inbound_auth]]` and `[api]`. Bounce
  classification, VERP rewriting, and tracking headers work in both
  single-worker and multi-worker modes.
