# Email Templates, Substitutions & Deferred Generation

BloodMTA supports bounded MiniJinja-compatible email templating, per-recipient
substitutions, structured MIME building, and crash-safe deferred body generation
directly on the native HTTP listener (`POST /v1/submissions`, `POST /v1/validate`,
and `POST /api/inject/v1`).

All examples use synthetic loopback mail (`example.org`, `example.test`).

## Enable

Add `templates = true` under `[api]` in `bloodmta.toml` and restart. When
`journal_receipts = true` is also enabled, `POST /api/inject/v1` accepts both
`Static` and `Jinja` dialects without needing the external Python adapter.

```toml
[api]
port = 8000
username = "demo"
sender_domains = ["example.org"]
token_sha256 = "<64-hex-sha256>"
journal_receipts = true
templates = true
```

`GET /v1/capabilities` advertises `"templates": true` when enabled. Plain ASCII
raw MIME strings and simple `{"subject", "text"}` submissions without template
fields stay on the single-pass fast path, and legacy Unicode raw/simple-text
submissions keep their exact existing single-body behavior (`undisclosed-recipients:;`
and configured `max_message`).

## Template engine (`pkg/template`)

`pkg/template` is a pure library (`caps: []`) with no I/O, clock, or network
access. Templates are compiled once per batch into a flat bounded AST and
evaluated per recipient.

### Supported syntax

- **Output**: `{{ expr }}`, with optional whitespace trimming `{{- expr -}}`.
- **Variables & lookups**: identifiers (`[A-Za-z_][A-Za-z0-9_]*`, max 64 bytes,
  no leading `__`), dotted attribute access (`user.name`, `items.0`), and
  bracket indexing (`user["tier"]`, `items[0]`).
- **Literals & operators**: strings, integers, booleans, `none`/`null`,
  `or`, `and`, `not`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `in`, `not in`, `~`
  (concatenation), ternary `a if cond else b`, and tests `is defined`,
  `is undefined`, `is none`, `is true`, `is false` (with `is not ...`).
- **Conditionals**: `{% if ... %} ... {% elif ... %} ... {% else %} ... {% endif %}`.
- **Loops**: `{% for item in list %} ... {% else %} ... {% endfor %}` and
  `{% for k, v in obj %}` with `loop.index`, `loop.index0`, `loop.first`,
  `loop.last`, and `loop.length`.
- **Local bindings, comments & raw blocks**: `{% set x = expr %}`, `{# ... #}`,
  `{% raw %}...{% endraw %}`, and whitespace trimming (`{%-`, `-%}`, `{#-`, `-#}`).
- **Safe filters**: `default` / `d` (including `default("fb", true)` for falsy
  fallback), `escape` / `e`, `safe`, `upper`, `lower`, `trim`, `length` / `count`,
  `first`, `last`, `replace(old, new)`, `urlencode`, and `join(sep)`.

### Escaping & header-injection protection

- **HTML parts** (`html_body`, `amp_html_body`): auto-escaped with the six
  MiniJinja `HtmlEscape` entities (`&`, `<`, `>`, `"`, `'`, `/`) unless marked
  with `| safe`.
- **Plain text parts** (`text_body`, simple `text`, raw MIME body): unescaped
  UTF-8 with LF normalized to CRLF and bare CR / NUL rejected.
- **Header fields** (`subject`, `from.name`, `reply_to.name`, custom `headers`,
  and substituted expressions inside the header section of a raw MIME template):
  strictly reject `\r`, `\n`, `\0`, `0x7f`, and ASCII control bytes `< 0x20`
  with HTTP `422` (`{"code":"header_injection","field":"content","retryable":false}`).
  Non-ASCII or special display names, subjects, and unstructured custom headers
  are RFC 2047 UTF-8 Base64 encoded. Reserved routing/MIME/auth headers
  (`From`, `To`, `Cc`, `Bcc`, `Resent-*`, `Date`, `Message-ID`, `MIME-Version`,
  `Content-*`, `Received`, `DKIM-Signature`, `Return-Path`) are rejected in the
  structured `headers` map.

### Resource limits

Every compilation and render runs under strict hard caps so hostile templates
cannot hang or OOM the server:

| Limit | Default | Error code |
|---|---|---|
| Source size | 256 KiB | `template_limit` |
| AST nodes | 2,048 | `template_limit` |
| Parse & evaluation nesting depth | 16 | `template_limit` |
| Evaluation steps per template field per recipient | 10,000 | `template_limit` |
| Total loop iterations per template field per recipient | 1,000 | `template_limit` |
| Rendered output size | `min(max_message, 1 MiB)` | `template_limit` |
| Substitution map depth / keys / nodes / bytes | 8 / 128 / 1,024 / 64 KiB | `template_limit` / `invalid_schema` |
| Attachments / custom headers | 16 / 32 | `invalid_schema` |

## Variable lookup precedence

For each recipient, template variables resolve in this order (later wins):

1. Top-level `global_substitutions` (or `substitutions` on `/api/inject/v1`).
2. Recipient built-ins: `email`, `name` (when supplied and non-empty), and
   `to_header` (`<email>` or `"Name" <email>`).
3. Per-recipient `substitutions`.

Overriding `email`, `name`, or `to_header` in `substitutions` changes template
output only; it never alters the SMTP envelope recipient or the generated `To`
header on structured or simple-text messages (in a raw MIME template, `To:`
comes from the template itself).

On `/api/inject/v1`, recipient `metadata` keys `tracking_id` and
`bounce_classification` are reserved for system-generated event metadata and
are rejected with `422 invalid_schema`.

## Request examples

### Native `POST /v1/submissions` (and `POST /v1/validate`)

```json
{
  "envelope_sender": "news@example.org",
  "global_substitutions": {
    "brand": "Example Dispatch",
    "items": ["alpha", "beta"]
  },
  "recipients": [
    {
      "email": "alice@example.test",
      "name": "Alice",
      "substitutions": {"code": "A1", "vip": true}
    },
    {
      "email": "bob@example.test",
      "substitutions": {"code": "B2", "vip": false}
    }
  ],
  "content": {
    "from": {"email": "news@example.org", "name": "{{ brand }}"},
    "reply_to": {"email": "help@example.org", "name": "Support"},
    "subject": "Welcome {{ name | default('Friend') }}",
    "text_body": "Hi {{ name | default('Friend') }} ({{ code }}).",
    "html_body": "<p>Hi <b>{{ name | default('Friend') }}</b> ({{ code }}).</p>",
    "headers": {
      "X-Campaign": "welcome",
      "List-Unsubscribe": "<https://example.org/unsub?u={{ email | urlencode }}>"
    },
    "attachments": [
      {
        "content_type": "text/plain",
        "file_name": "welcome.txt",
        "data": "V2VsY29tZSEK",
        "base64": true
      }
    ]
  }
}
```

### KumoMTA-compatible `POST /api/inject/v1`

```json
{
  "template_dialect": "Jinja",
  "envelope_sender": "news@example.org",
  "substitutions": {"edition": "Issue 42"},
  "recipients": [
    {"email": "alice@example.test", "name": "Alice", "substitutions": {"token": "T1"}},
    {"email": "bob@example.test", "name": "Bob", "substitutions": {"token": "T2"}}
  ],
  "content": {
    "from": {"email": "news@example.org", "name": "Example Dispatch"},
    "subject": "{{ edition }} for {{ name }}",
    "text_body": "Hi {{ name }}, token={{ token }}.",
    "html_body": "<p>Hi <b>{{ name }}</b>, token={{ token }}.</p>"
  },
  "deferred_generation": true
}
```

## Eager vs deferred body generation

Both modes preserve BloodMTA's durability guarantee: HTTP `200`/`201` is
returned **only after** durable storage (`fsync`). On journal spools
(`journal_receipts = true`), the receipt marker and all recipient records commit
in one atomic group commit; on file-backed receipt spools (`/v1/submissions`),
the standard durable pending-intent -> queue-commit -> completed-receipt protocol
applies (`deferred_spool` must remain `false`).

### Eager generation (`deferred_generation: false`, default)

At HTTP admission, BloodMTA compiles the template once, renders every recipient
into a complete CRLF MIME message, validates headers and sizes, runs
`pkg/policy` `on_message` on each rendered message, inserts `Date`, `Message-ID`,
and any configured tracking header, computes DKIM signatures (including
`dkim_sign` policy hook), and stages all rendered messages atomically under one
durable receipt.

- **Best for**: transactional mail, batches where `on_message` needs to reject
  synchronously with HTTP `422` or override `tenant`/`campaign`/`pool` based on
  rendered content, and immediate end-to-end validation.
- **Tradeoffs**: CPU for rendering and DKIM signing runs before the HTTP reply,
  and each recipient stores its full rendered MIME body in the spool.

### Deferred generation (`deferred_generation: true`)

At HTTP admission, BloodMTA compiles and validates the template syntax, checks
sender/recipient suppression and quotas, **pre-validates all header templates
for CRLF injection** across every recipient, and stages compact `BLODTPL1`
records under one atomic durable receipt:

- Each recipient record stores its own `Envelope` (with `deferred_trace_bytes`
  and a pinned `Signing` policy fingerprint whenever DKIM applies, regardless of
  whether `sign_on_delivery` is enabled), `Received` trace header, and small
  per-recipient substitution prefix. Changing or removing matching DKIM keys
  before a restart causes startup to refuse the incompatible configuration until
  the required signing setup is restored.
- All recipients in the batch share one canonical template suffix (including
  the acceptance hostname so generated `Message-ID` values stay immutable across
  restarts). Whenever the shared template payload (including HTML and
  attachments) is at least 16 KiB and each recipient's encoded envelope and
  prefix fit in 65,535 bytes, the spool's backward-reference deduplication
  automatically stores the shared template **once** on disk across all 1–100
  recipients.
- On `/api/inject/v1`, `deferred_generation: true` returns KumoMTA's
  `{"success_count": 0, "fail_count": 0, "failed_recipients": [], "errors": []}`
  only after the durable fsync completes. On `/v1/submissions`, it returns
  HTTP `201` with the receipt and assigned `message_ids`.
- `POST /v1/validate` always eagerly renders and tests DKIM for all recipients
  even when `deferred_generation: true` is set.
- **Crash, restart & rollback durability**: all deferred records are checksummed
  in the spool, recovered after `SIGKILL`, and replayable via their receipt key.
  Each deferred envelope persists the acceptance-time `max_message` ceiling, so
  lowering `max_message` below queued deferred mail refuses startup safely until
  the previous limit is restored. Before the first deferred record is staged,
  BloodMTA durably writes `LOCK/deferred-v1` inside the spool lock directory so
  older binaries that do not understand deferred envelopes fail closed on open
  instead of quarantining acknowledged mail. To roll back to a pre-template
  binary, drain all live messages first (`blodmta_queued_messages == 0`):
  - **Non-retained spools (`v2`, `v5`–`v7`, `v12`–`v14`)**: start from a clean
    spool, or remove `LOCK/deferred-v1` only once no deferred segments remain.
  - **Reclaimable retained event journals (`v10`, `v11`, `v15`, `v16`)**: even
    after `blodmta_queued_messages == 0`, retained segments can still hold
    historical deferred envelopes that older binaries cannot decode during
    event projection; export needed history and wait for retained segments to
    reclaim past the last deferred segment, then stop the writer and remove
    `LOCK/deferred-v1` before starting a pre-template binary (or start a fresh
    spool).
  - **Legacy non-reclaimable retained event journals (`v8`, `v9`)**: retained
    history is never reclaimed, so rolling back after writing deferred records
    requires exporting needed history and starting a fresh spool.
- **Delivery materialization & DKIM**: when the scheduler pops a deferred
  message for delivery, it materializes the MIME body from `BLODTPL1` (on the
  background delivery worker pool whenever `sign_on_delivery = true` or
  `async_inbound = true` with an active `on_message` hook, or inline otherwise),
  adds deterministic `Date` (from `envelope.received`), enforces the persisted
  `max_message` ceiling, runs `on_message` header edits, rejections, and metadata
  updates for `dkim_sign` if active (presenting the same pre-tracking,
  pre-generated-`Message-ID` headers to `dkim_sign` as eager mode), inserts any
  configured tracking header and deterministic `Message-ID` (using the persisted
  acceptance hostname), computes DKIM signatures over the complete materialized
  message, and transmits over SMTP. Permanent template, policy (`5xx`), size, or
  DKIM header/identity errors close the recipient permanently (`5.6.0`) instead
  of retrying indefinitely, while transient signer/key failures defer with
  `4.3.0`.
- **Tradeoffs**: lowers HTTP submission latency and dramatically shrinks spool
  writes for large multi-recipient HTML/attachment batches, while deferring
  body rendering, `on_message` header edits, and DKIM signing to delivery time
  (queue-routing overrides `tenant`/`campaign`/`pool`/`routing_domain` and
  persistent `Accepted` event metadata from `on_message` require eager
  generation; a delivery-time `routing_domain` override that differs from the
  envelope's effective routing domain fails closed instead of misrouting).
