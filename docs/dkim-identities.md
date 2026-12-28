# Customer and platform DKIM identities

Use synthetic mail and disposable RSA keys on loopback. This experimental
configuration covers a static sender policy. For each envelope domain the
operator authorizes one exact visible From domain, one customer signature
and optionally one additional platform signature. This requires a separate
envelope domain for each distinct policy.

## Example

Add these sections to a [loopback test configuration](../README.md#try-it-on-loopback).
Replace the two key paths with distinct private test keys. Include
`bounce.customer.test` in the API account's `sender_domains` and set
`relay_from = []` at the top level. For delivery signing also set
`journal_receipts = true` and `sign_on_delivery = true` in `[api]`, with
no SMTP logins. Use `bloodmta check` before starting the process.

```toml
[[dkim]]
domain = "bounce.customer.test"
profile = "platform"
from_domain = "news.customer.test"
signing_domain = "platform.test"
selector = "platform"
key_file = "/private/test/platform.pem"

[[dkim]]
domain = "bounce.customer.test"
profile = "customer"
from_domain = "news.customer.test"
signing_domain = "customer.test"
selector = "customer"
key_file = "/private/test/customer.pem"
```

A message with envelope sender `bounce@bounce.customer.test` and
`From: Sender <sender@news.customer.test>` gets two RSA-SHA256 signatures
in configuration order. The platform signs with `d=platform.test` and the
customer signs with the shared root `d=customer.test`. Remove the platform
section for a customer-only policy. Omit the customer `signing_domain` to
sign with the visible domain. If the visible and envelope domains match,
omit `from_domain` in both sections.

The customer signing domain must equal the visible domain or be its DNS
ancestor. The operator must control that key and authorize that exact
sender. The platform requires an explicit signing domain separate from the
customer and its parents and subdomains. The operator must check DNS
ownership and publication independently. A selector on a signing domain
can serve several configured senders using the same key file. Conflicting
key files under one DNS name fail configuration.

## What gets signed

Both profiles oversign From, Reply-To, Subject, Date, To, Cc, Message-ID,
List-Id, List-Unsubscribe and List-Unsubscribe-Post. The platform also
oversigns Feedback-ID and adds a seven-day expiry measured from the
message's acceptance time. Keep `retry.give_up_seconds` under 604800 when
enabling platform signing. The customer signature has no expiry.

The envelope selects the keys. A profile requires one visible From mailbox
in the configured domain, with an ASCII dot-atom address and optional display
name. Quoted display names and folded whitespace are supported. Address
lists, groups, comments, quoted local parts, Bcc, Resent-Bcc and From values
over 8192 bytes are refused. Indented lines that look like From, Bcc or
Resent-Bcc are also refused to prevent accidental disclosure in a folded
header. The checks run during validation, before
deferred acceptance and again at signing. Use raw MIME when the visible From
domain differs from the envelope.

All configured signatures are mandatory. A key failure blocks immediate
submission or defers delivery of an accepted message. A queued delivery
keeps its signing policy fingerprint. Drain queued work before changing
identities, profile order or key files. Restore the original configuration
if a policy change prevents restart.

## Check the selected identity

With `queue_labels = true` in `[api]`, a trusted client may include
`"queue_signing_domain": "customer.test"` in the native JSON request.
The server requires an exact customer profile match or returns HTTP 422.
This assertion participates in the receipt digest.

## Boundaries

- Existing entries without a `profile` retain their header policy and
  original delivery fingerprint. Their visible From checks remain less
  strict. Mixing legacy and profiled entries on one envelope is rejected.
- This setting adds no general SMTP relay restrictions. A trusted relay
  may still submit other envelopes without keys. Isolate the API account,
  deny relay access and keep the native bearer token private.
- A platform profile applies to every message on that envelope. The server
  does not evaluate Lua, pool defaults, customer opt-outs or per-message
  stream flags. Keep the platform profile disabled for a mixed-policy
  envelope. The native benchmark uses its original signing setup.
- Run `python3 -B tests/signing.py PATH_TO_BLOODMTA` on Linux. It uses
  local RSA-2048 keys and independent OpenSSL checks for both signatures,
  Feedback-ID tampering, recovery, idempotent replay and metadata digest conflicts.
