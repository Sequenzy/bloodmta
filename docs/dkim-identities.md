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

## External identity files and live reload

In addition to inline `[[dkim]]` sections in the main configuration file, you
may list up to 64 external TOML files in top-level `dkim_files`:

```toml
dkim_files = ["/etc/bloodmta/dkim-customers.toml"]
```

Each external file contains only `[[dkim]]` sections and is validated together
with inline entries (including profile rules, strict DNS label checks, and
conflicting-key checks). Both external `dkim_files` and private key files must
be regular files (not symlinks on the final path component; replace atomically
via rename of a regular file). Private key files must be non-empty, up to 1 MiB,
and without group-write or world-access permission bits (for example `0600` or
`0640`).

Trigger `POST /api/admin/reload/v1` or `SIGHUP` to add new signing domains,
update external `dkim_files`, or rotate private keys on disk with zero downtime.
BloodMTA pre-parses and runs OpenSSL private-key consistency checks on every
new/changed RSA key before publishing an immutable, generation-pinned key table
(signing workers cache their retained generation table in thread-local storage,
so steady-state signing takes zero locks and in-flight single or parallel-split
signatures always complete on one consistent generation). Unchanged keys reuse
their existing OpenSSL handles. Under `api.sign_on_delivery = true`, prior
signing-policy fingerprints are durably persisted to `<spool>/signing-policies-v1`
before commit so mixed-generation queues reopen cleanly after a crash or restart,
while removing a signing domain that still has queued or in-flight mail is
rejected with HTTP `422` (`code: "dkim_in_use"`). If any key or file fails
validation, the reload returns HTTP `422` and keeps the previous key ring active.

### HashiCorp Vault-backed DKIM keys

Instead of `key_file`, any inline `[[dkim]]` or external `dkim_files` entry may
reference a secret in [HashiCorp Vault](vault-secrets.md) using `vault_path`
(plus optional `vault_mount`, `vault_field` defaulting to `"key"`, and
`vault_kv_version` `1` or `2`):

```toml
[[dkim]]
domain = "example.org"
selector = "s1"
vault_path = "dkim/example.org/s1"
vault_field = "private_key"
```

Triggering `POST /api/admin/reload/v1` or `SIGHUP` invalidates BloodMTA's
in-memory Vault secret cache, fetches the rotated private key from Vault, and
swaps the active OpenSSL key ring atomically without writing the key to disk.
If Vault is unreachable or returns an invalid key during reload, BloodMTA
returns HTTP `422` (`code: "vault_error"` or `"dkim_key"`) and keeps signing
with the previously loaded key uninterrupted.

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
