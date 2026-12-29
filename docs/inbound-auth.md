# Inbound authentication (SPF, DKIM and DMARC)

BloodMTA can check whether incoming SMTP mail is genuine using SPF (RFC 7208),
DKIM (RFC 6376, RFC 8301, RFC 8463), and DMARC (RFC 7489, with DMARCbis `np=`
and RFC 9091 `psd=` awareness). Checks are **off by default** and configured
independently per listener.

## Per-listener configuration

Add one `[[inbound_auth]]` section for each entry in `listen` that should check
incoming mail. Listeners without an `[[inbound_auth]]` section (or with
`mode = "off"`) run no checks and incur no per-message cost.

```toml
hostname = "mx.example.org"
listen = ["127.0.0.1:2525", "127.0.0.1:2526"]

[[inbound_auth]]
listen = "127.0.0.1:2525"
mode = "check"
public_suffix_list = "/usr/share/publicsuffix/public_suffix_list.dat"

[[inbound_auth]]
listen = "127.0.0.1:2526"
mode = "reject"
authserv_id = "mx.example.org"
public_suffix_list = "/usr/share/publicsuffix/public_suffix_list.dat"
max_dkim_signatures = 10
max_lookups = 30
timeout_ms = 5000
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `listen` | required | Exact address string from the top-level `listen` list. |
| `mode` | `"off"` | `"off"`, `"check"` (record results only), or `"reject"` (enforce DMARC `reject` policy). |
| `authserv_id` | `hostname` | RFC 8601 authentication service identifier placed in `Authentication-Results` and stripped from forged incoming headers. |
| `public_suffix_list` | built-in fallback | Path to a Mozilla `public_suffix_list.dat` file, loaded and validated once at startup. Shared process-wide: all enabled `[[inbound_auth]]` sections must specify the same path (or all omit it). |
| `psl_icann_only` | `false` | When `true`, ignores the `PRIVATE DOMAINS` section of the supplied PSL file (requires `public_suffix_list`; shared process-wide). |
| `max_dkim_signatures` | `10` | Maximum `DKIM-Signature` fields verified per message (`1..32`). |
| `max_lookups` | `30` | Maximum total DNS lookups per message across SPF, DKIM, DMARC, and ARC (`10..128`). SPF itself always enforces RFC 7208's 10-lookup and 2-void-lookup limits. |
| `timeout_ms` | `5000` | Total DNS time budget per message in milliseconds (`100..30000`). |
| `arc_trusted_sealers` | `[]` | Optional list of trusted ARC sealer domains (`d=`) allowed to override DMARC `quarantine`/`reject` when `arc=pass`, a trusted sealer's `ARC-Authentication-Results` recorded `dmarc=pass`, and all subsequent sealers are also trusted. |

Multi-worker smart-host mode (`workers > 1`) rejects enabled `inbound_auth`
sections at startup; use single-worker mode with multiple listeners when
checking inbound mail.

## Protocol coverage

### SPF (RFC 7208)

- Evaluates all RFC 7208 mechanisms (`all`, `include`, `a`, `mx`, `ptr`, `ip4`,
  `ip6`, `exists`), all qualifiers (`+`, `-`, `~`, `?`), and modifiers
  (`redirect`, `exp`, syntax-checking unknown modifiers).
- Expands all RFC 7208 macros (`%%`, `%-`, `%_`, `%{s,l,o,d,i,p,v,h}` and
  explanation-only `%{c,r,t}`) with label counts, reversal, custom delimiters,
  and uppercase URL encoding.
- Enforces RFC 7208 syntax validation before evaluating mechanisms, the 10-lookup
  mechanism limit, the 2-void-lookup limit, and the 10-host MX and PTR limits.
- Checks both `MAIL FROM` and `HELO`/`EHLO` identities. For a null reverse path
  (`MAIL FROM:<>`), evaluates the `HELO` domain per RFC 7208 section 2.4.
- Normalizes IPv4-mapped IPv6 addresses (`::ffff:192.0.2.1`) to IPv4.

### DKIM (RFC 6376, RFC 8301, RFC 8463)

- Fetches public keys from DNS (`<selector>._domainkey.<domain>` TXT) through
  BloodMTA's existing resolver and bounded cache.
- Supports `simple` and `relaxed` header and body canonicalization, `rsa-sha256`
  and `ed25519-sha256`, multiple signatures (up to `max_dkim_signatures`), body
  length limits (`l=`), and signature expiration (`x=`).
- Verifies signatures through OpenSSL 3 (`pkg/ossl`). Rejects `rsa-sha1`
  (RFC 8301), weak RSA keys shorter than 1024 bits, oversized RSA keys above
  4096 bits, revoked keys (`p=` empty), signatures missing `From` in `h=`, and
  `l=` values exceeding the canonicalized body length.

### DMARC (RFC 7489 and newer updates)

- Extracts the RFC 5322 `From` domain (handling comments, quoted display names,
  groups, and IDN domains; rejecting multiple `From` headers or mismatched
  domains as `permerror`).
- Queries `_dmarc.<from-domain>` and falls back to `_dmarc.<org-domain>` using
  the configured Public Suffix List.
- Evaluates strict (`s`) and relaxed (`r`) alignment for both SPF (`aspf`) and
  DKIM (`adkim`), subdomain policy (`sp=`), and sampling (`pct=` with RFC 7489
  section 6.6.4 disposition degradation).
- Accepts newer DMARCbis `np=` and RFC 9091 `psd=` tags without error and
  ignores unknown tags per RFC 7489 section 6.3.
- **No DMARC record published** produces `dmarc=none` with no policy, never an
  error.

## Results, enforcement and temporary errors

Every check reports one of seven distinct states: `pass`, `fail`, `softfail`,
`neutral`, `none`, `temperror`, or `permerror`.

| Mode | DMARC outcome | SMTP response |
| --- | --- | --- |
| `check` | Any outcome | Accept (subject to normal spool commit) with `Authentication-Results`. |
| `reject` | `pass`, `none`, DNS DMARC record `permerror`, or `fail` with `dis=none` / `dis=quarantine` | Accept with `Authentication-Results`. |
| `reject` | Malformed headers, >1000 headers, missing/multiple/malformed `From` | `550 5.6.0 The header needs exactly one From field, and valid lines`. |
| `reject` | `fail` with effective `dis=reject` | `550 5.7.1 Message rejected by DMARC policy`. |
| `reject` | `temperror` with unknown or `reject` policy (DNS timeout / SERVFAIL on DMARC, or on aligned SPF/DKIM under `p=reject`) | `451 4.7.1 Temporary authentication error, try again later`. |

Temporary DNS failures **never** produce a permanent `5xx` rejection, and
domains publishing `p=none` or `p=quarantine` are not deferred when an aligned
SPF or DKIM lookup encounters a temporary DNS error.

## Headers, events and structured API

- **Forged header removal (RFC 8601 section 5):** before prepending its own
  `Authentication-Results` header, BloodMTA removes any incoming
  `Authentication-Results` header whose leading `authserv-id` matches our
  configured `authserv_id` (case-insensitively, across comments and folds).
  Headers from other `authserv-id`s are left intact.
- **Event log:** every checked message emits one JSON line with
  `"event": "inbound_auth"`, reporting `ms`, `client_ip`, `helo`, `from`, `spf`,
  optional `spf_domain`, optional `spf_helo`, `dkim`, passing non-testing
  `dkim_domains`, `dmarc`, optional `dmarc_from`, optional `dmarc_policy`,
  `dmarc_disposition`, `action` (`"accept"`, `"reject"`, or `"defer"` — the
  inbound-auth policy verdict emitted before downstream quota/spool commit
  checks), and optional `worker`.
- **In-process structured result:** `pkg/mailauth` returns `mailauth.MessageAuth`
  with typed SPF, per-signature DKIM, and DMARC structs, and `pkg/server`
  exposes it via `Server.inbound_auth_result` while a checked message is staged
  so future policy hooks can inspect it without reparsing headers.

## Public Suffix List: supply, updates and license

DMARC organizational-domain discovery uses the Mozilla Public Suffix List
format (`public_suffix_list.dat`, exact rules, wildcards `*`, and exceptions `!`).

- **License:** Mozilla's `public_suffix_list.dat` is licensed under the
  **Mozilla Public License, version 2.0 (MPL-2.0)**. BloodMTA does not vendor
  the full MPL-2.0 list in its repository; instead, it parses any operator-supplied
  PSL file at startup.
- **Supply and updates:** on Debian/Ubuntu systems, install the `publicsuffix`
  package and point `public_suffix_list` at
  `/usr/share/publicsuffix/public_suffix_list.dat`, or fetch updates periodically
  from `https://publicsuffix.org/list/public_suffix_list.dat` and restart
  BloodMTA after updating the file.
- **Built-in fallback:** when `public_suffix_list` is omitted, BloodMTA uses a
  small built-in table of common multi-label registry suffixes (`co.uk`,
  `com.au`, `co.jp`, etc.) plus the implicit `*` single-label rule. Use a full
  PSL file in production.

## Non-blocking execution and spool compatibility

- Inbound checks run on a bounded pool of background workers (up to 8 workers,
  128 concurrent messages) using BloodMTA's existing `dns.resolve` and bounded
  `dns.Cache`. A stalled DNS lookup on one connection does not stall other
  connections, and message bodies remain charged against `max_inbound_bytes`
  while awaiting authentication.
- **Spool compatibility:** inbound authentication makes **no changes** to the
  spool or journal segment layout. Existing spools open without migration.
  Rejected or deferred mail is answered before staging and never receives
  `250 OK`; accepted mail still waits for a durable disk sync before `250 OK`.

## Current limitations

- Inbound authentication is supported in single-worker mode (including with
  multiple listeners), not with `workers > 1`.
- See [ARC, DMARC reporting, and automated suppression](arc-and-complaints.md)
  for outbound ARC sealing (`[[arc]]`), DMARC `rua`/`ruf` report export, and
  automated suppression configuration.
