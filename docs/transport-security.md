# Outbound transport security

These settings apply to direct MX delivery. All three switches default to
off. Leave the section out to keep the ordinary resolver and SMTP rules.
A fixed relay has a different trust model. Use
[verified relay TLS](configuration.md#verify-a-fixed-smtp-relay) there.

```toml
outbound_tls = "opportunistic"

[dns]
servers = ["127.0.0.1"]

[transport_security]
mta_sts = true
dane = "validating"
tls_rpt = true
```

Only enable DANE after configuring a **DNSSEC-validating recursive resolver**
on every listed loopback socket. BloodMTA is a stub resolver. It requests
authenticated data (AD), leaves checking enabled and trusts the local
resolver to validate signatures and authenticated denial and to return
SERVFAIL for bogus answers. It does no local signature or trust-anchor
management. A nonvalidating forwarder can silently remove DANE protection
in validating mode. Keep the resolver and its connection in the same trust
boundary as the MTA. Both DANE modes require an explicit loopback server
list. The system resolver alone is insufficient.

## Delivery decisions

1. Resolve the routing domain. A DNS failure defers delivery. With
   `dane = "validating"`, unsigned MX answers use ordinary delivery and any
   applicable MTA-STS policy. With `"strict"`, missing AD on MX, selected
   addresses or TLSA responses also causes a temporary failure. An
   authenticated empty TLSA answer permits MTA-STS in either mode.
2. With authenticated MX data, look up `_25._tcp.<mx>` for each host.
   Failed TLSA lookup makes that host unavailable. A usable authenticated
   TLSA set takes precedence over MTA-STS for that host. OpenSSL checks
   DANE-EE (3) and DANE-TA (2), full certificate (0) or SPKI (1), with
   exact (0), SHA-256 (1) or SHA-512 (2) matching. DANE-EE binds the leaf
   directly. DANE-TA checks the path and reference names. An authenticated
   set containing only unsupported associations still requires encryption.
3. For other hosts, `enforce` requires a matching MX, STARTTLS and a
   trusted, current certificate for the MX DNS name. A leading `*.`
   matches exactly one label. `testing` records failures and leaves the
   local delivery rule in force. `none` removes STS requirements. A local
   requirement for TLS still applies. Do not combine these switches with
   `outbound_tls = "off"`.
4. A mandatory TLS failure never retries in plaintext. Try another MX or
   defer the queued message under the ordinary retry and expiry policy.
   SMTP acceptance and the message spool format are unchanged.

See [RFC 7672](https://www.rfc-editor.org/rfc/rfc7672),
[RFC 6698](https://www.rfc-editor.org/rfc/rfc6698) and
[RFC 8461](https://www.rfc-editor.org/rfc/rfc8461).

## STS discovery and recovery

The resolver worker checks for one `v=STSv1;` TXT record at
`_mta-sts.example.org`. A new ID triggers a GET of
`https://mta-sts.example.org/.well-known/mta-sts.txt`. The client checks
the DNS name and system trust chain, accepts only status 200 and follows
no redirects. Address selection and the TLS socket use the same resolved
IP. The public MX address filter applies even when local SMTP delivery
is enabled. Also restrict egress at the network boundary. A prefix filter
cannot identify internal services on publicly routed addresses.

The fetch has a ten-second deadline, 16 KiB limits on the response head
and decoded body, and a 64 KiB response wire budget. For isolated tests
only, `transport_security.loopback_https_port` selects an explicit port
and allows **only** loopback addresses. This requires both MTA-STS and
`dns.allow_local_delivery = true`. Certificate checks remain enabled.

A live policy survives missing TXT records, HTTPS failures and restarts.
Without a live policy, failed discovery leaves ordinary SMTP policy in
effect. A successful response may cache a policy for up to 31,557,600
seconds. Workers check the ID on route lookup and refresh on demand at
half the policy lifetime or one day, whichever comes first. Failed fetches
back off for five minutes per ID while remembered. Zero lifetime applies
only to the current lookup. Policy-aware routes last at most five minutes.

Workers share 128 recent entries. The spool root holds up to 4,096
atomically published `sts-*` files in 512 buckets of eight. Each lookup
checks its domain before using a file. Expired entries can be replaced.
Cache corruption, failed publication or a full bucket cause temporary
failure. Preserve these files when moving a spool. Removing a live policy
loses its protection until discovery succeeds again.

## Daily TLS reports

With `tls_rpt = true`, the server looks up `_smtp._tls.<domain>` TXT
records for the routing domain or the DANE TLSA base domain. It writes
one `tls-rpt` JSON line per observed TLS outcome to
the regular event log. Sessions can carry multiple messages. Testing
mode uses local `sts-testing` events when TLS-RPT is disabled. Discovery
errors are logged separately so a failed refresh cannot hide the actual
session result. Outcomes include STARTTLS absence, certificate name,
expiry and trust errors, policy fetch and parsing failures, and DNSSEC
or TLSA errors. Capture stdout continuously and retain complete UTC days.

Run this export from a daily timer after UTC midnight. It reads a full day
of JSON lines on stdin and defaults to yesterday. Pass `--date YYYY-MM-DD`
to re-export a specific UTC day.

```sh
python3 tools/tls_rpt.py --organization Example --contact postmaster@example.org \
    < yesterday.jsonl > reports.jsonl
```

Each output line contains a `rua` list and an [RFC 8460](https://www.rfc-editor.org/rfc/rfc8460)
`report` object with a stable daily ID, policy strings, totals and failure
details by MX. Separate destinations stay separate. Lines without a
reporting URI remain local. The exporter holds a counter per distinct
domain, destination, policy, host and result. Budget memory for the day's
cardinality. This is a local export. No automatic mail or HTTP submission
is performed. Treat DNS-provided URIs as untrusted and apply delivery
controls before forwarding any report.

## Reproduction

Run `sh .github/test.sh` on Linux with Blood 0.0.23. The transport fixture
uses generated certificates, synthetic DNS and loopback HTTPS and SMTP.
For a small alternating comparison, build the base and candidate release
binaries and run `python3 bench/mta/transport_security.py BASE CANDIDATE`.
It prints deliveries per second and server CPU microseconds per delivery
for base, disabled and warm direct-MX routing. The warm trial enables
STS enforcement and reporting against a cached HTTPS policy. All three
trials use STARTTLS. This loopback smoke test includes Python receiver
scheduling and timer noise.

## Alternating STARTTLS benchmark

The release builds compared base `d74854e` with `b739eea`. Both ran in the same Linux arm64 Ubuntu 24.04 container on an Apple M3 Pro with a two-CPU quota and 1.5 GiB RAM. Other workloads shared the host. The builds used Blood 0.0.23 and OpenSSL 3.0.13.

Run `python3 bench/mta/transport_security.py BASE CANDIDATE` with both binary paths. Each trial warms the direct MX route with 512 deliveries and times 4,096 synthetic loopback deliveries submitted by four clients, 64 recipients per message, with an 800-byte body line. The Python receiver offers STARTTLS in all trials. The warm trial enables MTA-STS enforcement and TLS-RPT with a single HTTPS fetch. The harness checks that disabled runs send no policy TXT queries.

| Configuration | Median deliveries/s | Median server CPU µs/delivery |
| --- | ---: | ---: |
| Base | 5,482 | 73.24 |
| Disabled | 6,402 | 65.92 |
| Warm policy | 5,206 | 85.45 |

There was no measurable disabled-path regression in these trials. Variation was too large to establish a speedup or rule out a small cost. CPU time comes from the server process only. Wall time includes Python scheduling and receiver polling.

Raw samples in execution order give the build, deliveries per second and server CPU microseconds per delivery.

```text
base 7721 51.27
off 8163 46.39
warm 3513 131.84
off 4432 85.45
base 5948 73.24
warm 7068 58.59
base 4624 92.77
off 4807 90.33
warm 5456 80.57
off 6402 65.92
base 4256 70.8
warm 3258 109.86
base 5482 73.24
off 7035 61.04
warm 5206 85.45
```
