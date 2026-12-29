# Inbound HAProxy PROXY Protocol & Outbound SOCKS5 Egress

BloodMTA supports both inbound [HAProxy PROXY protocol](https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt) (v1 text and v2 binary) for load-balanced SMTP/HTTP ingress and outbound [SOCKS5](https://datatracker.ietf.org/doc/html/rfc1928) (RFC 1928 / [RFC 1929](https://datatracker.ietf.org/doc/html/rfc1929)) egress per source.

Both features are **off by default** and store per-connection state in side tables that remain empty unless configured, preserving zero measurable overhead on the stock path.

---

## Inbound HAProxy PROXY Protocol (v1 & v2)

### Security Model (Fail-Closed)

Enabling PROXY protocol on a listener establishes a strict, fail-closed trust boundary:

1. **Mandatory trusted proxy allowlist:** `trusted_proxies` must list at least one IPv4 or IPv6 host/CIDR (up to 128 entries). Empty allowlists fail configuration validation.
2. **Untrusted peers rejected immediately:** Any TCP connection whose transport peer IP is not matched by `trusted_proxies` is closed immediately without reading any bytes and without sending an SMTP `220` banner or HTTP response. Untrusted clients can never spoof a PROXY header.
3. **Deferred greeting & strict bounds:** For trusted peers on SMTP listeners, BloodMTA withholds the `220` greeting until a valid PROXY v1 (<= 107 bytes, CRLF-terminated, canonical IP/port with no leading zeroes) or PROXY v2 (16-byte fixed header + <= 4096-byte payload with validated TLV framing) header arrives within `timeout_ms` (default `5000`, range `100`–`30000`). Malformed, oversized, truncated, or timed-out connections close immediately without emitting an SMTP reply.
4. **Pipelining & STARTTLS safe:** Bytes sent immediately after the PROXY header in the same TCP segment (such as pipelined `EHLO` or an HTTP request) are preserved verbatim. `STARTTLS` runs normally after the PROXY header is consumed while retaining the resolved client identity.
5. **Non-proxied health checks:** PROXY v1 `UNKNOWN` and PROXY v2 `LOCAL` / `AF_UNSPEC` / `AF_UNIX` preserve the real transport peer IP instead of clearing or spoofing it. IPv4-mapped IPv6 addresses (`::ffff:192.0.2.1`) are normalized to IPv4 for consistent CIDR and SPF evaluation.

### Configuration

Configure per SMTP listener with `[[proxy_protocol]]` (single-worker mode):

```toml
hostname = "mx.example.org"
listen = ["0.0.0.0:25", "0.0.0.0:587"]
relay_from = ["198.51.100.0/24", "2001:db8::/32"]
spool = "/var/spool/bloodmta"

[[proxy_protocol]]
listen = "0.0.0.0:25"
enabled = true
trusted_proxies = ["192.0.2.0/24", "2001:db8:1::/48"]
timeout_ms = 5000
```

You can also enable PROXY protocol on the local HTTP submission/admin API listener with `[api.proxy_protocol]`:

```toml
[api]
port = 8000
username = "api"
token_sha256 = "<64-hex-sha256>"
sender_domains = ["example.org"]
max_receipts = 100000

[api.proxy_protocol]
enabled = true
trusted_proxies = ["127.0.0.1/32"]
timeout_ms = 5000
```

### Propagation Across Subsystems

Once the PROXY header is validated, the resolved client IP (and client port, plus the trusted proxy's transport IP) flows into every downstream check:

- **`relay_from` authorization:** Evaluated against the resolved client IP, never the load balancer's IP (unless the header is `UNKNOWN`/`LOCAL`).
- **Inbound SPF (`[[inbound_auth]]`):** SPF checks run against the resolved client IP, and `inbound_auth` JSONL records include `"client_ip"` and `"proxy_ip"`.
- **`Received:` trace headers:** Record the resolved client IP (`([198.51.100.42])` or `([IPv6:2001:db8::42])`).
- **Compiled policy hooks (`pkg/policy`):** `RcptContext` and `MessageContext` receive `client_ip`, `client_port`, and `proxy_ip`.
- **Live SMTP trace (`/api/admin/trace-smtp-server/v1`):** Filters `source_addr` against the resolved client IP and emits `"peer_addr"` (resolved client IP) plus `"proxy_addr"` on `Connected` events.
- **JSONL & webhook events:** `accepted` records emit `"client_ip"` and `"proxy_ip"` when accepted via PROXY protocol (omitted when PROXY protocol is not used).

---

## Outbound SOCKS5 Egress (RFC 1928 / RFC 1929)

Configure SOCKS5 egress per `[[source]]` and route mail through it using normal `[[pool]]` weights, sender-domain matching, compiled policy hooks (`select_source`), or admin rebinds.

### Configuration

```toml
[[source]]
name = "socks-primary"
ehlo = "mail-a.example.org"
# Accepts "host:port", "[ipv6]:port", "socks5://...", or "socks5h://..."
# Use IP literals or localhost:port so the event loop never blocks on proxy DNS.
socks5_proxy_server = "socks5h://192.0.2.50:1080"
# Optional local IP to bind when connecting to the SOCKS5 proxy (must match proxy IP family).
socks5_proxy_source_address = "192.0.2.10"
# Optional RFC 1929 username/password authentication (never embed credentials in URL).
socks5_proxy_username = "mailrelay"
socks5_proxy_password_env = "SOCKS5_PROXY_PASSWORD"
# Or load from a file (single trailing newline trimmed):
# socks5_proxy_password_file = "/etc/bloodmta/socks5.pass"
# Send ATYP=0x03 target MX hostname so the proxy resolves destination DNS
# (defaults to false for socks5:// and true for socks5h://).
socks5_proxy_resolve = true
# Connect + handshake timeout in milliseconds (default 10000, range 100..60000).
socks5_proxy_timeout_ms = 10000

[[pool]]
name = "egress-via-socks"
sources = { socks-primary = 1 }
```

### Runtime Behavior

- **Non-blocking handshake:** TCP connect, RFC 1928 method negotiation, optional RFC 1929 username/password subnegotiation, and RFC 1928 `CONNECT` (`ATYP=0x01` IPv4, `ATYP=0x04` IPv6, or `ATYP=0x03` domain) all run asynchronously inside the main `epoll`/`kqueue` event loop.
- **Credential safety:** Embedded `user:pass@` URLs are rejected at config validation. Passwords are read from an environment variable or file, never logged, redacted from `Show`, and volatile-zeroed from memory as soon as the RFC 1929 auth frame is queued or the connection closes. When credentials are configured, BloodMTA offers only method `0x02` (username/password) and refuses downgrade to no-auth (`0x00`).
- **STARTTLS, MTA-STS, and DANE:** Once the SOCKS5 tunnel is established, `STARTTLS` runs directly inside the tunnel with SNI and certificate/MTA-STS/DANE verification against the target MX hostname.
- **Connection pooling & failover:** Tunneled SMTP sessions participate in BloodMTA's normal per-`(source, site)` connection pooling, reuse (`messages_per_connection`), and rate limits. Proxy outages, handshake timeouts, and authentication errors classify as transient deferrals (4xx retry with exponential backoff), never silent drops or premature bounces. Target-level `CONNECT` refusals fail over across remaining MX targets before deferring.

---

## Prometheus Metrics

When PROXY protocol or SOCKS5 is configured, `/v1/metrics` exports:

| Metric | Description |
| --- | --- |
| `blodmta_proxy_protocol_accepted_total` | Valid PROXY v1/v2 headers accepted from trusted proxies |
| `blodmta_proxy_protocol_rejected_untrusted_total` | Connections closed immediately from peers outside `trusted_proxies` |
| `blodmta_proxy_protocol_rejected_invalid_total` | Connections closed due to malformed, oversized, or truncated PROXY headers |
| `blodmta_proxy_protocol_rejected_timeout_total` | Connections closed after exceeding `timeout_ms` awaiting a PROXY header |
| `blodmta_socks5_connected_total` | Outbound SOCKS5 tunnels established |
| `blodmta_socks5_failed_total` | Outbound SOCKS5 dial, auth, handshake, or timeout failures |

None of these metrics are emitted when the corresponding feature is unconfigured.
