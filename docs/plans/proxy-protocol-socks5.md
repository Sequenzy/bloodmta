# HAProxy PROXY Protocol & SOCKS5 Egress (Planned)

Status: **Not started** (planning stub for KumoMTA feature parity).

## Goal

Support standard proxy/load-balancer topologies matching KumoMTA:

1. **Inbound HAProxy PROXY protocol (v1 and v2)**: per-listener opt-in parsing of PROXY headers from trusted proxy CIDRs so real client IP/port flow accurately into relay rules, SPF checks, rate limits, and logs (never trusting PROXY headers from untrusted peers).
2. **Outbound SOCKS5 egress (RFC 1928 / RFC 1929)**: per-source/pool SOCKS5 proxy support (IPv4/IPv6/domain connect, optional username/password auth, timeouts, connection pooling, TLS over proxied tunnel).

## Scope & Checklist

- [ ] Strict bounded PROXY v1/v2 parser with trusted-source CIDR enforcement and zero cost when disabled.
- [ ] Non-blocking outbound SOCKS5 client handshake per egress source/pool with STARTTLS compatibility.
- [ ] Parser fuzz tests, loopback proxy integration tests, and benchmarks.
