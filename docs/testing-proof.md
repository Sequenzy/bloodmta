# Proof: Network-Fault Simulation and Parser Fuzzing

BloodMTA's core promise is that once a submission receives SMTP `250 OK`,
HTTP `201 Created` (`/v1/submissions`), or Static `200 OK` (`/api/inject/v1`),
the message is durably stored and eventually delivered, bounced, or expired
with a record — never silently lost or corrupted.

This guide describes how to run the deterministic network-failure simulation
suites and parser fuzzing harnesses that verify those invariants.

## 1. Deterministic Network-Failure Simulation

### Pure Blood simulation tests (no sockets)

These tests combine the real protocol state machines (`pkg/smtp`, `pkg/dns`,
`pkg/ossl`, `pkg/mta`) with deterministic fault injection and simulated durable
storage (`std.sim.SimDisk`):

```sh
# End-to-end inbound/outbound resets, DNS failures, partitions, and byte splits
blood test pkg/mta -k "network simulation" --seeds 100

# Partial 1-byte TLS records and abrupt TLS close without close_notify
blood test pkg/ossl -k "partial TLS"

# Truncated UDP DNS with failing TCP fallback and partition recovery
blood test pkg/dns -k "truncated UDP with failing TCP"
```

### Real-loopback network-fault suite (`tests/network_faults.py`)

Runs the compiled `bloodmta` binary over real loopback TCP and UDP sockets
with scripted network degradation:

- **Abrupt TCP resets** (`SO_LINGER` kernel `RST`) mid-EHLO, mid-MAIL,
  mid-RCPT, mid-DATA, mid-BDAT, mid-HTTP POST, and mid-response (including
  ambiguous reset after `.\r\n` before `250 OK`).
- **Slow byte-by-byte peers & half-open stalls** on both inbound and outbound
  paths, verifying healthy sessions are never wedged.
- **Partial TLS records & abrupt TLS close without `close_notify`** on both
  inbound and outbound STARTTLS (`outbound_tls = "required"`).
- **DNS faults**: UDP packet drops/timeouts, `TC=1` truncation with TCP
  fallback resets / truncated length prefixes / slow byte-by-byte TCP replies /
  malformed compression-pointer loops / `SERVFAIL`, and full recovery without
  false permanent bounces.
- **Temporary network partitions & resource baselines**: full outbound
  partition followed by recovery across SMTP (`250`), HTTP (`/v1/submissions`
  `201`), Static (`/api/inject/v1` `200`), and multi-worker relay (`workers = 2`),
  checking that open FD counts (`/proc/<pid>/fd`) and resident memory (`VmRSS`)
  return to baseline and zero partial spool records leak across restart.

```sh
blood build bloodmta.main --release -o .blood/bloodmta
python3 tests/network_faults.py .blood/bloodmta
```

Pass a substring to run a single scenario, e.g.:

```sh
python3 tests/network_faults.py .blood/bloodmta tls
```

## 2. Parser Fuzzing Harnesses

Every parser that reads untrusted network bytes has curated seed corpora under
[`fuzz/corpus/`](../fuzz/corpus/) and randomized mutation suites:

| Parser family | Blood fuzz suite | C/FFI ASan+UBSan harness |
|---|---|---|
| SMTP commands, replies, DATA (SIMD vs scalar), BDAT, AUTH, server/client sessions | [`pkg/smtp/fuzz_tests.blood`](../pkg/smtp/fuzz_tests.blood) | — |
| RFC 5322 headers, header edits, stored envelope codec | [`pkg/mail/fuzz_tests.blood`](../pkg/mail/fuzz_tests.blood) | — |
| DNS wire codec, compression pointers, address literals, `resolv.conf` | [`pkg/dns/fuzz_tests.blood`](../pkg/dns/fuzz_tests.blood) | — |
| HTTP/1.1 framing, JSON submissions (fast-path vs `std.json.Pull`), Static `/api/inject/v1`, Admin API, WebSocket trace | [`pkg/server/fuzz_tests.blood`](../pkg/server/fuzz_tests.blood) | — |
| Webhook HTTP/1.1 response parser, URL validation, `Retry-After` | [`pkg/webhook/fuzz_tests.blood`](../pkg/webhook/fuzz_tests.blood) | — |
| MIME / RFC 3464 DSN / RFC 5965 ARF, VERP, AEAD tracking, bounce regex & TOML rules | [`pkg/reports/fuzz_tests.blood`](../pkg/reports/fuzz_tests.blood) | — |
| SPF, DKIM signatures & key records, DMARC & RFC 5322 `From`, PSL, `Authentication-Results` | [`pkg/mailauth/fuzz_tests.blood`](../pkg/mailauth/fuzz_tests.blood) | — |
| Shaping TOML config, durations/rates, linear-time Thompson NFA regex | [`pkg/shaping/fuzz_tests.blood`](../pkg/shaping/fuzz_tests.blood) | — |
| OpenSSL TLS memory BIO, partial records, PEM/CA loaders | [`pkg/ossl/tls_tests.blood`](../pkg/ossl/tls_tests.blood) | [`fuzz/c/fuzz_tls.c`](../fuzz/c/fuzz_tls.c) |
| OpenSSL DKIM RSA DER SPKI & Ed25519 verification, PEM key loader | [`pkg/ossl/ossl_tests.blood`](../pkg/ossl/ossl_tests.blood) | [`fuzz/c/fuzz_verify.c`](../fuzz/c/fuzz_verify.c) |
| Spool multipart MIME Base64 packing (differential SIMD vs scalar) & CRC32C | [`pkg/spool/fuzz_tests.blood`](../pkg/spool/fuzz_tests.blood) | [`fuzz/c/fuzz_packing.c`](../fuzz/c/fuzz_packing.c) |

### CI-runnable bounded smoke suite

Runs all three C/FFI libFuzzer + ASan/UBSan targets, all Blood parser fuzz
suites (including adversarial quadratic-complexity checks), and a live-binary
wire-fuzzing smoke pass over loopback:

```sh
python3 fuzz/run_smoke.py .blood/bloodmta
```

### Extended fuzzing campaigns

Scale Blood mutation seeds arbitrarily (each seed runs 150–450 mutated inputs
per parser target):

```sh
blood test -k "fuzz" --seeds 500
```

Run long-lived coverage-guided Clang libFuzzer campaigns under ASan and UBSan
on the C/FFI targets:

```sh
mkdir -p .blood/fuzz
clang -Wall -Wextra -Werror -O1 -g -fsanitize=fuzzer,address,undefined \
  -fno-sanitize-recover=all pkg/ossl/tls_shim.c fuzz/c/fuzz_tls.c \
  -lssl -lcrypto -o .blood/fuzz/fuzz_tls
.blood/fuzz/fuzz_tls fuzz/corpus/tls -max_total_time=300 -max_len=4096

clang -Wall -Wextra -Werror -O1 -g -fsanitize=fuzzer,address,undefined \
  -fno-sanitize-recover=all pkg/ossl/verify_shim.c pkg/ossl/ossl_shim.c \
  fuzz/c/fuzz_verify.c -lcrypto -lpthread -o .blood/fuzz/fuzz_verify
.blood/fuzz/fuzz_verify fuzz/corpus/verify -max_total_time=300 -max_len=4096

clang -Wall -Wextra -Werror -O1 -g -fsanitize=fuzzer,address,undefined \
  -fno-sanitize-recover=all pkg/spool/crc32c.c fuzz/c/fuzz_packing.c \
  -o .blood/fuzz/fuzz_packing
.blood/fuzz/fuzz_packing fuzz/corpus/packing -max_total_time=300 -max_len=4096
```

Run Blood's own native sanitizer lanes on C/FFI-backed tests:

```sh
blood test pkg/ossl pkg/spool --asan
blood test pkg/ossl pkg/spool --ubsan
```
