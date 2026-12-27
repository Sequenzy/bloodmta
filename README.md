# BloodMTA

BloodMTA is a mail transfer agent for high-volume outbound email, written in
[Blood](https://blood-lang.org). It accepts SMTP and local HTTP submissions,
queues them on disk, signs mail with DKIM when configured and delivers over SMTP.

> [!WARNING]
> **Experimental. Do not send real mail.** Blood is pre-alpha and its ownership
> checker has known gaps. The new RSA signer has had no independent review.
> Testing so far has been on one machine.

SMTP `250` after DATA and HTTP `201` wait for a successful disk sync.
They confirm queue acceptance. Delivery can still fail or repeat after a crash.
An opt-in [HTTP 202](API.md#pending-responses) is provisional and can be lost.

## Loopback benchmarks

Each trial sent 20,000 synthetic messages with repeated bodies over 200 SMTP
connections. The client, mail server and sink shared one eight-core Apple M1 Pro
laptop running Linux arm64. Each value is the median of three rounds.
Workload links open the raw measurements.

BloodMTA syncs to disk before SMTP acceptance. **KumoMTA forced sync** uses
`msg:set_force_sync(true)` and 32 SMTP server threads. KumoMTA's default
durability allows acceptance before sync. See the [policy](bench/mta/kumomta.lua)
and [load generator](bench/mta/load.py).

### Delivered messages per second

The last two columns divide BloodMTA's rate by each KumoMTA rate within
the same round, then take the median. The unsigned 5 KB comparison with
forced sync varied most, from 3.88× to 12.28×.

| SMTP workload | BloodMTA | KumoMTA default | KumoMTA forced sync | vs. default | vs. forced sync |
|---|---:|---:|---:|---:|---:|
| [5 KB, unsigned](bench/mta/results/deferred/rsa/smtp-plain.json) | 28,275 | 11,809 | 3,532 | 2.37× | 8.01× |
| [50 KB, unsigned](bench/mta/results/deferred/rsa/smtp-plain.json) | 19,577 | 7,579 | 1,022 | 2.64× | 18.87× |
| [5 KB, RSA-2048](bench/mta/results/deferred/rsa/smtp-signed.json) | 11,511 | 5,777 | 4,638 | 1.91× | 2.48× |
| [50 KB, RSA-2048](bench/mta/results/deferred/rsa/smtp-signed.json) | 10,125 | 4,265 | 1,065 | 2.33× | 9.51× |
| [5 KB, three-prime RSA-2048](bench/mta/results/deferred/rsa/smtp-three-primes.json) | 14,637 | 6,260 | 4,755 | 2.33× | 3.05× |
| [50 KB, three-prime RSA-2048](bench/mta/results/deferred/rsa/smtp-three-primes.json) | 11,847 | 4,342 | 1,116 | 2.73× | 10.40× |

### CPU time per message (µs)

Server CPU time includes user and kernel time across all threads. Lower
values mean less CPU work per delivery. All resource figures exclude the
load generator and sink.

| SMTP workload | BloodMTA | KumoMTA default | KumoMTA forced sync |
|---|---:|---:|---:|
| [5 KB, unsigned](bench/mta/results/deferred/rsa/smtp-plain.json) | 30.0 | 464.5 | 754.0 |
| [50 KB, unsigned](bench/mta/results/deferred/rsa/smtp-plain.json) | 69.5 | 666.5 | 1,175.0 |
| [5 KB, RSA-2048](bench/mta/results/deferred/rsa/smtp-signed.json) | 503.0 | 1,155.5 | 1,180.5 |
| [50 KB, RSA-2048](bench/mta/results/deferred/rsa/smtp-signed.json) | 563.0 | 1,475.0 | 2,353.5 |
| [5 KB, three-prime RSA-2048](bench/mta/results/deferred/rsa/smtp-three-primes.json) | 363.0 | 1,048.5 | 1,092.0 |
| [50 KB, three-prime RSA-2048](bench/mta/results/deferred/rsa/smtp-three-primes.json) | 424.5 | 1,392.0 | 2,118.0 |

### Average CPU cores in use

Server CPU seconds divided by elapsed delivery seconds. A value of 1.00
means one fully occupied core on average. Each server ran at its own rate.

| SMTP workload | BloodMTA | KumoMTA default | KumoMTA forced sync |
|---|---:|---:|---:|
| [5 KB, unsigned](bench/mta/results/deferred/rsa/smtp-plain.json) | 0.84 | 5.40 | 2.66 |
| [50 KB, unsigned](bench/mta/results/deferred/rsa/smtp-plain.json) | 1.36 | 5.04 | 1.20 |
| [5 KB, RSA-2048](bench/mta/results/deferred/rsa/smtp-signed.json) | 5.79 | 6.78 | 5.47 |
| [50 KB, RSA-2048](bench/mta/results/deferred/rsa/smtp-signed.json) | 5.66 | 6.29 | 2.44 |
| [5 KB, three-prime RSA-2048](bench/mta/results/deferred/rsa/smtp-three-primes.json) | 5.34 | 6.57 | 5.20 |
| [50 KB, three-prime RSA-2048](bench/mta/results/deferred/rsa/smtp-three-primes.json) | 4.93 | 6.04 | 2.33 |

### Peak RAM (MiB)

Each trial records the server process's peak resident memory (Linux `VmHWM`).

| SMTP workload | BloodMTA | KumoMTA default | KumoMTA forced sync |
|---|---:|---:|---:|
| [5 KB, unsigned](bench/mta/results/deferred/rsa/smtp-plain.json) | 17.5 | 287.8 | 320.5 |
| [50 KB, unsigned](bench/mta/results/deferred/rsa/smtp-plain.json) | 36.3 | 477.5 | 1,213.1 |
| [5 KB, RSA-2048](bench/mta/results/deferred/rsa/smtp-signed.json) | 17.7 | 531.3 | 613.3 |
| [50 KB, RSA-2048](bench/mta/results/deferred/rsa/smtp-signed.json) | 45.7 | 1,089.8 | 1,375.3 |
| [5 KB, three-prime RSA-2048](bench/mta/results/deferred/rsa/smtp-three-primes.json) | 17.8 | 543.1 | 599.0 |
| [50 KB, three-prime RSA-2048](bench/mta/results/deferred/rsa/smtp-three-primes.json) | 43.5 | 1,123.1 | 1,488.1 |

These runs exclude Internet latency, MX lookups, TLS and slow receivers.
Results on other hardware may differ. The [archive](bench/mta/results/deferred/rsa)
includes earlier disturbed trials excluded from these medians.
See the [SMTP run guide](bench/mta/RUN.md) and [earlier results](bench/mta/RESULTS.md).

## Try it on loopback

Start at the root of a fresh checkout on Linux arm64 or x86-64. Install
Clang 16+, OpenSSL 3 development files, Git, curl, tar and Python 3.11+.
The first two commands install [Blood 0.0.23](https://github.com/anomalyco/blood/releases/tag/v0.0.23)
locally and select it for this shell. Skip both if that version is already on PATH.

```sh
sh .github/install-blood.sh
export PATH="$PWD/.blood/toolchain:$PATH"
blood --version
mkdir -p .blood
blood pkg fetch
blood build bloodmta.main --release -o .blood/bloodmta
.blood/bloodmta init .blood/local.toml
.blood/bloodmta check .blood/local.toml --json
.blood/bloodmta sink 127.0.0.1:2626
```

Leave the sink running. In a second terminal at the same root, start the relay.

```sh
.blood/bloodmta serve .blood/local.toml
```

In a third terminal, submit one test message. The sink counts and discards it.

```sh
python3 - <<'PY'
import smtplib
with smtplib.SMTP("127.0.0.1", 2525, timeout=10) as smtp:
    smtp.sendmail("sender@example.test", "reader@example.test",
                  "From: sender@example.test\r\nSubject: Local test\r\n\r\nHello!\r\n")
PY
```

Look for delivery in the relay log. Stop the relay, then the sink, with Ctrl-C.
On later runs reuse the configuration. Initialization refuses an existing file or spool.

## Configuration

- Keep `listen`, `relay_from` and `smart_host` on loopback for this test.
  Removing `smart_host` enables direct MX routing.
- HTTP is off by default. Follow the [local client guide](tools/README.md)
  for a separate authenticated configuration. See [API recovery](API.md)
  and [OpenAPI](openapi.yaml) before automating retries.
- Keep the entire spool private, including locks and receipts. See
  [routing, TLS, authentication, limits and workers](docs/configuration.md)
  before changing settings or moving a queue.

## Development

```sh
blood check
blood test
```

See [Contributing](CONTRIBUTING.md) for the full suite, [Architecture](ARCHITECTURE.md)
for recovery rules, [Features](FEATURES.md) for planned work and
[Security](SECURITY.md) for private reporting.
