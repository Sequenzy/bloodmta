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

Synthetic SMTP messages per second on one eight-core Apple M1 Pro laptop running Linux arm64.
The client, server and receiver shared the machine. Each row links to raw trials.
Ratios are medians of paired BloodMTA and KumoMTA trials. Each trial sends
20,000 messages with repeated bodies over 200 connections. See the
[load generator](bench/mta/load.py) and [KumoMTA policy](bench/mta/kumomta.lua).

| Workload | BloodMTA | KumoMTA | Ratio |
|---|---:|---:|---:|
| [SMTP 5 KB, unsigned](bench/mta/results/deferred/rsa/smtp-plain.json) | 28,275 | 11,809 | 2.37× |
| [SMTP 50 KB, unsigned](bench/mta/results/deferred/rsa/smtp-plain.json) | 19,577 | 7,579 | 2.64× |
| [SMTP 5 KB, RSA-2048](bench/mta/results/deferred/rsa/smtp-signed.json) | 11,511 | 5,777 | 1.91× |
| [SMTP 50 KB, RSA-2048](bench/mta/results/deferred/rsa/smtp-signed.json) | 10,125 | 4,265 | 2.33× |
| [SMTP 5 KB, three-prime RSA-2048](bench/mta/results/deferred/rsa/smtp-three-primes.json) | 14,637 | 6,260 | 2.33× |
| [SMTP 50 KB, three-prime RSA-2048](bench/mta/results/deferred/rsa/smtp-three-primes.json) | 11,847 | 4,342 | 2.73× |

**SMTP** measures delivery to a local sink. BloodMTA syncs before acceptance.
The table uses KumoMTA's default durability (`kumod`). The raw reports also
include [forced sync](bench/mta/README.md) (`kumod-sync`). Peak server memory
for unsigned 5 KB mail was 17.5 MiB for BloodMTA and 287.8 MiB
for KumoMTA. Earlier disturbed trials remain archived alongside the clean runs
in [bench/mta/results/deferred/rsa](bench/mta/results/deferred/rsa).

These runs exclude Internet latency, MX lookups, TLS and slow receivers.
CPU masks on the same laptop cannot predict performance on other machines.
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
