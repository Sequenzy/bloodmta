# Two-key RSA signing latency on Linux

Build from the repository root with Clang, OpenSSL 3 and pthreads. Use
`taskset -pc $$` to see the allowed CPU IDs and `lscpu -e=CPU,CORE,SOCKET`
to check placement. Set `PRIMARY_CPU` and `HELPER_CPU` to distinct allowed
IDs. For a physical-core comparison choose separate cores and record their
types on hybrid CPUs.

```bash
mkdir -p "$HOME/.cache"
out=$(mktemp -d "$HOME/.cache/dkim.XXXXXXXX")
clang -O2 -std=gnu11 -Wall -Wextra -Werror -pthread \
  bench/mta/signing_latency.c pkg/ossl/ossl_shim.c -lcrypto -o "$out/signing_latency"
"$out/signing_latency" "$PRIMARY_CPU" "$HELPER_CPU" > "$out/latency.csv"
```

The probe keeps one pair outstanding. In `dual-serial` the primary signs
both digests in order. In `dual-parallel` a persistent helper signs the
second digest. The timer includes both synchronization barriers. Each round
uses the same precomputed SHA-256 digests in both modes and the same two
ephemeral RSA-2048 keys throughout the run.

Six rounds alternate which mode runs first. Each mode gets 32 warmup pairs
and 512 measured pairs per round. After timing, the production verifier
checks every signature, including warmups, against separately loaded public
keys. Discard partial CSV on a nonzero exit.

CSV reports mean, median and nearest-rank p99 microseconds per pair.
Divide serial by parallel latency within each round for speedup. This
measures signing and synchronization only. DKIM preparation, queueing
and delivery are outside the probe.
