# RSA-2048 signing on Linux

Build from the repository root with Clang, OpenSSL 3 and pthreads. The benchmark
links the production signer and verifier from source. Match the compiler and
optimization flags to the relay build when comparing rates. It uses no mail, network or key files.

```bash
mkdir -p "$HOME/.cache"
out=$(mktemp -d "$HOME/.cache/dkim.XXXXXXXX")
clang -O2 -std=gnu11 -Wall -Wextra -Werror -pthread \
  bench/mta/signing_provider.c pkg/ossl/ossl_shim.c -lcrypto -o "$out/signing_provider"

# Production scaling, including the 64-worker boundary
"$out/signing_provider" --threads 1,4,8,16,24,32,64 --rounds 4 --pairs 2048 > "$out/production.csv"

# Short paired smoke test with the OpenSSL default provider
"$out/signing_provider" --provider default --threads 1,4 --rounds 2 --pairs 16
```

Omit `--provider` for production only. For an installed offload provider, replace
`default` with its exact OpenSSL provider name. The comparison loads it into
a separate library context and checks the actual signing provider on every
worker context. Supporting algorithms such as SHA-256 can still come
from the default provider. A missing provider, unsupported operation or unexpected EVP
fallback fails the run. Selection alone cannot confirm hardware use inside
the provider. Check the device counters separately when measuring offload.

The defaults are 1, 4, 8, 16, 24 and 32 workers, 4 rounds and 2,048 pairs per
trial. Choose distinct counts from 1 to 64 and at least one pair per worker.
Each pair signs two precomputed SHA-256 digests with two fresh in-memory
two-prime RSA-2048 keys using PKCS#1 v1.5. Both paths use the same keys for
the whole run and identical digests within each comparison. Worker counts
rotate and the first signer alternates by round.

The production signer pools up to 32 signing contexts per key. A caller
that finds every slot busy creates a temporary context. The comparison
provider has a dedicated context per worker and key. Above 32 concurrent
callers, a difference in rates can include the cost of overflow work.
The 64-worker example above measures production alone.

CSV rates cover signing and worker synchronization. Key generation, 12 warmup
pairs per worker and verification are outside the timer. `cpu_us_per_pair`
uses process CPU time across threads. Divide by two for CPU per signature.
The benchmark emits a row only after the existing verifier accepts every
timed signature with a separately loaded public key. Discard partial CSV on
a nonzero exit. These measurements exclude the rest of DKIM and mail delivery.
