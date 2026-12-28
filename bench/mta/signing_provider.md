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

See the [CPU-only RSA measurements](results/raw-signing/README.md) for
paired results on EPYC and M1 Pro.

## Compare two builds on identical keys

Use the linked comparison for compiler flags or a change to the signing
shim. Both versions use the same libcrypto, two keys, input digests, worker
count and inherited CPU mask. Each version loads its own copy of the keys
and keeps its own context pool. Neither receives the other version's
signatures. After each trial the probe reconstructs every original digest
and verifies the output using the baseline verifier and public keys.
Discard the entire file if either implementation fails a check.

From the baseline checkout, set `candidate` to the root of the other
checkout. This example compares the usual build with native optimization.
Use identical flags on both sides to isolate a code change.

```bash
candidate=${candidate:-.}
mkdir -p "$HOME/.cache"
out=$(mktemp -d "$HOME/.cache/dkim.XXXXXXXX")
flags=(-std=gnu11 -Wall -Wextra -Werror -pthread)
clang "${flags[@]}" -O2 -c pkg/ossl/ossl_shim.c -o "$out/base.o"
clang "${flags[@]}" -O3 -march=native \
  -Dblodmta_rsa_load=candidate_load -Dblodmta_rsa_free=candidate_free \
  -Dblodmta_rsa_sign=candidate_sign -Dblodmta_rsa_verify=candidate_verify \
  -c "$candidate/pkg/ossl/ossl_shim.c" -o "$out/other.o"
clang "${flags[@]}" -O2 -DSIGNING_CANDIDATE bench/mta/signing_provider.c \
  "$out/base.o" "$out/other.o" -lcrypto -o "$out/paired"
# Choose CPUs in the process's allowed set.
taskset -c 4-7 "$out/paired" --threads 4 --pairs 8192 --rounds 6 > "$out/paired.csv"
```

This build rejects `--provider`. It alternates `production` and `candidate`
first in successive rounds. Divide candidate signatures/s by production
signatures/s within each round and worker count, then take the median
of those ratios. Check process CPU time per signature too. A busy host
can change elapsed time without changing how much CPU a signature costs.
Repeat with fresh keys to check close results. This measures the whole
signing call, including the implementation selected at key load and any
fallback. It cannot prove which path ran inside a candidate.
