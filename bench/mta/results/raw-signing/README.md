# CPU-only RSA-2048 signing

The current signer reached **5,925 signatures/s on four EPYC vCPUs** and
**18,938 signatures/s on eight M1 Pro CPUs**. No alternative doubled
throughput on either machine. The largest gain from changing how EPYC
workers acquire signing contexts was 1.2%. Repeating that experiment
with fresh keys gave a 1.2% loss. The production signer remains unchanged.

[Individual trials](trials.csv) include 4,915,200 timed signatures.
[Separate CPU profiles](profile.csv) cover another 65,536. The baseline
verifier checked all of them after timing. These measurements exclude
mail handling, hashing the input, key generation, warmup and verification
by the benchmark. The signer's own internal checks remain inside the timer.

## Where the CPU time went

| Linux host | Workers | Reference signatures/s | 2× target | CPU µs/signature | Private operation share |
|---|---:|---:|---:|---:|---:|
| EPYC Rome VM, CPUs 4–7 | 4 | 5,925 | 11,850 | 675 | 96.16% |
| M1 Pro, CPUs 0–7 | 8 | 18,938 | 37,876 | 413 | 94.95% |

Reference rates and process CPU costs are medians of six uninstrumented
rounds of 16,384 pairs. The last column comes from a separate four-round
run with 4,096 pairs per round on the same CPUs. In a temporary build we
summed thread CPU time around `fast_private_bn` on EPYC and the input
conversion plus `fast_private` on Arm. We reset the counts after warmup,
checked one private operation per signature and saw no EVP fallback in
these runs. The median of `private_cpu_s / cpu_s` includes the cost of
reading the clocks. This is a CPU breakdown for these builds and keys.

With unchanged private operation cost and CPU availability, even removing
every other cost would give about 1.04× on EPYC or 1.05× on Arm. This is
an optimistic bound on changes outside that operation. Some of the
remaining work, including blinding and verification, is essential.
Holding those other costs fixed, doubling total throughput would require
the private operation itself to run about 2.08× and 2.11× faster respectively.

## Paired experiments

Each cell gives the median of candidate signatures/s divided by production
signatures/s **within each round**. Values above 1 are faster. Each pair
used the same two fresh two-prime RSA-2048 keys and SHA-256 digests, with
PKCS#1 v1.5 padding. Keys were reused across rounds of a run. Trial order
alternated. The machines were shared, so the small differences below
should be interpreted with the CPU costs and repeat run in mind.

| Experiment in the CSV | EPYC | M1 Pro |
|---|---:|---:|
| Start each worker's search at its last successful slot (`hint`) | 1.012× | 1.001× |
| Repeat `hint` with new keys (`repeat`) | 0.988× | — |
| Align context slots to 128 bytes (`spaced`) | 0.999× | 0.998× |
| Both context changes (`hint-spaced`) | 0.999× | 0.999× |
| Clang `-O3 -march=native` (`native`) | 1.007× | — |
| Native flags plus the slot hint (`both`) | 0.990× | — |
| Profile-guided build (`pgo0`) | — | 0.999× |
| Clang `-Os` (`compact`) | — | 1.000× |
| Function and loop alignment of 128 and 64 bytes (`align`) | — | 1.005× |
| Clang `-mtune=apple-m1` (`m1`) | — | 0.953× |

Use the [linked comparison](../../signing_provider.md#compare-two-builds-on-identical-keys)
with 8,192 pairs on EPYC and 16,384 on Arm. Runs used six rounds except
`repeat` and `both`, which used eight. Baseline code was
[34905d7](https://github.com/Sequenzy/bloodmta/commit/34905d78f5e8e6acd1180bafaf93925633769f5e)
with Clang 18.1.3 and OpenSSL 3.0.13 on EPYC, Clang 22.1.8 and OpenSSL
3.6.5 on Arm, and `-O2` on both. The slot experiment kept the existing
exclusive claims and full scan with wraparound. It retained only an
integer index per thread. The profile-guided candidate used a Clang
instrumented training build at `-O0` with one and three workers and
a final `-O2` build. Training results may depend on the path chosen at
key load. These variants were local experiments.

## EPYC library comparisons

| Implementation | Paired rate | Median signatures/s |
|---|---:|---:|
| OpenSSL default EVP, 3.0.13 (`default`) | 1.003× | 5,805 |
| OpenSSL default EVP, 3.5.5 (`evp-new`) | 0.988× | 5,790 |
| AMD AOCL-Cryptography 6.0.0 (`aocl`) | 0.676× | 3,952 |
| Botan 2.19.3 base provider (`botan`) | 0.390× | 2,198 |
| NSS 3.98 internal software token (`nss`) | 0.325× | 1,910 |

The [provider probe](../../signing_provider.md) compared each library
with the production shim in the same process, on four workers. Each
ratio uses that run's own baseline. Both sides of `evp-new` and `aocl`
loaded OpenSSL 3.5.5. The other comparisons used 3.0.13. AOCL used its
`alcp` provider at the AVX2 eZen level with AOCL-Utils disabled, six rounds
and 8,192 pairs. Other runs used four rounds and 4,096 pairs. NSS and
Botan used local adaptations of the probe with one signing context per
worker and key. These two adapters and the CPU instrumentation are
experiment-only code outside the release. All comparisons used software
on the assigned CPUs. No dedicated accelerator or external signing service
participated.
