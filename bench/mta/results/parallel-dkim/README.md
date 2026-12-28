# Two RSA signatures on a lightly loaded relay

With two spare signer cores, the time for a pair of RSA-2048 signatures
fell by about half on the Arm laptop and 45% on the EPYC VM. Actual mail
delivery improved less. Keep [parallel DKIM](../../../../API.md#optional-parallel-dkim-signing)
off by default. Try it on a relay that often signs with two keys and has
idle workers. Check tail latency and CPU costs under your own load.

## Time to sign two digests

The [signing probe](../../signing_latency.md) uses the existing signer,
two ephemeral keys and one outstanding job. The primary signs both
digests in sequence or hands one to a persistent helper. The timer
includes the handoff. Both signatures are verified after timing.
Six rounds alternate order with 32 warmups and 512 measured pairs per
round and mode. The table gives medians of the six p50s in microseconds
and the median of the six within-round speedups.

| Linux machine | CPUs | Serial µs | Parallel µs | Speedup |
|---|---|---:|---:|---:|
| [M1 Pro](latency-arm.csv) | 2 and 3 | 689 | 348 | 1.98× |
| [EPYC Rome VM](latency-epyc.csv) | 5 and 6 | 1,284 | 709 | 1.82× |

One signature still requires the same RSA operation. These timings exclude
DKIM preparation and delivery. A busy helper can be slower than signing
twice locally. The laptop had three parallel rounds with p99 above 3 ms.

## From native HTTP POST to the loopback SMTP sink

[All trials](trials.csv) use the same release executable on each side
of a pair. Only the candidate enables `api.parallel_dkim`. The builds
used Blood 0.0.23, with `--release` on Arm and `BLOOD_CPU=native`
and `--release --opt 3` on x86-64. The laptop had eight shared CPUs.
The VM container had four assigned vCPUs, 4–7. The load driver, relay and
sink share those CPUs. Neither host guarantees exclusive physical cores.
The CSV records the binary hashes. The first three runs preceded a local
variable rename and a Copy annotation on the split status enum. The EPYC
repeat used automatic placement on the updated release build.

Run the [delivery driver](../../signing_delivery.md) with the same
executable for both paths and `--parallel-dkim --rounds 6 --messages 512`.
Each text message has two RSA-2048 signatures. Each trial uses a fresh
spool. The driver alternates order and checks durable receipts, message
contents, both signatures and recovered acceptance and delivery events.
The fixed-placement control adds `--delivery-cpus 5,2,3,0,1,4,7` and uses
four rounds of 256 messages for sparse and mixed traffic only. Across
the four runs the driver validated 59,392 deliveries and 118,784 signatures.

Sparse traffic waits for the full HTTP 201 and the body at the SMTP sink
before posting again. Mixed traffic alternates eight sparse messages and
an eight-client burst. Saturated traffic uses eight clients continuously.
The table reports median within-round ratios with the option on divided
by off. Higher rate is better. Lower latency and CPU per message are
better. Latency ends at the later of HTTP receipt and SMTP body arrival.
The final column counts actual splits across the enabled trials.

| Machine | Load | Rate | Rate range | p50 | p99 | CPU | Splits |
|---|---|---:|---:|---:|---:|---:|---:|
| Arm auto | sparse | 1.80× | 1.35–4.43 | 0.54 | 0.61 | 0.39 | 2,197 |
| Arm auto | mixed | 1.58× | 0.68–1.74 | 0.68 | 1.15 | 0.57 | 820 |
| Arm auto | saturated | 1.15× | 0.83–1.72 | 0.64 | 0.62 | 1.06 | 1 |
| EPYC auto | sparse | 1.21× | 1.09–1.27 | 0.79 | 0.90 | 1.11 | 2,827 |
| EPYC auto | mixed | 1.10× | 1.03–1.20 | 0.94 | 0.90 | 1.03 | 1,216 |
| EPYC auto | saturated | 1.06× | 1.03–1.16 | 0.89 | 0.98 | 0.95 | 0 |
| Arm fixed | sparse | 1.17× | 1.00–1.36 | 0.95 | 0.78 | 1.34 | 884 |
| Arm fixed | mixed | 1.06× | 1.02–1.77 | 0.73 | 0.82 | 0.98 | 404 |
| EPYC repeat | sparse | 1.18× | 1.06–1.27 | 0.81 | 0.93 | 1.17 | 2,798 |
| EPYC repeat | mixed | 1.08× | 0.93–1.21 | 0.99 | 0.96 | 1.06 | 1,192 |
| EPYC repeat | saturated | 0.96× | 0.93–1.09 | 1.11 | 0.95 | 1.04 | 0 |

Automatic placement on Arm also moved the first two signers from efficiency
cores to performance cores. With placement fixed, the sparse advantage
shrank and CPU per message rose. Host load varied substantially. The
mixed Arm p99 increased 15% with automatic placement. At saturation the
two machines together split only one of 9,216 enabled messages, so these
runs provide no evidence that splitting increases sustained capacity.
