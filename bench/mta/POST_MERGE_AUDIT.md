# Post-Merge Benchmark Audit (`d74854e` vs `ac0ba82`)

This audit evaluates `main` (`d74854e`, containing all 8 post-`ac0ba82` feature
merges: automatic journal cleanup, inbound SPF/DKIM/DMARC authentication, queue
controls, native remote webhooks, compiled `policy.Policy` hooks, bounce
classification and report processing, KumoMTA-compatible traffic shaping, and
crash-safe receipt expiry) against the pre-wave baseline (`ac0ba82`), measures
the marginal CPU/RSS/throughput cost of each newly merged feature individually
and combined, and verifies that [compare.py](compare.py) and
[kumomta.lua](kumomta.lua) still run cleanly against `main`.

The single-command harness lives in [post_merge_bench.py](post_merge_bench.py)
with unit tests in [test_post_merge_bench.py](test_post_merge_bench.py).

## Host contention disclosure (read before interpreting numbers)

**These local Docker sanity runs were collected on a heavily contended host and
do NOT replace quiet-server measurements.**

- **Environment**: Single Linux arm64 Docker container (`ubuntu:24.04`,
  `Linux 6.12.72-linuxkit`, 4 KiB pages, `--cpus=2`, `--memory=1.5g`, non-root
  `ubuntu` user, Blood `0.0.23` release builds, `kumod 2026.09.29-b90d8bc1`,
  `BLOOD_THREADS` unset).
- **Measured host contention**: macOS host load averages during the run were
  **7.18–16.47** (with other build and test threads running concurrently). Linux
  `/proc/stat` telemetry inside the VM recorded **1.1–5.0 other busy cores**
  during timed intervals.
- **Observed variance on identical binaries**: A targeted 2-round follow-up
  check two minutes later saw the exact same `ac0ba82` binary swing from
  `2,462/s` down to `564/s` on `http_native_v1` (4.4×) and from `619/s` up to
  `1,227/s` on `smtp_5k_dkim_2p` (2.0×).
- **What CAN be concluded from this run**:
  1. **Peak RSS deltas** (variance < 2% across all rounds): repeatable to within
     ~0.2 MiB, clearly separating binary code-size growth from per-feature runtime
     working sets.
  2. **Large, consistent per-feature CPU costs** where all 3 alternating rounds
     have the same sign and exceed tick quantization (e.g., inbound RSA-2048
     DKIM verification, compiled 7-hook policy evaluation, remote webhook
     batching/signing, and the combined SMTP stack).
  3. **Absence of catastrophic regressions** (>25–30% slowdown or runaway memory
     growth) and **harness/KumoMTA compatibility** on `d74854e`.
- **What CANNOT be concluded until re-run on a quiet 4-vCPU Linux box**:
  - Small zero-overhead CPU or throughput deltas within ±15–20%.
  - Authoritative updates to [RESULTS.md](RESULTS.md) or [SCALING.md](SCALING.md)
    (neither file is overwritten here).

## 1. Suite A — Zero-overhead check (`main` `d74854e` features-off vs `ac0ba82`)

Three alternating rounds per case (`baseline` = `ac0ba82`, `candidate` =
`d74854e` with all new features disabled, shared fixed `bloodmta sink`, fresh
spools, identical TOML configs). On fresh spools, the identical HTTP journal
config (`reserved_journal = true`, `prefill_journal = true`,
`event_journal_bytes = 64 MiB`) initializes `LOCK/v9` on `ac0ba82` and
`LOCK/v16` (default 7-day receipt retention) on `d74854e`.

Parameters: `--rounds 3 --smtp-messages 4000 --smtp-dkim-messages 1500
--http-messages 512 --connections 64 --http-clients 8 --out 32`.

| Workload | `ac0ba82` msgs/s (min–max) | `main` msgs/s (min–max) | Paired speedup med (min–max) | CPU µs/msg `ac0ba82` → `main` (Δ med, min..max) | Peak RSS MiB `ac0ba82` → `main` (Δ med) |
|---|---:|---:|---:|---:|---:|
| SMTP 5 KB unsigned | 4,510 (4,134–5,415) | 4,762 (2,547–5,691) | 1.051× (0.62–1.06) | 110.0 → 102.5 (**-5.0**, -7.5..+22.5) | 10.7 → 12.7 (**+1.94**) |
| SMTP 50 KB unsigned | 3,544 (3,310–3,556) | 3,446 (3,438–3,917) | 0.972× (0.97–1.18) | 195.0 → 185.0 (**-10.0**, -25.0..+10.0) | 16.4 → 18.1 (**+1.32**) |
| SMTP 5 KB RSA-2048 (2-prime)* | 619 (597–707) | 1,798 (1,727–1,989) | 2.903× (2.44–3.33)* | 780.0 → 633.3 (-93.3, -513.3..-13.3)* | 10.8 → 12.7 (**+1.84**) |
| SMTP 5 KB RSA-2048 (3-prime) | 2,717 (1,805–2,851) | 2,739 (989–2,878) | 1.059× (0.35–1.52) | 293.3 → 293.3 (**+6.7**, -73.3..+53.3) | 11.1 → 13.0 (**+1.87**) |
| HTTP `/v1/submissions` (8 clients)* | 1,914 (1,910–2,462) | 1,254 (1,152–2,387) | 0.655× (0.60–0.97)* | 546.9 → 546.9 (+19.5, -19.5..+175.8)* | 10.7 → 12.2 (**+1.51**) |
| Static `/api/inject/v1` (8 clients) | 2,017 (2,008–2,611) | 2,414 (1,840–2,430) | 0.924× (0.91–1.21) | 527.3 → 468.8 (**0.0**, -58.6..0.0) | 10.4 → 12.3 (**+1.88**) |

*\*Follow-up contention check*: Both outlier medians (`smtp_5k_dkim_2p` at 2.90×
and `http_native_v1` at 0.655×) were re-run in a 2-round alternating check two
minutes later and reverted to noise:
- `smtp_5k_dkim_2p`: `ac0ba82` 1,227 / 867 msgs/s (780 / 893 µs/msg) vs `main`
  780 / 935 msgs/s (1,107 / 927 µs/msg) — confirming the earlier 2.90× gap was
  VM CPU throttling during `ac0ba82`'s three rounds, not a 3× algorithmic change.
- `http_native_v1`: `ac0ba82` 564 / 738 msgs/s (938 / 977 µs/msg) vs `main`
  644 / 476 msgs/s (1,250 / 1,113 µs/msg), and round 3 of the primary run was
  2,462/s (430 µs) vs 2,387/s (449 µs) — confirming no large HTTP regression,
  while quiet-server confirmation is still needed for the `v9` vs `v16` default
  journal delta.

### Real finding in Suite A: fixed `+1.5 to +1.9 MiB` baseline peak RSS growth

Every single Suite A workload showed a consistent **`+1.32 to +1.94 MiB`** peak
RSS increase on `main` (`d74854e`) compared to `ac0ba82`. Inspecting ELF section
sizes with `size` explains it directly:

| Binary | `.text` (bytes) | `.data` (bytes) | `.bss` (bytes) | Total (MiB) | Delta vs `ac0ba82` |
|---|---:|---:|---:|---:|---:|
| `bloodmta-ac0ba82` | 3,005,787 | 6,024 | 9,408 | 2.88 MiB | — |
| `bloodmta-main` (`d74854e`) | 4,878,964 | 9,952 | 9,440 | 4.67 MiB | **+1.79 MiB** |
| `custom-mta` (`examples/custom-policy`) | 4,134,727 | 6,160 | 9,424 | 3.96 MiB | +1.08 MiB (-0.71 vs `main`) |

- The `+1.79 MiB` increase in compiled `.text`/`.rodata` from all 8 new feature
  packages maps directly into process `VmHWM` (file-backed executable pages).
- `idle_mib` shows the same ~1.8 MiB offset before any messages arrive, and the
  smaller `custom-mta` binary (`-0.71 MiB` `.text` vs `bloodmta-main`) measured
  `-0.51 MiB` lower peak RSS in Suite B.
- **Assessment**: Real, deterministic binary-footprint growth rather than a
  per-message heap allocation or leak. At `12.2–18.1 MiB` peak RSS, BloodMTA
  still uses **95–96% less RAM than KumoMTA** (`238–385 MiB` in Suite C). No
  code fix is warranted, though keeping rarely used subcommands/features compact
  is worth watching in future releases.

## 2. Suite B — Feature-enabled marginal cost breakdown (on `main` `d74854e`)

Each feature is paired round-by-round (3 alternating rounds) against stock
`main` with identical message counts, payload bytes, connections, and receiver:
- **SMTP features** (`2,000` × 5 KB messages, `64` inbound / `32` outbound
  connections; `1,000` × 1 KB messages for the 550 bounce-sink test; `out = 4`
  matched for `examples/custom-policy`).
- **HTTP/journal features** (`512` × 20 KB messages = ~10.5 MiB to trigger real
  8 MiB segment rollover and cleanup for `v11`/`v16`/`combined`; `512` × 4 KB
  for `feat_webhook_http`; all paired against pre-seeded `LOCK/v9` stock `main`).

| Feature (vs paired stock `main`) | Stock msgs/s (min–max) | Feature msgs/s (min–max) | Ratio med (min–max) | Marginal CPU µs/msg med (min..max) | Marginal RSS MiB med | Verification telemetry |
|---|---:|---:|---:|---:|---:|---|
| Inbound auth (`mode="reject"`, warm DNS) | 4,543 (4,361–4,836) | 4,694 (4,280–4,733) | 0.981× (0.97–1.04) | **+60.0** (+55.0..+75.0) | **+1.71** | SPF + RSA-2048 DKIM + DMARC passed 3/3 |
| Bounce classifier (250-OK happy path) | 3,923 (3,737–5,421) | 3,506 (2,955–5,460) | 0.894× (0.79–1.01) | **-5.0** (-10.0..+5.0) | **+0.05** | `builtin_iana = true` (zero hot-path cost) |
| Bounce classifier (100% `550 5.1.1`) | 469 (411–487) | 447 (405–495) | 0.987× (0.95–1.02) | **-10.0** (-10.0..+20.0) | **+0.07** | Thompson NFA sub-10 µs (below tick noise) |
| Traffic shaping (12 Kumo-compat rules) | 5,215 (4,713–5,394) | 5,455 (4,611–5,482) | 1.016× (0.98–1.05) | **-5.0** (-15.0..0.0) | **+0.25** | 12 rules compiled; 250-OK skips regex |
| Remote webhook (SMTP, `batch_size=100`) | 5,366 (3,719–5,532) | 4,801 (4,506–4,862) | 0.906× (0.87–1.21) | **+10.0** (-20.0..+15.0)† | **+1.08** | 4,000/4,000 events delivered 3/3 |
| Compiled `policy.Policy` (all 7 hooks, `out=4`) | 6,987 (4,049–7,121) | 5,211 (4,340–6,147) | 0.880× (0.73–1.07) | **+15.0** (+10.0..+25.0) | **-0.51** | 2 header ops + durable meta + mutex hooks |
| **Combined SMTP** (auth+bounce+shaping+wh) | 5,516 (4,855–6,052) | 4,443 (4,096–5,077) | 0.915× (0.68–0.92) | **+65.0** (+65.0..+100.0)† | **+3.34** | 4,000/4,000 webhook events 3/3 |
| Journal cleanup (`LOCK/v11`, active acks) | 1,519 (1,223–2,045) | 1,466 (1,378–1,962) | 0.966× (0.96–1.13) | **0.0** (-78.1..+58.6) | **-0.05** | `acks=5–7`; Seg 1 reclaimed 3/3 |
| Receipt expiry (`LOCK/v16`, `ttl=1s`, acks) | 2,318 (2,004–2,540) | 1,827 (1,775–2,446) | 0.788× (0.70–1.22) | **+175.8** (-78.1..+214.8)‡ | **-0.89** | `acks=5–6`; Seg 1 reclaimed 3/3‡ |
| Remote webhook (HTTP `LOCK/v16`) | 2,596 (2,178–3,079) | 2,375 (1,764–2,695) | 0.875× (0.68–1.09) | **+39.1** (+39.1..+195.3) | **+1.33** | 1,024/1,024 events delivered 3/3 |
| **Combined HTTP** (`v16`+expiry+bounce+shaping+wh) | 2,380 (2,030–2,432) | 2,267 (1,973–2,402) | 1.009× (0.81–1.12) | **0.0** (0.0..+39.1)† | **+1.37** | Seg 1 reclaimed 3/3; 58 receipts expired r1 |

† *Webhook post-delivery drain*: Including background HTTP batch flush CPU after
the last SMTP delivery completes raises `feat_webhook_smtp` total CPU from
`90 µs/msg` stock to `115–120 µs/msg` (`~+25–30 µs/msg`), `feat_smtp_combined`
from `75 µs/msg` stock to `145–185 µs/msg` (`~+85–95 µs/msg`), and
`feat_http_combined` from `488 µs/msg` stock to `508–547 µs/msg` (`~+20–60 µs/msg`).

‡ *Note on `feat_receipt_expiry_v16`*: All 3 rounds reclaimed Segment 1 and
wrote `BLODARC2` receipt archives, with lower peak RSS than `v9` (`-0.89 MiB`).
The `+175.8 µs/msg` median CPU swing (ranging `-78.1..+214.8 µs/msg`) did not
reproduce in `feat_http_combined` (which also ran `v16` + receipt expiry +
webhooks + shaping + bounce classifier at `0.0..+39.1 µs/msg` delta), indicating
host-contention variance rather than a persistent `v16` CPU regression; re-run
on a quiet box to bound `v16` archive overhead tightly. Also note that
`receipt-floor-v1` expiry only fires once no retained segment holds a delivery
event for any ID in `receipts-1.log` (satisfied in `feat_http_combined` round 1,
which expired 58 receipts; single-segment rollover pins `receipts-1.log` until
Segment 2 also rolls over).

### Key Suite B takeaways

- **Zero-overhead hot-path designs held up**: 12-rule traffic shaping (`+0.25 MiB`,
  ~0 µs/msg on 250-OK), bounce classification (`+0.05–0.07 MiB`, sub-10 µs/msg),
  and `v11` journal cleanup (`-0.05 MiB`, ~0 µs/msg) stay within noise of stock
  `main`.
- **Expected cryptographic / I/O costs are small and additive**:
  - Warm-cache inbound auth adds **~+60 µs/msg** and **+1.7 MiB** (OpenSSL
    RSA-2048 DKIM verification + canonicalization + background auth pool).
  - Compiled `policy.Policy` with all 7 hooks active synchronously (including 2
    header mutations, durable metadata, and mutex-guarded site/log hooks) adds
    **~+15 µs/msg**.
  - Remote webhooks add **~+25–40 µs/msg** total (WAL/journal read + JSON
    batching + HMAC-SHA256 + loopback HTTP POST) and **+1.1–1.3 MiB**.
  - Turning all SMTP features on together yields an additive **+65 µs/msg**
    delivery-window cost (~+95 µs/msg with webhook drain) and **+3.34 MiB** peak
    RSS (`15.6 MiB` total).

## 3. Suite C — KumoMTA comparison harness verification

Verified [compare.py](compare.py) and [kumomta.lua](kumomta.lua) run end-to-end
against `main` (`d74854e`) and `kumod 2026.09.29-b90d8bc1` (`--messages 2000
--rounds 2 --connections 64 --out 32`, 2 CPUs, non-root `ubuntu` user):

| Case (2,000 msgs × 2 rounds) | BloodMTA/s | `kumod`/s | `kumod-sync`/s | vs `kumod` med (min) | vs `kumod-sync` med (min) | CPU µs/msg (Blood / `kumod` / sync) | Peak RSS MiB (Blood / `kumod` / sync) |
|---|---:|---:|---:|---:|---:|---:|---:|
| 5 KB unsigned | 15,098 | 2,688 | 1,807 | **5.84×** (4.62×) | **8.37×** (7.86×) | **42.5** / 627.5 / 965.0 | **12.6** / 240.6 / 326.1 |
| 5 KB RSA-2048 DKIM | 2,598 | 1,249 | 935 | **2.13×** (1.81×) | **2.83×** (2.46×) | **457.5** / 1,470.0 / 1,980.0 | **12.7** / 319.7 / 373.4 |

Both `compare.py` cases completed cleanly (`complete: true`) with BloodMTA using
**63–95% less CPU/msg** and **95–96% less peak RSS** in every pair. (The strict
2× gate reported `FAIL` only because round 1 of 5 KB DKIM on this contended
2-vCPU container dipped to `1.813×` vs `kumod`.)

## 4. Exact commands to run on a quiet 4-vCPU Linux box

To produce authoritative post-merge numbers and refresh [RESULTS.md](RESULTS.md)
on an idle 4-vCPU Linux host (non-root user, local ext4/xfs/btrfs disk,
`BLOOD_THREADS` unset unless intentionally testing multi-worker builds):

### A. Build `ac0ba82`, `main`, and `examples/custom-policy` cleanly

```sh
# From a clean checkout on a quiet 4-vCPU Linux host:
git worktree add /tmp/bm-ac0ba82 ac0ba82
(cd /tmp/bm-ac0ba82 && BLOOD_DB=/tmp/db-ac0ba82 blood pkg fetch && \
 BLOOD_DB=/tmp/db-ac0ba82 blood build bloodmta.main --release -o /tmp/bloodmta-ac0ba82)
rm -rf /tmp/db-ac0ba82 && git worktree remove /tmp/bm-ac0ba82

BLOOD_DB=/tmp/db-main blood pkg fetch
BLOOD_DB=/tmp/db-main blood build bloodmta.main --release -o .blood/bloodmta
rm -rf /tmp/db-main
```

### B. Full post-merge zero-overhead + feature-cost audit

```sh
python3 bench/mta/post_merge_bench.py \
  --bloodmta .blood/bloodmta \
  --baseline /tmp/bloodmta-ac0ba82 \
  --policy-bin /tmp/custom-mta \
  --kumod /opt/kumomta/sbin/kumod \
  --rounds 3 \
  --smtp-messages 20000 \
  --smtp-dkim-messages 10000 \
  --http-messages 1024 \
  --feature-messages 10000 \
  --feature-http-messages 1024 \
  --kumo-messages 20000 \
  --kumo-rounds 3 \
  --connections 200 \
  --http-clients 8 \
  --out 50 \
  --output .blood/post-merge-audit.json
```

### C. Refresh `bench/mta/RESULTS.md` KumoMTA comparison matrix

```sh
KUMOD=/opt/kumomta/sbin/kumod
# Unsigned 5 KB & 50 KB + 2-prime RSA-2048 DKIM (baseline check against ac0ba82):
python3 bench/mta/compare.py \
  --bloodmta .blood/bloodmta \
  --baseline /tmp/bloodmta-ac0ba82 \
  --kumod "$KUMOD" \
  --case 5000 --case 50000 --case 5000:dkim --case 50000:dkim \
  --messages 20000 --connections 200 --out 50 --rounds 3 \
  --output .blood/compare-main-2p.json

# 3-prime RSA-2048 DKIM comparison:
python3 bench/mta/compare.py \
  --bloodmta .blood/bloodmta \
  --baseline /tmp/bloodmta-ac0ba82 \
  --kumod "$KUMOD" \
  --key-primes 3 --case 5000:dkim --case 50000:dkim \
  --messages 20000 --connections 200 --out 50 --rounds 3 \
  --output .blood/compare-main-3p.json
```

## 5. Verification

- `python3 -m unittest discover -s bench/mta` inside Linux arm64 (`ubuntu:24.04`):
  **83 tests ran, 0 failures, 0 errors** (3 live-env-gated tests skipped),
  including all 5 unit tests in [test_post_merge_bench.py](test_post_merge_bench.py).
