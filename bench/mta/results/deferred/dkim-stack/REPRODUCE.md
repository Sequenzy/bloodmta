# Reproduce the synthetic loopback measurements

Run on a disposable Linux system. Use a local disk with plenty of space,
a private spool, ephemeral test keys and loopback recipients. Disable
external networking for the trials. The endpoints have different response
contracts. A throughput comparison cannot establish equivalent durability,
API compatibility or production readiness.

The Linux server HTTP 201 chart uses a [separate v9 build and procedure](RETAINED.md).
That report also contains the v8 append control and a second client experiment.

## Build the original candidate in a fresh directory

From a full clone containing these reports, with Blood 0.0.23 on PATH and
the [build prerequisites](../../../../../README.md#try-it-on-loopback)
installed, run the Bash commands below. The archive keeps the checkout's
default sources and executable unchanged. The patch changes DKIM signing and
SMTP scheduling. Custom implementations of the Blood `server.Placement`
layer must also supply `fast_cores` and `pin_fast`.

```bash
set -euo pipefail
umask 077
export REPORT="$PWD/bench/mta/results/deferred/dkim-stack"
mkdir -p .blood
export RUN=$(mktemp -d "$PWD/.blood/loopback.XXXXXXXX")
mkdir "$RUN/src"
git archive 41b3d0142534a36749ff0e3c5b9918a8164914d1 | tar -xf - -C "$RUN/src"
cd "$RUN/src"
echo "573d3aabc78fa7ffefd350a57e1d9175332bf354029f00ae64b85e517ca1877d  $REPORT/candidate.patch" | sha256sum -c -
GIT_CEILING_DIRECTORIES="$RUN" git apply --whitespace=error-all "$REPORT/candidate.patch"
mkdir -p .blood
blood pkg fetch
blood check
blood test
export BLOODMTA="$PWD/.blood/bloodmta"
BLOOD_CPU=native blood build bloodmta.main --release --opt 3 -o "$BLOODMTA"
export MTA_HELPERS="$PWD/bench/mta"
unset BLOOD_THREADS
```

Set `KUMOD` to an absolute KumoMTA executable path. The laptop used a
source build at `e632e0ea`. The server used the Ubuntu 22.04 AMD64 package
from [2026.12.14-73ab3827](https://github.com/KumoCorp/kumomta/releases/tag/2026.12.14-73ab3827)
in an Ubuntu 24.04 container with four vCPUs and a 4 GiB memory limit.
The server used OpenSSL. The candidate's accelerated signer is specific to
supported Arm CPUs. Each JSON file records the measured executable hashes.
Native builds can differ across compilers, CPUs and library versions.

## Run one series at a time

The steps below cover the original candidate on both machines. For the
separate server-only **HTTP 201 v7** series, see [the second patch and
reproduction guide](RESERVED.md). That build requires a fresh spool with
`reserved_journal = true`. Each series includes its own KumoMTA controls.

For HTTP, install Python 3.11+ with `dkimpy==1.1.8`, `multidict==7.3.0`
and `uvloop==0.24.0`. Change to `"$REPORT/http-bundle"` and follow the
[HTTP instructions](http-bundle/README.md) with the variables above.
Retain all results. The [additional laptop tests](HTTP.md#laptop-201-diagnostics)
repeat the full 201 command with `uclampset -m 1024` before `python3`,
then again without it, each with a fresh output filename.

For SMTP, use the same local setup and a fresh home for the test spools.
The following commands match the three server suites. Each invocation
runs BloodMTA, KumoMTA with the default sync policy and KumoMTA with forced
sync in alternating order. The SMTP sink reports delivery counts. The
serial HTTP harness additionally validates individual messages and signatures.

```bash
cd "$RUN/src"
mkdir -p "$RUN/user/.cache"
for suite in signed plain three-primes; do
    suffix=:dkim
    primes=2
    if [[ "$suite" == plain ]]; then suffix=""; fi
    if [[ "$suite" == three-primes ]]; then primes=3; fi
    out="$RUN/smtp-$suite.json"
    test ! -e "$out"
    status=0
    HOME="$RUN/user" python3 -B bench/mta/compare.py \
      --bloodmta "$BLOODMTA" --kumod "$KUMOD" --key-primes "$primes" \
      --case "5000$suffix" --case "50000$suffix" --connections 200 --out 50 \
      --messages 20000 --rounds 3 --timeout 420 --output "$out" || status=$?
    test "$status" -le 1
    python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1]))["complete"] else 1)' "$out"
done
```

Exit 1 on a completed SMTP run means a performance or resource target
failed. Retain the report. The laptop also ran a previous development
binary with `--baseline` and a fixed `--sink`, using a 300 s timeout.
Those two historical binaries are identified by hash in the laptop files.
The command above reproduces the candidate comparison without the optional
older build. Published SMTP reports replace local paths and omit speed
ratios against the older build. They retain its measurements.

## Verify the chart data

From the repository root, run `python3 bench/mta/results/deferred/dkim-stack/chart_data.py`
with `--output` pointing to an empty directory. Compare the resulting
`benchmarks.json` and `trials.csv` with the files in [site](../../../../../site).
The CSV retains all 684 trials. The 252 original trials keep their
labels. Each of the four server v7 series adds 36 BloodMTA and 36 KumoMTA
trials. The [tuned report](TUNED.md) links to the earlier builds, both
clients and individual rounds. The CSV numbers the second run’s three
rounds 4–6 in each six-round series. The 144 retained-journal trials
follow the original 540 rows. The last 36 rows cover the
[fc0b856 release build](RETAINED.md#release-build-fc0b856).
All retained trials use the confirmed window and leave
delivery-only, write-volume and POST latency fields blank.

Run `node bench/mta/results/deferred/dkim-stack/check_site.js` from the
repository root to check all 32 chart views, links, metric values and bar
lengths. The page opens on the Linux server and SMTP default. HTTP 201
uses the original stream client on both hosts, with the prewritten v9 build
on the server and the original v6 build on the laptop. CPU usage is
the median of process CPU seconds divided by elapsed time and the number of
available logical CPUs, expressed as a percentage. Use CPU time per email
to compare work at different throughputs.
