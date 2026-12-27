# Synthetic loopback HTTP delivery

Use the public BloodMTA `bench/mta/compare.py` and `bench/mta/load.py` helpers
on the import path. The Python interpreter needs uvloop, multidict and dkimpy.
OpenSSL must be on PATH. The script creates ephemeral RSA-2048 keys. It uses
a disposable, local disk spool and loopback addresses only.

From the directory containing `serial_http.py` and `synthetic.lua`, supply
`MTA_HELPERS` (absolute path to bench/mta), `BLOODMTA`, `KUMOD` and
`RUN` (absolute path to a fresh directory on disk). Select the intended
Python environment first. Run with external networking disabled.

```bash
set -eu
unset BLOOD_THREADS
export PYTHONPATH="$MTA_HELPERS"
mkdir -p "$RUN"
for test in smoke full; do
    args=()
    if [[ "$test" == smoke ]]; then args=(--smoke); fi
    for mode in 201 202; do
        python3 -B serial_http.py --bloodmta "$BLOODMTA" --kumod "$KUMOD" \
          --root "$RUN/spools" --mode "$mode" "${args[@]}" \
          --output "$RUN/http-$mode-$test.json"
    done
done
```

The smoke uses 32 messages and one round of text and double-signed attachment.
The main series runs three rounds each of six workloads with 1,024 unique
messages per trial. Each trial uses one MTA, one persistent connection and
one outstanding HTTP request, one message per submission. Each matched pair
reverses order in the next round. No output file is overwritten. A trial is
recorded after the harness validates every delivery and DKIM signature.
Inspect `complete` before using a report. Use `confirmed_per_s` and pair by
case and round. KumoMTA is the only speed denominator. Keep 201 and opt-in
202 separate. Both include delivery and all outstanding receipt reads.

KumoMTA uses static MIME, deferred generation on, deferred spooling off, the
default LocalDisk flush policy and the supplied synthetic Lua signing hook.
The second selector signs for platform.test on KumoMTA and example.org on
BloodMTA. This comparison checks both expected identities. It deliberately
omits any application-specific metadata, policy or third-party assets.
