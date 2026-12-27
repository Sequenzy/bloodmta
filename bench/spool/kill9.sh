#!/bin/sh
# Kills a writer with SIGKILL at random moments and checks that every id it had reported as
# committed is still there and intact. Usage: kill9.sh SPOOLBENCH ROUNDS
# This proves process-crash safety. Power loss is covered by the simulated tests in pkg/spool.
set -eu
bin=$1 rounds=$2
work=$(mktemp -d "${TMPDIR:-$HOME/.cache}/blodmta-kill9.XXXXXX")
trap 'rm -rf "$work"' EXIT
i=0
while [ "$i" -lt "$rounds" ]; do
    i=$((i + 1))
    dir=$work/$i
    : > "$work/acked"
    "$bin" stream "$dir" 5000 8 >> "$work/acked" & pid=$!
    while [ ! -s "$work/acked" ]; do kill -0 "$pid" || { echo "round $i: the writer died"; exit 1; }; sleep 0.01; done
    sleep "0.$(awk -v s="$i$$" 'BEGIN { srand(s); printf "%03d", 40 + int(rand() * 300) }')"
    kill -9 "$pid"
    wait "$pid" 2>/dev/null || true
    # Only complete lines count: `read` fails on a last line that the kill cut short.
    acked=0
    while read -r id; do acked=$id; done < "$work/acked"
    [ "$acked" -gt 0 ] || { echo "round $i: nothing was committed before the kill, so nothing was tested"; exit 1; }
    found=$("$bin" verify "$dir" 5000) || { echo "round $i: FAILED acked=$acked $found"; exit 1; }
    highest=$(echo "$found" | sed 's/.*highest=\([0-9]*\).*/\1/')
    [ "$highest" -ge "$acked" ] || { echo "round $i: LOST MAIL acked=$acked $found"; exit 1; }
    echo "round $i: ok acked=$acked $found"
    rm -rf "$dir"
done
