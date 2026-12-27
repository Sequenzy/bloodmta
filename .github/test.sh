#!/bin/sh
set -eu
mkdir -p "$HOME/.cache" .blood
blood pkg fetch
blood check
blood test
blood build bloodmta.main --release -o .blood/bloodmta
for test in e2e auth inbound_budget chunking signing live_crash bulk group_crash workers doctor api quota; do
    python3 "tests/$test.py" .blood/bloodmta
done
for test in tests/test_*.py; do
    python3 "$test"
done
python3 -m unittest discover -s bench/mta
