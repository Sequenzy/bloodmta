# Contributing to BloodMTA

Use synthetic mail on loopback. Keep spools, tokens, keys, real messages and
machine paths out of commits, issues and logs. Report suspected vulnerabilities
[privately](SECURITY.md). Follow the [code of conduct](CODE_OF_CONDUCT.md).

Start with the [local build](README.md#try-it-on-loopback) and read the
[package rules](ARCHITECTURE.md#rules). For the full suite use Linux, Python
3.11+, GCC, Clang with sanitizer runtimes and the OpenSSL 3 CLI and
headers. From the repository root with Blood 0.0.23 on PATH, run the same
[test script](.github/test.sh) as CI. It fetches locked packages, runs
`blood check` and `blood test`, builds the release executable and runs the
Python integration, client, signer and benchmark harness tests. The integration
tests bind loopback sockets and intentionally kill child processes.

```sh
sh .github/test.sh
```

Review diagnostics with `blood lint`. For changes to the spool, queue or
engine, exercise additional simulated crashes, disk failures, network faults
and parser fuzzing seeds (see [testing proof](docs/testing-proof.md)).

```sh
blood test pkg/mta -k "every promised" --seeds 1000
blood test pkg/mta -k "network simulation" --seeds 100
blood test -k "fuzz" --seeds 200
python3 tests/network_faults.py .blood/bloodmta
python3 fuzz/run_smoke.py .blood/bloodmta
```

Include the failure case and a regression test with a fix. Describe effects
on acknowledgements, retry behavior, existing spools and clients. For performance
claims include hardware, settings, both sides of any comparison, trial variation
and sanitized raw data. Check that the reader can reproduce the workload.
