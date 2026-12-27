#!/usr/bin/env python3
"""Compare a release build to both KumoMTA modes, round by round. See RUN.md."""
import argparse
import datetime
import hashlib
import json
import os
import platform
import statistics
import sys
import tempfile
from pathlib import Path

import load

TARGETS = (2, 3, 4, 5, 10)
DEFAULT_CASES = [(5000, False), (5000, True), (50000, False)]


def case(value):
    size, sep, suffix = value.partition(":")
    if sep and suffix != "dkim":
        raise argparse.ArgumentTypeError("expected BYTES or BYTES:dkim")
    return load.body_size(size), bool(sep)


def options():
    p = argparse.ArgumentParser(description=__doc__)
    load.common_args(p)
    load.instance_args(p)
    p.add_argument("--bloodmta", "--blodmta", dest="blodmta", metavar="PATH", required=True, type=Path)
    p.add_argument("--kumod", required=True, type=Path, help="one KumoMTA binary for both modes")
    p.add_argument("--baseline", type=Path, help="also check for regressions against a previous BloodMTA build")
    p.add_argument("--sink", type=Path, help="fixed receiver binary for every trial (default: --bloodmta)")
    p.add_argument("--rounds", default=3, type=load.positive)
    p.add_argument("--case", dest="cases", action="append", type=case, metavar="BYTES[:dkim]",
                   help="repeat to select cases (default: 5000, 5000:dkim, 50000)")
    p.add_argument("--target", choices=TARGETS, type=int, default=2)
    p.add_argument("--output", required=True, type=Path, help="JSON report, updated after each trial")
    o = p.parse_args()
    o.sink = (o.sink or o.blodmta).resolve()
    o.blodmta, o.kumod = o.blodmta.resolve(), o.kumod.resolve()
    if o.baseline:
        o.baseline = o.baseline.resolve()
    o.cases = o.cases or DEFAULT_CASES
    if len(set(o.cases)) != len(o.cases):
        p.error("duplicate case")
    return o


def fingerprint(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return dict(path=str(path.resolve()), sha256=digest.hexdigest())


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def metadata(o):
    modes = ["blodmta", "kumod"]
    if getattr(o, "sync", True):  # diagnose.py can omit synchronous KumoMTA
        modes.append("kumod-sync")
    if o.baseline:
        modes.append("baseline")
    affinity = getattr(o, "blodmta_cpus", None)
    if affinity is not None and o.baseline:
        raise ValueError("--blodmta-cpus cannot be combined with --baseline")
    workers = load.worker_count(o)
    instances = {name: load.instance_count(name, o) for name in modes}
    paths = dict(blodmta=o.blodmta, kumod=o.kumod, sink=o.sink)
    if o.baseline:
        paths["baseline"] = o.baseline
    for path in paths.values():
        if not path.is_file() or not os.access(path, os.X_OK):
            raise ValueError(f"{path} is not an executable file")
    paths.update({f: load.HERE / f for f in ("compare.py", "load.py", "kumomta.lua")})
    files = {k: fingerprint(p) for k, p in paths.items()}
    if o.baseline and files["baseline"]["sha256"] == files["blodmta"]["sha256"]:
        raise ValueError("the baseline and candidate binaries are identical")
    return dict(platform=platform.platform(), python=platform.python_version(), cpus=sorted(os.sched_getaffinity(0)),
                page_bytes=os.sysconf("SC_PAGE_SIZE"), clock_ticks_per_s=load.CLOCK_TICKS,
                files=files, instances=instances, blodmta_workers=workers, blodmta_cpus=affinity,
                blood_threads=os.getenv("BLOOD_THREADS"),
                messages=o.messages, connections=o.connections, out=o.out, unique_bodies=o.unique_bodies,
                spool_parent=str((Path.home() / ".cache").resolve()), signing="RSA-2048 when enabled",
                key_primes=getattr(o, "key_primes", 2),
                loaders=min(load.LOADERS, o.messages, o.connections), domains=load.DOMAINS,
                cases=[dict(size=s, dkim=d) for s, d in o.cases], rounds=o.rounds, timeout_s=o.timeout)


def paired(candidate, reference, baseline):
    """Ratios are always candidate divided by reference. Zero CPU ticks cannot establish a win."""
    speed = candidate["delivered_per_s"] / reference["delivered_per_s"]
    peak = candidate["peak_bytes"] / reference["peak_bytes"]
    cpu = None
    if candidate["cpu_ticks"] and reference["cpu_ticks"]:
        cpu = candidate["cpu_s_per_message"] / reference["cpu_s_per_message"]
    result = dict(candidate_instances=candidate["instances"], reference_instances=reference["instances"],
                  candidate_workers=candidate.get("workers", 1), speedup=speed, peak_ratio=peak, cpu_ratio=cpu)
    if baseline:
        result["no_regression"] = speed >= 1 and peak <= 1 and cpu is not None and cpu <= 1
    else:
        result["lower_resources"] = peak < 1 and cpu is not None and cpu < 1
    return result


def summarize(rounds, name):
    baseline = name == "baseline"
    pairs = [paired(r["blodmta"], r[name], baseline) for r in rounds]
    speeds = [p["speedup"] for p in pairs]
    summary = dict(candidate_instances=pairs[0]["candidate_instances"], reference_instances=pairs[0]["reference_instances"],
                   candidate_workers=pairs[0]["candidate_workers"], pairs=pairs,
                   min_speedup=min(speeds), median_speedup=statistics.median(speeds),
                   max_peak_ratio=max(p["peak_ratio"] for p in pairs),
                   max_cpu_ratio=max(p["cpu_ratio"] for p in pairs) if all(p["cpu_ratio"] is not None for p in pairs) else None)
    if baseline:
        summary["no_regression"] = all(p["no_regression"] for p in pairs)
    else:
        summary["lower_resources"] = all(p["lower_resources"] for p in pairs)
        summary["passes"] = {f"{t}x": min(speeds) >= t and summary["lower_resources"] for t in TARGETS}
    return summary


def save(path, report):
    # A stopped run leaves the last complete snapshot, explicitly marked incomplete.
    data = json.dumps(report, indent=2, allow_nan=False) + "\n"
    f = tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False)
    try:
        with f:
            f.write(data)
        os.replace(f.name, path)
    finally:
        Path(f.name).unlink(missing_ok=True)


def compare(o, report):
    report["metadata"] = metadata(o)
    save(o.output, report)
    key = load.signing_key(o.key_primes) if any(dkim for _, dkim in o.cases) else None
    programs = {"blodmta": o.blodmta, "kumod": o.kumod, "kumod-sync": o.kumod}
    if o.baseline:
        programs["baseline"] = o.baseline
    o.hold = False
    for i, (o.size, o.dkim) in enumerate(o.cases):
        case_report = dict(size=o.size, dkim=o.dkim, rounds=[])
        report["cases"].append(case_report)
        for n in range(o.rounds):
            order = list(programs)
            if (n + i) % 2:
                order.reverse()
            rows = {}
            case_report["rounds"].append(rows)
            print(f"Round {n + 1}/{o.rounds}, {o.size} bytes, DKIM {o.dkim}", flush=True)
            for name in order:
                mode = "blodmta" if name == "baseline" else name
                started = now()
                row = load.run(mode, programs[name], o, key)
                if row["instances"] != report["metadata"]["instances"][name]:
                    raise RuntimeError(f"unexpected instance count for {name}")
                if mode == "blodmta" and row.get("workers", 1) != report["metadata"]["blodmta_workers"]:
                    raise RuntimeError(f"unexpected worker count for {name}")
                if name == "blodmta" and row.get("cpus") != report["metadata"]["blodmta_cpus"]:
                    raise RuntimeError("unexpected CPU affinity for BloodMTA")
                rows[name] = dict(started=started, **row)
                load.display(name, row)
                save(o.output, report)
        case_report["comparisons"] = {}
        for name in list(programs)[1:]:
            summary = summarize(case_report["rounds"], name)
            case_report["comparisons"][name] = summary
            print(f"  BloodMTA × {summary['candidate_instances']} (workers={summary['candidate_workers']})"
                  f" vs {name} × {summary['reference_instances']},"
                  f" worst {summary['min_speedup']:.3f}x, median {summary['median_speedup']:.3f}x,",
                  summary.get("passes", summary.get("no_regression")), flush=True)

    # Report no win if any benchmark input changed while the run was in progress.
    if report["metadata"]["files"] != metadata(o)["files"]:
        raise RuntimeError("an executable, script or policy changed during the comparison")
    checks = [c["comparisons"] for c in report["cases"]]
    report["no_regression"] = all(c["baseline"]["no_regression"] for c in checks) if o.baseline else None
    report["passes"] = {f"{t}x": all(c[k]["passes"][f"{t}x"] for c in checks for k in ("kumod", "kumod-sync"))
                        and report["no_regression"] is not False for t in TARGETS}
    report["passed"] = report["passes"][f"{o.target}x"]
    report["complete"] = True


def main():
    o = options()
    if o.output.exists() and not o.output.is_file():
        print(f"not a regular output file: {o.output}", file=sys.stderr)
        return 2
    inputs = [o.blodmta, o.kumod, o.sink, o.baseline, *load.HERE.glob("*.py"), load.HERE / "kumomta.lua"]
    if any(p and p.resolve() == o.output.resolve() for p in inputs):
        print("output cannot overwrite a benchmark input", file=sys.stderr)
        return 2
    report = dict(started=now(), target=o.target, cases=[], complete=False, passed=False)
    try:
        compare(o, report)
    except (Exception, KeyboardInterrupt) as exc:
        report["error"] = f"{type(exc).__name__}: {exc}"
        print(report["error"], file=sys.stderr)
    report["finished"] = now()
    try:
        save(o.output, report)
    except OSError as exc:
        print(f"could not save report: {exc}", file=sys.stderr)
        return 2
    if not report["complete"]:
        return 2
    print("PASS" if report["passed"] else "FAIL", o.output)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
