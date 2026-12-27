"""One-key durable 201 with background journal prefill on four uniform vCPUs."""
import argparse
import os
from pathlib import Path
import platform
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "http-bundle"))
import reserved_http as runner

baseline = runner.configure
PLANS = {"one": [4, 7]}


def configure(work, programs, role, *args):
    cmd, env = baseline(work, programs, role, *args)
    if role in ("ahead", "one"):
        path = work / "config.toml"
        initial = path.read_text()
        assert initial.count("[[dkim]]") == initial.count("reserved_journal = true") == 1
        config = "prefill_journal = true\n"
        if role in PLANS:
            config += f"delivery_cpus = {PLANS[role]}\n"
        path.write_text(initial.replace("[[dkim]]", config + "[[dkim]]"))
    return cmd, env


async def run(o):
    assert "BLOOD_THREADS" not in os.environ
    cpus = sorted(os.sched_getaffinity(0))
    assert cpus == [4, 5, 6, 7]
    assert os.listdir("/sys/class/net") == ["lo"]
    programs = {"auto": o.candidate.resolve(), "ahead": o.variant.resolve(), "one": o.variant.resolve()}
    cases = ["text", "html", "attachment"]
    programs["kumod"] = o.kumod.resolve()
    runner.configure = configure
    o.root.mkdir(mode=0o700, parents=True, exist_ok=True)
    o.messages, o.mode, o.respond_async, o.timeout = 1024, 201, False, 180
    checks = runner.inputs(programs | {"matrix": Path(__file__)})
    report = dict(complete=False, started=runner.compare.now(), mode=201, messages=o.messages,
                  cpus=cpus, rounds=len(programs), sha256=checks, cases=cases,
                  plans=PLANS, prefill=["ahead", "one"], roles=list(programs),
                  architecture=platform.machine(), trials=[])
    with o.output.open("x"):
        pass
    runner.compare.save(o.output, report)
    keys = [runner.load.signing_key(), runner.load.signing_key()]
    for idx, case in enumerate(cases):
        profile, _, n = case.partition(":")
        signing = keys[:int(n or 1)]
        expected = [runner.message(profile, j) for j in range(o.messages)]
        for r in range(len(programs)):
            order = list(programs)
            if idx % 2:
                order.reverse()
            for role in order[r:] + order[:r]:
                row = await runner.trial(o, programs, role, expected, signing)
                row.update(role=role, case=case, round=r+1, signatures=len(signing))
                report["trials"].append(row)
                runner.compare.save(o.output, report)
                print(case, r+1, role, round(row["confirmed_per_s"]), "confirmed/s",
                      round(row["cpu_us"]), "CPU us", flush=True)
    runner.require(runner.inputs(programs | {"matrix": Path(__file__)}) == checks, "inputs changed")
    report.update(complete=True, finished=runner.compare.now())
    runner.compare.save(o.output, report)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("candidate", "kumod", "root", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--variant", type=Path, required=True)
    runner.uvloop.run(run(parser.parse_args()))
