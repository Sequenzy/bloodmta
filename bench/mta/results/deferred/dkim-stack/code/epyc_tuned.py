"""One persistent client, durable 201, optional prebuilt frames, same validation."""
import argparse
import asyncio
import os
from pathlib import Path
from unittest.mock import patch

from epyc_framed import bench, epyc_split, framed, require


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("bloodmta", "kumod", "root", "output"):
        parser.add_argument("--"+name, required=True, type=Path)
    parser.add_argument("--prebuilt", action="store_true")
    parser.add_argument("--single-signer", action="store_true")
    parser.add_argument("--prefill", action="store_true")
    o = parser.parse_args()
    o.mode, o.smoke, o.timeout = 201, False, 180
    os.umask(0o077)
    require(sorted(os.sched_getaffinity(0)) == [4, 5, 6, 7] and os.listdir("/sys/class/net") == ["lo"],
            "expected the isolated four-core setup")
    configure, inputs, save = bench.configure, bench.inputs, bench.compare.save

    def tuned(work, programs, role, http, smtp, dest, options, keys, token):
        cmd, env = configure(work, programs, role, http, smtp, dest, options, keys, token)
        if role == "bloodmta":
            path = work / "config.toml"
            text = path.read_text()
            marker = "reserved_journal = true\n"
            require(text.count(marker) == 1, "expected reserved journal")
            settings = "prefill_journal = true\n" if o.prefill else ""
            if len(keys) == 1 and o.single_signer:
                settings += "delivery_cpus = [4, 7]\n"
            path.write_text(text.replace(marker, marker + settings))
        return cmd, env

    def fingerprints(programs):
        here = Path(__file__)
        return inputs(programs | {"matrix": here, "split_receiver": here.with_name("epyc_split.py"),
                                  "base_client": here.with_name("epyc_client.py"),
                                  "transport": here.with_name("epyc_framed.py")})

    def record(path, report):
        report.update(reserved_journal=True, prefill_journal=o.prefill,
                      single_key_placement=[4, 7] if o.single_signer else "auto",
                      dual_key_placement="auto")
        if o.prebuilt:
            report.update(http_transport="preframed_blocking_socket", smtp_receiver="independent")
        save(path, report)

    with patch.object(bench, "configure", tuned), patch.object(bench, "inputs", fingerprints), \
            patch.object(bench.compare, "save", record):
        if o.prebuilt:
            with patch.object(bench, "Receiver", epyc_split.Independent), \
                    patch.object(asyncio, "start_server", epyc_split.proxy), patch.object(bench, "measure", framed):
                bench.uvloop.run(bench.run(o))
        else:
            bench.uvloop.run(bench.run(o))


if __name__ == "__main__":
    main()
