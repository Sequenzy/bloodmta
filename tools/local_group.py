#!/usr/bin/env python3
"""Create two or four independent SMTP test queues for one loopback discard sink."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tomllib


SINK = "127.0.0.1:2626"


class Failure(Exception):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Failure("invalid_arguments")


def invoke(binary, action, config):
    command = [binary, action, config]
    if action == "check":
        command.append("--json")
    env = os.environ.copy()
    env.pop("BLOODMTA_TOKEN", None)
    env.pop("BLODMTA_TOKEN", None)
    try:
        run = subprocess.run(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, timeout=15, check=True)
        result = json.loads(run.stdout)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise Failure(f"{action}_failed") from exc
    code = "init_created" if action == "init" else "ok"
    if not isinstance(result, dict) or result.get("ok") is not True or result.get("code") != code:
        raise Failure(f"{action}_failed")


def configure(path, endpoint, connections):
    # Keep init's TOML escaping for the absolute spool path, including unusual
    # directory names. Refuse any template with a different destination or policy.
    spool = str(path) + ".spool"
    with os.fdopen(os.open(path, os.O_RDWR | os.O_NOFOLLOW), "r+", encoding="utf-8") as config:
        info = os.fstat(config.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_mode & 0o077 or os.path.lexists(spool)):
            raise Failure("unsafe_config")
        source = config.read().replace('listen = ["127.0.0.1:2525"]', f'listen = ["{endpoint}"]', 1)
        # One site shares the cap across all recipient domains, even ones
        # that would normally select a provider-specific connection pool.
        source += f"\ndefault_providers = false\n\n[limits]\nconnections = {connections}\n"
        expected = {"hostname": "local.test", "listen": [endpoint], "relay_from": ["127.0.0.1"],
                    "smart_host": "127.0.0.1", "remote_port": 2626, "spool": spool,
                    "default_providers": False, "limits": {"connections": connections}}
        if tomllib.loads(source) != expected:
            raise Failure("unsafe_config")
        config.seek(0)
        config.write(source)
        config.truncate()
    return spool


def create(args):
    if not args.instances <= args.connections <= 10_000 * args.instances:
        raise Failure("invalid_connections")
    binary = shutil.which(args.binary)
    if not binary:
        raise Failure("binary_not_found")
    binary = str(Path(binary).resolve(strict=True))
    # Resolve the parent only. mkdir must reject even a dangling final symlink.
    root = args.directory.parent.resolve(strict=True) / args.directory.name
    try:
        root.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise Failure("directory_exists") from exc

    base, extra = divmod(args.connections, args.instances)
    instances, created = [], []
    try:
        for i in range(args.instances):
            config = root / f"queue-{i + 1}.toml"
            endpoint = f"127.0.0.1:{2525 + i}"
            connections = base + (i < extra)
            invoke(binary, "init", config)
            created.append(config)
            spool = configure(config, endpoint, connections)
            invoke(binary, "check", config)
            instances.append({"endpoint": endpoint, "connections": connections, "spool": spool,
                              "argv": [binary, "serve", str(config)]})
    except BaseException:
        # Never recursively remove a spool or any unrecognized file.
        for path in created:
            with contextlib.suppress(OSError):
                path.unlink()
        with contextlib.suppress(OSError):
            root.rmdir()
        raise
    return {"ok": True, "directory": str(root), "connections": args.connections,
            "sink": {"endpoint": SINK, "argv": [binary, "sink", SINK]}, "instances": instances}


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=["create"])
    parser.add_argument("directory", type=Path, help="new directory in an existing parent")
    parser.add_argument("--binary", default="bloodmta", help="path or executable name")
    parser.add_argument("--instances", type=int, choices=[2, 4], default=4)
    parser.add_argument("--connections", type=int, default=50, help="total outbound cap, default 50")
    try:
        result = create(parser.parse_args())
    except Failure as exc:
        result = {"ok": False, "code": str(exc)}
    except (OSError, ValueError):
        result = {"ok": False, "code": "setup_failed"}
    print(json.dumps(result))
    if not result["ok"]:
        return 2 if result["code"].startswith("invalid_") else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
