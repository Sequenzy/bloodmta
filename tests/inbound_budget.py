#!/usr/bin/env python3
"""Exercise aggregate SMTP input and body accounting on real sockets. Usage: tests/inbound_budget.py BINARY"""
from pathlib import Path
import shutil
import smtplib
import ssl
import subprocess

import e2e as e


def client(m, trust):
    c = smtplib.SMTP("127.0.0.1", m.port, timeout=10)
    if trust:
        c._host = "mx.bloodmta.test"
        c.starttls(context=trust)
    assert c.ehlo()[0] == 250 and c.has_extn("chunking")
    return c


def start(c):
    assert c.mail("ann@example.org")[0] == 250
    assert c.rcpt("you@one.test")[0] == 250


def chunk(c, data, last=False):
    c.putcmd("BDAT", f"{len(data)}" + (" LAST" if last else ""))
    c.send(data)
    return c.getreply()[0]


def budgets(tls):
    remote = e.Receiver(e.free_port())
    extra, trust = "", None
    if tls:
        cert, key = e.certificate("mx.bloodmta.test")
        extra = f'[tls]\ncert_file = "{cert}"\nkey_file = "{key}"\n'
        trust = ssl.create_default_context(cafile=cert)
    m = e.Mta("budget-" + str(tls), remote.server_address[1], extra=extra, top="max_inbound_bytes = 131072\n")
    # Keep one unfinished message in memory, fragmented across multiple network reads.
    # Each complete non-final chunk is a synchronization point.
    big = e.message("later", "x" * 40000 + "\r\n").encode()
    with client(m, trust) as other:
        for i in range(3):
            holding = client(m, trust)
            start(holding)
            for _ in range(8):
                assert chunk(holding, b"x" * 8192) == 250
            start(other)
            assert chunk(other, b"QUIT\r\n" + big, last=True) == 452
            assert other.noop()[0] == 250
            start(other)
            assert other.data(big)[0] == 452
            assert other.noop()[0] == 250
            # Different paths release the same allocation. RSET keeps the connection alive.
            if i == 0:
                assert holding.rset()[0] == 250
            elif i == 1:
                assert holding.quit()[0] == 221
            else:
                holding.close()
                assert other.noop()[0] == 250
            start(other)
            if i == 1:
                assert chunk(other, big, last=True) == 250
            else:
                assert other.data(big)[0] == 250
            holding.close()
    delivered = remote.wait_for(3)
    assert len(delivered) == 3 and all(e.without_trace(msg) == big for _, _, msg in delivered)
    m.stop()
    remote.shutdown()
    remote.server_close()


def retained_input():
    # The body is gone after RSET. The capacity of a small command buffer remains
    # allocated, so other sessions cannot reuse those bytes until it closes.
    m = e.Mta("retained", e.free_port(), top="max_inbound_bytes = 1024\n")
    with client(m, None) as a, client(m, None) as b:
        for holder in (a, b):
            assert holder.docmd("NOOP", "x" * 380)[0] == 250
            assert holder.rset()[0] == 250
        for _ in range(3):
            c = client(m, None)
            try:
                assert c.docmd("NOOP", "x" * 380)[0] == 421
            finally:
                c.close()
        assert a.quit()[0] == 221
        with client(m, None) as c:
            assert c.docmd("NOOP", "x" * 380)[0] == 250
    m.stop()


def check_config():
    config = Path(e.WORK) / "check.toml"
    base = f'hostname = "mx.bloodmta.test"\nlisten = ["127.0.0.1:2525"]\nspool = "{e.WORK}/spool"\n'
    for limit in ("0", "1023", "-1", '"100"', "1024", "268435456"):
        config.write_text(base + "max_inbound_bytes = " + limit + "\n")
        result = subprocess.run([e.BIN, "check", config], capture_output=True, timeout=10)
        assert result.returncode == (0 if limit in ("1024", "268435456") else 1), limit


if __name__ == "__main__":
    try:
        check_config()
        retained_input()
        budgets(False)
        budgets(True)
        print("PASS SMTP aggregate memory limits, plaintext and TLS")
    finally:
        e.cleanup_servers()
        shutil.rmtree(e.WORK)
