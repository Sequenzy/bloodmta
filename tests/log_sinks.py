#!/usr/bin/env python3
"""End-to-end loopback integration tests for BloodMTA external log sinks (Kafka, AMQP 0-9-1, NATS/JetStream)."""
import base64
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import smtplib
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

from e2e import BIN, Receiver, free_port
from api import DIGEST, TOKEN
from queue_admin import ADMIN, ADMIN_HASH

WORK = tempfile.mkdtemp(prefix="bloodmta-log-sinks-")


# ---------------------------------------------------------------------------
# Pure-Python Castagnoli CRC32C (matches RFC 3720 / Kafka RecordBatch v2)
# ---------------------------------------------------------------------------

def _make_crc32c_table():
    poly = 0x82F63B78
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ poly if (c & 1) else (c >> 1)
        table.append(c)
    return table


_CRC32C_TABLE = _make_crc32c_table()


def crc32c(data: bytes) -> int:
    c = 0xFFFFFFFF
    for b in data:
        c = _CRC32C_TABLE[(c ^ b) & 0xFF] ^ (c >> 8)
    return (c ^ 0xFFFFFFFF) & 0xFFFFFFFF


def make_cert(name, san):
    key = Path(WORK, f"{name}.key")
    cert = Path(WORK, f"{name}.cert")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-keyout", key, "-out", cert, "-days", "1", "-nodes",
            "-subj", f"/CN={name}", "-addext", f"subjectAltName={san}",
        ],
        check=True, capture_output=True,
    )
    return key, cert


def make_dkim_key(path: Path):
    subprocess.run(
        ["openssl", "genrsa", "-out", str(path), "2048"],
        check=True, capture_output=True,
    )
    os.chmod(path, 0o600)


def recv_exact(sock, n):
    chunks = []
    got = 0
    while got < n:
        part = sock.recv(n - got)
        if not part:
            raise EOFError("socket closed")
        chunks.append(part)
        got += len(part)
    return b"".join(chunks)


# ---------------------------------------------------------------------------
# Protocol-faithful Mock Kafka Broker (ApiVersions v0/v3, SASL PLAIN & SCRAM-SHA-256,
# Metadata v1, Produce v3/v7 with RecordBatch v2 + CRC32C verification)
# ---------------------------------------------------------------------------

def _read_uvarint(buf, pos):
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def _read_varint(buf, pos):
    u, pos = _read_uvarint(buf, pos)
    return (u >> 1) ^ -(u & 1), pos


def _encode_uvarint(val):
    out = bytearray()
    while val >= 0x80:
        out.append((val & 0x7F) | 0x80)
        val >>= 7
    out.append(val)
    return bytes(out)


class MockKafkaBroker:
    def __init__(self, topic, partitions=3, tls_context=None, sasl_user=None, sasl_pass=None,
                 sasl_mech="SCRAM-SHA-256", fail_produce_count=0, fallback_api_versions_v0=False,
                 node_id=1, cluster_brokers=None, partition_leaders=None):
        self.topic = topic
        self.partitions = partitions
        self.tls_context = tls_context
        self.sasl_user = sasl_user
        self.sasl_pass = sasl_pass
        self.sasl_mech = sasl_mech
        self.fail_produce_left = fail_produce_count
        self.fallback_api_versions_v0 = fallback_api_versions_v0
        self.node_id = node_id
        self.cluster_brokers = cluster_brokers  # optional list of (node_id, host, port)
        self.partition_leaders = partition_leaders  # optional dict {pid: leader_node_id}
        self.lock = threading.Lock()
        self.records = []  # list of (partition, key_str, event_dict)
        self.errors = []
        self.authed_connections = 0
        self.stop_event = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    def close(self):
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=3)

    def _accept_loop(self):
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _send_frame(self, conn, payload: bytes):
        conn.sendall(struct.pack(">I", len(payload)) + payload)

    def _handle_conn(self, raw_conn):
        conn = raw_conn
        try:
            conn.settimeout(5.0)
            if self.tls_context is not None:
                conn = self.tls_context.wrap_socket(raw_conn, server_side=True)
            authed = self.sasl_user is None
            scram_state = {}
            while not self.stop_event.is_set():
                try:
                    hdr = recv_exact(conn, 4)
                except (EOFError, socket.timeout, OSError):
                    break
                size = struct.unpack(">i", hdr)[0]
                frame = recv_exact(conn, size)
                api_key, api_ver, corr_id = struct.unpack(">hhi", frame[:8])
                pos = 8
                cid_len = struct.unpack(">h", frame[pos:pos + 2])[0]
                pos += 2 + max(cid_len, 0)
                if api_key == 18 and api_ver >= 3:
                    # Skip flexible request header TAG_BUFFER
                    _, pos = _read_uvarint(frame, pos)

                if api_key == 18:  # ApiVersions
                    if api_ver >= 3 and self.fallback_api_versions_v0:
                        self._send_frame(conn, struct.pack(">ih", corr_id, 35))
                        continue
                    apis = [(0, 0, 7), (3, 0, 1), (17, 0, 1), (18, 0, 3), (36, 0, 1)]
                    if api_ver >= 3:
                        out = bytearray(struct.pack(">ih", corr_id, 0))
                        out += _encode_uvarint(len(apis) + 1)
                        for k, mn, mx in apis:
                            out += struct.pack(">hhh", k, mn, mx) + b"\x00"
                        out += struct.pack(">i", 0) + b"\x00"
                        self._send_frame(conn, bytes(out))
                    else:
                        out = bytearray(struct.pack(">ihi", corr_id, 0, len(apis)))
                        for k, mn, mx in apis:
                            out += struct.pack(">hhh", k, mn, mx)
                        if api_ver >= 1:
                            out += struct.pack(">i", 0)
                        self._send_frame(conn, bytes(out))

                elif api_key == 17:  # SaslHandshake v1
                    mlen = struct.unpack(">h", frame[pos:pos + 2])[0]
                    mech = frame[pos + 2:pos + 2 + mlen].decode("utf-8")
                    err = 0 if mech == self.sasl_mech else 33
                    mb = self.sasl_mech.encode("utf-8")
                    out = struct.pack(">ihih", corr_id, err, 1, len(mb)) + mb
                    self._send_frame(conn, out)

                elif api_key == 36:  # SaslAuthenticate
                    blen = struct.unpack(">i", frame[pos:pos + 4])[0]
                    ab = frame[pos + 4:pos + 4 + blen]
                    if self.sasl_mech == "PLAIN":
                        parts = ab.split(b"\x00")
                        ok = len(parts) == 3 and parts[1].decode() == self.sasl_user and parts[2].decode() == self.sasl_pass
                        if ok:
                            authed = True
                            with self.lock:
                                self.authed_connections += 1
                            resp = struct.pack(">ihhi", corr_id, 0, -1, 0)
                        else:
                            msg = b"auth failed"
                            resp = struct.pack(">ihh", corr_id, 58, len(msg)) + msg + struct.pack(">i", 0)
                        if api_ver >= 1:
                            resp += struct.pack(">q", 0)
                        self._send_frame(conn, resp)
                    elif self.sasl_mech == "SCRAM-SHA-256":
                        text = ab.decode("utf-8")
                        if not scram_state:
                            assert text.startswith("n,,")
                            bare = text[3:]
                            attrs = dict(p.split("=", 1) for p in bare.split(","))
                            cnonce = attrs["r"]
                            snonce = cnonce + "SRVR987654"
                            salt = b"0123456789abcdef"
                            salt_b64 = base64.b64encode(salt).decode()
                            iters = 4096
                            sfirst = f"r={snonce},s={salt_b64},i={iters}"
                            scram_state = {"bare": bare, "sfirst": sfirst, "snonce": snonce, "salt": salt, "iters": iters}
                            sb = sfirst.encode("utf-8")
                            resp = struct.pack(">ihhi", corr_id, 0, -1, len(sb)) + sb
                            if api_ver >= 1:
                                resp += struct.pack(">q", 0)
                            self._send_frame(conn, resp)
                        else:
                            attrs = dict(p.split("=", 1) for p in text.split(","))
                            assert attrs["c"] == "biws" and attrs["r"] == scram_state["snonce"]
                            dk = hashlib.pbkdf2_hmac("sha256", self.sasl_pass.encode(), scram_state["salt"], scram_state["iters"], 32)
                            ckey = hmac.new(dk, b"Client Key", "sha256").digest()
                            skey = hmac.new(dk, b"Server Key", "sha256").digest()
                            stored = hashlib.sha256(ckey).digest()
                            auth_msg = f"{scram_state['bare']},{scram_state['sfirst']},c=biws,r={scram_state['snonce']}".encode()
                            csig = hmac.new(stored, auth_msg, "sha256").digest()
                            proof = base64.b64decode(attrs["p"])
                            rec_ckey = bytes(a ^ b for a, b in zip(proof, csig))
                            if hmac.compare_digest(hashlib.sha256(rec_ckey).digest(), stored):
                                authed = True
                                with self.lock:
                                    self.authed_connections += 1
                                ssig = hmac.new(skey, auth_msg, "sha256").digest()
                                sfinal = f"v={base64.b64encode(ssig).decode()}".encode()
                                resp = struct.pack(">ihhi", corr_id, 0, -1, len(sfinal)) + sfinal
                            else:
                                msg = b"bad scram proof"
                                resp = struct.pack(">ihh", corr_id, 58, len(msg)) + msg + struct.pack(">i", 0)
                            if api_ver >= 1:
                                resp += struct.pack(">q", 0)
                            self._send_frame(conn, resp)

                elif api_key == 3:  # Metadata v1
                    if not authed:
                        break
                    brokers_list = self.cluster_brokers if self.cluster_brokers else [(self.node_id, "127.0.0.1", self.port)]
                    tb = self.topic.encode("utf-8")
                    out = bytearray(struct.pack(">ii", corr_id, len(brokers_list)))
                    for nid, bhost, bport in brokers_list:
                        hb = bhost.encode("utf-8")
                        out += struct.pack(">ih", nid, len(hb)) + hb + struct.pack(">ih", bport, -1)
                    out += struct.pack(">ii", brokers_list[0][0], 1)  # controller, 1 topic
                    out += struct.pack(">hh", 0, len(tb)) + tb + struct.pack(">Bi", 0, self.partitions)
                    for pid in range(self.partitions):
                        lid = self.partition_leaders[pid] if self.partition_leaders else self.node_id
                        out += struct.pack(">hiiiiii", 0, pid, lid, 1, lid, 1, lid)
                    self._send_frame(conn, bytes(out))

                elif api_key == 0:  # Produce v3/v7
                    if not authed:
                        break
                    tx_len = struct.unpack(">h", frame[pos:pos + 2])[0]
                    pos += 2 + max(tx_len, 0)
                    acks, timeout_ms, topic_cnt = struct.unpack(">hii", frame[pos:pos + 10])
                    pos += 10
                    part_resps = []
                    tname = ""
                    for _ in range(topic_cnt):
                        tlen = struct.unpack(">h", frame[pos:pos + 2])[0]
                        tname = frame[pos + 2:pos + 2 + tlen].decode("utf-8")
                        pos += 2 + tlen
                        pcnt = struct.unpack(">i", frame[pos:pos + 4])[0]
                        pos += 4
                        with self.lock:
                            fail_now = self.fail_produce_left > 0
                            if fail_now:
                                self.fail_produce_left -= 1
                        for _ in range(pcnt):
                            pid, rlen = struct.unpack(">ii", frame[pos:pos + 8])
                            pos += 8
                            rb = frame[pos:pos + rlen]
                            pos += rlen
                            # Verify RecordBatch v2 header & CRC32C!
                            magic = rb[16]
                            stored_crc = struct.unpack(">I", rb[17:21])[0]
                            calc_crc = crc32c(rb[21:])
                            if magic != 2 or stored_crc != calc_crc:
                                with self.lock:
                                    self.errors.append(f"bad RecordBatch magic={magic} crc={stored_crc:#x}!={calc_crc:#x}")
                                part_resps.append((pid, 2, -1))
                                continue
                            rec_cnt = struct.unpack(">i", rb[57:61])[0]
                            rpos = 61
                            parsed = []
                            for _ in range(rec_cnt):
                                rsize, rpos = _read_varint(rb, rpos)
                                end = rpos + rsize
                                _attr = rb[rpos]; rpos += 1
                                _ts_d, rpos = _read_varint(rb, rpos)
                                _off_d, rpos = _read_varint(rb, rpos)
                                klen, rpos = _read_varint(rb, rpos)
                                key_s = ""
                                if klen >= 0:
                                    key_s = rb[rpos:rpos + klen].decode("utf-8")
                                    rpos += klen
                                vlen, rpos = _read_varint(rb, rpos)
                                val = json.loads(rb[rpos:rpos + vlen].decode("utf-8"))
                                rpos = end
                                parsed.append((pid, key_s, val))
                            if fail_now:
                                part_resps.append((pid, 6, -1))  # NOT_LEADER_OR_FOLLOWER
                            elif self.partition_leaders and self.partition_leaders.get(pid) != self.node_id:
                                part_resps.append((pid, 6, -1))  # NOT_LEADER_OR_FOLLOWER
                            else:
                                with self.lock:
                                    base_off = len(self.records)
                                    self.records.extend(parsed)
                                part_resps.append((pid, 0, base_off))
                    tb = tname.encode("utf-8")
                    out = bytearray(struct.pack(">iih", corr_id, 1, len(tb)) + tb + struct.pack(">i", len(part_resps)))
                    for pid, err, base_off in part_resps:
                        out += struct.pack(">ihqq", pid, err, base_off, -1)
                        if api_ver >= 5:
                            out += struct.pack(">q", 0)
                    out += struct.pack(">i", 0)  # throttle_time_ms
                    self._send_frame(conn, bytes(out))
        except Exception as exc:
            with self.lock:
                self.errors.append(repr(exc))
        finally:
            try:
                conn.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Protocol-faithful Mock AMQP 0-9-1 Broker (PLAIN, Confirm.Select, Basic.Ack/Nack)
# ---------------------------------------------------------------------------

class MockAmqpBroker:
    def __init__(self, expected_user="guest", expected_pass="guest", expected_vhost="/",
                 tls_context=None, nack_first_batches=0):
        self.expected_user = expected_user
        self.expected_pass = expected_pass
        self.expected_vhost = expected_vhost
        self.tls_context = tls_context
        self.nack_left = nack_first_batches
        self.lock = threading.Lock()
        self.messages = []  # list of (exchange, routing_key, props, event_dict)
        self.errors = []
        self.stop_event = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    def close(self):
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=3)

    def _accept_loop(self):
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _send_frame(self, conn, ftype, channel, payload: bytes):
        conn.sendall(struct.pack(">BHI", ftype, channel, len(payload)) + payload + b"\xce")

    def _read_frame(self, conn):
        hdr = recv_exact(conn, 7)
        ftype, channel, size = struct.unpack(">BHI", hdr)
        body = recv_exact(conn, size + 1)
        if body[-1] != 0xCE:
            raise ValueError("missing 0xCE frame end")
        return ftype, channel, body[:-1]

    def _handle_conn(self, raw_conn):
        conn = raw_conn
        try:
            conn.settimeout(5.0)
            if self.tls_context is not None:
                conn = self.tls_context.wrap_socket(raw_conn, server_side=True)
            proto = recv_exact(conn, 8)
            assert proto == b"AMQP\x00\x00\x09\x01", f"bad proto: {proto!r}"

            # Send Connection.Start
            start_pl = struct.pack(">HHBBII", 10, 10, 0, 9, 0, 5) + b"PLAIN" + struct.pack(">I", 5) + b"en_US"
            self._send_frame(conn, 1, 0, start_pl)

            # Read Connection.Start-Ok
            ft, ch, pl = self._read_frame(conn)
            assert ft == 1 and ch == 0 and struct.unpack(">HH", pl[:4]) == (10, 11)
            pos = 4
            tlen = struct.unpack(">I", pl[pos:pos + 4])[0]
            pos += 4 + tlen
            mlen = pl[pos]; pos += 1
            mech = pl[pos:pos + mlen].decode(); pos += mlen
            rlen = struct.unpack(">I", pl[pos:pos + 4])[0]; pos += 4
            resp = pl[pos:pos + rlen]
            assert mech == "PLAIN"
            parts = resp.split(b"\x00")
            assert len(parts) == 3 and parts[1].decode() == self.expected_user and parts[2].decode() == self.expected_pass

            # Send Connection.Tune
            self._send_frame(conn, 1, 0, struct.pack(">HHHIH", 10, 30, 16, 65536, 30))

            # Read Connection.Tune-Ok
            ft, ch, pl = self._read_frame(conn)
            assert ft == 1 and ch == 0 and struct.unpack(">HH", pl[:4]) == (10, 31)

            # Read Connection.Open
            ft, ch, pl = self._read_frame(conn)
            assert ft == 1 and ch == 0 and struct.unpack(">HH", pl[:4]) == (10, 40)
            vlen = pl[4]
            vhost = pl[5:5 + vlen].decode()
            assert vhost == self.expected_vhost, (vhost, self.expected_vhost)
            self._send_frame(conn, 1, 0, struct.pack(">HHB", 10, 41, 0))

            # Channel.Open
            ft, ch, pl = self._read_frame(conn)
            assert ft == 1 and ch == 1 and struct.unpack(">HH", pl[:4]) == (20, 10)
            self._send_frame(conn, 1, 1, struct.pack(">HHI", 20, 11, 0))

            confirm_mode = False
            tag = 0
            pending_pub = None

            while not self.stop_event.is_set():
                try:
                    ft, ch, pl = self._read_frame(conn)
                except (EOFError, socket.timeout, OSError):
                    break
                if ft == 8:  # Heartbeat
                    self._send_frame(conn, 8, 0, b"")
                    continue
                if ft == 1:
                    cls, meth = struct.unpack(">HH", pl[:4])
                    if (cls, meth) == (85, 10):  # Confirm.Select
                        confirm_mode = True
                        self._send_frame(conn, 1, ch, struct.pack(">HH", 85, 11))
                    elif (cls, meth) == (60, 40):  # Basic.Publish
                        pos = 6  # skip class, method, reserved1
                        elen = pl[pos]; pos += 1
                        exch = pl[pos:pos + elen].decode(); pos += elen
                        rlen = pl[pos]; pos += 1
                        rkey = pl[pos:pos + rlen].decode()
                        pending_pub = {"exchange": exch, "routing_key": rkey, "body": bytearray(), "size": None, "props": {}}
                elif ft == 2 and pending_pub is not None:  # Content Header
                    _, _, body_size, pflags = struct.unpack(">HHQH", pl[:14])
                    assert pflags == 0x90C0, f"unexpected AMQP 0-9-1 Basic property flags: {pflags:#06x}"
                    pos = 14
                    props = {}
                    if pflags & 0x8000:
                        n = pl[pos]; pos += 1; props["content_type"] = pl[pos:pos + n].decode(); pos += n
                    if pflags & 0x1000:
                        props["delivery_mode"] = pl[pos]; pos += 1
                    if pflags & 0x0080:
                        n = pl[pos]; pos += 1; props["message_id"] = pl[pos:pos + n].decode(); pos += n
                    if pflags & 0x0040:
                        props["timestamp"] = struct.unpack(">Q", pl[pos:pos + 8])[0]; pos += 8
                    assert pos == len(pl), f"unparsed trailing bytes in AMQP Content Header: {pos} != {len(pl)}"
                    pending_pub["size"] = body_size
                    pending_pub["props"] = props
                elif ft == 3 and pending_pub is not None:  # Content Body
                    pending_pub["body"] += pl
                    if len(pending_pub["body"]) >= pending_pub["size"]:
                        tag += 1
                        ev = json.loads(pending_pub["body"].decode("utf-8"))
                        pub = pending_pub
                        pending_pub = None
                        with self.lock:
                            do_nack = self.nack_left > 0
                            if do_nack:
                                self.nack_left -= 1
                        if confirm_mode:
                            if do_nack:
                                self._send_frame(conn, 1, 1, struct.pack(">HHQB", 60, 120, tag, 0))
                            else:
                                with self.lock:
                                    self.messages.append((pub["exchange"], pub["routing_key"], pub["props"], ev))
                                self._send_frame(conn, 1, 1, struct.pack(">HHQB", 60, 80, tag, 0))
                        else:
                            with self.lock:
                                self.messages.append((pub["exchange"], pub["routing_key"], pub["props"], ev))
        except Exception as exc:
            with self.lock:
                self.errors.append(repr(exc))
        finally:
            try:
                conn.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Protocol-faithful Mock NATS / JetStream Broker (TLS upgrade, token auth, Core PUB & JetStream HPUB)
# ---------------------------------------------------------------------------

class MockNatsBroker:
    def __init__(self, tls_context=None, expected_token=None, jetstream=False, fail_js_503_count=0, tls_first=False):
        self.tls_context = tls_context
        self.expected_token = expected_token
        self.jetstream = jetstream
        self.fail_js_left = fail_js_503_count
        self.tls_first = tls_first
        self.lock = threading.Lock()
        self.messages = []  # list of (subject, msg_id, event_dict)
        self.errors = []
        self.js_seq = 0
        self.stop_event = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    def close(self):
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=3)

    def _accept_loop(self):
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _read_line(self, conn, buf: bytearray):
        while True:
            idx = buf.find(b"\r\n")
            if idx != -1:
                line = bytes(buf[:idx])
                del buf[:idx + 2]
                return line
            chunk = conn.recv(4096)
            if not chunk:
                raise EOFError("NATS client closed")
            buf.extend(chunk)

    def _read_bytes(self, conn, buf: bytearray, n: int):
        while len(buf) < n:
            chunk = conn.recv(4096)
            if not chunk:
                raise EOFError("NATS client closed")
            buf.extend(chunk)
        out = bytes(buf[:n])
        del buf[:n]
        return out

    def _handle_conn(self, raw_conn):
        conn = raw_conn
        buf = bytearray()
        try:
            conn.settimeout(5.0)
            info = {
                "server_id": "MOCKNATS",
                "version": "2.10.0",
                "proto": 1,
                "max_payload": 1048576,
                "headers": True,
                "tls_required": self.tls_context is not None,
                "tls_available": self.tls_context is not None,
                "auth_required": self.expected_token is not None,
            }
            if self.tls_context is not None and self.tls_first:
                conn = self.tls_context.wrap_socket(raw_conn, server_side=True)
            conn.sendall(f"INFO {json.dumps(info)}\r\n".encode("utf-8"))
            if self.tls_context is not None and not self.tls_first:
                conn = self.tls_context.wrap_socket(raw_conn, server_side=True)
            authed = self.expected_token is None
            sub_sid = "1"
            while not self.stop_event.is_set():
                try:
                    line = self._read_line(conn, buf).decode("utf-8")
                except (EOFError, socket.timeout, OSError):
                    break
                if line.startswith("CONNECT "):
                    opts = json.loads(line[8:])
                    if self.expected_token is not None:
                        if opts.get("auth_token") != self.expected_token:
                            conn.sendall(b"-ERR 'Authorization Violation'\r\n")
                            break
                        authed = True
                elif line == "PING":
                    if not authed:
                        conn.sendall(b"-ERR 'Authorization Violation'\r\n")
                        break
                    conn.sendall(b"PONG\r\n")
                elif line == "PONG":
                    pass
                elif line.startswith("SUB "):
                    parts = line.split()
                    sub_sid = parts[-1]
                elif line.startswith("PUB "):
                    if not authed:
                        conn.sendall(b"-ERR 'Authorization Violation'\r\n")
                        break
                    parts = line.split()
                    subj = parts[1]
                    reply = parts[2] if len(parts) == 4 else ""
                    nbytes = int(parts[-1])
                    payload = self._read_bytes(conn, buf, nbytes + 2)[:-2]
                    ev = json.loads(payload.decode("utf-8"))
                    if self.jetstream and reply:
                        self._reply_js(conn, reply, sub_sid, subj, "", ev)
                    else:
                        with self.lock:
                            self.messages.append((subj, "", ev))
                elif line.startswith("HPUB "):
                    if not authed:
                        conn.sendall(b"-ERR 'Authorization Violation'\r\n")
                        break
                    parts = line.split()
                    subj = parts[1]
                    reply = parts[2] if len(parts) == 5 else ""
                    hdr_len = int(parts[-2])
                    tot_len = int(parts[-1])
                    raw = self._read_bytes(conn, buf, tot_len + 2)[:-2]
                    hdrs = raw[:hdr_len].decode("utf-8")
                    body = raw[hdr_len:]
                    msg_id = ""
                    for hl in hdrs.split("\r\n"):
                        if hl.startswith("Nats-Msg-Id:"):
                            msg_id = hl.split(":", 1)[1].strip()
                    ev = json.loads(body.decode("utf-8"))
                    if self.jetstream and reply:
                        self._reply_js(conn, reply, sub_sid, subj, msg_id, ev)
                    else:
                        with self.lock:
                            self.messages.append((subj, msg_id, ev))
        except Exception as exc:
            with self.lock:
                self.errors.append(repr(exc))
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _reply_js(self, conn, reply, sid, subj, msg_id, ev):
        with self.lock:
            fail_now = self.fail_js_left > 0
            if fail_now:
                self.fail_js_left -= 1
        if fail_now:
            hdr = b"NATS/1.0 503\r\n\r\n"
            conn.sendall(f"HMSG {reply} {sid} {len(hdr)} {len(hdr)}\r\n".encode() + hdr + b"\r\n")
            return
        with self.lock:
            self.js_seq += 1
            seq = self.js_seq
            self.messages.append((subj, msg_id, ev))
        ack = json.dumps({"stream": "BLOODMTA", "seq": seq}).encode("utf-8")
        conn.sendall(f"MSG {reply} {sid} {len(ack)}\r\n".encode() + ack + b"\r\n")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

@contextmanager
def run_mta(config_path, env=None):
    merged = os.environ.copy()
    if env:
        merged.update(env)
    proc = subprocess.Popen(
        [BIN, "serve", str(config_path)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        env=merged,
    )
    try:
        deadline = time.monotonic() + 10.0
        lines = []
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                rest = proc.stderr.read().decode("utf-8", "replace")
                raise RuntimeError(f"bloodmta exited early ({proc.returncode}): {''.join(lines)}{rest}")
            line = proc.stderr.readline().decode("utf-8", "replace")
            if line:
                lines.append(line)
                if "listening on" in line:
                    break
        else:
            raise RuntimeError(f"bloodmta did not start listening: {''.join(lines)}")
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        proc.stderr.close()


def send_smtp(port, sender, recipients, subject="log-sink-test"):
    with smtplib.SMTP("127.0.0.1", port, timeout=10) as client:
        msg = f"From: {sender}\r\nTo: {', '.join(recipients)}\r\nSubject: {subject}\r\n\r\nHello log sink.\r\n"
        client.sendmail(sender, recipients, msg)


def http_get(api_port, path, token=TOKEN):
    req = urllib.request.Request(
        f"http://127.0.0.1:{api_port}{path}",
        headers={"Authorization": f"Bearer {token}"},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, resp.read().decode("utf-8")


def http_post(api_port, path, payload, token=TOKEN, idem_key=None):
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    if idem_key:
        headers["Idempotency-Key"] = idem_key
    req = urllib.request.Request(
        f"http://127.0.0.1:{api_port}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, resp.read().decode("utf-8")


def close_rx(rx):
    rx.shutdown()
    rx.server_close()


def parse_metric(text, name, **labels):
    for line in text.splitlines():
        if line.startswith("#") or not line.strip() or not line.startswith(name):
            continue
        rest = line[len(name):]
        if labels:
            if not rest.startswith("{"):
                continue
            if not all(f'{k}="{v}"' in rest for k, v in labels.items()):
                continue
        return int(line.rsplit(" ", 1)[-1])
    return None


def wait_until(pred, timeout=15.0, desc="condition"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        val = pred()
        if val:
            return val
        time.sleep(0.03)
    raise AssertionError(f"timed out waiting for {desc}")


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_kafka_tls_scram_partitioning_and_metrics():
    root = Path(WORK, "kafka-e2e")
    root.mkdir()
    key, cert = make_cert("kafka.example.org", "IP:127.0.0.1,DNS:localhost")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))

    broker = MockKafkaBroker(
        topic="bloodmta.events",
        partitions=3,
        tls_context=ctx,
        sasl_user="mta-producer",
        sasl_pass="scram-pass-0123456789",
        sasl_mech="SCRAM-SHA-256",
        fail_produce_count=1,
        fallback_api_versions_v0=True,
    )
    rx_port = free_port()
    rx = Receiver(rx_port)
    smtp_port = free_port()
    api_port = free_port()
    cfg = root / "mta.toml"
    cfg.write_text(
        f'hostname = "mx.example.org"\n'
        f'listen = ["127.0.0.1:{smtp_port}"]\n'
        f'relay_from = ["127.0.0.1"]\n'
        f'spool = "{root / "spool"}"\n'
        f'smart_host = "127.0.0.1"\n'
        f'remote_port = {rx_port}\n'
        f'outbound_tls = "off"\n\n'
        f'[api]\n'
        f'port = {api_port}\n'
        f'username = "api"\n'
        f'token_sha256 = "{DIGEST}"\n'
        f'admin_token_sha256 = "{ADMIN_HASH}"\n'
        f'sender_domains = ["example.org"]\n\n'
        f'[[log_sink]]\n'
        f'name = "kafka-main"\n'
        f'kind = "kafka"\n'
        f'brokers = ["127.0.0.1:{broker.port}"]\n'
        f'topic = "bloodmta.events"\n'
        f'acks = "all"\n'
        f'partition_key = "domain"\n'
        f'tls = true\n'
        f'ca_file = "{cert}"\n'
        f'sasl_mechanism = "scram-sha-256"\n'
        f'username = "mta-producer"\n'
        f'password_env = "BLOODMTA_KAFKA_PW"\n'
        f'events = ["delivered"]\n'
        f'batch_size = 10\n'
        f'flush_ms = 50\n'
        f'retry_first_ms = 100\n'
    )
    try:
        with run_mta(cfg, env={"BLOODMTA_KAFKA_PW": "scram-pass-0123456789"}):
            for i in range(4):
                send_smtp(smtp_port, "sender@example.org", [f"u{i}@example.net"])
            wait_until(lambda: len(broker.records) >= 4, desc="4 Kafka delivered events")
            assert not broker.errors, broker.errors
            assert broker.authed_connections >= 1
            # All filtered events must be "delivered" and keyed by "example.net" on the same partition.
            parts = set()
            for pid, key_s, ev in broker.records:
                assert ev["type"] == "delivered", ev
                assert key_s == "example.net", key_s
                parts.add(pid)
            assert len(parts) == 1, f"domain partition_key should route to 1 partition: {parts}"

            # Check /v1/health, /v1/metrics, and /api/admin/log-sinks/v1.
            st, health_raw = http_get(api_port, "/v1/health", TOKEN)
            assert st == 200
            health = json.loads(health_raw)
            assert health["ready"] is True
            assert len(health["log_sinks"]) == 1
            assert health["log_sinks"][0]["name"] == "kafka-main"
            assert health["log_sinks"][0]["kind"] == "kafka"
            assert health["log_sinks"][0]["connected"] is True
            assert health["log_sinks"][0]["sent"] >= 4

            st, metrics_raw = http_get(api_port, "/v1/metrics", TOKEN)
            assert st == 200
            assert parse_metric(metrics_raw, "blodmta_log_sink_events_sent_total", sink="kafka-main", kind="kafka") >= 4
            assert parse_metric(metrics_raw, "blodmta_log_sink_connected", sink="kafka-main", kind="kafka") == 1
            assert parse_metric(metrics_raw, "blodmta_log_sink_lag_events", sink="kafka-main", kind="kafka") == 0

            st, admin_raw = http_get(api_port, "/api/admin/log-sinks/v1", ADMIN)
            assert st == 200
            adm = json.loads(admin_raw)
            assert adm["sinks"][0]["consumer"] == "sink.kafka-main"
            assert adm["sinks"][0]["connected"] is True
    finally:
        broker.close()
        close_rx(rx)


def test_amqp_confirms_outage_nonblocking_and_nack_retry():
    root = Path(WORK, "amqp-e2e")
    root.mkdir()
    # Pick a port that is initially closed to simulate broker outage!
    amqp_port = free_port()
    rx_port = free_port()
    rx = Receiver(rx_port)
    smtp_port = free_port()
    api_port = free_port()
    cfg = root / "mta.toml"
    cfg.write_text(
        f'hostname = "mx.example.org"\n'
        f'listen = ["127.0.0.1:{smtp_port}"]\n'
        f'relay_from = ["127.0.0.1"]\n'
        f'spool = "{root / "spool"}"\n'
        f'smart_host = "127.0.0.1"\n'
        f'remote_port = {rx_port}\n'
        f'outbound_tls = "off"\n\n'
        f'[api]\n'
        f'port = {api_port}\n'
        f'username = "api"\n'
        f'token_sha256 = "{DIGEST}"\n'
        f'sender_domains = ["example.org"]\n\n'
        f'[[log_sink]]\n'
        f'name = "amqp-main"\n'
        f'kind = "amqp"\n'
        f'url = "amqp://127.0.0.1:{amqp_port}/%2f"\n'
        f'exchange = "bloodmta"\n'
        f'routing_key = "mail.{{type}}"\n'
        f'confirm = true\n'
        f'username = "mta"\n'
        f'password_env = "AMQP_PASS"\n'
        f'batch_size = 1\n'
        f'flush_ms = 50\n'
        f'retry_first_ms = 100\n'
        f'retry_max_ms = 1000\n'
    )
    broker = None
    try:
        with run_mta(cfg, env={"AMQP_PASS": "amqp-secret-99"}):
            # Broker is DOWN: mail intake & delivery MUST NOT stall!
            t0 = time.monotonic()
            send_smtp(smtp_port, "sender@example.org", ["bob@example.net"])
            rx.wait_for(1, seconds=5)
            assert time.monotonic() - t0 < 5.0

            # Health remains ready=true while AMQP sink reports connected=false and lag > 0.
            wait_until(
                lambda: parse_metric(http_get(api_port, "/v1/metrics", TOKEN)[1], "blodmta_log_sink_batches_failed_total", sink="amqp-main", kind="amqp") >= 1,
                desc="AMQP failure metric while broker down",
            )
            st, hraw = http_get(api_port, "/v1/health", TOKEN)
            assert st == 200 and json.loads(hraw)["ready"] is True
            assert json.loads(hraw)["log_sinks"][0]["connected"] is False

            # Now bring up AMQP broker on amqp_port, NACKing the first publish so retry is exercised!
            broker = MockAmqpBroker(
                expected_user="mta",
                expected_pass="amqp-secret-99",
                expected_vhost="/",
                nack_first_batches=1,
            )
            # Rebind to the configured port cleanly
            broker.close()
            broker = MockAmqpBroker.__new__(MockAmqpBroker)
            broker.expected_user = "mta"
            broker.expected_pass = "amqp-secret-99"
            broker.expected_vhost = "/"
            broker.tls_context = None
            broker.nack_left = 1
            broker.lock = threading.Lock()
            broker.messages = []
            broker.errors = []
            broker.stop_event = threading.Event()
            broker.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            broker.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            broker.sock.bind(("127.0.0.1", amqp_port))
            broker.port = amqp_port
            broker.sock.listen(16)
            broker.sock.settimeout(0.2)
            broker.thread = threading.Thread(target=broker._accept_loop, daemon=True)
            broker.thread.start()

            wait_until(lambda: len(broker.messages) >= 2, timeout=15.0, desc="AMQP accepted + delivered after recovery")
            assert not broker.errors, broker.errors
            kinds = {ev["type"] for _, _, _, ev in broker.messages}
            assert "accepted" in kinds and "delivered" in kinds, kinds
            for exch, rkey, props, ev in broker.messages:
                assert exch == "bloodmta"
                assert rkey == f"mail.{ev['type']}"
                assert props["delivery_mode"] == 2
                assert props["content_type"] == "application/json"
                assert props["message_id"] == ev["event_id"]

            wait_until(
                lambda: parse_metric(http_get(api_port, "/v1/metrics", TOKEN)[1], "blodmta_log_sink_lag_events", sink="amqp-main", kind="amqp") == 0,
                desc="AMQP lag drops to 0",
            )
    finally:
        if broker is not None:
            broker.close()
        close_rx(rx)


def test_nats_core_and_jetstream_tls_token_auth():
    root = Path(WORK, "nats-e2e")
    root.mkdir()
    key, cert = make_cert("nats.example.org", "IP:127.0.0.1,DNS:localhost")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))

    core_nats = MockNatsBroker(tls_context=None, expected_token=None, jetstream=False)
    js_nats = MockNatsBroker(
        tls_context=ctx,
        expected_token="nats-secret-tok-xyz",
        jetstream=True,
        fail_js_503_count=1,
    )
    rx_port = free_port()
    rx = Receiver(rx_port)
    smtp_port = free_port()
    cfg = root / "mta.toml"
    cfg.write_text(
        f'hostname = "mx.example.org"\n'
        f'listen = ["127.0.0.1:{smtp_port}"]\n'
        f'relay_from = ["127.0.0.1"]\n'
        f'spool = "{root / "spool"}"\n'
        f'smart_host = "127.0.0.1"\n'
        f'remote_port = {rx_port}\n'
        f'outbound_tls = "off"\n\n'
        f'[[log_sink]]\n'
        f'name = "nats-core"\n'
        f'kind = "nats"\n'
        f'url = "nats://127.0.0.1:{core_nats.port}"\n'
        f'subject = "mail.core"\n'
        f'jetstream = false\n'
        f'flush_ms = 50\n\n'
        f'[[log_sink]]\n'
        f'name = "nats-js"\n'
        f'kind = "nats"\n'
        f'url = "tls://127.0.0.1:{js_nats.port}"\n'
        f'ca_file = "{cert}"\n'
        f'token_env = "BLOODMTA_NATS_TOKEN"\n'
        f'subject = "mail.js.{{type}}"\n'
        f'jetstream = true\n'
        f'batch_size = 2\n'
        f'flush_ms = 50\n'
        f'retry_first_ms = 100\n'
    )
    try:
        with run_mta(cfg, env={"BLOODMTA_NATS_TOKEN": "nats-secret-tok-xyz"}):
            send_smtp(smtp_port, "sender@example.org", ["carol@example.net"])
            wait_until(lambda: len(core_nats.messages) >= 2, desc="NATS core events")
            wait_until(lambda: len(js_nats.messages) >= 2, desc="NATS JetStream events after 503 retry")
            assert not core_nats.errors, core_nats.errors
            assert not js_nats.errors, js_nats.errors
            assert all(subj == "mail.core" for subj, _, _ in core_nats.messages)
            for subj, msg_id, ev in js_nats.messages:
                assert subj == f"mail.js.{ev['type']}"
                assert msg_id == ev["event_id"]
    finally:
        core_nats.close()
        js_nats.close()
        close_rx(rx)


def test_retained_journal_sigkill_and_event_ack_pinning():
    root = Path(WORK, "journal-sigkill")
    root.mkdir()
    dkim_key = root / "dkim.pem"
    make_dkim_key(dkim_key)
    kafka_port = free_port()
    rx_port = free_port()
    rx = Receiver(rx_port)
    smtp_port = free_port()
    api_port = free_port()
    spool_dir = root / "spool"
    cfg = root / "mta.toml"
    cfg.write_text(
        f'hostname = "mx.example.org"\n'
        f'listen = ["127.0.0.1:{smtp_port}"]\n'
        f'spool = "{spool_dir}"\n'
        f'smart_host = "127.0.0.1"\n'
        f'remote_port = {rx_port}\n'
        f'outbound_tls = "off"\n\n'
        f'[[dkim]]\n'
        f'domain = "example.org"\n'
        f'selector = "s1"\n'
        f'key_file = "{dkim_key}"\n\n'
        f'[api]\n'
        f'port = {api_port}\n'
        f'username = "api"\n'
        f'token_sha256 = "{DIGEST}"\n'
        f'admin_token_sha256 = "{ADMIN_HASH}"\n'
        f'sender_domains = ["example.org"]\n'
        f'journal_receipts = true\n'
        f'sign_on_delivery = true\n'
        f'event_journal_bytes = 67108864\n'
        f'event_retention_seconds = 1\n\n'
        f'[[log_sink]]\n'
        f'name = "pinned-kafka"\n'
        f'kind = "kafka"\n'
        f'brokers = ["127.0.0.1:{kafka_port}"]\n'
        f'topic = "retained.events"\n'
        f'flush_ms = 50\n'
        f'retry_first_ms = 100\n'
    )
    broker = None
    try:
        # Phase 1: Start BloodMTA with Kafka broker DOWN, submit mail, verify `sink.pinned-kafka`
        # is registered in `event-ack-v1` at cursor 0, then SIGKILL BloodMTA!
        with run_mta(cfg) as proc:
            status, body = http_post(
                api_port,
                "/v1/submissions",
                {
                    "envelope_sender": "sender@example.org",
                    "recipients": [{"email": "dave@example.net"}],
                    "content": {"subject": "crash-test", "text": "durable event"},
                },
                token=TOKEN,
                idem_key="sigkill-test-1",
            )
            assert status == 201, (status, body)
            rx.wait_for(1, seconds=10)

            # Verify `sink.pinned-kafka` is registered in /api/admin/events/v1/ack at cursor 0.
            def ack_registered():
                st, raw = http_get(api_port, "/api/admin/events/v1/ack", ADMIN)
                if st != 200:
                    return False
                data = json.loads(raw)
                return any(c["name"] == "sink.pinned-kafka" for c in data.get("consumers", []))

            wait_until(ack_registered, desc="sink.pinned-kafka registered in event-ack-v1")
            st, ack_raw = http_get(api_port, "/api/admin/events/v1/ack", ADMIN)
            ack_before = json.loads(ack_raw)
            pinned = [c for c in ack_before["consumers"] if c["name"] == "sink.pinned-kafka"][0]
            assert pinned["cursor"] == 0, pinned

            # Hard crash with SIGKILL while Kafka is still down!
            proc.send_signal(signal.SIGKILL)
            proc.wait(timeout=5)

        # Phase 2: Bring Kafka broker up on kafka_port and restart BloodMTA on the same spool!
        broker = MockKafkaBroker.__new__(MockKafkaBroker)
        broker.topic = "retained.events"
        broker.partitions = 1
        broker.tls_context = None
        broker.sasl_user = None
        broker.sasl_pass = None
        broker.sasl_mech = "PLAIN"
        broker.fail_produce_left = 0
        broker.fallback_api_versions_v0 = False
        broker.node_id = 1
        broker.cluster_brokers = None
        broker.partition_leaders = None
        broker.lock = threading.Lock()
        broker.records = []
        broker.errors = []
        broker.authed_connections = 0
        broker.stop_event = threading.Event()
        broker.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        broker.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        broker.sock.bind(("127.0.0.1", kafka_port))
        broker.port = kafka_port
        broker.sock.listen(16)
        broker.sock.settimeout(0.2)
        broker.thread = threading.Thread(target=broker._accept_loop, daemon=True)
        broker.thread.start()

        with run_mta(cfg):
            wait_until(lambda: len(broker.records) >= 2, timeout=15.0, desc="recovered retained events delivered to Kafka")
            assert not broker.errors, broker.errors
            kinds = {ev["type"] for _, _, ev in broker.records}
            assert "accepted" in kinds and "delivered" in kinds, kinds

            # Verify event-ack-v1 cursor advanced above 0!
            def ack_advanced():
                st, raw = http_get(api_port, "/api/admin/events/v1/ack", ADMIN)
                if st != 200:
                    return False
                data = json.loads(raw)
                for c in data.get("consumers", []):
                    if c["name"] == "sink.pinned-kafka" and c["cursor"] > 0:
                        return True
                return False

            wait_until(ack_advanced, desc="sink.pinned-kafka cursor advanced in event-ack-v1")
            pos_file = spool_dir / "log-sinks" / "consumers" / "pinned-kafka.json"
            assert pos_file.exists()
            pos = json.loads(pos_file.read_text())
            assert pos["consumer"] == "sink.pinned-kafka"
            assert pos["source"] == "event_journal"
            assert pos["acknowledged_cursor"] > 0
    finally:
        if broker is not None:
            broker.close()
        close_rx(rx)


def test_check_json_and_secret_redaction():
    root = Path(WORK, "check-redact")
    root.mkdir()
    secret_val = "ultra-secret-sink-token-998877"
    good_cfg = root / "good.toml"
    good_cfg.write_text(
        f'hostname = "mx.example.org"\n'
        f'listen = ["127.0.0.1:{free_port()}"]\n'
        f'relay_from = ["127.0.0.1"]\n'
        f'spool = "{root / "s1"}"\n'
        f'[[log_sink]]\n'
        f'name = "nats-check"\n'
        f'kind = "nats"\n'
        f'url = "nats://127.0.0.1:4222"\n'
        f'subject = "mail.events"\n'
        f'token_env = "CHECK_SINK_TOK"\n'
    )
    env = os.environ.copy()
    env["CHECK_SINK_TOK"] = secret_val
    res = subprocess.run([BIN, "check", str(good_cfg), "--json"], capture_output=True, text=True, env=env)
    assert res.returncode == 0, res.stderr
    assert secret_val not in res.stdout and secret_val not in res.stderr
    data = json.loads(res.stdout)
    assert data["ok"] is True

    # Invalid CA bundle must fail check cleanly without leaking secret.
    bad_ca = root / "bad.pem"
    bad_ca.write_text("NOT A PEM CERTIFICATE\n")
    bad_cfg = root / "bad.toml"
    bad_cfg.write_text(
        f'hostname = "mx.example.org"\n'
        f'listen = ["127.0.0.1:{free_port()}"]\n'
        f'relay_from = ["127.0.0.1"]\n'
        f'spool = "{root / "s2"}"\n'
        f'[[log_sink]]\n'
        f'name = "nats-badca"\n'
        f'kind = "nats"\n'
        f'url = "tls://127.0.0.1:4222"\n'
        f'ca_file = "{bad_ca}"\n'
        f'subject = "mail.events"\n'
        f'token_env = "CHECK_SINK_TOK"\n'
    )
    res2 = subprocess.run([BIN, "check", str(bad_cfg), "--json"], capture_output=True, text=True, env=env)
    assert res2.returncode != 0
    assert secret_val not in res2.stdout and secret_val not in res2.stderr


def test_simultaneous_webhook_and_kafka_plain():
    """Verify [[webhook]] and [[log_sink]] fan out identically without starving each other."""
    from webhooks import WebhookCollector
    root = Path(WORK, "wh-plus-sink")
    root.mkdir()
    secret = secrets.token_hex(32)
    secret_file = root / "wh.secret"
    secret_file.write_text(secret + "\n")
    wh_rx = WebhookCollector(secret.encode())
    kafka = MockKafkaBroker(
        topic="dual.events",
        partitions=1,
        sasl_user="plain-user",
        sasl_pass="plain-pass-0123",
        sasl_mech="PLAIN",
    )
    rx_port = free_port()
    rx = Receiver(rx_port)
    smtp_port = free_port()
    cfg = root / "mta.toml"
    cfg.write_text(
        f'hostname = "mx.example.org"\n'
        f'listen = ["127.0.0.1:{smtp_port}"]\n'
        f'relay_from = ["127.0.0.1"]\n'
        f'spool = "{root / "spool"}"\n'
        f'smart_host = "127.0.0.1"\n'
        f'remote_port = {rx_port}\n'
        f'outbound_tls = "off"\n\n'
        f'[[webhook]]\n'
        f'name = "wh1"\n'
        f'url = "http://127.0.0.1:{wh_rx.port}/events"\n'
        f'secret_file = "{secret_file}"\n'
        f'batch_timeout_ms = 50\n\n'
        f'[[log_sink]]\n'
        f'name = "kf1"\n'
        f'kind = "kafka"\n'
        f'brokers = ["127.0.0.1:{kafka.port}"]\n'
        f'topic = "dual.events"\n'
        f'sasl_mechanism = "plain"\n'
        f'username = "plain-user"\n'
        f'password_env = "PLAIN_KF_PW"\n'
        f'flush_ms = 50\n'
    )
    try:
        with run_mta(cfg, env={"PLAIN_KF_PW": "plain-pass-0123"}):
            send_smtp(smtp_port, "sender@example.org", ["dual@example.net"])
            wh_rx.wait_events(lambda evs: {e["type"] for e in evs} >= {"accepted", "delivered"})
            wait_until(lambda: {ev["type"] for _, _, ev in kafka.records} >= {"accepted", "delivered"}, desc="Kafka PLAIN dual fanout")
            assert not kafka.errors, kafka.errors
            assert kafka.authed_connections >= 1
    finally:
        wh_rx.close()
        kafka.close()
        close_rx(rx)


def test_kafka_multibroker_leader_routing_and_nats_tls_first():
    """Verify Kafka routes disjoint partitions to distinct leader brokers and NATS tls_handshake_first works."""
    root = Path(WORK, "multibroker-tlsfirst")
    root.mkdir()
    key, cert = make_cert("nats-first.example.org", "IP:127.0.0.1,DNS:localhost")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))

    # Two Kafka brokers owning disjoint partitions: broker1 leads 0 & 2, broker2 leads 1.
    # BloodMTA is only configured with broker1 as bootstrap; it must discover & produce to broker2 for partition 1!
    b1 = MockKafkaBroker(topic="multi.events", partitions=3, node_id=1)
    b2 = MockKafkaBroker(topic="multi.events", partitions=3, node_id=2)
    cluster = [(1, "127.0.0.1", b1.port), (2, "127.0.0.1", b2.port)]
    leaders = {0: 1, 1: 2, 2: 1}
    b1.cluster_brokers = cluster
    b1.partition_leaders = leaders
    b2.cluster_brokers = cluster
    b2.partition_leaders = leaders

    nats_first = MockNatsBroker(tls_context=ctx, expected_token="tok-tlsfirst", jetstream=True, tls_first=True)
    rx_port = free_port()
    rx = Receiver(rx_port)
    smtp_port = free_port()
    cfg = root / "mta.toml"
    cfg.write_text(
        f'hostname = "mx.example.org"\n'
        f'listen = ["127.0.0.1:{smtp_port}"]\n'
        f'relay_from = ["127.0.0.1"]\n'
        f'spool = "{root / "spool"}"\n'
        f'smart_host = "127.0.0.1"\n'
        f'remote_port = {rx_port}\n'
        f'outbound_tls = "off"\n\n'
        f'[[log_sink]]\n'
        f'name = "kafka-multi"\n'
        f'kind = "kafka"\n'
        f'brokers = ["127.0.0.1:{b1.port}"]\n'
        f'topic = "multi.events"\n'
        f'partition_key = "none"\n'
        f'events = ["delivered"]\n'
        f'batch_size = 6\n'
        f'flush_ms = 50\n\n'
        f'[[log_sink]]\n'
        f'name = "nats-tlsfirst"\n'
        f'kind = "nats"\n'
        f'url = "tls://127.0.0.1:{nats_first.port}"\n'
        f'ca_file = "{cert}"\n'
        f'tls_handshake_first = true\n'
        f'token_env = "NATS_TF_TOK"\n'
        f'subject = "mail.tf"\n'
        f'jetstream = true\n'
        f'events = ["delivered"]\n'
        f'flush_ms = 50\n'
    )
    try:
        with run_mta(cfg, env={"NATS_TF_TOK": "tok-tlsfirst"}):
            for i in range(6):
                send_smtp(smtp_port, "sender@example.org", [f"u{i}@example.net"])
            wait_until(lambda: len(b1.records) + len(b2.records) >= 6, desc="6 events split across 2 Kafka leaders")
            wait_until(lambda: len(nats_first.messages) >= 6, desc="6 events delivered over NATS tls_handshake_first")
            assert not b1.errors, b1.errors
            assert not b2.errors, b2.errors
            assert not nats_first.errors, nats_first.errors
            # Verify disjoint partition leadership: b1 only received partitions 0/2, b2 only received partition 1!
            assert len(b1.records) == 4, b1.records
            assert len(b2.records) == 2, b2.records
            assert all(pid in (0, 2) for pid, _, _ in b1.records)
            assert all(pid == 1 for pid, _, _ in b2.records)
    finally:
        b1.close()
        b2.close()
        nats_first.close()
        close_rx(rx)


def main():
    try:
        test_kafka_tls_scram_partitioning_and_metrics()
        test_amqp_confirms_outage_nonblocking_and_nack_retry()
        test_nats_core_and_jetstream_tls_token_auth()
        test_retained_journal_sigkill_and_event_ack_pinning()
        test_simultaneous_webhook_and_kafka_plain()
        test_kafka_multibroker_leader_routing_and_nats_tls_first()
        test_check_json_and_secret_redaction()
        print("log_sinks: ok")
    finally:
        shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    main()
