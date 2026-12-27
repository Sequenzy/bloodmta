#!/usr/bin/env python3
"""Offline CLI and MIME round-trip checks. No token, network or Blood build."""
from email import policy
from email.parser import BytesParser
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


TOOL = Path(__file__).resolve().parents[1] / "tools" / "attach.py"
LIMIT = 1 << 20


def request(**changes):
    return {"envelope_sender": "a@example.org", "recipients": [{"email": "b@example.net"}],
            "content": {"subject": "hi", "text": "hello"}, **changes}


class Attachments(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.file = self.root / "a.bin"
        self.file.write_bytes(b"\0\xff")

    def cli(self, body, *args, error=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        proc = subprocess.run([sys.executable, "-B", TOOL, *args], input=data, cwd=self.root,
                              capture_output=True, timeout=5, env={})
        if error:
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertEqual(proc.stdout, b"")
            self.assertEqual(len(proc.stderr.splitlines()), 1)
            problem = json.loads(proc.stderr)
            self.assertEqual(set(problem), {"code", "field", "retryable"})
            self.assertEqual(problem["code"], error)
            self.assertRegex(problem["field"], r"^[a-z_.]+$")
            self.assertIs(problem["retryable"], False)
        else:
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stderr, b"")
            self.assertLessEqual(len(proc.stdout), LIMIT)
            self.assertEqual(proc.stdout.count(b"\n"), 1)
            return proc.stdout

    def test_exact_output_stable_across_paths_json_order_and_whitespace(self):
        raw = ("From: a@example.org\r\nTo: undisclosed-recipients:;\r\nSubject: =?utf-8?q?hi?=\r\n"
               "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; "
               'boundary="=_blodmta_b59ac6e8bd121236f337baa5e9fb895e"\r\n\r\n'
               "--=_blodmta_b59ac6e8bd121236f337baa5e9fb895e\r\n"
               "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n"
               "aGVsbG8=\r\n--=_blodmta_b59ac6e8bd121236f337baa5e9fb895e\r\n"
               "Content-Type: application/octet-stream\r\nContent-Disposition: attachment;\r\n"
               " filename*=utf-8''a.bin\r\nContent-Transfer-Encoding: base64\r\n\r\n"
               "AP8=\r\n--=_blodmta_b59ac6e8bd121236f337baa5e9fb895e--\r\n")
        expected = json.dumps(request(content=raw), sort_keys=True, separators=(",", ":")).encode() + b"\n"
        self.assertEqual(self.cli(request(), "--attach", self.file), expected)
        reordered = json.dumps(request(), sort_keys=True, indent=2).encode()
        self.assertEqual(self.cli(reordered, "--attach=./a.bin"), expected)
        self.file.write_bytes(b"\0\xfe")
        self.assertNotEqual(self.cli(request(), "--attach", self.file), expected)

    def test_unicode_binary_and_empty_files_round_trip_without_recipient_or_path_headers(self):
        name = '雪 "copy"; v1 %.dat'
        payload = bytes(range(256)) * 25 + b"\r\n--=_blodmta_\r\nBcc: hidden@z.test\r\n"
        (self.root / name).write_bytes(payload)
        (self.root / "empty").touch()
        subject = "雪 ❄ " * 90
        text = "héllo\n--=_blodmta_\r\nBcc: body text\n雪"
        obj = request(envelope_sender="Ann+news@EXAMPLE.org",
                      recipients=[{"email": "雪@bücher.test"}, {"email": "other@example.net"}],
                      content={"subject": subject, "text": text})
        output = self.cli(obj, "--attach", name, "--attach", "empty")
        result = json.loads(output)
        self.assertEqual(result["recipients"], obj["recipients"])
        self.assertEqual(result["envelope_sender"], obj["envelope_sender"])
        raw = result["content"]
        for private in [str(self.root), *(r["email"] for r in obj["recipients"])]:
            self.assertNotIn(private, raw)
        self.assertNotRegex(raw, r"(?<!\r)\n|\r(?!\n)")
        self.assertTrue(all(len(line) <= 998 for line in raw.split("\r\n")))
        msg = BytesParser(policy=policy.default).parsebytes(raw.encode("ascii"))
        self.assertTrue(all(not p.defects for p in msg.walk()))
        self.assertEqual(msg.get_content_type(), "multipart/mixed")
        self.assertEqual(msg.get_all("From"), [obj["envelope_sender"]])
        self.assertEqual(msg["To"], "undisclosed-recipients:;")
        self.assertEqual(msg["Subject"], subject)
        for header in ["Bcc", "Cc", "Date", "Message-ID"]:
            self.assertNotIn(header, msg)
        self.assertEqual(msg.get_body().get_content(), text.replace("\r\n", "\n").replace("\n", "\r\n"))
        files = list(msg.iter_attachments())
        self.assertEqual([p.get_filename() for p in files], [name, "empty"])
        self.assertEqual([p.get_payload(decode=True) for p in files], [payload, b""])
        for p in files:
            self.assertEqual(p.get_content_type(), "application/octet-stream")
            self.assertEqual(p.get_content_disposition(), "attachment")
            self.assertEqual(p["Content-Transfer-Encoding"], "base64")
        self.assertEqual(raw.count("--" + msg.get_boundary()), 4)

    def test_reject_header_injection_and_invalid_addresses(self):
        for sender in ["Name <a@b.c>", "a@b.c\r\nBcc: c@d.e", "x@y.test,z@x.test", "a..b@c",
                       "a@-evil", "a@b(c)", "=?utf-8?B?YQ==?=@example.org", "x@y.test\n", "a@b@c"]:
            self.cli(request(envelope_sender=sender), "--attach", self.file, error="invalid_address")
        for subject in ["x\r\nBcc: hidden", "x\n fake", "x\t", "x\u2028To: other", "é" * 495]:
            self.cli(request(content={"subject": subject, "text": ""}), "--attach", self.file,
                     error="invalid_subject")
        for text in ["bad\rnewline", "bad\0", "雪" * 333]:
            self.cli(request(content={"subject": "s", "text": text}), "--attach", self.file,
                     error="invalid_content")
        self.cli(request(recipients=[{"email": "a@b\r\nBcc: x@y"}]), "--attach", self.file, error="invalid_address")
        self.cli(request(recipients=[{"email": "a@EXAMPLE.org"}, {"email": "a@example.org"}]),
                 "--attach", self.file, error="duplicate_recipient")

    def test_recipient_bytes_are_preserved_for_server_idn_and_smtp_validation(self):
        recipients = [{"email": s} for s in ("user@straße.test", "user@strasse.test", '"x@y"@example.org')]
        payload = self.cli(request(recipients=recipients), "--attach", self.file)
        self.assertEqual(json.loads(payload)["recipients"], recipients)

    def test_output_failure_is_machine_readable(self):
        read, write = os.pipe()
        os.close(read)
        with os.fdopen(write, "wb") as target:
            proc = subprocess.run([sys.executable, "-B", TOOL, "--attach", self.file],
                                  input=json.dumps(request()).encode(), stdout=target,
                                  stderr=subprocess.PIPE, timeout=5, env={})
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertEqual(json.loads(proc.stderr), {"code": "output_failed", "field": "request", "retryable": False})

    def test_reject_unknown_fields_raw_input_duplicate_keys_and_invalid_json(self):
        for obj in [request(files=["secret"]), request(content="From: fake\n\nbody"),
                    request(content={"subject": "s", "text": "body", "path": "secret"}),
                    request(content={"subject": 1, "text": []}),
                    request(recipients=[{"email": "x@y", "name": "other"}])]:
            self.cli(obj, "--attach", "missing", error="invalid_schema")
        body = json.dumps(request()).encode()
        for key in [b'"content"', b'"subject"', b'"email"']:
            self.cli(body.replace(key, key + b': "bad",' + key), "--attach", "missing", error="duplicate_field")
        for data in [b"\xff", b"[]" + body, b"[" * 1500, body.replace(b'"hi"', b'"\\ud800"')]:
            self.cli(data, "--attach", "missing", error="invalid_json")

    def test_paths_reject_links_nonregular_files_and_traversal(self):
        (self.root / "link").symlink_to(self.file)
        (self.root / "linked-dir").symlink_to(self.root)
        (self.root / "real-dir").mkdir()
        os.mkfifo(self.root / "pipe")
        self.cli(request(), "--attach", "missing-secret", error="input_failed")
        for path in ["linked-dir/a.bin", "link", "pipe", "real-dir", "/dev/null"]:
            self.cli(request(), "--attach", path, error="invalid_file")
        for path in ["real-dir/../a.bin", "a\nBcc: secret", "x\\y", "x" * 4097, "d/" * 65 + "a.bin"]:
            self.cli(request(), "--attach", path, error="invalid_path")
        for args in [(), ("--att", "a.bin"), ("--url", "https://example.org")]:
            self.cli(request(), *args, error="invalid_arguments")
        self.cli(request(), *(["--attach=a.bin"] * 17), error="too_many_files")

    def test_replacement_between_stat_and_open_cannot_change_attached_file(self):
        module = runpy.run_path(str(TOOL))
        other = self.root / "other"
        other.write_bytes(b"private")
        original = os.open

        def swap(name, flags, **kwargs):
            if name == self.file.name:
                other.replace(self.file)
            return original(name, flags, **kwargs)

        with patch("os.open", swap), self.assertRaises(module["Failure"]) as caught:
            module["read_file"](str(self.file), LIMIT)
        self.assertEqual(caught.exception.result["code"], "file_changed")

    def test_input_file_encoded_output_and_fanout_limits(self):
        self.cli(b" " * (LIMIT + 1), "--attach", self.file, error="body_too_large")
        self.file.write_bytes(b"x" * 700_000)
        self.cli(request(), "--attach", self.file)
        many = [{"email": f"r{i}@example.net"} for i in range(100)]
        self.cli(request(recipients=many), "--attach", self.file, error="fanout_too_large")
        self.cli(request(), "--attach", self.file, "--attach", self.file, error="body_too_large")
        # Base64 payload fits alone. Its CRLFs escaped for JSON push the result over 1 MiB.
        self.file.write_bytes(b"x" * 750_000)
        self.cli(request(), "--attach", self.file, error="body_too_large")
        with self.file.open("wb") as stream:
            stream.truncate(1 << 30)
        self.cli(request(), "--attach", self.file, error="body_too_large")


if __name__ == "__main__":
    unittest.main()
