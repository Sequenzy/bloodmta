"""Verify static builder output using the standard library's MIME parser."""
from email import policy
from email.header import decode_header, make_header
from email.parser import BytesParser
import hashlib
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from kumo_builder import build


FROM = {"email": "origin@example.org", "name": "García, Sam"}
TO = {"email": "a@ex.test", "name": "Maya"}
CONTENT = {"from": FROM, "subject": "Hi 🌍", "text_body": "hello\nworld"}
FILE = {"content_type": "text/plain", "data": "aGVsbG8=", "base64": True, "file_name": "hé😀.txt"}
INLINE = {"content_type": "image/gif", "data": "pixel", "content_id": "pixel"}


class TestBuilder(unittest.TestCase):
    def parse(self, content, recipient=TO):
        wire = build(content, recipient)
        self.assertTrue(wire.endswith("\r\n"))
        self.assertNotRegex(wire, r"(?<!\r)\n|\r(?!\n)")
        self.assertLessEqual(max(map(len, wire.split("\r\n"))), 998)
        msg = BytesParser(policy=policy.strict).parsebytes(wire.encode("ascii"))
        for field in ("From", "To", "MIME-Version"):
            self.assertEqual(len(msg.get_all(field)), 1)
        for field in ("Bcc", "Cc", "Resent-Bcc", "Date", "Message-ID"):
            self.assertNotIn(field, msg)
        return msg

    def test_text_addresses_and_literal_markers(self):
        name = 'Doe, "J." <other@example.test>, María'
        marker = "=?utf-8?b?DQo=?= {{name}}"
        content = CONTENT | {"reply_to": {"email": "help@ex.test"}, "subject": marker,
                             "text_body": "{{ name }}\r\nBcc: a@b.test\n--=_bloodmta_mixed"}
        msg = self.parse(content, TO | {"name": name})
        for key, email, display in [("From", FROM["email"], FROM["name"]), ("To", TO["email"], name),
                                    ("Reply-To", "help@ex.test", "")]:
            address, = msg[key].addresses
            self.assertEqual((address.addr_spec, address.display_name), (email, display))
        self.assertEqual(msg["Subject"], marker)
        self.assertEqual(msg.get_content_type(), "text/plain")
        self.assertEqual(msg.get_content(), "{{ name }}\r\nBcc: a@b.test\r\n--=_bloodmta_mixed")

    def test_html_only_and_alternatives(self):
        html = "<p>{{hello}} 🌎</p>"
        content = {"from": FROM, "html_body": html}
        msg = self.parse(content)
        self.assertNotIn("Subject", msg)
        self.assertEqual((msg.get_content_type(), msg.get_content()), ("text/html", html))
        msg = self.parse(content | {"text_body": "", "amp_html_body": "<p>amp</p>"})
        self.assertEqual([(part.get_content_type(), part.get_content()) for part in msg.iter_parts()],
                         [("text/plain", ""), ("text/x-amp-html", "<p>amp</p>"), ("text/html", html)])

    def test_multipart_digest_and_decoded_attachments(self):
        headers = {"X-Tenant": "Team", "List-Unsubscribe": "<mailto:unsubscribe@example.org>"}
        content = CONTENT | {"headers": headers, "html_body": "<b>hello</b>", "attachments": [FILE, INLINE]}
        wire = build(content, TO)
        self.assertEqual(hashlib.sha256(wire.encode()).hexdigest(),
                         "f08c284b8ec2353673355cc5400e345e78a55eaa67cbeef9264c975c9bcd72f1")
        reordered = dict(reversed(list(content.items())))
        reordered["headers"] = dict(reversed(list(headers.items())))
        self.assertEqual(build(reordered, TO), wire)
        self.assertNotEqual(build(content, TO | {"name": "Mia"}), wire)
        msg = self.parse(content)
        self.assertEqual(msg["Subject"], CONTENT["subject"])
        self.assertEqual(msg["X-Tenant"], "Team")
        self.assertEqual([p.get_content_type() for p in msg.walk()],
                         ["multipart/mixed", "multipart/related", "multipart/alternative",
                          "text/plain", "text/html", "image/gif", "text/plain"])
        related, file = msg.iter_parts()
        body, inline = related.iter_parts()
        self.assertEqual(body.get_body(("plain",)).get_content(), "hello\r\nworld")
        self.assertEqual(inline.get_content_disposition(), "inline")
        self.assertEqual(inline["Content-ID"], "<pixel>")
        self.assertEqual(inline.get_payload(decode=True), b"pixel")
        self.assertEqual((file.get_filename(), file.get_content_disposition()), (FILE["file_name"], "attachment"))
        self.assertEqual(file.get_payload(decode=True), b"hello")

    def test_binary_and_utf8_data_survive_boundary_lookalikes(self):
        text = "--=_bloodmta_mixed\nBcc: x@ex.test\nŌ\n--=_bloodmta_mixed--"
        files = [FILE | {"data": "AP8="}, {"content_type": "text/plain", "data": text}]
        msg = self.parse(CONTENT | {"text_body": text, "attachments": files})
        self.assertEqual([p.get_payload(decode=True) for p in msg.iter_parts()],
                         [text.replace("\n", "\r\n").encode(), b"\x00\xff", text.encode()])
        self.assertEqual(msg.get_payload()[2].get_content(), text)

    def test_long_fields_and_one_click(self):
        headers = {"list-unsubscribe": "<https://news.example.org/unsub?key=abc-1&list=2>",
                   "List-Unsubscribe-Post": "List-Unsubscribe=One-Click", "X-Tag": "é" * 250}
        content = CONTENT | {"subject": "😀" * 247, "headers": headers, "text_body": "abc" * 900}
        msg = self.parse(content, TO | {"name": "É" * 127})
        self.assertEqual(msg["Subject"], content["subject"])
        # Older address parsers insert spaces between adjacent encoded words.
        raw_to = dict(msg.raw_items())["To"]
        self.assertEqual(str(make_header(decode_header(raw_to))), "É" * 127 + " <a@ex.test>")
        self.assertEqual(msg.get_content(), content["text_body"])
        for key, value in headers.items():
            self.assertEqual(msg[key], value)

    def test_malformed_content_and_addresses(self):
        for content in [[], {}, {"html_body": "hi"}, {"from": FROM}, {"from": FROM, "amp_html_body": ""},
                        CONTENT | {"from": "a@b.test"}, CONTENT | {"bcc": TO}, CONTENT | {"text_body": None},
                        CONTENT | {"text_body": "bare\r"}, CONTENT | {"html_body": "\x00"},
                        CONTENT | {"reply_to": [FROM]}, CONTENT | {"attachments": {}},
                        CONTENT | {"subject": "\ud800"}, CONTENT | {"substitutions": {}},
                        CONTENT | {"subject": "é" * 495}, CONTENT | {"text_body": "a" * 768000},
                        CONTENT | {"attachments": [FILE] * 17}]:
            self.assertRaises(ValueError, build, content, TO)
        for row in [[], {}, [TO], TO | {"name": None}, TO | {"metadata": {}}, TO | {"name": "x"*256},
                    {"email": "a@ex.test,b@ex.test"}, {"email": "a@ex..test"}, {"email": "é@ex.test"},
                    {"email": "a..b@ex.test"}, {"email": "a@ex.test\r\nBcc: b@ex.test"}]:
            self.assertRaises(ValueError, build, CONTENT, row)
            self.assertRaises(ValueError, build, CONTENT | {"from": row}, TO)
            self.assertRaises(ValueError, build, CONTENT | {"reply_to": row}, TO)

    def test_header_controls_duplicates_and_overrides(self):
        for bad in ["\r\n Bcc: b@ex.test", "\nFrom: a@ex.test", "\x00", "\x7f", "\x85", "\u2028", "\u2029"]:
            self.assertRaises(ValueError, build, CONTENT | {"subject": bad}, TO)
            self.assertRaises(ValueError, build, CONTENT | {"headers": {"X-Tag": bad}}, TO)
            self.assertRaises(ValueError, build, CONTENT, TO | {"name": bad})
        for name in ("bCc", "Cc", "To", "resent-BCC", "From", "Reply-To", "Subject", "Content-Type",
                     "X-SMTPAPI", "X-Tag\r\nBcc", "Return-Path", "Received", "Message-ID", "Date", "DKIM-Signature"):
            self.assertRaises(ValueError, build, CONTENT | {"headers": {name: "a@ex.test"}}, TO)
        for headers in [[], {"x-tag": "a", "X-Tag": "b"}, {"X-Tag": []},
                        {"List-Unsubscribe": "<https://a@example.test/>"}, {"List-Unsubscribe": "<http://e.test/>"},
                        {"List-Unsubscribe": "<mailto:a@ex.test>, <mailto:b@ex.test>"},
                        {"List-Unsubscribe-Post": "List-Unsubscribe=One-Click"},
                        {"List-Unsubscribe": "<https://e.test/>", "List-Unsubscribe-Post": "other"}]:
            self.assertRaises(ValueError, build, CONTENT | {"headers": headers}, TO)

    def test_bad_attachments(self):
        for item in [None, {}, FILE | {"data": 3}, FILE | {"base64": 1}, FILE | {"data": "xyz!"},
                     FILE | {"data": "AB=="}, FILE | {"data": "YQ==\n"}, FILE | {"path": "local.txt"},
                     FILE | {"file_name": "../bad"}, FILE | {"file_name": "test\r\nBcc: "},
                     FILE | {"content_type": "multipart/mixed"}, FILE | {"content_type": "text/plain; name=x"},
                     FILE | {"content_type": "text/html\r\nBcc: a@ex.test"}, INLINE | {"content_id": "<bad>"},
                     INLINE | {"content_id": "x\r\nCc: b@ex.test"}, INLINE | {"content_id": "PIXEL"}]:
            self.assertRaises(ValueError, build, CONTENT | {"attachments": [INLINE, item]}, TO)


if __name__ == "__main__":
    unittest.main()
