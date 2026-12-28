"""Synthetic, offline DSN and ARF fixtures. No actual mail or credentials."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import mail_reports as reader


BOUNDARY = b"=_blodmta_1234_5678"
MARKER = b"--" + BOUNDARY
GENERAL = b"Reporting-MTA: dns; mail.sender.test\nArrival-Date: Mon, 28 Dec 2026 10:00:00 +0000"
ROW = b"Final-Recipient: rfc822; secret@receiver.test\nAction: failed\nStatus: 5.1.1"
FEEDBACK = b"Feedback-Type: abuse\nVersion: 1\nUser-Agent: Feedback/1.2"
RETURNED = b"Content-Type: text/rfc822-headers\n\nFrom: secret@sender.test\nSubject: confidential"


def report(machine, kind=b"delivery-status", returned=RETURNED):
    head = (b"From: secret@sender.test\nSubject: confidential\nMIME-Version: 1.0\n"
            b"Content-Type: multipart/report; report-type=" + kind + b';\n\tboundary="' + BOUNDARY + b'"')
    parts = [b"Content-Type: text/plain; charset=utf-8\n\nHuman description for secret.",
             b"Content-Type: message/" + kind + b"\n\n" + machine + b"\n"]
    if returned is not None:
        parts.append(returned)
    return head + b"\n\n" + b"".join(MARKER + b"\n" + p + b"\n" for p in parts) + MARKER + b"--\n"


def dsn(row=ROW):
    return report(GENERAL + b"\n\n" + row)


def arf(extra=b""):
    return report(FEEDBACK + extra, b"feedback-report")


def typed(number):
    return {"type": "rfc822", "number": number}


class ReportTests(unittest.TestCase):
    def reject(self, raw, code=None):
        with self.assertRaises(reader.InvalidReport) as caught:
            reader.parse_report(raw)
        error = str(caught.exception)
        self.assertRegex(error, r"^[a-z_]+$")
        self.assertNotIn("secret", error)
        if code:
            self.assertEqual(error, code)

    def test_multi_recipient_wire_with_private_diagnostics(self):
        first = (b"Original-Recipient: RFC822;\n\told@receiver.test\n" + ROW +
                 b" (private reason)\nRemote-MTA: dns; mx.test\nDiagnostic-Code: smtp; 550 secret\n  more secret")
        second = (b"Original-Recipient: rfc822; secret@Receiver.TEST\n"
                  b"Final-Recipient: rfc822; Secret@receiver.test\nACTION: Delayed\nStatus: 4.4.101")
        third = ROW.replace(b"failed", b"delivered").replace(b"5.1.1", b"2.0.0")
        wire = dsn(b"\n\n".join((first, second, third))).replace(b"\n", b"\r\n")
        self.assertEqual(reader.parse_report(wire), {
            "kind": "dsn", "trusted": False, "recipients": [
                dict(final_recipient=typed(1), original_recipient=typed(2), action="failed", status="5.1.1"),
                dict(final_recipient=typed(3), original_recipient=typed(1), action="delayed", status="4.4.101"),
                dict(final_recipient=typed(1), action="delivered", status="2.0.0")]})

    def test_retry_exhaustion_and_other_dsn_actions(self):
        for action, status in (("failed", "4.4.7"), ("relayed", "2.0.0"), ("expanded", "2.1.5")):
            row = ROW.replace(b"failed", action.encode()).replace(b"5.1.1", status.encode())
            raw = report(GENERAL + b"\n\n" + row, returned=None)
            self.assertEqual(reader.parse_report(raw)["recipients"],
                             [dict(final_recipient=typed(1), action=action, status=status)])

    def test_dsn_requires_reporting_mta_and_recipient_blocks(self):
        for bad in (GENERAL, ROW, b"\n\n" + ROW, GENERAL + b"\n\n\n" + ROW,
                    GENERAL + b"\n" + ROW, GENERAL + b"\n" + GENERAL + b"\n\n" + ROW,
                    b"Reporting-MTA: invalid\n\n" + ROW, b"Reporting-MTA: dns; -a.test\n\n" + ROW):
            self.reject(report(bad))
        for bad in (b"\nStatus: 5.1.1", b"\nFinal-recipient: rfc822; a@test", b"\nAcTion: failed",
                    b"\nReporting-MTA: dns; secret.test", b"\n\nAction: delivered", b"\ninvalid"):
            self.reject(dsn(ROW + bad))
        for field in ROW.splitlines():
            self.reject(dsn(ROW.replace(field, b"")))

    def test_status_is_canonical_and_consistent(self):
        for status in (b"2.0.0", b"1.0.0", b"500", b"5.01.01", b"5.1.1000", b"5.1", b"5. 1.1",
                       b"5.1.1 text", b"5.1.1 (unclosed", b"5.1.1 (nested (secret))", b"5.1.1 (x) 5.1.1"):
            self.reject(dsn(ROW.replace(b"5.1.1", status)), "invalid_status")
        for action in (b"delivered", b"delayed", b"rejected", b"default", b"failed\tsecret"):
            self.reject(dsn(ROW.replace(b"failed", action)))

    def test_recipient_types_and_structural_address_errors(self):
        for value in (b"secret@receiver.test", b"utf-8; secret@receiver.test", b"unknown; secret",
                      b"; secret@test", b"rfc822;", b"rfc822; a@test, b@test",
                      b"rfc822; secret@@test", b"rfc822; a..b@test", b"rfc822; a@test.",
                      b"rfc822; a@.test", b"rfc822; a@secret_test", b"rfc822; a@-test",
                      b"rfc822; <a@test>", b"rfc822; " + b"a"*65 + b"@test"):
            self.reject(dsn(ROW.replace(b"rfc822; secret@receiver.test", value)))
            self.reject(dsn(b"Original-Recipient: " + value + b"\n" + ROW))

    def test_arf_incidents_and_multiple_recipients(self):
        raw = arf(b"\nOriginal-Rcpt-To: <test+tag@recipient.test>\nOriginal-Rcpt-To: <secret@other.test>"
                  b"\nOriginal-Rcpt-To: <test+tag@recipient.TEST>\nSource-IP: 192.0.2.1"
                  b"\nReported-URI: https://secret.invalid/\nReported-URI: mailto:secret@other.test"
                  b"\nReporting-MTA: dns; mx.test.\nIncidents: 4294967295")
        self.assertEqual(reader.parse_report(raw), {
            "kind": "arf", "trusted": False, "feedback_type": "abuse", "incidents": 4294967295,
            "original_rcpt_to": [typed(1), typed(2), typed(1)]})

    def test_arf_without_recipient_does_not_infer_from_returned_message(self):
        # A returned message and its own nested report are opaque.
        original = b"Content-Type: message/rfc822\n\nTo: secret@test\n" + dsn().replace(BOUNDARY, b"nested")
        raw = report(FEEDBACK.replace(b"abuse", b"Not-Spam"), b"feedback-report", original)
        self.assertEqual(reader.parse_report(raw), {"kind": "arf", "trusted": False,
                         "feedback_type": "not-spam", "incidents": 1, "original_rcpt_to": []})
        self.reject(report(FEEDBACK, b"feedback-report", None), "missing_returned_part")

    def test_arf_required_fields_and_paths(self):
        for field in FEEDBACK.splitlines():
            self.reject(arf(b"\n" + field))
            self.reject(arf().replace(field, b""))
        for value in (b"0", b"-1", b"+3", b"2.2", b"4294967296", b"9"*500):
            self.reject(arf(b"\nIncidents: " + value), "invalid_incidents")
        for value in (b"<>", b"secret@test", b"<a@test>,<b@test>", b"<a b@test>", b"<>@test>"):
            self.reject(arf(b"\nOriginal-Rcpt-To: " + value))
        self.reject(arf().replace(b"\nVersion: 1", b"\nVersion: 2"), "unsupported_version")
        self.reject(arf().replace(b"abuse", b"secret"), "unsupported_feedback")
        self.reject(arf().replace(b"Feedback/1.2", b"/secret"), "invalid_agent")
        self.reject(arf(b"\nSource-IP: secret\nSource-IP: secret"))
        self.reject(arf(b"\nReceived-Date: secret\nArrival-Date: secret"), "duplicate_date")
        self.reject(arf(b"\n\n" + FEEDBACK))

    def test_conflicting_structured_fields(self):
        self.reject(arf(b"\n" + ROW), "misplaced_field")
        self.reject(dsn(ROW + b"\nFeedback-Type: abuse"), "misplaced_field")
        self.reject(report(GENERAL + b"\nOriginal-Rcpt-To: <secret@test>\n\n" + ROW), "misplaced_field")

    def test_address_numbers_are_local_to_a_report(self):
        first = reader.parse_report(dsn())
        second = reader.parse_report(dsn(ROW.replace(b"secret", b"different")))
        self.assertEqual(first, second)

    def test_mime_framing_must_identify_exactly_one_machine_part(self):
        raw = dsn()
        for before, after in (
            (b"multipart/report", b"multipart/mixed"),
            (b"report-type=delivery-status", b"report-type=feedback-report"),
            (b"message/delivery-status", b"message/feedback-report"),
            (b"message/delivery-status", b"message/delivery-status\nContent-Transfer-Encoding: base64"),
            (b"message/delivery-status", b"message/delivery-status\nContent-Type: message/delivery-status"),
            (b"report-type=", b"Report-Type=delivery-status;report-type="),
            (b"boundary=", b"boundary=secret;boundary="),
            (b"boundary=", b"boundary*="),
            (b"boundary=", b"boundary=bad; other="),
            (b"text/plain", b"multipart/report"), (b"text/rfc822-headers", b"message/delivery-status"),
            (b"MIME-Version: 1.0", b"Content-Type: text/plain"),
            (b"MIME-Version: 1.0", b"Content-Transfer-Encoding: quoted-printable"),
            (MARKER + b"--\n", b""), (MARKER + b"--\n", MARKER + b"--\nsecret"),
            (MARKER + b"--\n", MARKER + b"\n" + RETURNED + b"\n" + MARKER + b"--\n"),
        ):
            with self.subTest(before=before, after=after):
                self.reject(raw.replace(before, after, 1))
        self.reject(raw + raw)
        self.reject(raw.replace(BOUNDARY, b"a"*71))
        self.reject(raw.replace(b"\n", b"\r\n", 1))
        self.reject(raw.replace(b"\n", b"\r"))

    def test_no_guessing_from_prose_or_embedded_reports(self):
        self.reject(b"Subject: undeliverable\n\n" + ROW)
        self.reject(b"Content-Type: message/rfc822\n\n" + dsn())
        self.reject(dsn().replace(b"message/delivery-status", b"text/plain"))
        self.reject(dsn().replace(GENERAL, b"\tfolded\n" + GENERAL))
        for character in (b"\x00", b"\x01", b"\x7f", b"\x80", b"\xff"):
            self.reject(dsn(ROW + b"\nX-Test: " + character))

    def test_resource_limits_and_whole_report_rejection(self):
        self.reject(b"x"*(reader.MAX_BYTES+1), "input_too_large")
        self.reject(b"\n"*reader.MAX_LINES, "too_many_lines")
        self.reject(dsn(ROW + b"\nX: " + b"a"*996), "line_too_large")
        self.reject(dsn(ROW + b"\nX: yes" * 126), "too_many_fields")
        self.reject(dsn(ROW + b"\nX: yes" + (b"\n " + b"x"*900)*5), "field_too_large")
        self.reject(dsn(ROW + (b"\nX: " + b"x"*900)*20), "block_too_large")
        self.reject(dsn(ROW + (b"\nX: " + b"x"*900)*80), "machine_too_large")
        many = b"\n\n".join([ROW]*reader.MAX_RECIPIENTS)
        self.assertEqual(len(reader.parse_report(dsn(many))["recipients"]), reader.MAX_RECIPIENTS)
        self.reject(dsn(many + b"\n\n" + ROW), "invalid_recipient_count")
        self.reject(arf(b"\nOriginal-Rcpt-To: <secret@test>"*(reader.MAX_RECIPIENTS+1)),
                    "invalid_recipient_count")

    def test_cli_stdin_only_and_redaction_even_with_assertions_off(self):
        cmd = [sys.executable, "-B", "-O", reader.__file__]
        result = subprocess.run(cmd, input=dsn(), capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), reader.parse_report(dsn()))
        self.assertFalse(result.stderr)
        self.assertNotIn(b"secret", result.stdout)
        for data, args in [(b"", []), (dsn().replace(b"5.1.1", b"secret"), []),
                           (b"secret" + b" "*reader.MAX_BYTES, []), (dsn(), ["secret"])]:
            result = subprocess.run(cmd + args, input=data, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(result.stdout)
            self.assertRegex(json.loads(result.stderr)["error"], r"^[a-z_]+$")
            self.assertNotIn(b"secret", result.stderr)


if __name__ == "__main__":
    unittest.main()
