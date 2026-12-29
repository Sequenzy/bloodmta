import gzip
import json
from datetime import date
from pathlib import Path
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from dmarc_rpt import (
    PublicSuffixList,
    is_authorized_rua,
    normalize_domain,
    parse_dmarc_uri,
    parse_dns_server,
    reports,
)


class DmarcReportExport(unittest.TestCase):
    def test_parse_dmarc_uri(self):
        self.assertEqual(parse_dmarc_uri("mailto:dmarc@example.org"), ("dmarc@example.org", "example.org", None))
        self.assertEqual(parse_dmarc_uri("MAILTO:dmarc@EXAMPLE.ORG!10m"), ("dmarc@example.org", "example.org", 10 * 1024 * 1024))
        self.assertIsNone(parse_dmarc_uri("https://example.org/dmarc"))
        self.assertIsNone(parse_dmarc_uri("mailto:dmarc@example.org!0m"))
        self.assertEqual(normalize_domain("../evil.example.org"), "")
        self.assertEqual(normalize_domain("a/b.example.org"), "")

    def test_parse_dns_server_ipv4_and_ipv6(self):
        self.assertEqual(parse_dns_server("127.0.0.1:5353"), ("127.0.0.1", 5353))
        self.assertEqual(parse_dns_server("127.0.0.1"), ("127.0.0.1", 53))
        self.assertEqual(parse_dns_server("[::1]:5353"), ("::1", 5353))
        self.assertEqual(parse_dns_server("::1"), ("::1", 53))

    def test_external_domain_authorization_and_psl_safety(self):
        # Exact domain match is authorized without PSL or DNS lookup.
        self.assertTrue(is_authorized_rua("example.org", "example.org", txt_lookup=None))
        # Without PSL, subdomains & multi-label public suffixes conservatively require DNS auth!
        self.assertFalse(is_authorized_rua("attacker.com.mx", "victim.com.mx", txt_lookup=None))
        self.assertFalse(is_authorized_rua("a.github.io", "b.github.io", txt_lookup=None))
        self.assertFalse(is_authorized_rua("mail.example.org", "reports.example.org", txt_lookup=None))

        # With PSL, same org domain passes while distinct domains under multi-label suffixes do NOT.
        with tempfile.TemporaryDirectory() as tmp:
            psl_file = Path(tmp) / "psl.dat"
            psl_file.write_text("org\ncom.mx\ngithub.io\n", encoding="utf-8")
            psl = PublicSuffixList.from_file(psl_file)
            self.assertTrue(is_authorized_rua("mail.example.org", "reports.example.org", psl=psl))
            self.assertFalse(is_authorized_rua("attacker.com.mx", "victim.com.mx", psl=psl))
            self.assertFalse(is_authorized_rua("a.github.io", "b.github.io", psl=psl))

        # External domain requires `_report._dmarc.<target>` TXT starting with v=DMARC1.
        self.assertFalse(is_authorized_rua("sender.example.org", "collector.example.net", txt_lookup=None))
        seen = []
        def fake_dns(qname):
            seen.append(qname)
            if qname == "sender.example.org._report._dmarc.collector.example.net":
                return ["v=DMARC1;"]
            return []
        self.assertTrue(is_authorized_rua("sender.example.org", "collector.example.net", txt_lookup=fake_dns))
        self.assertFalse(is_authorized_rua("other.example.org", "collector.example.net", txt_lookup=fake_dns))
        self.assertIn("sender.example.org._report._dmarc.collector.example.net", seen)

    def test_aggregate_xml_gzip_and_malformed_jsonl(self):
        def event(**kw):
            base = {
                "ms": 1000,
                "event": "dmarc_aggregate_record",
                "policy_domain": "example.org",
                "policy": "reject",
                "subdomain_policy": "quarantine",
                "adkim": "r",
                "aspf": "s",
                "pct": 100,
                "source_ip": "192.0.2.10",
                "disposition": "none",
                "dkim_aligned": True,
                "spf_aligned": True,
                "header_from": "example.org",
                "envelope_from": "example.org",
                "dkim_domain": "example.org",
                "dkim_selector": "s1",
                "dkim_result": "pass",
                "spf_domain": "example.org",
                "spf_result": "pass",
                "rua": ["mailto:dmarc@example.org", "mailto:unauth@external.example.net"],
            }
            base.update(kw)
            return json.dumps(base)

        lines = [
            "ignored log line",
            "{truncated json",
            '{"event":"delivered"}',
            event(source_ip=None, dkim_domain=None),  # JSON nulls must not crash sorting
            event(),
            event(),
            event(ms=86400000),  # next UTC day, excluded
            event(source_ip="192.0.2.20", disposition="reject", dkim_aligned=False, spf_aligned=False,
                  dkim_result="fail", spf_result="fail", arc_override=True),
        ]
        res = list(reports(lines, date(1970, 1, 1), "Example Receiver", "dmarc@receiver.example.net"))
        self.assertEqual(len(res), 1)
        item = res[0]
        self.assertEqual(item["policy_domain"], "example.org")
        self.assertEqual(item["rua"], ["dmarc@example.org"])
        self.assertEqual(item["filename"], "receiver.example.net!example.org!0!86400.xml.gz")

        xml_from_gz = gzip.decompress(item["gzip_bytes"]).decode("utf-8")
        self.assertEqual(xml_from_gz, item["xml"])
        root = ET.fromstring(xml_from_gz)
        self.assertEqual(root.tag, "feedback")
        self.assertEqual(root.findtext("policy_published/domain"), "example.org")
        self.assertEqual(root.findtext("policy_published/p"), "reject")
        records = root.findall("record")
        self.assertEqual(len(records), 3)
        by_ip = {r.findtext("row/source_ip"): r for r in records}
        self.assertEqual(by_ip["192.0.2.10"].findtext("row/count"), "2")
        # ARC override MUST normalize effective disposition to `none`.
        self.assertEqual(by_ip["192.0.2.20"].findtext("row/policy_evaluated/disposition"), "none")
        self.assertEqual(by_ip["192.0.2.20"].findtext("row/policy_evaluated/reason/type"), "local_policy")


if __name__ == "__main__":
    unittest.main()
