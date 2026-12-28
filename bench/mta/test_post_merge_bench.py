import base64
import json
import re
import socket
import unittest

import post_merge_bench as audit


class PostMergeBenchTests(unittest.TestCase):
    def test_shaping_config_contains_exactly_12_automation_rules(self):
        cfg = audit.shaping_12_rules_toml(32)
        rules = re.findall(r"^\s*\[\[.+?\.automation\]\]", cfg, flags=re.MULTILINE)
        self.assertEqual(len(rules), 12)
        self.assertIn('["default"]', cfg)
        self.assertIn('[provider."google"]', cfg)
        self.assertIn('[provider."outlook"]', cfg)
        self.assertIn('[provider."yahoo"]', cfg)
        self.assertIn('["smart-host"]', cfg)
        self.assertIn('["d0.test"]', cfg)

    def test_summarize_paired_reports_deltas_and_spread(self):
        rounds = [
            {
                "stock": {"delivered_per_s": 1000.0, "cpu_us_per_message": 100.0, "peak_mib": 20.0},
                "feature": {"delivered_per_s": 900.0, "cpu_us_per_message": 120.0, "peak_mib": 22.0},
            },
            {
                "stock": {"delivered_per_s": 1100.0, "cpu_us_per_message": 90.0, "peak_mib": 20.0},
                "feature": {"delivered_per_s": 1045.0, "cpu_us_per_message": 108.0, "peak_mib": 21.0},
            },
            {
                "stock": {"delivered_per_s": 1050.0, "cpu_us_per_message": 95.0, "peak_mib": 20.0},
                "feature": {"delivered_per_s": 997.5, "cpu_us_per_message": 110.0, "peak_mib": 21.5},
            },
        ]
        summary = audit.summarize_paired(rounds, "stock", "feature")
        self.assertEqual(summary["rounds"], 3)
        self.assertAlmostEqual(summary["speedup"]["min"], 0.90, places=4)
        self.assertAlmostEqual(summary["speedup"]["median"], 0.95, places=4)
        self.assertAlmostEqual(summary["cpu_delta_us"]["median"], 18.0, places=4)
        self.assertAlmostEqual(summary["rss_delta_mib"]["median"], 1.5, places=4)

    def test_http_build_bodies_native_and_static_are_unique(self):
        for route in ("native", "static"):
            bodies = audit.http_build_bodies(route, 8, 512, seed=3)
            self.assertEqual(len(bodies), 8)
            keys = [k for k, _ in bodies]
            raws = [b for _, b in bodies]
            self.assertEqual(len(set(keys)), 8)
            self.assertEqual(len(set(raws)), 8)
            doc = json.loads(raws[0].decode("utf-8"))
            self.assertEqual(doc["envelope_sender"], "a@example.org")
            if route == "static":
                self.assertEqual(doc["template_dialect"], "Static")
            else:
                self.assertNotIn("template_dialect", doc)

    def test_auth_dns_serves_txt_records_over_udp(self):
        dns = audit.AuthDns({("example.org", "TXT"): ["v=spf1 ip4:127.0.0.1 -all"]})
        try:
            qname = b"\x07example\x03org\x00"
            query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x10\x00\x01"
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(2.0)
                s.sendto(query, ("127.0.0.1", dns.port))
                reply, _ = s.recvfrom(4096)
            self.assertEqual(reply[:2], b"\x12\x34")
            self.assertIn(b"v=spf1 ip4:127.0.0.1 -all", reply)
            self.assertEqual(dns.queries, 1)
        finally:
            dns.close()

    def test_host_busy_summary_handles_zero_and_normal_intervals(self):
        self.assertIsNone(audit.host_busy_summary(None, None, 1.0, 10))
        res = audit.host_busy_summary((1000, 200, 10, 0), (1400, 350, 20, 5), 2.0, 50)
        self.assertAlmostEqual(res["busy_fraction"], 150 / 400, places=4)
        self.assertGreaterEqual(res["other_busy_cores"], 0.0)


if __name__ == "__main__":
    unittest.main()
