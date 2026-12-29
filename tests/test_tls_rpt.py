import json
from datetime import date
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from tls_rpt import reports


class Export(unittest.TestCase):
    def test_day_domain_policy_and_destination_isolation(self):
        def event(**kw):
            return json.dumps(dict({"event": "tls-rpt", "time_ms": 0, "domain": "example.org",
                                    "rua": "mailto:tls@example.org", "mx": "mx.example.org",
                                    "policy": "sts", "sts": "version: STSv1\nmx: *.example.org\n",
                                    "tlsa": [], "result": "success"}, **kw))

        lines = ["ready", '{"event":"delivered"}', event(), event(time_ms=86400000), event(rua=""),
                 event(result="certificate-expired"), event(result="certificate-expired"),
                 event(policy="tlsa", tlsa=["3 1 1 " + "ab" * 32]),
                 event(domain="other.example.org"), event(rua="https://example.org/report")]
        args = (date(1970, 1, 1), "Example", "postmaster@example.org")
        result = list(reports(lines, *args))
        self.assertEqual(result, list(reports(reversed(lines), *args)))
        self.assertEqual(len(result), 3)
        self.assertEqual(len({r["report"]["report-id"] for r in result}), 3)
        sts, tlsa = next(r["report"]["policies"] for r in result if len(r["report"]["policies"]) == 2)
        self.assertEqual(sts["policy"]["mx-host"], ["*.example.org"])
        self.assertEqual(sts["summary"], {"total-failure-session-count": 2, "total-successful-session-count": 1})
        self.assertEqual(sts["failure-details"][0]["failed-session-count"], 2)
        self.assertEqual(tlsa["summary"]["total-successful-session-count"], 1)


if __name__ == "__main__":
    unittest.main()
