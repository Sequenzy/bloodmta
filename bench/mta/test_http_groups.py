import hashlib
import json
import unittest

import http_groups as groups


class HttpGroups(unittest.TestCase):
    def test_schedule_balances_order(self):
        plan = list(groups.schedule(["text:1", "html:2"], 3))
        self.assertEqual(len(plan), 6)
        for i, (case, number, order) in enumerate(plan):
            self.assertEqual(case, "text:1" if i < 3 else "html:2")
            self.assertEqual(number, i % 3 + 1)
            self.assertEqual(order, ["candidate", "baseline"] if i % 2 else ["baseline", "candidate"])

    def test_static_lookup_matches_request_order_and_digest(self):
        keys = ["send-0", "send-1"]
        hashes = [hashlib.sha256(k.encode()).hexdigest() for k in keys]
        rows = [dict(key=k, receipt=dict(state="queued", request_sha256=h, message_ids=[str(i)]))
                for i, (k, h) in enumerate(zip(keys, hashes), 1)]

        def lookup(items, digests=hashes, prior=()):
            return groups.verify_lookup(json.dumps(dict(receipts=items)), keys, digests, set(prior))

        self.assertEqual(lookup(rows), [row["receipt"] for row in rows])
        for bad in (rows[::-1], rows[:1], rows + [rows[1]], [rows[0], dict(rows[1], receipt=None)]):
            with self.assertRaises(ValueError):
                lookup(bad)
        with self.assertRaises(ValueError):
            lookup(rows, hashes[::-1])
        with self.assertRaises(ValueError):
            lookup(rows, prior=["2"])
        rows[1]["receipt"]["message_ids"] = ["1"]
        with self.assertRaises(ValueError):
            lookup(rows)

    def test_incomplete_or_ambiguous_responses(self):
        for response in ('{}', '{"receipts": [], "receipts": []}', 'null', '{"receipts":["send-1"]}'):
            with self.assertRaises(ValueError):
                groups.verify_lookup(response, ["send-1"], ["a" * 64], set())
        for status in (200, 201, 202, 409):
            with self.assertRaises(ValueError):
                groups.evidence.check_response(status, b'{"state":"pending"}', True, "", set())


if __name__ == "__main__":
    unittest.main()
