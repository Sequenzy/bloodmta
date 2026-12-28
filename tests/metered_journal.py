#!/usr/bin/env python3
"""Check metered journal admission with simultaneous signed HTTP requests and a loopback sink."""
import json
import shutil

if not __debug__:
    raise RuntimeError("assertions required")

import api
import kumo_native as kumo
from queue_admin import eventually
from recipient_policy import MISSING, burst, payload


LIMITED = (429, {"code": "rate_limited", "field": "recipients", "retryable": True})


def main():
    config, _, verify = api.delivery_policy(kumo.CONFIG + 'kumo_static = true\nmessage_rate = "601/day"\n')
    config = config.replace("sign_on_delivery = true", "sign_on_delivery = false")
    with api.Receiver(0) as sink:
        mta = api.ApiMta("metered", sink.server_address[1], relay="[]", extra=config)
        # Six full worker slots fit. Make all requests readable together before
        # polling. Each uses 99 credits, leaving seven for the individual path.
        jobs = [(f"batch{i}", payload(*(f"b{i}-{j}@example.test" for j in range(99)))) for i in range(6)]
        accepted = {}
        for (key, body), (status, data) in zip(jobs, burst(mta, jobs), strict=True):
            assert status == 201, (key, status, data)
            assert kumo.receipt(api.request(f"{api.POST}/{key}"), body) == data
            assert api.request(api.POST, body, key) == (200, data)
            accepted[key] = (body, data)

        # A refused batch cannot spend the remaining allowance. Native and
        # Static requests debit the same account, even across exact replays.
        assert api.request(api.POST, jobs[0][1], "overspend") == LIMITED
        assert api.request(api.POST + "/overspend") == MISSING
        static = kumo.encode(dict(kumo.JOB, recipients=[{"email": f"s{i}@example.test"} for i in range(6)]))
        for _ in range(2):
            kumo.counters(api.request(kumo.INJECT, static, "static"), 6)
        accepted["static"] = (static, kumo.receipt(api.request(api.POST + "/static"), static))

        # Race four requests for the last credit. Do not assume a socket order.
        race = [(f"last{i}", payload(f"last{i}@example.test")) for i in range(4)]
        answers = burst(mta, race)
        assert sorted(status for status, _ in answers) == [201, 429, 429, 429], answers
        for (key, body), answer in zip(race, answers, strict=True):
            if answer[0] == 201:
                accepted[key] = (body, answer[1])
            else:
                assert answer == LIMITED and api.request(f"{api.POST}/{key}") == MISSING
        assert api.request(api.POST, race[0][1], "empty") == LIMITED
        assert api.request(api.POST, jobs[0][1] + b" ", jobs[0][0])[0] == 409
        assert burst(mta, jobs) == [(200, accepted[key][1]) for key, _ in jobs]

        expected = {}
        for key, (body, data) in accepted.items():
            assert kumo.receipt(api.request(f"{api.POST}/{key}"), body) == data
            for mid, row in zip(data["message_ids"], json.loads(body)["recipients"], strict=True):
                assert mid not in expected
                expected[mid] = row["email"]
        assert len(expected) == 601
        sink.wait_for(601, seconds=30)
        eventually(lambda: b"blodmta_queued_messages 0\n" in api.request("/v1/metrics")[1])
        mta.stop()
        mta.log.close()
        sink.shutdown()
        assert sorted((e["id"], e["to"]) for e in mta.events("accepted")) == sorted(expected.items())
        assert sorted(rcpts for _, rcpts, _ in sink.mail) == sorted([addr] for addr in expected.values())
        # All recipients of a batch share the same pre-signed message.
        messages = {raw for _, _, raw in sink.mail}
        assert len(messages) == len(accepted)
        for raw in messages:
            verify(raw)


if __name__ == "__main__":
    try:
        main()
        print("ok   metered journal, six concurrent batches, shared quota, free replay and 601 deliveries")
    finally:
        api.cleanup_servers()
        shutil.rmtree(api.WORK)
