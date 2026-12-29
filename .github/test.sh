#!/bin/sh
set -eu
mkdir -p "$HOME/.cache" .blood
blood pkg fetch
blood check
blood test
blood build bloodmta.main --release -o .blood/bloodmta
for test in e2e transport_security auth inbound_auth arc_complaints bounces_feedback inbound_budget chunking signing live_crash bulk group_crash workers doctor api quota metered_journal recipient_policy \
    parallel_dkim mx_budget outbound_budget prefill queue_admin admin_restart queue_trace log_failure worker_log_failure \
    receipt_monitor event_export retained_crash restart_budget live_feed journal_cleanup receipt_expiry queue_cli_live endurance \
    kumo_static_live kumo_builder_live kumo_native http_delivery kumo_monitor webhooks log_sinks traffic_shaping live_reload network_faults multi_node templates proxy_socks5 vault tenant_budgets lua_policy lmtp_and_multi_worker; do
    python3 "tests/$test.py" .blood/bloodmta
done
for test in tests/test_*.py; do
    python3 "$test"
done
python3 fuzz/run_smoke.py .blood/bloodmta --runs 1000 --seeds 16
python3 -m unittest discover -s bench/mta
