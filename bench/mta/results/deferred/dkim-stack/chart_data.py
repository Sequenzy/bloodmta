#!/usr/bin/env python3
"""Generate the landing page data from the published loopback reports."""
import argparse
import csv
from hashlib import sha256
from datetime import datetime
from io import StringIO
import json
import re
from math import isclose, isfinite
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
HOSTS = {
    'laptop': dict(label='M1 Pro laptop', architecture='aarch64', cpus=8,
                   setup='Apple M1 Pro laptop with eight cores, Linux arm64 and Btrfs.',
                   kumo='2026.12.24-e632e0ea'),
    'server': dict(label='AMD EPYC server', architecture='x86_64', cpus=4,
                   setup='AMD EPYC Rome server with four vCPUs available in an isolated Ubuntu 24.04 x86-64 container on ext4.',
                   kumo='2026.12.14-73ab3827')
}
WORKLOADS = (
    ('plain', 'Unsigned', False, 2),
    ('signed', 'DKIM · Two-prime RSA', True, 2),
    ('three-primes', 'DKIM · Three-prime RSA', True, 3),
)
ROLES = {'blodmta': 'BloodMTA', 'kumod': 'KumoMTA', 'kumod-sync': 'KumoMTA force_sync'}
HTTP_CASES = {'text': 'Text', 'html': 'HTML', 'attachment': 'Attachment'}
HTTP_ROLES = {'bloodmta': 'BloodMTA', 'kumod': 'KumoMTA'}
# The reports predate an explicit reserved_journal flag. The second runner
# adds only reserved_journal = true to the generated API configuration.
HTTP_RUNNER = '9530b79caf66cf7e7e343788f7a9d67816e1e620ccdbc089b1ca8a448c005f89'
RESERVED_RUNNER = '936ac29e1a1cb96bfa1eaf4c3d3b0308252640bf65a5a935f83e627b29a4544e'
RESERVED_BUILD = '66ce194248d2091f68f324a7fe058a67872e86c249230edbcc5eb4de683c180c'
TUNED_BUILD = '0df06c7064a01bbbe23528537b9524f0ba26a930df4eafb8e78865b7959cb1f7'
COLUMNS = ('host,protocol,workload,body_bytes,round,server,messages,delivered_per_s,confirmed_per_s,'
           'peak_mib,cpu_s,delivered_s,avg_cpu_cores,cpu_us_per_message,confirmed_s,signatures_per_message,'
           'pending_responses,receipt_requests,verified_ids,verified_deliveries,verified_signatures,'
           'post_p50_ms,post_p99_ms,request_bytes,write_bytes_per_message')


def check(ok, context):
    if not ok:
        raise ValueError(f'Inconsistent or incomplete benchmark data: {context}')


def summary(rows, cpus):
    return dict(rate=round(median(r['delivered_per_s'] for r in rows)),
                peak=round(median(r['peak_bytes'] / 2**20 for r in rows), 1),
                cpu=round(100 * median(r['cpu_s'] / r['delivered_s'] for r in rows) / cpus, 1),
                cores=round(median(r['cpu_s'] / r['delivered_s'] for r in rows), 2),
                us=round(median(r['cpu_s_per_message'] * 1e6 for r in rows), 1))


def http_summary(rows, cpus):
    return dict(rate=round(median(r['confirmed_per_s'] for r in rows)),
                peak=round(median(r['peak_mib'] for r in rows), 1),
                cpu=round(100 * median(r['cpu_cores'] for r in rows) / cpus, 1),
                cores=round(median(r['cpu_cores'] for r in rows), 2),
                us=round(median(r['cpu_us'] for r in rows), 1))


def combined_runs(reports, path):
    """Keep the original three-round runs intact and number the second run 4–6."""
    check(isinstance(reports, list) and len(reports) == 2, path)
    first, second = reports
    def metadata(r):
        return {k: v for k, v in r.items() if k not in ('started', 'finished', 'trials')}

    check(metadata(first) == metadata(second) and first['rounds'] == 3, path)
    for run in reports:
        check(datetime.fromisoformat(run['started']) < datetime.fromisoformat(run['finished']), path)
        expected = {(c, n, role) for c in run['cases'] for n in range(1, 4) for role in HTTP_ROLES}
        actual = [(t['case'], t['round'], t['role']) for t in run['trials']]
        check(len(actual) == len(expected) and set(actual) == expected, path)
    check(datetime.fromisoformat(first['finished']) <= datetime.fromisoformat(second['started']), path)
    return dict(first, rounds=6, finished=second['finished'],
                trials=first['trials'] + [dict(r, round=r['round'] + 3) for r in second['trials']])


def http_series(machine, folder, mode, hashes, cpus, output, *, reserved=False, framed=False, tuned=False):
    path = folder / ('http-201-reserved.json' if reserved else f'http-{mode}-full.json')
    policy = 'http201v7' if reserved else f'http{mode}'
    protocol = 'HTTP 201 v7' if reserved else f'HTTP {mode}'
    if framed:
        check(reserved and mode == 201, path)
        path = folder / 'http-201-framed.json'
        policy = 'http201v7framed'
        protocol = 'HTTP 201 v7 prebuilt'
    if tuned:
        check(reserved and mode == 201, path)
        path = folder / ('http-201-tuned-prebuilt.json' if framed else 'http-201-tuned-stream.json')
        policy = 'http201v7tunedframed' if framed else 'http201v7tuned'
        protocol = 'HTTP 201 v7 tuned ' + ('prebuilt' if framed else 'stream')
    report = json.loads(path.read_text())
    rounds = 6 if reserved else 3
    if reserved:
        report = combined_runs(report, path)
    n = 1024
    cases = [key + suffix for suffix in ('', ':2') for key in HTTP_CASES]
    async_mode = mode == 202
    check(report['complete'] is True and report.get('finished') and 'error' not in report, path)
    check(report['smoke'] is False and report['cases'] == cases and report['roles'] == list(HTTP_ROLES)
          and report['clients'] == 1 and report['rounds'] == rounds and report['messages'] == n, path)
    inputs = report['sha256']
    build = TUNED_BUILD if tuned else RESERVED_BUILD if reserved else hashes['blodmta']
    if tuned:
        check(report.get('prefill_journal') is True and report.get('single_key_placement') == [4, 7]
              and report.get('dual_key_placement') == 'auto', path)
    check(report['architecture'] == machine['architecture'] and report['cpus'] == cpus
          and inputs['kumod'] == hashes['kumod'] and inputs['bloodmta'] != inputs['kumod']
          and re.fullmatch('[0-9a-f]{64}', inputs['bloodmta'])
          and inputs['bloodmta'] == build
          and inputs['runner'] == (RESERVED_RUNNER if reserved else HTTP_RUNNER)
          and report.get('reserved_journal', reserved) is reserved, path)
    if framed:
        check(report.get('smtp_receiver') == 'independent' and report.get('reserved_journal') is True, path)
    check(report['http_transport'] == ('preframed_blocking_socket' if framed else 'stream')
          and report['keep_alive'] is True
          and report['journal_receipts'] is True and report['sign_on_delivery'] is True
          and report['kumo_defer_generation'] is True and report['deferred_spool'] is False
          and report['local_disk_flush'] == 'default' and report['policy'] == 'synthetic'
          and report['resource_window'] == 'confirmed' and report['cpu_clock'] == 'process_cputime', path)
    check(report['respond_async'] is async_mode and report['async_pipeline'] is False
          and (report['async_group'], report['async_delay_ms'], report['receipt_batch']) ==
          ((64, 10, 128) if async_mode else (None, None, None)), path)
    rows = {(r['case'], r['round'], r['role']): r for r in report['trials']}
    check(len(report['trials']) == len(rows) == len(cases) * rounds * len(HTTP_ROLES), path)
    workloads = []
    for case in cases:
        body, _, extra = case.partition(':')
        signatures = 2 if extra else 1
        by_role = {role: [] for role in HTTP_ROLES}
        for i in range(1, rounds + 1):
            for role, name in HTTP_ROLES.items():
                context = path, case, i, role
                r = rows.get((case, i, role))
                check(r is not None, context)
                blood = role == 'bloodmta'
                check(r['verified_deliveries'] == n and r['signatures'] == signatures
                      and r['verified_signatures'] == n * signatures and r['verified_ids'] == (n if blood else 0), context)
                pending = r['pending_responses']
                if async_mode and blood:
                    check(0 < pending <= n and r['receipt_requests'] == 1 + (pending + 126) // 128, context)
                else:
                    check(pending == r['receipt_requests'] == 0, context)
                cpu = r['cpu_ns'] / 1e9
                elapsed = r['confirmed_seconds']
                check(all(isfinite(v) and v > 0 for v in (r['seconds'], elapsed, cpu, r['peak_mib']))
                      and 0 < r['p50_ms'] <= r['p99_ms'] <= elapsed * 1000
                      and r['request_bytes'] > 0 and r['write_bytes_per_message'] >= 0
                      and elapsed >= r['seconds'] and isclose(r['delivered_per_s'] * r['seconds'], n)
                      and isclose(r['confirmed_per_s'] * elapsed, n) and isclose(r['cpu_cores'] * elapsed, cpu)
                      and isclose(r['cpu_us'] * n, cpu * 1e6), context)
                by_role[role].append(r)
                output.writerow((machine['label'], protocol, case, '', i, name, n,
                                 r['delivered_per_s'], r['confirmed_per_s'], r['peak_mib'], cpu, r['seconds'],
                                 r['cpu_cores'], r['cpu_us'], elapsed, signatures, pending, r['receipt_requests'],
                                 r['verified_ids'], r['verified_deliveries'], r['verified_signatures'],
                                 r['p50_ms'], r['p99_ms'], r['request_bytes'], r['write_bytes_per_message']))
        ratios = [b['confirmed_per_s'] / k['confirmed_per_s']
                  for b, k in zip(by_role['bloodmta'], by_role['kumod'], strict=True)]
        label = f"{HTTP_CASES[body]} · {signatures} DKIM signature{'s' if extra else ''}"
        workloads.append({'label': label, 'blood': http_summary(by_role['bloodmta'], len(cpus)),
                          policy: dict(**http_summary(by_role['kumod'], len(cpus)), ratio=round(median(ratios), 2),
                                       hits=sum(n >= 2 for n in ratios))})
    return workloads, inputs


def dataset(host, folder, output, http_folder=None):
    machine = HOSTS[host]
    workloads = []
    hashes, cpus = None, None
    for series, label, signed, primes in WORKLOADS:
        path = folder / f'smtp-{series}.json'
        report = json.loads(path.read_text())
        m = report['metadata']
        check(report['complete'] is True and report.get('finished') and 'error' not in report, path)
        check((m['messages'], m['connections'], m['out'], m['rounds'], m['key_primes']) ==
              (20000, 200, 50, 3, primes) and m['blodmta_workers'] == 1 and not m['unique_bodies'], path)
        check(machine['architecture'] in m['platform'] and len(set(m['cpus'])) == machine['cpus'], path)
        current = {k: v['sha256'] for k, v in m['files'].items() if k != 'baseline'}
        check('blodmta' in current and 'kumod' in current and current['blodmta'] != current['kumod'], path)
        check(not hashes or (hashes == current and cpus == m['cpus']), path)
        hashes, cpus = current, m['cpus']
        check([c['size'] for c in report['cases']] == [5000, 50000], path)
        for case in report['cases']:
            size, rounds = case['size'], case['rounds']
            check(case['dkim'] is signed and len(rounds) == 3, path)
            for i, trial in enumerate(rounds, 1):
                for key, name in ROLES.items():
                    r = trial[key]
                    check(r['instances'] == 1 and r['messages'] == 20000 and r['dkim'] is signed
                          and r['size'] == size and not r['unique_bodies'], (path, key, i))
                    rate, elapsed, cpu = r['delivered_per_s'], r['delivered_s'], r['cpu_s']
                    check(all(isfinite(n) and n > 0 for n in (rate, elapsed, cpu, r['peak_bytes']))
                          and isclose(cpu, r['cpu_ticks'] / m['clock_ticks_per_s'])
                          and isclose(cpu, r['messages'] * r['cpu_s_per_message'])
                          and isclose(rate * elapsed, r['messages']), (path, key, i))
                    output.writerow((machine['label'], 'SMTP', series, size, i, name, r['messages'], rate, '',
                                     r['peak_bytes'] / 2**20, cpu, elapsed, cpu / elapsed,
                                     r['cpu_s_per_message'] * 1e6, '', int(signed), *([''] * 9)))
            workload = dict(label=f'{size // 1000} KB · {label}', blood=summary([t['blodmta'] for t in rounds], len(cpus)))
            for policy, key in [('forced', 'kumod-sync'), ('default', 'kumod')]:
                ratios = [t['blodmta']['delivered_per_s'] / t[key]['delivered_per_s'] for t in rounds]
                check(isclose(median(ratios), case['comparisons'][key]['median_speedup']), (path, key))
                workload[policy] = dict(**summary([t[key] for t in rounds], len(cpus)), ratio=round(median(ratios), 2),
                                        hits=sum(n >= 2 for n in ratios))
            workloads.append(workload)
    http_folder = http_folder or HERE / host
    durable, first = http_series(machine, http_folder, 201, hashes, cpus, output)
    provisional, second = http_series(machine, http_folder, 202, hashes, cpus, output)
    check(first == second, f'{host} HTTP inputs changed between modes')
    data = dict(label=machine['label'], cpus=len(cpus), conditions=machine['setup'] + ' KumoMTA ' + machine['kumo'] + '.',
                rows=workloads, http201=durable, http202=provisional)
    if host == 'server':
        data['http201v7'], extra = http_series(machine, http_folder, 201, hashes, cpus, output, reserved=True)
        check(extra == dict(first, runner=RESERVED_RUNNER, bloodmta=RESERVED_BUILD),
              'server v7 changed shared inputs')
        data['http201v7framed'], other = http_series(machine, http_folder, 201, hashes, cpus, output,
                                                    reserved=True, framed=True)
        client = {label: sha256((HERE / 'code' / f'epyc_{file}.py').read_bytes()).hexdigest()
                  for label, file in [('split_receiver', 'split'), ('transport', 'framed'), ('base_client', 'client')]}
        check(other == dict(extra, **client), 'v7 client comparison changed shared inputs')
        matrix = sha256((HERE / 'code' / 'epyc_tuned.py').read_bytes()).hexdigest()
        expected = dict(other, bloodmta=TUNED_BUILD, matrix=matrix)
        for key, framed in [('http201v7tuned', False), ('http201v7tunedframed', True)]:
            data[key], measured = http_series(machine, http_folder, 201, hashes, cpus, output,
                                              reserved=True, framed=framed, tuned=True)
            check(measured == expected, 'tuned v7 changed shared inputs')
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--laptop', type=Path, default=HERE / 'laptop')
    parser.add_argument('--server', type=Path, default=HERE / 'server')
    parser.add_argument('--laptop-http', type=Path, default=HERE / 'laptop')
    parser.add_argument('--server-http', type=Path)
    parser.add_argument('--output', type=Path, required=True, help='existing output directory')
    args = parser.parse_args()
    if any((args.output / file).exists() for file in ('benchmarks.json', 'trials.csv')):
        parser.error('Choose an output directory without previous results')
    stream = StringIO()
    writer = csv.writer(stream, lineterminator='\n')
    writer.writerow(COLUMNS.split(','))
    data = {host: dataset(host, getattr(args, host), writer, getattr(args, host + '_http') or getattr(args, host))
            for host in HOSTS}
    # Validate both sets completely before touching the files served to visitors.
    (args.output / 'benchmarks.json').write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    (args.output / 'trials.csv').write_text(stream.getvalue())
    for name in HOSTS:
        for policy in ('forced', 'default', 'http201', 'http202', 'http201v7', 'http201v7framed', 'http201v7tuned', 'http201v7tunedframed'):
            if policy.startswith('http201v7') and name != 'server':
                continue
            rows = data[name].get(policy, data[name]['rows'])
            print(name, policy, 'paired medians', [r[policy]['ratio'] for r in rows],
                  '2x pairs', sum(r[policy]['hits'] for r in rows), 'of', 36 if policy.startswith('http201v7') else 18)


if __name__ == '__main__':
    main()
