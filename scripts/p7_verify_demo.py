"""Replay the acceptance checks represented by a public S1–S14 summary, entirely offline."""
import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from scripts.p7_lifecycle_metrics import score_restart, score_stages
from scripts.p7_metrics import _timestamp, _unique_fields
from scripts.p7_supply_metrics import score

DIAGNOSTICS = {'unsigned': ('P5 reject: signature', 'no matching attestations', 'no attestations'),
               'wrong-subject': ('P5 reject: image reference',), 'expired': ('P5 reject: expiry',),
               'revoked': ('P5 reject: approval',), 'privileged': ('P5 reject: privileged',),
               'valid': (), 'hardened-control': ()}
RESOURCE = r'(?:CronJob|DaemonSet|Deployment|Job|Pod|ReplicaSet|StatefulSet)/(?:watch|list)'
SUITES = ('supply', 'lifecycle', 'capture', 'scale', 'dossier')
HASH = '[0-9a-f]{64}'
UID = '[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}'


def require(ok, description):
    if not ok:
        raise ValueError(description)


def keys(row, names):
    require(isinstance(row, dict) and set(row) == set(names), 'unexpected summary fields')


def match(value, pattern):
    require(type(value) is str and re.fullmatch(pattern, value), 'invalid evidence identifier')


def hashes(*values):
    for v in values:
        match(v, 'sha256:' + HASH)


def count(value, floor=0):
    require(type(value) is int and value >= floor, 'invalid observation count')


def seconds(value, *, positive=False):
    require(type(value) in (int, float) and math.isfinite(value) and (value > 0 if positive else value >= 0),
            'invalid measured duration')


def public_shape(value):
    """Reject private-material fields, paths and nonfinite numbers before publication."""
    if isinstance(value, dict):
        for k, v in value.items():
            require(type(k) is str and (re.fullmatch('[A-Za-z0-9_-]+', k) or re.fullmatch(RESOURCE, k)),
                    'unexpected public key spelling')
            require(k not in ('raw_object', 'argv', 'token', 'response', 'stdout', 'stderr', 'kubeconfig', 'database')
                    and not k.endswith(('_path', '_key')), 'private field in summary')
            if isinstance(v, bool):
                require(k in ('linked', 'regression_linked'), 'boolean supplied for a numerical or textual field')
            public_shape(v)
    elif isinstance(value, list):
        for v in value:
            public_shape(v)
    elif isinstance(value, str):
        require(len(value) <= 256 and not any(c in value for c in ('/', '\\', '\n', '\r', '\x00', '-----BEGIN')),
                'private path or multiline data in summary')
    elif isinstance(value, float):
        require(math.isfinite(value), 'nonfinite metric')


def diagnostic(name, response):
    if not DIAGNOSTICS[name]:
        return 'admitted'
    for reason in DIAGNOSTICS[name]:
        if reason in response:
            return reason
    raise ValueError('missing observed denial diagnostic for ' + name)


def check_admission(name, row):
    keys(row, ('decision', 'diagnostic', 'observed_at', 'seconds_including_convergence', 'response_sha256'))
    expected = DIAGNOSTICS[name]
    require(row['decision'] == ('deny' if expected else 'allow') and
            row['diagnostic'] in (expected or ('admitted',)), 'unexpected admission: ' + name)
    _timestamp(row['observed_at'])
    seconds(row['seconds_including_convergence'], positive=True)
    match(row['response_sha256'], HASH)


def check_capture(row):
    groups, jobs = row['groups'], row['first_observation_delays']
    keys(groups, ('ephemeral', 'retained'))
    require(Counter(r['role'] for r in jobs) == {'ephemeral': 3, 'retained': 1}, 'wrong capture denominators')
    for role, n in [('ephemeral', 3), ('retained', 1)]:
        group = groups[role]
        keys(group, ('support', 'periodic_captured', 'watch_captured', 'watch_capture_proportion',
                     'periodic_capture_proportion'))
        count(group['support'], 1)
        require(group['support'] == n, 'wrong truth support')
        for method in ('watch', 'periodic'):
            delays = [r[method + '_delay_seconds'] for r in jobs if r['role'] == role]
            measured = [d for d in delays if d is not None]
            for d in measured:
                seconds(d)
            expected = n if method == 'watch' or role == 'retained' else 0
            count(group[method + '_captured'])
            require(group[method + '_captured'] == len(measured) == expected
                    and group[method + '_capture_proportion'] == len(measured) / n, 'capture count or rate mismatch')
    for j in jobs:
        keys(j, ('role', 'watch_delay_seconds', 'periodic_delay_seconds'))


def check_replay(row):
    keys(row, ('replay_event_id', 'event_count_before', 'event_count_after',
               'observation_count_before', 'observation_count_after'))
    hashes(row['replay_event_id'])
    for table in ('event', 'observation'):
        before, after = (row[table + '_count_' + suffix] for suffix in ('before', 'after'))
        count(before, 1)
        count(after, 1)
        require(before == after, 'replay changed stored ' + table + ' count')


def check_timings(timings):
    keys(timings, SUITES)
    previous = None
    for name in SUITES:
        row = timings[name]
        keys(row, ('started_at', 'finished_at', 'elapsed_seconds'))
        start, end = _timestamp(row['started_at']), _timestamp(row['finished_at'])
        seconds(row['elapsed_seconds'], positive=True)
        require(start < end and (previous is None or previous <= start)
                and abs((end - start).total_seconds() - row['elapsed_seconds']) < 0.1,
                'invalid suite timing or sequence: ' + name)
        previous = end


def observer(cost):
    keys(cost, ('elapsed_seconds', 'process_cpu_seconds', 'process_peak_rss_bytes', 'sqlite_final_bytes',
                'sqlite_initial_bytes', 'observer_process_scope', 'periodic_http_attempts', 'collector_http_attempts'))
    require(cost['observer_process_scope'] == 'Python harness, collector threads and two baseline list calls, including shutdown',
            'unknown observer resource scope')
    for k in ('process_cpu_seconds', 'elapsed_seconds'):
        seconds(cost[k], positive=True)
    for k in ('process_peak_rss_bytes', 'sqlite_final_bytes', 'sqlite_initial_bytes'):
        count(cost[k], 1)
    require(cost['sqlite_final_bytes'] >= cost['sqlite_initial_bytes'] and cost['periodic_http_attempts'] == {'Job/list': 2},
            'storage or periodic request count mismatch')
    attempts = cost['collector_http_attempts']
    keys(attempts, (kind + '/' + op for kind in ('CronJob', 'DaemonSet', 'Deployment', 'Job', 'Pod',
                                                  'ReplicaSet', 'StatefulSet') for op in ('list', 'watch')))
    for n in attempts.values():
        count(n, 1)


def exposure(s, inputs):
    row = s['S2']
    keys(row, ('methods', 'checkpoints', 'digest'))
    require(row['digest'] == inputs['demo'], 'S2 digest mismatch')
    points = row['checkpoints']
    require([p['stage'] for p in points] == ['running', 'scaled_zero'], 'S2 stage order')
    for p, truth in zip(points, ('running', 'configured_not_running')):
        keys(p, ('stage', 'assessment_id', 'truth', 'watch', 'periodic', 'watch_remediation', 'watch_validity'))
        hashes(p['assessment_id'])
        require(p['truth'] == p['watch'] == p['periodic'] == truth and p['watch_remediation'] == 'open'
                and p['watch_validity'] == 'under_investigation', 'wrong S2 exposure or closure')
    require(points[0]['assessment_id'] != points[1]['assessment_id'], 'reused S2 assessment')
    methods = row['methods']
    keys(methods, ('watch', 'periodic'))
    for method, m in methods.items():
        classes = m['classes']
        keys(classes, ('running', 'configured_not_running'))
        for v in classes.values():
            require(v == {'fn': 0, 'fp': 0, 'precision': 1, 'recall': 1, 'support': 1, 'tp': 1}, 'wrong S2 class support')
        if method == 'watch':
            keys(m, ('classes', 'false_closures', 'validity_changes'))
            require(m['false_closures'] == {'count': 0, 'support': 2} and m['validity_changes'] == 0, 'S2 closure')
        else:
            keys(m, ('classes', 'false_closures'))
            require(m['false_closures'] is None, 'unknown periodic closure statistic')
    r, g = s['S3'], s['S4']
    keys(r, ('stages', 'rollout_metrics_including_S4', 'input_digests', 'scan_ids', 'finding_id'))
    keys(g, ('stage', 'linked'))
    require(r['input_digests'] == [inputs['demo'], inputs['p3_patched']] and len(r['scan_ids']) == len(set(r['scan_ids'])) == 2,
            'S3 input or scan identity')
    hashes(*r['scan_ids'], r['finding_id'])
    stages = [*r['stages'], g['stage']]
    for stage in stages:
        keys(stage, ('stage', 'remediation', 'exposure', 'periodic', 'assessment_id', 'regression_of'))
        hashes(stage['assessment_id'])
        if stage['regression_of'] is not None:
            hashes(stage['regression_of'])
    metrics = score_stages(stages)
    require(metrics == r['rollout_metrics_including_S4'] and g['linked'] is True and metrics['regression_linked']
            and metrics['correct_exposure'] == metrics['correct_periodic'] == metrics['correct_remediation'] == 4
            and metrics['false_closures'] == 0, 'rollout or regression comparison failed')


def check_supply(s, inputs, timing):
    six, seven, eight = (s['S' + str(i)] for i in (6, 7, 8))
    keys(six, ('unsigned', 'wrong-subject', 'expired'))
    keys(seven, ('valid', 'revoked', 'admission_metrics_all_cases', 'digest', 'runtime_digest', 'signer_identity'))
    keys(eight, ('hardened-control', 'privileged'))
    decisions = {}
    for name, row in {**six, 'valid': seven['valid'], 'revoked': seven['revoked'], **eight}.items():
        check_admission(name, row)
        require(_timestamp(timing['started_at']) <= _timestamp(row['observed_at']) <= _timestamp(timing['finished_at']),
                'admission outside supply run')
        decisions[name] = row['decision']
    require(seven['admission_metrics_all_cases'] == score(decisions), 'wrong stabilized admission counts')
    require(seven['digest'] == seven['runtime_digest'] == inputs['ci_release'], 'signed runtime digest mismatch')
    hashes(seven['signer_identity'])
    r = s['S9']
    keys(r, ('digest', 'scan_id', 'receipt_id', 'scan_document_hash', 'db_hash', 'api_operations', 'elapsed_seconds',
             'absent_digest_error', 'runtime_digest', 'config_digest', 'pull_event_uid'))
    require(r['digest'] == r['runtime_digest'] == inputs['p3_patched'], 'S9 runtime differs from locked registry digest')
    lock = json.loads((ROOT/'toolchain.lock.json').read_bytes())
    require(r['config_digest'] == lock['images']['p3_patched']['config_digest'], 'S9 configuration differs from lock')
    hashes(r['scan_id'], r['receipt_id'], r['scan_document_hash'], r['db_hash'])
    match(r['pull_event_uid'], UID)
    require(r['api_operations'] == {'ListImages': 'works', 'StartImageScan': 'UnsupportedOperation',
                                    'DescribeImageScanFindings': 'UnsupportedOperation'}, 'S9 unsupported API negative control')
    require(r['absent_digest_error'] in ('local Floci ECR request failed', 'expected one complete ECR imageDetails response',
                                         'ECR image identity mismatch', 'requested digest missing from ECR image listing'),
            'S9 missing observed absent digest rejection')
    seconds(r['elapsed_seconds'], positive=True)
    require(r['elapsed_seconds'] <= timing['elapsed_seconds'], 'S9 duration exceeds supply run')
    benign = s['S12']
    keys(benign, ('fresh', 'severity_counts', 'scan_hash', 'scan_id', 'digest'))
    hashes(benign['scan_hash'], benign['scan_id'])
    require(benign['fresh'] == 'allow' and benign['digest'] == seven['digest']
            and set(benign['severity_counts']) <= {'LOW', 'MEDIUM'}, 'wrong benign scanner result')
    for n in benign['severity_counts'].values():
        count(n, 1)
    gates = s['S14']
    keys(gates, ('missing_scanner', 'stale_db'))
    for name, reason in [('missing_scanner', 'SCAN_UNAVAILABLE'), ('stale_db', 'DB_STALE')]:
        row = gates[name]
        keys(row, ('decision', 'reason_codes', 'evaluated_at', 'evidence_ids'))
        when = _timestamp(row['evaluated_at'])
        require(_timestamp(timing['started_at']) <= when <= _timestamp(timing['finished_at']), 'S14 outside run')
        require(row['decision'] == 'review_required' and reason in row['reason_codes'], 'wrong S14 decision')
        require(row['reason_codes'] == [reason], 'unexpected release-gate diagnostic')
        hashes(*row['evidence_ids'])
        require((name == 'missing_scanner') == (row['evidence_ids'] == []), 'S14 evidence wrong for condition')


def remaining(s, inputs):
    r = s['S5']
    keys(r, ('timings', 'times', 'gap_id', 'snapshot_id', 'unobserved_uid', 'retained_uid', 'observed_uid'))
    match(r['gap_id'], 'gap:[0-9a-f]{32}')
    hashes(r['snapshot_id'])
    uids = [r[k] for k in ('unobserved_uid', 'retained_uid', 'observed_uid')]
    for uid in uids:
        match(uid, UID)
    keys(r['times'], ('gap_start', 'stopped', 'before_create', 'confirmed_gone', 'restart', 'gap_end', 'converged'))
    require(len(set(uids)) == 3 and r['timings'] == score_restart(r['times']), 'S5 identity or timing mismatch')
    for value in r['times'].values():
        _timestamp(value)
    for d in r['timings'].values():
        seconds(d, positive=True)
    dossier = s['S10']
    keys(dossier, ('exports_sha256', 'assessments', 'as_of', 'image_digest', 'bundle_sha256'))
    expected = {}
    for fmt in ('json', 'html'):
        raw = (ROOT/'docs/results'/f'p6-payments.{fmt}').read_bytes()
        expected[fmt] = hashlib.sha256(raw).hexdigest()
    frozen = json.loads((ROOT/'docs/results/p6-payments.json').read_bytes())
    require(dossier['exports_sha256'] == expected and dossier['assessments'] == Counter(r['assessment'] for r in frozen['results'])
            and all(dossier[k] == frozen[k] for k in ('as_of', 'image_digest', 'bundle_sha256')), 'S10 dossier mismatch')
    dup = s['S11']
    keys(dup, ('imports_and_scan_requests', 'workload_replay'))
    check_replay(dup['workload_replay'])
    imports = dict(dup['imports_and_scan_requests'])
    hashes(imports.pop('import_scan_id'))
    count(imports.pop('findings'), 1)
    require(imports == {'attempts': 2, 'inserted': 1, 'duplicate_insertions_avoided': 1, 'scanner_executions_by_import': 0,
                        'inventory_scan_requests_for_original': 2, 'original_scanner_executions': 1,
                        'cached_executions_avoided': 1}, 'S11 repeat counts')
    tag = s['S13']
    keys(tag, ('observations', 'approved_digest', 'moved_digest', 'verification_rejection'))
    first, last = tag['observations']
    for row in (first, last):
        keys(row, ('observed_at', 'digest', 'scan_id', 'finding_count', 'source_hash'))
        hashes(row['scan_id'], row['source_hash'])
        count(row['finding_count'])
    require(tag['approved_digest'] == first['digest'] == inputs['ci_release'] and
            tag['moved_digest'] == last['digest'] == inputs['demo'] and first['scan_id'] != last['scan_id']
            and _timestamp(first['observed_at']) < _timestamp(last['observed_at']) and last['finding_count'] > 0
            and tag['verification_rejection'] == 'Cosign verify failed', 'S13 identity or decision mismatch')


def verify(summary):
    public_shape(summary)
    keys(summary, ('revision', 'run_id', 'artifact_sha256', 'input_digests', 'timings_by_suite', 'scenarios'))
    match(summary['revision'], '[0-9a-f]{40}')
    match(summary['run_id'], '[0-9a-f]{12}')
    keys(summary['artifact_sha256'], SUITES[:4])
    for h in summary['artifact_sha256'].values():
        match(h, HASH)
    lock = json.loads((ROOT/'toolchain.lock.json').read_bytes())['images']
    inputs = summary['input_digests']
    require(inputs == {n: lock[n]['linux_arm64_digest'] for n in ('demo', 'p3_patched', 'ci_release')}, 'inputs differ from lock')
    check_timings(summary['timings_by_suite'])
    s = summary['scenarios']
    keys(s, ('S' + str(i) for i in range(1, 15)))
    keys(s['S1'], ('groups', 'first_observation_delays', 'observer_cost'))
    check_capture(s['S1'])
    observer(s['S1']['observer_cost'])
    exposure(s, inputs)
    check_supply(s, inputs, summary['timings_by_suite']['supply'])
    remaining(s, inputs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('summary', type=Path)
    args = parser.parse_args()
    try:
        with args.summary.open('rb') as f:
            raw = f.read(512 * 1024 + 1)
        require(len(raw) <= 512 * 1024, 'summary too large')
        verify(json.loads(raw, object_pairs_hook=_unique_fields))
    except (OSError, ValueError, TypeError, KeyError, IndexError, RecursionError) as exc:
        parser.exit(1, f'Summary verification failed: {exc}\n')
    print('Verified S1–S14 public summary.')


if __name__ == '__main__':
    main()
