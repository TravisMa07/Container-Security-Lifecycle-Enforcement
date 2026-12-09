"""Run the fourteen P7 scenarios serially and retain a public-safe summary."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from scripts import p6_controls, p7_lab
from scripts.p7_verify_demo import diagnostic, verify


def load(path):
    return json.loads(path.read_bytes())


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def dossier(run):
    """Exercise both formats through the CLI, matching independent stores and golden bytes."""
    exports = {}
    for fmt in ('json', 'html'):
        first = p6_controls.export(run/'first.sqlite3', fmt)
        second = p6_controls.export(run/'second.sqlite3', fmt)
        if first != second or first != (ROOT/'docs/results'/f'p6-payments.{fmt}').read_bytes():
            raise ValueError(f'{fmt} differs across independent stores or from frozen payment report')
        path = run/f'payments.{fmt}'
        path.write_bytes(first)
        exports[fmt] = digest(path)
    report = load(run/'payments.json')
    return {'exports_sha256': exports, 'assessments': dict(Counter(r['assessment'] for r in report['results'])),
            'as_of': report['as_of'], 'image_digest': report['image_digest'], 'bundle_sha256': report['bundle_sha256']}


def summarize(capture, scale, lifecycle, supply, dossier_result):
    job = load(capture/'metrics.json')
    jobs = load(capture/'receipt.json')
    scaled = load(scale/'metrics.json')
    life = load(lifecycle)
    secured = load(supply)
    s9 = secured['registry']
    cases = secured['admission_cases']
    decisions = secured['release_decisions']
    by_case = {name: {'decision': value['decision'], 'observed_at': value['observed_at'],
                      'seconds_including_convergence': value['seconds_including_convergence'],
                      'diagnostic': diagnostic(name, value['response']),
                      'response_sha256': hashlib.sha256(value['response'].encode()).hexdigest()}
               for name, value in cases.items() if 'decision' in value}
    recovery = life['recovery']
    return {
        'S1': {'groups': {name: {k: v for k, v in group.items() if not k.endswith('_uids')}
                          for name, group in job['groups'].items()},
               'first_observation_delays': [{k: row[k] for k in ('role', 'watch_delay_seconds', 'periodic_delay_seconds')}
                                            for row in job['jobs']], 'observer_cost': jobs['measurements']},
        'S2': {'methods': scaled['methods'], 'checkpoints': scaled['checkpoints'], 'digest': scaled['image_digest']},
        'S3': {'stages': life['stages'][:3], 'rollout_metrics_including_S4': life['metrics'],
               'input_digests': life['subjects'], 'scan_ids': life['scans'], 'finding_id': life['finding_id']},
        'S4': {'stage': life['stages'][-1], 'linked': life['metrics']['regression_linked']},
        'S5': {'timings': recovery['timings'], 'times': recovery['times'], 'gap_id': recovery['gap_id'],
               'observed_uid': recovery['observed_uid'], 'retained_uid': recovery['retained_uid'],
               'snapshot_id': recovery['recovered_snapshot_id'], 'unobserved_uid': recovery['missed_uid']},
        'S6': {k: by_case[k] for k in ('unsigned', 'wrong-subject', 'expired')},
        'S7': {'admission_metrics_all_cases': secured['admission'], 'valid': by_case['valid'],
               'revoked': by_case['revoked'], 'digest': secured['signed_digest'],
               'runtime_digest': secured['signed_runtime']['runtime_image_id'].split('@')[-1],
               'signer_identity': secured['signer_identity']},
        'S8': {k: by_case[k] for k in ('privileged', 'hardened-control')},
        'S9': dict({k: s9[k] for k in ('digest', 'scan_id', 'receipt_id', 'scan_document_hash', 'db_hash',
                                       'api_operations', 'elapsed_seconds', 'absent_digest_error')},
                   runtime_digest=s9['runtime']['runtime_image_id'].split('@')[-1],
                   config_digest=s9['verified_descriptors'][0]['digest'], pull_event_uid=s9['runtime']['pull_event_uid']),
        'S10': dossier_result,
        'S11': {'imports_and_scan_requests': life['duplicates'],
                'workload_replay': {k: recovery[k] for k in ('replay_event_id', 'event_count_before', 'event_count_after',
                                                              'observation_count_before', 'observation_count_after')}},
        'S12': dict({k: decisions[k] for k in ('fresh', 'severity_counts', 'scan_hash', 'scan_id')},
                    digest=secured['signed_digest']),
        'S13': {k: life['tag_identity'][k] for k in ('observations', 'approved_digest', 'moved_digest',
                                                     'verification_rejection')},
        'S14': {case: {k: decisions[case][k] for k in ('decision', 'reason_codes', 'evaluated_at', 'evidence_ids')}
                for case in ('missing_scanner', 'stale_db')},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--allow-privileged-local', action='store_true', required=True)
    parser.add_argument('--run-id', help='12 lowercase hex characters; reuse an existing ready lab or create a new one')
    parser.add_argument('--node-record', type=Path, help='optional verified node-build receipt for new labs')
    args = parser.parse_args()
    os.umask(0o077)
    rid = args.run_id or secrets.token_hex(6)
    directory = p7_lab.private_dir(rid)
    lab_path = directory/'lab.json'
    print(f'Run {rid}; private evidence: {directory}', file=sys.stderr, flush=True)
    if not directory.exists():
        p7_lab.up(rid, args.allow_privileged_local, args.node_record)
    lab = p7_lab.read(rid)
    if lab['status'] != 'ready':
        raise ValueError('expected a ready run-owned lab')
    run = directory/'demo'
    run.mkdir(mode=0o700)
    timings = {}
    def timed(name, fn):
        start = datetime.now(timezone.utc).isoformat()
        tick = time.monotonic()
        try:
            return fn()
        finally:
            timings[name] = {'started_at': start, 'finished_at': datetime.now(timezone.utc).isoformat(),
                             'elapsed_seconds': time.monotonic() - tick}
            (run/'timings.json').write_text(json.dumps(timings, indent=2) + '\n')

    def command(name, args):
        print(name, file=sys.stderr, flush=True)
        out = run/(name + '.stdout')
        with out.open('xb') as stdout, (run/(name + '.stderr')).open('xb') as stderr:
            subprocess.run([sys.executable, ROOT/'tests/integration'/('p7_' + name + '.py'), *args],
                           cwd=ROOT, stdout=stdout, stderr=stderr, check=True, timeout=2400)
        return out.read_text().splitlines()[-1]

    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    supplied = ROOT/'.local/p4'/('csle-p4-' + rid)/'supply-result.json'
    if supplied.exists():
        receipt = load(supplied)
        if receipt['revision'] != revision or receipt['run_id'] != rid:
            raise ValueError('existing supply receipt differs from selected revision or lab')
        timings['supply'] = {'started_at': receipt['started_at'], 'finished_at': receipt['ended_at'],
                             'elapsed_seconds': (datetime.fromisoformat(receipt['ended_at']) -
                                                 datetime.fromisoformat(receipt['started_at'])).total_seconds()}
    else:
        timed('supply', lambda: command('supply', ['--lab', lab_path, '--allow-privileged-local']))
    lifecycle = Path(timed('lifecycle', lambda: command('lifecycle', ['--lab', lab_path])))
    kube = ['--kubeconfig', lab['kubeconfig'], '--context', lab['context']]
    capture = ROOT/json.loads(timed('capture', lambda: command('capture', kube)))['directory']
    images = load(ROOT/'toolchain.lock.json')['images']
    reference = '127.0.0.1:15120/000000000000/us-east-1/csle-p0/demo@' + images['demo']['linux_arm64_digest']
    scale = ROOT/json.loads(timed('scale', lambda: command('scale', [*kube, '--scan-reference', reference])))['directory']
    report = timed('dossier', lambda: dossier(run))
    artifacts = {'supply': supplied, 'lifecycle': lifecycle, 'capture': capture/'receipt.json', 'scale': scale/'receipt.json'}
    for name, path in artifacts.items():
        component = load(path)
        if component['revision'] != revision:
            raise ValueError('component revision differs: ' + name)
        if name in ('supply', 'lifecycle') and component['run_id'] != rid:
            raise ValueError('component run identity differs: ' + name)
        if name in ('capture', 'scale', 'lifecycle') and component['cluster'] != lab['context']:
            raise ValueError('component cluster identity differs: ' + name)
    result = {'revision': revision, 'run_id': rid, 'input_digests': {k: images[k]['linux_arm64_digest']
              for k in ('demo', 'p3_patched', 'ci_release')}, 'timings_by_suite': timings,
              'artifact_sha256': {name: digest(path) for name, path in artifacts.items()},
              'scenarios': summarize(capture, scale, lifecycle, supplied, report)}
    (run/'artifacts.json').write_text(json.dumps({k: str(v) for k, v in artifacts.items()}, indent=2) + '\n')
    verify(result)
    (run/'summary.json').write_text(json.dumps(result, indent=2) + '\n')
    print(run/'summary.json')


if __name__ == '__main__':
    main()
