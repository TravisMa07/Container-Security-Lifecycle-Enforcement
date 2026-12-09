"""Paired Job capture on the existing CSLE Kind lab. Retain the new namespace and evidence."""

import argparse
import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import resource
import subprocess
import sys
import threading
import time
import uuid

from p2_real import ADMIN, CONTEXT, IMAGE, ROOT
from app.collectors.kubernetes import KubeAPI
from app.collectors.lifecycle import Collector, now
from app.store.inventory import InventoryStore
from scripts.p0_lab import local_docker
from scripts.p7_metrics import score


INTERVAL = 60


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


class CountedAPI(KubeAPI):
    """Count each actual HTTP attempt including pagination and watch reconnects."""

    def __init__(self, *args):
        super().__init__(*args)
        self.requests = Counter()
        self.lock = threading.Lock()
        self.job_watch = threading.Event()

    def _open(self, kind, params, timeout):
        verb = 'watch' if params.get('watch') == 'true' else 'list'
        with self.lock:
            self.requests[f'{kind}/{verb}'] += 1
        response = super()._open(kind, params, timeout)
        if kind == 'Job' and verb == 'watch':
            self.job_watch.set()
        return response


def job(namespace, name, ephemeral):
    container = {
        'name': 'worker', 'image': IMAGE, 'imagePullPolicy': 'IfNotPresent',
        'command': ['sh', '-c', 'echo observed'],
        'resources': {'requests': {'cpu': '5m', 'memory': '8Mi'}, 'limits': {'cpu': '100m', 'memory': '32Mi'}},
        'securityContext': {'readOnlyRootFilesystem': True, 'allowPrivilegeEscalation': False,
                            'capabilities': {'drop': ['ALL']}},
    }
    spec = {'backoffLimit': 0, 'template': {'spec': {
        'containers': [container], 'restartPolicy': 'Never', 'automountServiceAccountToken': False,
        'securityContext': {'runAsNonRoot': True, 'runAsUser': 65532, 'seccompProfile': {'type': 'RuntimeDefault'}},
    }}}
    if ephemeral:
        spec['ttlSecondsAfterFinished'] = 1
    return {'apiVersion': 'batch/v1', 'kind': 'Job', 'metadata': {
        'namespace': namespace, 'name': name, 'labels': {'io.csle.scope': 'p7'}}, 'spec': spec}


def setup_namespace(run, namespace, config, context=CONTEXT):
    if context != CONTEXT and not re.fullmatch(r'kind-csle-p7-[a-f0-9]{12}', context):
        raise ValueError('requires a project P0 or P7 Kind context')
    node = context.removeprefix('kind-') + '-control-plane'
    kubectl = ['kubectl', '--kubeconfig', str(config), '--context', context]

    def kube(*args, obj=None):
        return subprocess.check_output([*kubectl, *args], text=True, timeout=40,
                                       input=json.dumps(obj) if obj is not None else None)

    def create(obj):
        return json.loads(kube('create', '-f', '-', '-o', 'json', obj=obj))

    cluster = json.loads(kube('config', 'view', '--minify', '--raw', '-o', 'json'))['clusters'][0]
    published = subprocess.check_output([*local_docker(), 'port', node, '6443/tcp'],
                                        text=True, timeout=15).strip()
    server = cluster['cluster']['server']
    if cluster['name'] != context or not published.startswith('127.0.0.1:') or server != 'https://' + published:
        raise ValueError('kubeconfig must match the loopback port of the project Kind node')
    version = json.loads(kube('version', '-o', 'json'))['serverVersion']['gitVersion']
    if version != 'v1.35.10':
        raise ValueError('requires the qualified Kubernetes v1.35.10 cluster')
    ca = run / 'ca.crt'
    ca.write_bytes(base64.b64decode(cluster['cluster']['certificate-authority-data'], validate=True))
    namespace_obj = create({'apiVersion': 'v1', 'kind': 'Namespace', 'metadata': {
        'name': namespace, 'labels': {'io.csle.scope': 'p7', 'io.csle.run': namespace}}})
    write_json(run / 'namespace.json', namespace_obj)
    for item in json.loads((ROOT / 'infra/p2-rbac.json').read_bytes())['items']:
        item['metadata']['namespace'] = namespace
        for subject in item.get('subjects', []):
            subject['namespace'] = namespace
        create(item)
    token_path = run / 'observer.token'
    token_path.touch(mode=0o600)
    token_path.write_text(kube('-n', namespace, 'create', 'token', 'csle-observer', '--duration=20m').strip())
    connection_args = (server, ca, token_path, namespace)
    return kube, create, namespace_obj, version, connection_args


def capture(run, namespace, config, context=CONTEXT):
    _, create, namespace_obj, version, connection_args = setup_namespace(run, namespace, config, context)
    watch, baseline = CountedAPI(*connection_args), CountedAPI(*connection_args)
    db = run / 'evidence.sqlite3'
    collector = Collector(watch, db, context, namespace, reconcile_seconds=180, watch_seconds=4)
    truth = []
    polls = []

    def record_job(name, role):
        created = create(job(namespace, name, role == 'ephemeral'))
        write_json(run / f'{name}-creation.json', created)
        meta = created['metadata']
        truth.append({'uid': meta['uid'], 'name': meta['name'], 'role': role,
                      'created_at': meta['creationTimestamp'], 'create_received_at': now()})

    def snapshot():
        started = now()
        objects, rv = baseline.list('Job')
        polls.append({'observed_at': now(), 'requested_at': started, 'resource_version': rv,
                      'complete': True, 'uids': sorted(item['metadata']['uid'] for item in objects)})

    def burst():
        for i in range(3):
            record_job(f'ttl-{i + 1}', 'ephemeral')

    initial_bytes = db.stat().st_size
    cpu_start, start_clock = time.process_time(), time.monotonic()
    with ThreadPoolExecutor(max_workers=2) as executor:
        watch_run = executor.submit(collector.run)
        try:
            if not watch.job_watch.wait(25):
                raise RuntimeError('Job watch failed to establish before the experiment')
            start = now()
            # Kubernetes creationTimestamp has whole-second precision.
            time.sleep(1.1)
            record_job('retained', 'retained')
            first_poll_clock = time.monotonic()
            snapshot()
            create_burst = executor.submit(burst)
            time.sleep(max(0, first_poll_clock + INTERVAL - time.monotonic()))
            snapshot()
            end = now()
            create_burst.result()
            with InventoryStore(db) as store:
                gaps = store.gaps(context, namespace)
                events = store.events(context, namespace)
        finally:
            collector.stop.set()
            summary = watch_run.result(timeout=25)
    elapsed = time.monotonic() - start_clock
    write_json(run / 'collector.json', summary)
    # Read coverage before intentional shutdown so its STOPPED gap is outside the measurement.
    gap_ids = [g['gap_id'] for g in gaps if g['kind'] == 'Job' and g['started_at'] <= end
               and (g['ended_at'] is None or g['ended_at'] >= start)]
    rows = []
    for event in events:
        if (event['kind'] != 'Job' or event['source'] != 'kubernetes_watch'
                or not start <= event['observed_at'] <= end):
            continue
        status = event['raw_object'].get('status', {})
        completed = any(c.get('type') == 'Complete' and c.get('status') == 'True'
                        for c in status.get('conditions', []))
        rows.append({key: event[key] for key in ('uid', 'observed_at', 'event_type', 'event_id', 'resource_version')}
                    | {'completed': completed})
    receipt = {
        'schema_version': '1', 'namespace': namespace, 'namespace_uid': namespace_obj['metadata']['uid'],
        'cluster': context, 'server_id': watch.server_id, 'kubernetes_version': version,
        'image': IMAGE, 'poll_interval_seconds': INTERVAL, 'coverage': {'start': start, 'end': end, 'gap_ids': gap_ids},
        'truth': truth, 'periodic_snapshots': polls, 'watch_events': rows,
        'revision': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
        'tracked_changes': subprocess.run(['git', 'diff', '--quiet', 'HEAD', '--'], cwd=ROOT).returncode != 0,
        'measurements': {
            'observer_process_scope': 'Python harness, collector threads and two baseline list calls, including shutdown',
            'elapsed_seconds': elapsed, 'process_cpu_seconds': time.process_time() - cpu_start,
            'process_peak_rss_bytes': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1 if sys.platform == 'darwin' else 1024),
            'sqlite_initial_bytes': initial_bytes, 'sqlite_final_bytes': db.stat().st_size,
            'collector_http_attempts': dict(watch.requests), 'periodic_http_attempts': dict(baseline.requests),
        },
    }
    write_json(run / 'receipt.json', receipt)
    result = score(receipt)
    write_json(run / 'metrics.json', result)
    if summary['errors']:
        raise RuntimeError('collector reported errors; inspect the retained receipt')
    retained = next(row['uid'] for row in truth if row['role'] == 'retained')
    ephemeral = {row['uid'] for row in truth if row['role'] == 'ephemeral'}
    complete = {row['uid'] for row in rows if row['completed']}
    deleted = {row['uid'] for row in rows if row['event_type'] == 'DELETED'}
    if (any(poll['uids'] != [retained] for poll in polls) or len(ephemeral) != 3
            or not ephemeral <= deleted or not ephemeral <= complete
            or not any(row['uid'] == retained for row in rows)):
        raise RuntimeError('paired capture or TTL completion/deletion gate failed; inspect actual receipt and counts')
    print(json.dumps({'directory': str(run.relative_to(ROOT)), 'groups': result['groups'],
                      'receipt_sha256': hashlib.sha256((run / 'receipt.json').read_bytes()).hexdigest()}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kubeconfig', type=Path, default=ADMIN)
    parser.add_argument('--context', default=CONTEXT)
    args = parser.parse_args()
    namespace = 'csle-p7-' + uuid.uuid4().hex[:12]
    run = ROOT / '.local/p7/capture' / namespace
    run.mkdir(parents=True, mode=0o700)
    print('Private evidence directory:', run, file=sys.stderr, flush=True)
    capture(run, namespace, args.kubeconfig, args.context)


if __name__ == '__main__':
    main()
