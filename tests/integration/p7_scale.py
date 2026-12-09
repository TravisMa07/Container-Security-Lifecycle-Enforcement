"""Paired exposure observations before and after scaling a run-owned Deployment to zero."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import json
from pathlib import Path
import subprocess
import sys
import time
import uuid

from p7_capture import ADMIN, CONTEXT, IMAGE, ROOT, job, setup_namespace, write_json
from app.collectors.kubernetes import KubeAPI, RESOURCES
from app.collectors.lifecycle import Collector, now
from app.collectors.oci import endpoint_url
from app.collectors.trivy import parse_image_ref
from app.store.inventory import InventoryStore
from scripts.p7_scale_metrics import score
from scripts.p7_scale_registry import original_image_registry


def wait_for(read, description):
    deadline = time.monotonic() + 95
    while time.monotonic() < deadline:
        value = read()
        if value:
            return value
        time.sleep(0.25)
    raise RuntimeError('timed out waiting for ' + description)


def deployment(namespace):
    template = job(namespace, 'unused', False)['spec']['template']
    template['metadata'] = {'labels': {'app': namespace}}
    template['spec'].update(restartPolicy='Always', terminationGracePeriodSeconds=1)
    template['spec']['containers'][0]['command'] = ['sleep', '3600']
    return {'apiVersion': 'apps/v1', 'kind': 'Deployment', 'metadata': {
        'name': 'scale', 'namespace': namespace, 'labels': {'io.csle.run': namespace}},
        'spec': {'replicas': 1, 'selector': {'matchLabels': {'app': namespace}}, 'template': template}}


def owner_uid(obj, kind):
    owners = [row['uid'] for row in obj['metadata'].get('ownerReferences', [])
              if row.get('controller') and row['kind'] == kind]
    if len(owners) != 1:
        raise ValueError('expected one controlling ' + kind)
    return owners[0]


def observe(lister, uid):
    """Project three complete namespaced API lists; keep their separate resource versions."""
    objects = {}
    versions = {}
    for kind in ('Deployment', 'ReplicaSet', 'Pod'):
        objects[kind], versions[kind] = lister(kind)
    if len(objects['Deployment']) != 1 or objects['Deployment'][0]['metadata']['uid'] != uid:
        raise ValueError('unexpected Deployment in the run namespace')
    dep = objects['Deployment'][0]
    sets = {rs['metadata']['uid'] for rs in objects['ReplicaSet'] if owner_uid(rs, 'Deployment') == uid}
    if len(sets) != len(objects['ReplicaSet']):
        raise ValueError('unrelated ReplicaSet in run namespace')
    pods = []
    for pod in objects['Pod']:
        rs = owner_uid(pod, 'ReplicaSet')
        if rs not in sets:
            raise ValueError('unrelated Pod in run namespace')
        statuses = pod.get('status', {}).get('containerStatuses', [])
        status = next((item for item in statuses if item['name'] == 'worker'), {})
        pods.append({'uid': pod['metadata']['uid'], 'owner_uid': rs,
                     'phase': pod.get('status', {}).get('phase'), 'ready': status.get('ready', False),
                     'running': 'running' in status.get('state', {}),
                     'runtime_image_id': status.get('imageID'), 'object_rv': pod['metadata']['resourceVersion']})
    return {'observed_at': now(), 'complete': True, 'deployment_uid': uid,
            'deployment_rv': dep['metadata']['resourceVersion'], 'generation': dep['metadata']['generation'],
            'observed_generation': dep.get('status', {}).get('observedGeneration'),
            'replicas': dep['spec']['replicas'], 'ready_replicas': dep.get('status', {}).get('readyReplicas', 0),
            'desired_image': dep['spec']['template']['spec']['containers'][0]['image'],
            'replicaset_uids': sorted(sets), 'resource_versions': versions, 'pods': pods}


def run_test(run, namespace, kubeconfig, scan_reference, context=CONTEXT):
    digest = parse_image_ref(IMAGE)[2]
    authority, _, selected = parse_image_ref(scan_reference)
    endpoint = endpoint_url('http://' + authority)
    if selected != digest:
        raise ValueError('requires the pinned original ARM64 fixture')
    db = run / 'evidence.sqlite3'

    def cli(*args):
        command = [sys.executable, '-m', 'app', '--db', str(db), *args]
        return json.loads(subprocess.check_output(command, cwd=ROOT, timeout=720))

    saved = cli('scan', 'image', scan_reference, '--registry-url', endpoint)
    scan = cli('scans', 'show', saved['scan_id'])
    if scan['provenance'] != 'executed_local_trivy' or scan['image']['manifest_digest'] != digest or not scan['findings']:
        raise ValueError('requires a new executed scan with an actual finding on the original digest')
    finding = min(scan['findings'], key=lambda row: row['finding_id'])
    kube, create, ns, version, connection = setup_namespace(run, namespace, kubeconfig, context)
    observer, baseline = KubeAPI(*connection), KubeAPI(*connection)
    collector = Collector(observer, db, context, namespace, reconcile_seconds=180, watch_seconds=2)

    def truth_list(kind):
        prefix, plural = {
            'Deployment': ('/apis/apps/v1', 'deployments'),
            'ReplicaSet': ('/apis/apps/v1', 'replicasets'),
            'Pod': ('/api/v1', 'pods'),
        }[kind]
        path = f'{prefix}/namespaces/{namespace}/{plural}?limit=500'
        response = json.loads(kube('get', '--raw', path))
        metadata = response['metadata']
        if metadata.get('continue') or not metadata.get('resourceVersion'):
            raise ValueError('truth requires a complete versioned API list')
        return response['items'], metadata['resourceVersion']

    def capture_truth(uid, count):
        sample = observe(truth_list, uid)
        if (sample['replicas'] != count or sample['ready_replicas'] != count
                or sample['observed_generation'] != sample['generation'] or len(sample['pods']) != count):
            return None
        if any(p['phase'] != 'Running' or not p['ready'] or not p['running'] for p in sample['pods']):
            return None
        sample.update(pod_uids=[p['uid'] for p in sample['pods']],
                      runtime_image_ids=[p['runtime_image_id'] for p in sample['pods']])
        return sample

    def initialized():
        with InventoryStore(db) as store:
            return all(store.checkpoint(context, namespace, kind) for kind in RESOURCES)

    def collected(sample):
        # Wait for source objects to arrive, without evaluating or conditioning on a prediction.
        with InventoryStore(db) as store:
            current = [row for row in store.current(context, namespace) if row['present']]
            events = store.events(context, namespace)
        live_pods = {row['uid'] for row in current if row['kind'] == 'Pod'}
        expected = {(sample['deployment_uid'], sample['deployment_rv'])}
        expected.update((p['uid'], p['object_rv']) for p in sample['pods'])
        observed = {(event['uid'], event['resource_version']) for event in events}
        return expected <= observed and live_pods == {p['uid'] for p in sample['pods']}

    stages = []
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(collector.run)
        try:
            wait_for(initialized, 'complete initial inventory')
            created = create(deployment(namespace))
            uid = created['metadata']['uid']
            write_json(run / 'created-deployment.json', created)
            for stage, count in [('running', 1), ('scaled_zero', 0)]:
                if count == 0:
                    # Kubernetes checks UID and current replicas atomically with the scale change.
                    patch = [{'op': 'test', 'path': '/metadata/uid', 'value': uid},
                             {'op': 'test', 'path': '/spec/replicas', 'value': 1},
                             {'op': 'replace', 'path': '/spec/replicas', 'value': 0}]
                    scaled = json.loads(kube('-n', namespace, 'patch', 'deployment/scale', '--type=json',
                                             '-p', json.dumps(patch), '-o', 'json'))
                    write_json(run / 'scaled-deployment.json', scaled)
                truth = wait_for(lambda: capture_truth(uid, count), stage + ' Kubernetes truth')
                periodic = observe(baseline.list, uid)
                wait_for(lambda: collected(periodic), 'collector ingestion of paired API subject')
                result = cli('findings', 'assess', finding['finding_id'], '--cluster', context,
                             '--namespace', namespace, '--inventory-max-age-seconds', '180')
                watch = dict(result['state'], assessment_id=result['assessment_id'], image_digest=result['image_digest'])
                stages.append({'stage': stage, 'truth': truth, 'periodic': periodic, 'watch': watch})
                write_json(run / (stage + '.json'), stages[-1])
        finally:
            collector.stop.set()
            summary = future.result(timeout=30)
    receipt = {
        'schema_version': '1', 'cluster': context, 'namespace': namespace,
        'namespace_uid': ns['metadata']['uid'], 'deployment_uid': uid, 'image_digest': digest,
        'kubernetes_version': version, 'server_id': observer.server_id, 'scan_id': saved['scan_id'],
        'finding_id': finding['finding_id'], 'validity': finding['validity'], 'stages': stages,
        'scan': {key: scan[key] for key in ('provenance', 'source_document_hash', 'db_document_hash',
                                            'scan_timestamp', 'scanner_version', 'scanner_db_updated_at')},
        'finding': {key: finding[key] for key in ('package_name', 'vuln_id', 'installed_version')},
        'revision': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
        'tracked_changes': subprocess.run(['git', 'diff', '--quiet', 'HEAD', '--'], cwd=ROOT).returncode != 0,
    }
    receipt['scan']['executable_hash'] = scan['execution']['executable_hash']
    receipt['scan']['db_content_hash'] = scan['execution']['db_content_hash']
    write_json(run / 'receipt.json', receipt)
    write_json(run / 'collector.json', summary)
    metrics = score(receipt)
    write_json(run / 'metrics.json', metrics)
    if summary['errors']:
        raise ValueError('collector reported errors')
    for method in metrics['methods'].values():
        for label in ('running', 'configured_not_running'):
            if method['classes'][label]['tp'] != 1:
                raise ValueError('S2 exposure prediction disagrees with independent truth')
    for row in stages:
        watch = row['watch']
        if (watch['remediation'] != 'open' or watch['validity'] != finding['validity']
                or 'DESIRED_REFERENCE_PRESENT' not in watch['reason_codes']):
            raise ValueError('affected reference, open remediation and finding validity must persist')
    print(json.dumps({'directory': str(run.relative_to(ROOT)), 'passed': ['running', 'scaled_zero']}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kubeconfig', type=Path, default=ADMIN)
    parser.add_argument('--scan-reference', help='pinned original image at an existing loopback registry')
    parser.add_argument('--context', default=CONTEXT)
    args = parser.parse_args()
    namespace = 'csle-p7-scale-' + uuid.uuid4().hex[:12]
    run = ROOT / '.local/p7/scale' / namespace
    run.mkdir(parents=True, mode=0o700)
    print('Private evidence directory:', run, file=sys.stderr, flush=True)
    with (nullcontext(args.scan_reference) if args.scan_reference else original_image_registry()) as reference:
        run_test(run, namespace, args.kubeconfig, reference, args.context)


if __name__ == '__main__':
    main()
