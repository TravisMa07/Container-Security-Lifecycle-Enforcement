"""Run S3/S4/S5/S11/S13 in the isolated P7 lab after its supply-chain suite."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import deepcopy
import hashlib
import http.client
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys
from uuid import uuid4

from p7_capture import CountedAPI, ROOT, job, setup_namespace, write_json
from p7_scale import deployment, wait_for
from app import attestation
from app.collectors.kubernetes import RESOURCES
from app.collectors.lifecycle import Collector, now
from app.collectors.oci import ACCEPT
from app.collectors.trivy import parse_image_ref
from app.store.assessments import AssessmentStore
from app.store.db import Store
from app.store.inventory import InventoryStore
from scripts.p7_lifecycle_metrics import score_restart, score_stages


def cli(database, *args):
    return json.loads(subprocess.check_output(
        [sys.executable, '-m', 'app', '--db', str(database), *map(str, args)], cwd=ROOT, timeout=720))


def scan(database, reference):
    saved = cli(database, 'scan', 'image', reference, '--registry-url', 'http://' + parse_image_ref(reference)[0])
    record = cli(database, 'scans', 'show', saved['scan_id'])
    assert record['provenance'] == 'executed_local_trivy' and record['image']['manifest_digest'] == parse_image_ref(reference)[2]
    return record


def repeats(run, record):
    report = run / 'trivy.json'
    with Store(run / 'evidence.sqlite3') as store:
        report.write_bytes(store._read_document(record['source_document_hash']))
    db = run / 'repeated-import.sqlite3'
    args = ('scan', 'import', report, '--image', record['image']['source_reference'],
            '--scanner-version', record['scanner_version'])
    first = cli(db, *args)
    initial = cli(db, 'scans', 'show', first['scan_id'])
    second = cli(db, *args)
    final = cli(db, 'scans', 'show', second['scan_id'])
    with Store(db) as store:
        assert len(store.list_scans()) == 1
    assert first['inserted'] and not second['inserted'] and first['scan_id'] == second['scan_id']
    assert initial == final and initial['findings'] and initial['provenance'] == 'imported'
    return {'attempts': 2, 'inserted': 1, 'duplicate_insertions_avoided': 1, 'import_scan_id': first['scan_id'],
            'findings': len(initial['findings']), 'scanner_executions_by_import': 0}


def tag_identity(run, supply, old_digest):
    signed = supply['signed_reference']
    registry, repository, approved_digest = parse_image_ref(signed)
    assert registry == '127.0.0.1:15120' and old_digest != approved_digest
    policy, trust = Path(supply['policy_path']), Path(supply['trust_path'])
    tag = 'p7-' + uuid4().hex
    path = '/v2/' + repository + '/manifests/'

    def request(method, key, body=None, content_type=None):
        connection = http.client.HTTPConnection(registry, timeout=30)
        try:
            headers = {'Accept': ACCEPT}
            if content_type:
                headers['Content-Type'] = content_type
            connection.request(method, path + key, body, headers)
            response = connection.getresponse()
            raw = response.read(2**20 + 1)
            if len(raw) > 2**20:
                raise ValueError('unexpectedly large fixture manifest')
            return response.status, raw, response.getheader('Content-Type'), response.getheader('Docker-Content-Digest')
        finally:
            connection.close()

    assert request('HEAD', tag)[0] == 404
    changes = []
    for digest in (approved_digest, old_digest):
        status, raw, media, declared = request('GET', digest)
        assert status == 200 and declared == digest == 'sha256:' + hashlib.sha256(raw).hexdigest()
        assert request('PUT', tag, raw, media)[0] == 201
        status, seen, _, actual = request('GET', tag)
        assert status == 200 and actual == 'sha256:' + hashlib.sha256(seen).hexdigest() == digest
        ref = registry + '/' + repository + '@' + actual
        record = scan(run / 'tag.sqlite3', ref)
        assert all(row['image_digest'] == digest for row in record['findings'])
        changes.append({'observed_at': now(), 'digest': actual, 'scan_id': record['scan_id'],
                        'finding_count': len(record['findings']), 'source_hash': record['source_document_hash']})
        if actual == approved_digest:
            predicate = attestation.verify(ref, policy, trust)
            assert predicate['subject_image_digest'] == digest
        else:
            try:
                attestation.verify(ref, policy, trust)
            except RuntimeError as error:
                if str(error) != 'Cosign verify failed':
                    raise
                rejection = str(error)
            else:
                raise AssertionError('new subject inherited an approval')
        write_json(run / 'tag-observations.json', changes)
    assert changes[-1]['finding_count'] > 0 and changes[0]['scan_id'] != changes[1]['scan_id']
    assert attestation.verify(signed, policy, trust) == predicate
    return dict(tag=tag, observations=changes, approved_assessment_id=predicate['assessment_id'],
                approved_digest=approved_digest, moved_digest=old_digest, verification_rejection=rejection)


@contextmanager
def observing(scope, db, context):
    collector = Collector(scope['watch'], db, context, scope['name'], reconcile_seconds=10, watch_seconds=2)
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(collector.run)
        try:
            yield collector
        finally:
            collector.stop.set()
            summary = future.result(timeout=45)
            if summary['errors']:
                raise RuntimeError('collector errors: ' + str(summary))


def listed(scopes, periodic=False):
    """Three real versioned lists per namespace capture current desired and runtime references."""
    rows = []
    versions = []
    for scope in scopes:
        for kind in ('Deployment', 'ReplicaSet', 'Pod'):
            if periodic:
                objects, version = scope['periodic'].list(kind)
            else:
                prefix, plural = RESOURCES[kind]
                page = json.loads(scope['kube']('get', '--raw', prefix + '/namespaces/' + scope['name'] + '/' + plural + '?limit=500'))
                assert not page['metadata'].get('continue')
                objects, version = page['items'], page['metadata']['resourceVersion']
            versions.append(dict(namespace=scope['name'], kind=kind, resource_version=version))
            for obj in objects:
                spec = obj['spec'] if kind == 'Pod' else obj['spec']['template']['spec']
                container, = spec['containers']
                status = next((s for s in obj.get('status', {}).get('containerStatuses', []) if s['name'] == container['name']), {})
                rows.append(dict(namespace=scope['name'], kind=kind, uid=obj['metadata']['uid'],
                                 rv=obj['metadata']['resourceVersion'], replicas=obj['spec'].get('replicas'),
                                 desired=container['image'], runtime=status.get('imageID'),
                                 ready=bool(status.get('ready') and 'running' in status.get('state', {}))))
    return {'sampled_at': now(), 'versions': versions, 'rows': rows}


def label(snapshot, old):
    if any(row['ready'] and row['runtime'] and row['runtime'].endswith(old) for row in snapshot['rows']):
        return 'running'
    if any(row['ready'] and not row['runtime'] for row in snapshot['rows']):
        return 'unknown'
    if any(row['desired'].endswith('@' + old) for row in snapshot['rows']):
        return 'configured_not_running'
    return 'no_current_reference'


def fresh_inventory(db, context, scopes, after):
    with InventoryStore(db) as store:
        for scope in scopes:
            ns = scope['name']
            snapshots = store.snapshots(context, ns)
            if {s['kind'] for s in snapshots if s['observed_at'] > after} != set(RESOURCES):
                return False
            if any(g['ended_at'] is None for g in store.gaps(context, ns)):
                return False
    return True


def rollout(run, scopes, context, old_ref, patched_ref, finding):
    db = run / 'evidence.sqlite3'
    old, patched = old_ref.split('@')[1], patched_ref.split('@')[1]
    a, b = scopes
    obj = deployment(a['name'])
    template = obj['spec']['template']
    template['spec']['containers'][0]['image'] = old_ref
    obj['spec']['revisionHistoryLimit'] = 1
    created = a['create'](obj)
    uid = created['metadata']['uid']
    stages = []
    prior = None

    def patch(field, value):
        patch = [{'op': 'test', 'path': '/metadata/uid', 'value': uid},
                 {'op': 'replace', 'path': field, 'value': value}]
        a['kube']('-n', a['name'], 'patch', 'deployment/scale', '--type=json', '-p', json.dumps(patch))

    for name, wanted in [('initial', 'running'), ('retained', 'configured_not_running'),
                         ('replaced', 'no_current_reference'), ('reintroduced', 'running')]:
        if name == 'retained':
            patch('/spec/template/spec/containers/0/image', patched_ref)
        if name == 'replaced':
            patch('/spec/revisionHistoryLimit', 0)
        if name == 'reintroduced':
            pod = deepcopy(template)
            pod.update(apiVersion='v1', kind='Pod', metadata={'namespace': b['name'], 'name': 'regression'})
            b['create'](pod)
            b['kube']('-n', b['name'], 'wait', '--for=condition=Ready', 'pod/regression', '--timeout=30s')
        a['kube']('-n', a['name'], 'rollout', 'status', 'deployment/scale', '--timeout=35s')

        def settled():
            truth = listed(scopes)
            if label(truth, old) != wanted:
                return None
            if name != 'initial' and not any(row['ready'] and row['runtime'] and row['runtime'].endswith(patched)
                                             for row in truth['rows']):
                return None
            if name == 'retained' and not any(row['kind'] == 'ReplicaSet' and row['replicas'] == 0 and row['desired'] == old_ref
                                               for row in truth['rows']):
                return None
            if name == 'retained' and any(row['kind'] == 'Pod' and row['desired'] == old_ref for row in truth['rows']):
                return None
            return truth

        truth = wait_for(settled, name + ' independent API membership')
        periodic = listed(scopes, periodic=True)
        wait_for(lambda: fresh_inventory(db, context, scopes, periodic['sampled_at']), name + ' complete reconciliation')
        with AssessmentStore(db) as store:
            assessment = store.assess(finding['finding_id'], context, [a['name'], b['name']], None if name == 'initial' else patched)
            if name == 'replaced':
                prior = assessment
            if name == 'reintroduced':
                assert store.get_assessment(prior['assessment_id']) == prior
        write_json(run / (name + '.json'), dict(truth=truth, periodic=periodic, assessment=assessment))
        state = assessment['state']
        assert state['validity'] == finding['validity']
        stages.append(dict(stage=name, remediation=state['remediation'], exposure=state['exposure'],
                           periodic=label(periodic, old), assessment_id=assessment['assessment_id'],
                           regression_of=assessment['regression_of']))
    return stages


def recover(run, scope, context, old_ref):
    db, ns = run / 'evidence.sqlite3', scope['name']
    times = {'stopped': now()}
    def create_job(name, ephemeral):
        manifest = job(ns, name, ephemeral)
        manifest['spec']['template']['spec']['containers'][0]['image'] = old_ref
        return scope['create'](manifest)['metadata']['uid']

    times['before_create'] = now()
    missed = create_job('missed', True)
    retained = create_job('retained', False)

    def vanished():
        jobs, _ = scope['periodic'].list('Job')
        members = {obj['metadata']['uid'] for obj in jobs}
        return missed not in members and retained in members

    wait_for(vanished, 'TTL deletion while observer stopped')
    times['confirmed_gone'] = now()
    times['restart'] = now()
    with observing(scope, db, context):
        def snapshot():
            with InventoryStore(db) as store:
                return next((s for s in store.snapshots(context, ns) if s['kind'] == 'Job' and
                             s['observed_at'] >= times['restart'] and retained in {m['uid'] for m in s['members']}), None)

        receipt = wait_for(snapshot, 'fresh restart snapshot containing retained Job')
        times['converged'] = now()
        observed = create_job('observed', False)

        def captured():
            with InventoryStore(db) as store:
                return next((e for e in store.events(context, ns) if e['uid'] == observed and
                             e['source'] == 'kubernetes_watch'), None)
        event = wait_for(captured, 'distinct Job watch event')
    with InventoryStore(db) as store:
        gaps = [g for g in store.gaps(context, ns) if g['kind'] == 'Job' and g['reason'] == 'COLLECTOR_STOPPED'
                and g['ended_at'] and g['started_at'] <= times['before_create'] and g['ended_at'] >= times['confirmed_gone']]
        gap, = gaps
        times.update(gap_start=gap['started_at'], gap_end=gap['ended_at'])
        events = store.events(context, ns)
        uids = {e['uid'] for e in events}
        assert len({retained, observed, missed}) == 3 and {retained, observed} <= uids and missed not in uids
        assert all(m['uid'] != missed for s in store.snapshots(context, ns) for m in s['members'])

        def evidence():
            return (store.events(context, ns), store.observations(context, ns),
                    store.current(context, ns), store.checkpoint(context, ns, 'Job'))

        before = evidence()
        replay = store.apply_event(context, ns, 'Job', event['event_type'], event['raw_object'], now())
        after = evidence()
        assert not replay['inserted'] and before == after
    return {'missed_uid': missed, 'retained_uid': retained, 'observed_uid': observed,
            'recovered_snapshot_id': receipt['snapshot_id'], 'gap_id': gap['gap_id'], 'times': times,
            'timings': score_restart(times), 'replay_event_id': event['event_id'],
            'event_count_before': len(before[0]), 'event_count_after': len(after[0]),
            'observation_count_before': len(before[1]), 'observation_count_after': len(after[1])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', required=True, type=Path)
    parser.add_argument('--supply', type=Path, help='defaults to the associated run-owned supply result')
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError('qualification requires enabled assertions')
    lab_path = args.lab.resolve(strict=True)
    lab = json.loads(lab_path.read_bytes())
    rid = lab['run_id']
    if not re.fullmatch(r'[a-f0-9]{12}', rid) or lab_path != ROOT / '.local/p7/labs' / rid / 'lab.json':
        raise ValueError('expected a run-owned P7 lab receipt')
    context = 'kind-csle-p7-' + rid
    assert lab['context'] == context
    supply_dir = ROOT / '.local/p4' / ('csle-p4-' + rid)
    supply_path = (args.supply or supply_dir / 'supply-result.json').resolve(strict=True)
    assert supply_path == supply_dir / 'supply-result.json'
    supply = json.loads(supply_path.read_bytes())
    assert supply['run_id'] == rid
    profile = json.loads((supply_dir / 'profile.json').read_bytes())
    assert profile['network'] == lab['network'] and profile['registry_url'] == 'http://127.0.0.1:15120'
    from scripts.p7_lab import Host, read, supply_names, verify_container
    lab = read(rid)
    engine = Host(lab)
    current = engine.containers()
    _, floci, registry = supply_names(lab)
    for name in (lab['node'], floci, registry):
        ident = lab['container_ids'][name]
        if current.get(name) != ident:
            raise ValueError('live lab container identity changed')
        verify_container(engine, lab, name, ident)
    registry_id = current[registry]
    endpoint = engine.inspect('container', registry_id)['NetworkSettings']['Networks'][lab['network']]
    if (endpoint['IPAddress'] != profile['registry_ip'] or profile['registry_container'] != registry
            or engine.engine('port', registry_id, '5000/tcp') != '127.0.0.1:15120'):
        raise ValueError('live registry endpoint differs from the lab receipt')
    host = str(ipaddress.IPv4Address(profile['registry_ip'])) + ':5000'
    assert profile['registry_ip'] != '127.0.0.1'
    lock = json.loads((ROOT / 'toolchain.lock.json').read_bytes())['images']
    old = lock['demo']['linux_arm64_digest']
    patched = lock['p3_patched']['linux_arm64_digest']
    fixtures = ('/000000000000/us-east-1/csle-p0/demo@' + old, '/csle-p3/patched@' + patched)
    run = ROOT / '.local/p7/lifecycle' / (rid + '-' + uuid4().hex[:8])
    run.mkdir(parents=True, mode=0o700)
    print('Private evidence directory:', run, file=sys.stderr, flush=True)
    started = now()
    identity = tag_identity(run, supply, old)
    write_json(run / 'tag-result.json', identity)
    db = run / 'evidence.sqlite3'
    original, replacement = [scan(db, '127.0.0.1:15120' + path) for path in fixtures]
    finding = next(f for f in original['findings'] if f['package_name'] == 'libcrypto3' and f['fixed_version'] == '3.5.9-r1')
    imports = repeats(run, original)
    # An actual repeat inventory request is distinct from idempotent report import.
    cached = cli(db, 'scan', 'image', original['image']['source_reference'], '--registry-url', profile['registry_url'],
                 '--reuse-within-seconds', '3600')
    assert cached['reused'] and not cached['inserted'] and cached['scan_id'] == original['scan_id']
    imports.update(inventory_scan_requests_for_original=2, original_scanner_executions=1, cached_executions_avoided=1)
    scopes = []
    for suffix in ('a', 'b'):
        ns = 'csle-p7-life-' + run.name + '-' + suffix
        scope_dir = run / suffix
        scope_dir.mkdir(mode=0o700)
        kube, create, obj, _, conn = setup_namespace(scope_dir, ns, Path(lab['kubeconfig']), context=context)
        scopes.append(dict(kube=kube, create=create, name=ns, uid=obj['metadata']['uid'],
                           watch=CountedAPI(*conn), periodic=CountedAPI(*conn)))
    with observing(scopes[0], db, context), observing(scopes[1], db, context):
        stages = rollout(run, scopes, context, host + fixtures[0], host + fixtures[1], finding)
    metrics = score_stages(stages)
    write_json(run / 'rollout-result.json', dict(stages=stages, metrics=metrics))
    recovery = recover(run, scopes[1], context, host + fixtures[0])
    result = dict(revision=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
                  run_id=rid, started_at=started, ended_at=now(), cluster=context,
                  subjects=[old, patched], scans=[original['scan_id'], replacement['scan_id']],
                  finding_id=finding['finding_id'], vulnerability=finding['vuln_id'], stages=stages,
                  metrics=metrics, recovery=recovery, duplicates=imports, tag_identity=identity,
                  scopes=[dict(namespace=s['name'], uid=s['uid'], collector_requests=dict(s['watch'].requests),
                               periodic_requests=dict(s['periodic'].requests)) for s in scopes])
    write_json(run / 'result.json', result)
    assert metrics['correct_remediation'] == metrics['correct_exposure'] == metrics['correct_periodic'] == 4, metrics
    assert not metrics['false_closures'] and metrics['regression_linked'], metrics
    print(run / 'result.json')


if __name__ == '__main__':
    main()
