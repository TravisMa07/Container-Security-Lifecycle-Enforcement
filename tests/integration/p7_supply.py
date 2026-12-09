"""Exercise the P7 Floci and admission scenarios on a fresh, run-owned Kind lab."""
import argparse
from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / 'scripts')]
from app.attestation import issue, verify
from app.collectors.floci_ecr import sync_image
from app.release_gate import evaluate_image
from app.store.db import Store
from p0_oci import put_manifest
from p4_compose import start_profile
from p4_fresh import build_and_push, free_ports
from p4_real import ecr_checks, pull_layout
from p5_admission import Lab
from p5_cases import clone_fixture
from scripts.p7_supply_metrics import EXPECTED, score

ORIGINAL = '000000000000/us-east-1/csle-p0/demo'
PATCHED = 'csle-p3/patched'
RELEASE = 'csle-ci/alpine'
REGISTRY = 'http://127.0.0.1:15120'


def utc():
    return datetime.now(timezone.utc).isoformat()


def save(path, obj):
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + '\n')


def prepare(run, cluster):
    from scripts.p7_lab import enroll_supply
    profile = start_profile(run, run.name, free_ports()[0], 15120, network=cluster['network'])
    save(run/'profile.json', profile)
    enroll_supply(cluster['run_id'])
    lab = Lab(cluster=cluster, profile=profile)
    lab.kube('create', '-f', '-', obj={'apiVersion': 'v1', 'kind': 'Namespace',
             'metadata': {'name': lab.name, 'labels': {'io.csle.scope': 'p7'}}})
    lock = json.loads((ROOT/'toolchain.lock.json').read_bytes())
    digest = build_and_push(run, profile, lock)
    backing = profile['backing_path']
    registry = profile['registry_url']
    assert registry == REGISTRY
    desc = pull_layout(run/'oci', digest, registry, backing)
    api = profile['api_url']
    repo = profile['repository']
    operations = ecr_checks(digest, api, repo)
    reference = registry.split('//')[1] + '/' + backing + '@' + digest
    cli = [sys.executable, '-m', 'app', '--db', lab.db]
    raw = subprocess.check_output([*cli, 'registry', 'sync', '--provider', 'floci-ecr', '--api-url', api,
                                   '--registry-url', registry, '--repository', repo, '--digest', digest], cwd=ROOT)
    receipt = json.loads(raw)
    assert receipt['tags'] == ['fixed'] and receipt['provenance'] == 'emulated_aws_ecr'
    assert receipt['requested_digest'] == digest
    assert receipt['resolution']['config_digest'] == desc[0]['digest'] == lock['images']['p3_patched']['config_digest']
    absent = 'sha256:' + '0' * 64
    try:
        sync_image(api, registry, repo, absent, 'linux/arm64')
    except (RuntimeError, ValueError) as error:
        wrong_digest = str(error)
    else:
        raise AssertionError('registry accepted absent digest')
    saved = json.loads(subprocess.check_output([*cli, 'scan', 'image', reference, '--registry-url', registry],
                                               cwd=ROOT, timeout=660))
    with Store(lab.db) as store:
        scan = store.get_scan(saved['scan_id'])
    assert scan['provenance'] == 'executed_local_trivy' and scan['resolution'] == receipt['resolution']
    node_ref = lab.node_host + '/' + backing + '@' + digest
    running = runtime(lab, 'registry-pull', node_ref, digest)
    base = registry + '/v2/'
    clone_fixture(base + PATCHED, backing, digest)
    for image, path in [('demo', ORIGINAL), ('ci_release', RELEASE)]:
        pinned = lab.images[image]['linux_arm64_digest']
        source = 'docker.io/library/alpine@' + pinned
        target = registry.split('//')[1] + '/' + path + ':fixture-' + cluster['run_id']
        lab.cmd([*lab.docker, 'pull', '--platform', 'linux/arm64', source])
        lab.cmd([*lab.docker, 'tag', source, target])
        try:
            lab.cmd([*lab.docker, 'push', target])
        finally:
            lab.cmd([*lab.docker, 'image', 'rm', target])
        raw = clone_fixture(base + backing, path, pinned)
        put_manifest(base + backing, 'original' if image == 'demo' else 'release', raw, json.loads(raw)['mediaType'])
    return lab, {'digest': digest, 'receipt_id': receipt['receipt_id'], 'scan_id': saved['scan_id'],
                 'scan_document_hash': scan['source_document_hash'], 'db_hash': scan['execution']['db_content_hash'],
                 'verified_descriptors': desc, 'api_operations': operations, 'absent_digest_error': wrong_digest,
                 'runtime': running, 'observed_at': utc()}


def runtime(lab, name, image, digest):
    obj = lab.pod(image)
    obj['metadata']['name'] = name
    created = json.loads(lab.kube('create', '-f', '-', '-o', 'json', obj=obj).stdout)
    lab.kube('-n', lab.name, 'wait', '--for=condition=Ready', 'pod/' + name, '--timeout=90s')
    current = json.loads(lab.kube('-n', lab.name, 'get', 'pod', name, '-o', 'json').stdout)
    uid = created['metadata']['uid']
    image_id = current['status']['containerStatuses'][0]['imageID']
    assert current['metadata']['uid'] == uid and current['status']['phase'] == 'Running'
    assert current['spec']['containers'][0]['image'] == image and image_id.rpartition('@')[2] == digest
    events = json.loads(lab.kube('-n', lab.name, 'get', 'events', '--field-selector', 'involvedObject.uid=' + uid,
                                '-o', 'json').stdout)['items']
    pulled = [row for row in events if row['reason'] == 'Pulled' and
              row.get('message', '').startswith(f'Successfully pulled image "{image}"')]
    assert pulled, 'missing successful kubelet pull event'
    return {'pod_uid': uid, 'runtime_image_id': image_id, 'pull_event_uid': pulled[0]['metadata']['uid'],
            'observed_at': utc()}


def evaluate(lab, host, predicate):
    policy = json.loads(lab.policy_path.read_bytes())
    strict = lab.run/'stale-db-policy.json'
    save(strict, dict(policy, db_max_age_seconds=1))
    old = evaluate_image(host, strict, lab.db)
    assert old['decision'] == 'review_required' and 'DB_STALE' in old['reason_codes'], old

    with Store(lab.db) as store:
        scan, = [row for row in store.list_scans() if row['scan_id'] in predicate['evidence_ids']]
        report = json.loads(store._read_document(scan['source_document_hash']))
        assert scan['provenance'] == 'executed_local_trivy' and scan['image']['manifest_digest'] == lab.digest
        assert scan['source_document_hash'] == predicate['scan_result_hash']
        counts = Counter(v['Severity'] for result in report['Results'] for v in (result.get('Vulnerabilities') or []))
        assert counts == Counter(f['severity'] for f in scan['findings'])
        assert not set(counts).intersection(policy['blocked_severities'])
    # Run the normal CLI from a private source copy whose scanner binary is genuinely absent.
    isolated = lab.run/'without-scanner'
    shutil.copytree(ROOT/'app', isolated/'app', ignore=shutil.ignore_patterns('__pycache__'))
    shutil.copyfile(ROOT/'toolchain.lock.json', isolated/'toolchain.lock.json')
    env = {k: v for k, v in os.environ.items() if k != 'PYTHONPATH'}
    res = subprocess.run([sys.executable, '-m', 'app', '--db', lab.db, 'policy', 'evaluate', 'image', host,
                          '--policy', lab.policy_path], cwd=isolated, env=env, capture_output=True, timeout=60)
    assert res.returncode == 1, res.stderr
    missing = json.loads(res.stdout)
    assert missing['decision'] == 'review_required' and missing['reason_codes'] == ['SCAN_UNAVAILABLE']
    return {'scan_id': scan['scan_id'], 'severity_counts': dict(counts), 'scan_hash': predicate['scan_result_hash'],
            'fresh': predicate['decision'], 'missing_scanner': missing, 'stale_db': old, 'observed_at': utc()}


def admission(lab, observed, case, pod, reasons=()):
    started = time.monotonic()
    lab.probe('convergence-' + case, pod, reasons or None)
    res = lab.kube('create', '--dry-run=server', '-f', '-', obj=pod, check=False)
    if res.returncode == 0:
        decision = 'allow'
    elif res.returncode == 1 and ('P5 reject:' in res.stderr or (
            lab.name in res.stderr and ('no matching attestations' in res.stderr or 'no attestations' in res.stderr))):
        decision = 'deny'
    else:
        raise AssertionError(f'{case}: unexpected API response: {res.stderr}')
    observed[case] = decision
    lab.result(case, {'observed_at': utc(), 'seconds_including_convergence': time.monotonic() - started,
                      'decision': decision, 'response': (res.stdout or res.stderr)[:1600]})
    assert decision == EXPECTED[case] and (not reasons or any(r in res.stderr for r in reasons)), case


def protection(lab):
    lab.cosign('generate-key-pair', '--output-key-prefix', lab.run/'trusted')
    key = lab.run/'trusted.key'
    key.chmod(0o600)
    public = lab.run/'trusted.pub'
    trust = {'schema_version': '1', 'policy_hash': lab.policy.policy_hash, 'public_key': str(public),
             'signer_identity': 'sha256:' + hashlib.sha256(public.read_bytes()).hexdigest(),
             'max_age_seconds': 3600, 'active_assessment_id': str(uuid.uuid4())}
    save(lab.trust_path, trust)
    _, host, node, base, _ = lab.fixture('valid')
    predicate = issue(host, lab.policy_path, lab.db, lab.trust_path, key)
    assert verify(host, lab.policy_path, lab.trust_path) == predicate
    decisions = evaluate(lab, host, predicate)
    lab.policy_for(node, trust, predicate)
    pod = lab.pod(node)
    observed = {}
    # Confirm an enforcing policy is already serving this namespace before measuring the first allow.
    other = lab.images['demo']['linux_arm64_digest']
    clone_fixture(base, ORIGINAL, other)
    wrong = lab.pod(node.split('@')[0] + '@' + other)
    lab.probe('policy-activation', wrong, ['P5 reject: image reference'])
    admission(lab, observed, 'valid', pod)
    running = runtime(lab, 'signed-pull', node, lab.digest)
    changed = deepcopy(pod)
    changed['spec']['containers'][0]['securityContext'].update(privileged=True, allowPrivilegeEscalation=True)
    admission(lab, observed, 'privileged', changed, ['P5 reject: privileged'])
    admission(lab, observed, 'hardened-control', pod)
    clone_fixture(base, PATCHED, lab.images['p3_patched']['linux_arm64_digest'])
    admission(lab, observed, 'wrong-subject', wrong, ['P5 reject: image reference'])
    _, _, unsigned, _, _ = lab.fixture('unsigned')
    lab.policy_for(unsigned, trust, predicate)
    admission(lab, observed, 'unsigned', lab.pod(unsigned), ['P5 reject: signature', 'no matching attestations', 'no attestations'])
    revoked = dict(trust, active_assessment_id=str(uuid.uuid4()))
    lab.policy_for(node, revoked, dict(predicate, assessment_id=revoked['active_assessment_id']))
    admission(lab, observed, 'revoked', pod, ['P5 reject: approval'])
    short = dict(trust, active_assessment_id=str(uuid.uuid4()), max_age_seconds=30)
    short_path = lab.run/'expiry-trust.json'
    save(short_path, short)
    _, short_host, short_node, _, _ = lab.fixture('expiry')
    short_pred = issue(short_host, lab.policy_path, lab.db, short_path, key)
    lab.policy_for(short_node, short, short_pred)
    short_pod = lab.pod(short_node)
    lab.probe('short-lived-control', short_pod)
    wait = datetime.fromisoformat(short_pred['expires_at']).timestamp() - time.time()
    assert 0 < wait <= short['max_age_seconds']
    time.sleep(wait + .3)
    admission(lab, observed, 'expired', short_pod, ['P5 reject: expiry'])
    # Restore the independently configured approval for the later S13 comparison.
    lab.policy_for(node, trust, predicate)
    lab.probe('restored-control', pod)
    return {'admission': score(observed), 'admission_cases': lab.outcomes, 'release_decisions': decisions,
            'signed_runtime': running, 'signed_reference': host, 'policy_path': str(lab.policy_path),
            'trust_path': str(lab.trust_path), 'private_key_path': str(key), 'database': str(lab.db),
            'signer_identity': trust['signer_identity'], 'signed_digest': lab.digest}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', required=True, type=Path)
    parser.add_argument('--allow-privileged-local', required=True, action='store_true')
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError('qualification requires Python assertions')
    path = args.lab.resolve(strict=True)
    from scripts.p7_lab import Host, read, verify_container
    rid = path.parent.name
    if not re.fullmatch('[a-f0-9]{12}', rid) or path != ROOT/'.local/p7/labs'/rid/'lab.json':
        raise ValueError('expected a run-owned lab receipt')
    cluster = read(rid)
    verifier = Host(cluster)
    node = cluster['node']
    if verifier.containers().get(node) != cluster['container_ids'][node]:
        raise ValueError('recorded Kind node identity differs from the live Docker container')
    verify_container(verifier, cluster, node, cluster['container_ids'][node])
    run = ROOT/'.local/p4'/('csle-p4-' + rid)
    run.mkdir(parents=True, mode=0o700)
    started = utc()
    registry_started = time.monotonic()
    lab, registry = prepare(run, cluster)
    registry['elapsed_seconds'] = time.monotonic() - registry_started
    save(run/'registry-result.json', registry)
    result = dict(protection(lab), registry=registry, run_id=rid, namespace=lab.name,
                  started_at=started, ended_at=utc(), revision=subprocess.check_output(
                      ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip())
    save(run/'supply-result.json', result)
    print(run/'supply-result.json')


if __name__ == '__main__':
    main()
