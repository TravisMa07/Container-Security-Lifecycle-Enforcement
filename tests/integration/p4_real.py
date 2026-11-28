"""Exercise the retained local Floci profile and an optional new Kind deployment."""
import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import urllib.request

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from app.collectors.oci import ACCEPT, DIGEST
from app.workloads import normalize_object
from scripts.p0_lab import local_docker

API = 'http://127.0.0.1:14586'
REGISTRY = 'http://127.0.0.1:15120'
REPOSITORY = 'csle-p0/demo'
BACKING_PATH = '000000000000/us-east-1/' + REPOSITORY
CLUSTER = 'kind-csle-p0-cis'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('unexpected redirect from local profile')


def pull_layout(directory, digest):
    """Materialize an OCI layout from the fixture, verifying every descriptor."""
    directory.mkdir()
    blobs = directory / 'blobs/sha256'
    blobs.mkdir(parents=True)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def pull(kind, expected_digest, limit, expected_size=None):
        assert DIGEST.fullmatch(expected_digest)
        request = urllib.request.Request(
            f'{REGISTRY}/v2/{BACKING_PATH}/{kind}/{expected_digest}', headers={'Accept': ACCEPT})
        with opener.open(request, timeout=30) as response:
            assert response.status == 200
            raw = response.read(limit + 1)
        assert len(raw) <= limit and (expected_size is None or len(raw) == expected_size)
        assert 'sha256:' + hashlib.sha256(raw).hexdigest() == expected_digest
        (blobs / expected_digest[7:]).write_bytes(raw)
        return raw

    raw = pull('manifests', digest, 1024 * 1024)
    manifest = json.loads(raw)
    assert manifest['schemaVersion'] == 2 and 1 <= len(manifest['layers']) <= 16
    descriptors = [manifest['config'], *manifest['layers']]
    assert all(type(d['size']) is int and 0 <= d['size'] <= 32 * 1024 * 1024 for d in descriptors)
    assert sum(d['size'] for d in descriptors) <= 64 * 1024 * 1024
    for descriptor in descriptors:
        pull('blobs', descriptor['digest'], descriptor['size'], descriptor['size'])
    (directory / 'oci-layout').write_text(json.dumps({'imageLayoutVersion': '1.0.0'}))
    (directory / 'index.json').write_text(json.dumps({'schemaVersion': 2, 'manifests': [
        {'mediaType': manifest['mediaType'], 'size': len(raw), 'digest': digest}]}))
    return descriptors


def ecr_checks(digest):
    client = boto3.client('ecr', endpoint_url=API, region_name='us-east-1',
                          aws_access_key_id='test', aws_secret_access_key='test',
                          config=Config(connect_timeout=5, read_timeout=15,
                                        retries={'max_attempts': 0}, proxies={}))
    ids = client.list_images(repositoryName=REPOSITORY)['imageIds']
    assert any(i.get('imageDigest') == digest for i in ids)
    operations = {'ListImages': 'works'}
    for name in ('start_image_scan', 'describe_image_scan_findings'):
        try:
            getattr(client, name)(repositoryName=REPOSITORY, imageId={'imageDigest': digest})
        except ClientError as exc:
            assert exc.response['Error']['Code'] == 'UnsupportedOperation'
            operations[client.meta.method_to_api_mapping[name]] = 'UnsupportedOperation'
        else:
            raise AssertionError(f'{name} unexpectedly succeeded')
    return operations


def runtime_observations(digest):
    """Deploy the verified backing-store digest in an isolated, new namespace."""
    docker = local_docker()
    address = subprocess.check_output(
        [*docker, 'inspect', '--format', '{{(index .NetworkSettings.Networks "csle-p0-cis").IPAddress}}',
         'floci-aws-csle-p0-cis-ecr-registry'], text=True).strip()
    host = str(ipaddress.IPv4Address(address)) + ':5000'
    reference = host + '/' + BACKING_PATH + '@' + digest
    config = ROOT / '.local/p0/source-clone/.local/p0/kubeconfig'
    kubectl = ['kubectl', '--kubeconfig', str(config), '--context', CLUSTER]
    ns = 'csle-p4-' + datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S%f')

    def create(obj):
        return json.loads(subprocess.check_output(
            [*kubectl, 'create', '-f', '-', '-o', 'json'], input=json.dumps(obj).encode(), timeout=30))

    create({'apiVersion': 'v1', 'kind': 'Namespace', 'metadata': {'name': ns, 'labels': {'io.csle.scope': 'p4'}}})
    labels = {'app': 'csle-p4'}
    container = {'name': 'fixture', 'image': reference, 'imagePullPolicy': 'Always',
                 'command': ['/bin/sleep', '86400'], 'resources': {'limits': {'cpu': '50m', 'memory': '16Mi'}},
                 'securityContext': {'allowPrivilegeEscalation': False, 'readOnlyRootFilesystem': True,
                                     'capabilities': {'drop': ['ALL']}}}
    pod_spec = {'automountServiceAccountToken': False, 'containers': [container],
                'securityContext': {'runAsNonRoot': True, 'runAsUser': 65534,
                                    'seccompProfile': {'type': 'RuntimeDefault'}}}
    deployment = create({'apiVersion': 'apps/v1', 'kind': 'Deployment', 'metadata': {'name': 'fixture', 'namespace': ns},
                         'spec': {'replicas': 1, 'selector': {'matchLabels': labels},
                                  'template': {'metadata': {'labels': labels}, 'spec': pod_spec}}})
    subprocess.run([*kubectl, '-n', ns, 'rollout', 'status', 'deployment/fixture', '--timeout=90s'], check=True,
                   stdout=sys.stderr, timeout=100)
    pods = json.loads(subprocess.check_output(
        [*kubectl, '-n', ns, 'get', 'pods', '-l', 'app=csle-p4', '-o', 'json'], timeout=30))['items']
    assert len(pods) == 1
    pod = pods[0]
    pod.setdefault('kind', 'Pod')
    pod.setdefault('apiVersion', 'v1')
    observed_at = datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
    normalized = normalize_object(CLUSTER, ns, 'Pod', pod, 'SNAPSHOT', 'kubernetes_list', observed_at)
    obs, = normalized.observations
    assert obs.resolved_digest == digest and obs.desired_image_ref == reference and obs.phase == 'Running'
    events = json.loads(subprocess.check_output(
        [*kubectl, '-n', ns, 'get', 'events', '--field-selector', 'involvedObject.uid=' + obs.uid,
         '-o', 'json'], timeout=30))['items']
    pulled = [e for e in events if e['reason'] == 'Pulled' and
              e.get('message', '').startswith(f'Successfully pulled image "{reference}"')]
    assert pulled, 'missing successful kubelet pull for the exact backing reference and Pod UID'
    return [{'observation_id': obs.observation_id, 'namespace': ns, 'deployment_uid': deployment['metadata']['uid'],
             'pulled_reference': reference, 'pull_event_uid': pulled[0]['metadata']['uid'],
             'pod_uid': obs.uid, 'phase': obs.phase, 'runtime_image_id': obs.runtime_image_id,
             'resource_version': obs.resource_version, 'observed_at': observed_at}]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kind', action='store_true', help='deploy the digest in a new project namespace and check its runtime ID')
    args = parser.parse_args()
    parent = ROOT / '.local/p4'
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    run = Path(tempfile.mkdtemp(prefix='acceptance-', dir=parent))
    print('Private run directory:', run, file=sys.stderr, flush=True)
    db = run / 'evidence.sqlite3'
    command_index = 0

    def cli(*args):
        nonlocal command_index
        command_index += 1
        command = [sys.executable, '-m', 'app', '--db', str(db), *args]
        completed = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=660)
        prefix = run / f'{command_index:02}'
        prefix.with_suffix('.stderr').write_bytes(completed.stderr)
        prefix.with_suffix('.stdout').write_bytes(completed.stdout)
        prefix.with_suffix('.json').write_text(json.dumps({'argv': command, 'exit': completed.returncode}))
        completed.check_returncode()
        return json.loads(completed.stdout)

    lock = json.loads((ROOT / 'toolchain.lock.json').read_text())
    digest = lock['images']['demo']['linux_arm64_digest']
    assert DIGEST.fullmatch(digest)
    descriptors = pull_layout(run / 'oci', digest)
    operations = ecr_checks(digest)
    receipt = cli('registry', 'sync', '--provider', 'floci-ecr', '--api-url', API,
                  '--registry-url', REGISTRY, '--repository', REPOSITORY, '--digest', digest)
    assert receipt['requested_digest'] == digest and receipt['provenance'] == 'emulated_aws_ecr'
    assert receipt['resolution']['manifest_digest'] == digest
    assert receipt['resolution']['config_digest'] == descriptors[0]['digest']
    assert cli('registry', 'list') == [receipt]
    image = REGISTRY.removeprefix('http://') + '/' + BACKING_PATH + '@' + digest
    saved = cli('scan', 'image', image, '--registry-url', REGISTRY)
    scan = cli('scans', 'show', saved['scan_id'])
    assert scan['provenance'] == 'executed_local_trivy'
    assert scan['image']['manifest_digest'] == digest and scan['resolution'] == receipt['resolution']
    assert scan['findings'] and all(f['image_digest'] == digest for f in scan['findings'])
    output = {
        'revision': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
        'dirty_working_tree': bool(subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT)),
        'local_directory': str(run.relative_to(ROOT)), 'receipt_id': receipt['receipt_id'],
        'manifest_digest': digest, 'verified_blobs': descriptors, 'api_operations': operations,
        'scan_id': saved['scan_id'], 'scanner_db_digest': scan['execution']['db_content_hash'],
        'scan_document_hash': scan['source_document_hash'], 'finding_count': len(scan['findings']),
        'kind_observations': runtime_observations(digest) if args.kind else None,
    }
    result = json.dumps(output, sort_keys=True, indent=2)
    (run / 'result.json').write_text(result + '\n')
    print(result)


if __name__ == '__main__':
    main()
